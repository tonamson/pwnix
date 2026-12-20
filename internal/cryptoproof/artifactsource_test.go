package cryptoproof_test

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/platformapp"
	"pwnix/internal/store"
)

type zipEntrySpec struct {
	name string
	data []byte
	mode os.FileMode
}

func makeZipBytes(t *testing.T, entries []zipEntrySpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		hdr.Modified = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(hdr)
		require.NoError(t, err)
		_, err = w.Write(e.data)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestArtifactZipSafeExtractAndScan(t *testing.T) {
	ctx := context.Background()

	t.Run("safe_zip_and_apk_fixtures", func(t *testing.T) {
		env := newTestEnv(t)
		eng := seedEngagement(t, env.st)
		sc := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn}
		zipData := fixtureBytes(t, "apps/sample.zip")
		res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "app_artifact", Path: "sample.zip", ArtifactID: "art-zip", Data: zipData})
		require.NoError(t, err)
		evm, ok := findingByFormat(res.Findings, domain.KeyFormatEVMPrivateKey)
		require.True(t, ok, "expected EVM key from config inside zip")
		require.Contains(t, evm.Path, "sample.zip!")
		require.Contains(t, evm.Path, "config/app.env")
		_, ok = findingByFormat(res.Findings, domain.KeyFormatCTFFlag)
		require.True(t, ok, "expected flag from config inside zip")
		for _, f := range res.Findings {
			require.NotContains(t, f.MaskedPreview, "4c0883a69102937d")
		}

		apkData := fixtureBytes(t, "apps/sample.apk")
		apkRes, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "app_artifact", Path: "sample.apk", ArtifactID: "art-apk", Data: apkData})
		require.NoError(t, err)
		wif, ok := findingByFormat(apkRes.Findings, domain.KeyFormatBitcoinWIF)
		require.True(t, ok, "expected WIF from APK assets")
		require.Contains(t, wif.Path, "assets/config.json")
		flag, ok := findingByFormat(apkRes.Findings, domain.KeyFormatCTFFlag)
		require.True(t, ok, "expected flag from APK assets")
		require.Contains(t, flag.Path, "assets/config.json")
	})

	t.Run("rejects_path_traversal_symlink_device_and_limits", func(t *testing.T) {
		reject := func(t *testing.T, data []byte, customize func(*cryptoproof.Scanner), wantErrorContains string) {
			t.Helper()
			env := newTestEnv(t)
			eng := seedEngagement(t, env.st)
			sc := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn}
			if customize != nil {
				customize(sc)
			}
			res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "archive", Path: "evil.zip", Data: data})
			require.Error(t, err)
			if wantErrorContains != "" {
				require.Contains(t, strings.ToLower(err.Error()), strings.ToLower(wantErrorContains))
			}
			require.Empty(t, res.Findings)
			require.Empty(t, res.Captures)
			captures, lerr := env.st.ListEvidenceCaptures(ctx, eng.ID)
			require.NoError(t, lerr)
			require.Empty(t, captures)
		}

		reject(t, makeZipBytes(t, []zipEntrySpec{{name: "../escape.txt", data: []byte("flag{v5_t4_traversal}")}}), nil, "traversal")
		reject(t, makeZipBytes(t, []zipEntrySpec{{name: "/etc/passwd", data: []byte("root")}}), nil, "absolute")
		reject(t, makeZipBytes(t, []zipEntrySpec{{name: "link.txt", data: []byte("../escape"), mode: os.ModeSymlink | 0o777}}), nil, "symlink")
		reject(t, makeZipBytes(t, []zipEntrySpec{{name: "dev.txt", data: []byte("x"), mode: os.ModeDevice | 0o600}}), nil, "device")

		big := makeZipBytes(t, []zipEntrySpec{{name: "big.txt", data: bytes.Repeat([]byte("A"), 2048)}})
		reject(t, big, func(sc *cryptoproof.Scanner) { sc.ArchiveMaxEntryBytes = 512 }, "limit")

		many := makeZipBytes(t, []zipEntrySpec{
			{name: "a.txt", data: []byte("a")},
			{name: "b.txt", data: []byte("b")},
			{name: "c.txt", data: []byte("c")},
		})
		reject(t, many, func(sc *cryptoproof.Scanner) { sc.ArchiveMaxEntries = 2 }, "entries")

		inner := makeZipBytes(t, []zipEntrySpec{{name: "flag.txt", data: []byte("flag{v5_t4_nested_flag}")}})
		outer := makeZipBytes(t, []zipEntrySpec{{name: "nested/inner.zip", data: inner}})
		reject(t, outer, func(sc *cryptoproof.Scanner) { sc.ArchiveMaxDepth = 1 }, "depth")

		env := newTestEnv(t)
		eng := seedEngagement(t, env.st)
		sc := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn, ArchiveMaxDepth: 2}
		res, err := sc.ScanBytes(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "archive", Path: "outer.zip", Data: outer})
		require.NoError(t, err)
		flag, ok := findingByFormat(res.Findings, domain.KeyFormatCTFFlag)
		require.True(t, ok)
		require.Contains(t, flag.Path, "outer.zip!nested/inner.zip!")
	})

	t.Run("default_archive_constants", func(t *testing.T) {
		require.Equal(t, int64(8<<20), cryptoproof.DefaultArchiveMaxEntryBytes)
		require.Equal(t, 5000, cryptoproof.DefaultArchiveMaxEntries)
		require.Equal(t, 32, cryptoproof.DefaultArchiveMaxDepth)
		require.Equal(t, int64(64<<20), cryptoproof.DefaultArchiveMaxTotalBytes)
		require.Equal(t, 8<<20, cryptoproof.DefaultScanMaxBytes)
		require.Equal(t, 64<<20, cryptoproof.MaxScanMaxBytes)
	})

	t.Run("v4_artifact_source_same_engagement_validated_only", func(t *testing.T) {
		env := newTestEnv(t)
		eng1 := seedEngagement(t, env.st)
		eng2 := seedEngagementWithID(t, env.st, "eng-v5t4-other")
		artSvc := &platformapp.ArtifactService{Store: env.st, Artifacts: env.artifacts}
		apkData := fixtureBytes(t, "apps/sample.apk")
		appAPK, err := artSvc.Ingest(ctx, eng1.ID, "sample.apk", string(domain.AppTargetMobileAndroid), bytes.NewReader(apkData), "authorized synthetic V5 Task 4 fixture")
		require.NoError(t, err)
		require.Equal(t, domain.AppArtifactValidated, appAPK.Status)
		zipData := fixtureBytes(t, "apps/sample.zip")
		appZIP, err := artSvc.Ingest(ctx, eng1.ID, "sample.zip", string(domain.AppTargetDesktopElectron), bytes.NewReader(zipData), "authorized synthetic V5 Task 4 fixture")
		require.NoError(t, err)
		appOther, err := artSvc.Ingest(ctx, eng2.ID, "sample.zip", string(domain.AppTargetDesktopElectron), bytes.NewReader(zipData), "authorized synthetic V5 Task 4 fixture")
		require.NoError(t, err)

		src := cryptoproof.NewV4ArtifactSource(env.st, env.artifacts, artSvc)
		refs, err := src.List(ctx, eng1.ID)
		require.NoError(t, err)
		require.Len(t, refs, 2)
		ids := map[string]bool{}
		for _, ref := range refs {
			ids[ref.ID] = true
			require.Equal(t, string(domain.SourceAppArtifact), ref.SourceKind)
			require.NotEmpty(t, ref.Path)
		}
		require.True(t, ids[appAPK.ID])
		require.True(t, ids[appZIP.ID])
		require.False(t, ids[appOther.ID])

		sc := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn, ArtifactSource: src}
		res, err := sc.ScanArtifact(ctx, cryptoproof.ScanRequest{EngagementID: eng1.ID, ArtifactID: appAPK.ID})
		require.NoError(t, err)
		require.NotEmpty(t, res.Findings)
		for _, f := range res.Findings {
			require.Equal(t, appAPK.ID, f.ArtifactID)
			require.Equal(t, domain.SourceAppArtifact, f.SourceKind)
			require.Contains(t, f.Path, "sample.apk!")
		}
		wif, ok := findingByFormat(res.Findings, domain.KeyFormatBitcoinWIF)
		require.True(t, ok)
		require.Contains(t, wif.Path, "assets/config.json")

		// Cross-engagement artifact ID is not resolved.
		otherRes, err := sc.ScanArtifact(ctx, cryptoproof.ScanRequest{EngagementID: eng1.ID, ArtifactID: appOther.ID})
		require.Error(t, err)
		require.Empty(t, otherRes.Findings)

		// Non-validated app artifacts are neither listed nor opened.
		now := env.nowUTC()
		pendingData := []byte("pending-artifact")
		pendingRec, err := env.artifacts.Put(ctx, "", "test:pending", domain.ArtifactUntrusted, "application/octet-stream", pendingData)
		require.NoError(t, err)
		uploaded := domain.AppArtifact{
			ID: "app-uploaded-1", EngagementID: eng1.ID, ArtifactID: pendingRec.ID,
			Kind: "apk", TargetKind: domain.AppTargetMobileAndroid, Filename: "pending.apk",
			SHA256: pendingRec.SHA256, SizeBytes: pendingRec.Size, Trust: string(domain.ArtifactUntrusted),
			Status: domain.AppArtifactUploaded, CreatedAt: now, UpdatedAt: now,
		}
		require.NoError(t, env.st.CreateAppArtifact(ctx, uploaded))
		refs, err = src.List(ctx, eng1.ID)
		require.NoError(t, err)
		for _, ref := range refs {
			require.NotEqual(t, uploaded.ID, ref.ID)
		}
		_, err = src.Open(ctx, uploaded.ID)
		require.Error(t, err)

		// Tampering with the backing artifact file fails integrity checks.
		rec, err := env.st.GetArtifact(ctx, appZIP.ArtifactID)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(rec.Path, []byte("tampered"), 0o600))
		_, err = src.Open(ctx, appZIP.ID)
		require.Error(t, err)
	})
}

func (e *testEnv) nowUTC() time.Time {
	if e != nil && e.nowFn != nil {
		return e.nowFn().UTC()
	}
	return time.Now().UTC()
}

type fakeKeySource struct {
	refs  []cryptoproof.ArtifactRef
	bytes map[string][]byte
}

func (f *fakeKeySource) List(ctx context.Context, engagementID, sourceKind string) ([]cryptoproof.ArtifactRef, error) {
	out := make([]cryptoproof.ArtifactRef, 0, len(f.refs))
	for _, ref := range f.refs {
		if sourceKind != "" && ref.SourceKind != sourceKind {
			continue
		}
		out = append(out, ref)
	}
	return out, nil
}

func (f *fakeKeySource) Open(ctx context.Context, ref cryptoproof.ArtifactRef) ([]byte, error) {
	data, ok := f.bytes[ref.ID]
	if !ok {
		return nil, store.ErrNotFound
	}
	return append([]byte(nil), data...), nil
}

type reaUnavailableSource struct{}

func (reaUnavailableSource) List(ctx context.Context, engagementID string) ([]cryptoproof.ArtifactRef, error) {
	return nil, platform.NewError(platform.CodeREAProviderUnavailable, "REA provider is not configured")
}

func (reaUnavailableSource) Open(ctx context.Context, artifactID string) ([]byte, error) {
	return nil, platform.NewError(platform.CodeREAProviderUnavailable, "REA provider is not configured")
}

func TestArtifactSourcesKeySourceAndREAUnavailableSkip(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	eng := seedEngagement(t, env.st)

	ks := &fakeKeySource{
		refs: []cryptoproof.ArtifactRef{{
			ID: "ref-1", SourceKind: string(domain.SourceConfig), SourceRef: "config/app.env", Path: "app.env", MediaType: "text/plain",
		}},
		bytes: map[string][]byte{"ref-1": fixtureBytes(t, "keys/evm_hex.txt")},
	}
	sc := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn, KeySources: []cryptoproof.KeySource{ks}}
	res, err := sc.ScanArtifact(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, SourceKind: domain.SourceConfig, ArtifactID: "ref-1"})
	require.NoError(t, err)
	require.Len(t, res.Findings, 1)
	require.Equal(t, domain.KeyFormatEVMPrivateKey, res.Findings[0].Format)
	require.Equal(t, "ref-1", res.Findings[0].ArtifactID)
	require.Equal(t, "app.env", res.Findings[0].Path)
	require.Equal(t, domain.SourceConfig, res.Findings[0].SourceKind)

	reaEnv := newTestEnv(t)
	reaEng := seedEngagement(t, reaEnv.st)
	reaScanner := &cryptoproof.Scanner{Evidence: reaEnv.svc, Now: reaEnv.nowFn, ArtifactSource: reaUnavailableSource{}}
	skipRes, err := reaScanner.ScanArtifact(ctx, cryptoproof.ScanRequest{EngagementID: reaEng.ID, ArtifactID: "art-rea-1"})
	require.NoError(t, err)
	require.Empty(t, skipRes.Findings)
	require.Empty(t, skipRes.Captures)
	require.Len(t, skipRes.Skipped, 1)
	require.Contains(t, skipRes.Skipped[0].Reason, "capability_unavailable")
	require.Contains(t, skipRes.Skipped[0].Reason, "rea_provider_unavailable")
	captures, err := reaEnv.st.ListEvidenceCaptures(ctx, reaEng.ID)
	require.NoError(t, err)
	require.Empty(t, captures)
	findings, err := reaEnv.st.ListCryptoWalletFindings(ctx, reaEng.ID)
	require.NoError(t, err)
	require.Empty(t, findings)

	// No configured artifact/REA source is reported as an unavailable
	// capability, never as synthesized evidence.
	noSrc := &cryptoproof.Scanner{Evidence: reaEnv.svc, Now: reaEnv.nowFn}
	noSrcRes, err := noSrc.ScanArtifact(ctx, cryptoproof.ScanRequest{EngagementID: reaEng.ID, ArtifactID: "art-missing"})
	require.NoError(t, err)
	require.Empty(t, noSrcRes.Findings)
	require.Empty(t, noSrcRes.Captures)
	require.Len(t, noSrcRes.Skipped, 1)
	require.Contains(t, noSrcRes.Skipped[0].Reason, "capability_unavailable:rea_provider_unavailable")
}
