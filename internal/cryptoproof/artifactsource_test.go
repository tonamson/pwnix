package cryptoproof_test

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"hash/crc32"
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
	name  string
	data  []byte
	mode  os.FileMode
	flags uint16
}

func makeZipBytes(t *testing.T, entries []zipEntrySpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate, Flags: e.flags}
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

// makeLyingZipBomb creates a raw Deflate entry whose central/local headers
// declare a small UncompressedSize64 while the compressed stream expands to a
// much larger payload.
func makeLyingZipBomb(t *testing.T, declared uint64, actual int) []byte {
	t.Helper()
	original := bytes.Repeat([]byte("A"), actual)
	var compressed bytes.Buffer
	fw, err := flate.NewWriter(&compressed, flate.BestCompression)
	require.NoError(t, err)
	_, err = fw.Write(original)
	require.NoError(t, err)
	require.NoError(t, fw.Close())
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	header := &zip.FileHeader{
		Name:               "bomb.txt",
		Method:             zip.Deflate,
		Modified:           time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		CompressedSize64:   uint64(compressed.Len()),
		UncompressedSize64: declared,
		CRC32:              crc32.ChecksumIEEE(original),
	}
	w, err := zw.CreateRaw(header)
	require.NoError(t, err)
	_, err = w.Write(compressed.Bytes())
	require.NoError(t, err)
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
		reject(t, makeZipBytes(t, []zipEntrySpec{{name: "secret.txt", data: []byte("flag{v5_t4_encrypted_entry}"), flags: 0x1}}), nil, "encrypted")

		big := makeZipBytes(t, []zipEntrySpec{{name: "big.txt", data: bytes.Repeat([]byte("A"), 2048)}})
		reject(t, big, func(sc *cryptoproof.Scanner) { sc.ArchiveMaxEntryBytes = 512 }, "limit")

		// Declared-total overflow across entries is rejected before reading.
		twoSmall := makeZipBytes(t, []zipEntrySpec{
			{name: "a.txt", data: []byte("aa")},
			{name: "b.txt", data: []byte("bb")},
		})
		reject(t, twoSmall, func(sc *cryptoproof.Scanner) { sc.ArchiveMaxTotalBytes = 3 }, "total size limit")

		// Lying-header zip bomb: declared 16 bytes, actual Deflate stream is
		// 4096 bytes; it must be rejected within the configured entry limit.
		bomb := makeLyingZipBomb(t, 16, 4096)
		zr, zerr := zip.NewReader(bytes.NewReader(bomb), int64(len(bomb)))
		require.NoError(t, zerr)
		require.Len(t, zr.File, 1)
		require.Equal(t, uint64(16), zr.File[0].UncompressedSize64)
		reject(t, bomb, func(sc *cryptoproof.Scanner) { sc.ArchiveMaxEntryBytes = 512 }, "limit")

		// Runtime extracted-total accounting across nested archives: outer and
		// inner declared totals are individually below the cap, but cumulative
		// extracted bytes exceed it.
		innerPayload := makeZipBytes(t, []zipEntrySpec{{name: "payload.txt", data: bytes.Repeat([]byte("B"), 600)}})
		outerTwoNested := makeZipBytes(t, []zipEntrySpec{
			{name: "a/one.zip", data: innerPayload},
			{name: "b/two.zip", data: innerPayload},
		})
		innerLen := int64(len(innerPayload))
		maxTotal := int64(600)
		if 2*innerLen > maxTotal {
			maxTotal = 2 * innerLen
		}
		maxTotal += 10
		reject(t, outerTwoNested, func(sc *cryptoproof.Scanner) { sc.ArchiveMaxTotalBytes = maxTotal }, "total size limit")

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

func TestV4ArtifactSourcePreservesArtifactIdentityForSameKey(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	eng := seedEngagement(t, env.st)
	artSvc := &platformapp.ArtifactService{Store: env.st, Artifacts: env.artifacts}
	keyLine := "EVM_PRIVATE_KEY=0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318\n"
	zip1 := makeZipBytes(t, []zipEntrySpec{
		{name: "README.txt", data: []byte("artifact-one")},
		{name: "config/app.env", data: []byte(keyLine)},
	})
	zip2 := makeZipBytes(t, []zipEntrySpec{
		{name: "README.txt", data: []byte("artifact-two")},
		{name: "config/app.env", data: []byte(keyLine)},
	})
	app1, err := artSvc.Ingest(ctx, eng.ID, "same.zip", string(domain.AppTargetDesktopElectron), bytes.NewReader(zip1), "authorized synthetic V5 Task 4 identity fixture")
	require.NoError(t, err)
	app2, err := artSvc.Ingest(ctx, eng.ID, "same.zip", string(domain.AppTargetDesktopElectron), bytes.NewReader(zip2), "authorized synthetic V5 Task 4 identity fixture")
	require.NoError(t, err)
	require.NotEqual(t, app1.ID, app2.ID)
	require.NotEqual(t, app1.ArtifactID, app2.ArtifactID)

	src := cryptoproof.NewV4ArtifactSource(env.st, env.artifacts, artSvc)
	refs, err := src.List(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, refs, 2)
	require.Equal(t, refs[0].Path, refs[1].Path)
	require.NotEqual(t, refs[0].SourceRef, refs[1].SourceRef)

	sc := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn, ArtifactSource: src}
	res1, err := sc.ScanArtifact(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, ArtifactID: app1.ID})
	require.NoError(t, err)
	require.Len(t, res1.Findings, 1)
	res2, err := sc.ScanArtifact(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, ArtifactID: app2.ID})
	require.NoError(t, err)
	require.Len(t, res2.Findings, 1)
	f1, f2 := res1.Findings[0], res2.Findings[0]
	require.Equal(t, domain.KeyFormatEVMPrivateKey, f1.Format)
	require.Equal(t, f1.Format, f2.Format)
	require.Equal(t, f1.KeyFingerprint, f2.KeyFingerprint)
	require.NotEqual(t, f1.ID, f2.ID)
	require.NotEqual(t, f1.EvidenceID, f2.EvidenceID)
	require.NotEqual(t, f1.SourceRef, f2.SourceRef)
	require.Equal(t, app1.ID, f1.ArtifactID)
	require.Equal(t, app2.ID, f2.ArtifactID)
	require.Contains(t, f1.SourceRef, app1.ArtifactID)
	require.Contains(t, f2.SourceRef, app2.ArtifactID)
	require.Equal(t, f1.Path, f2.Path)
	require.Contains(t, f1.ProvenanceJSON, app1.ID)
	require.Contains(t, f2.ProvenanceJSON, app2.ID)

	findings, err := env.st.ListCryptoWalletFindings(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, findings, 2)
	captures, err := env.st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, captures, 2)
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
