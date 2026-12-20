package platformapp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

func newPlatformAppTestStores(t *testing.T) (context.Context, *store.Store, *artifacts.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	art := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts")}
	seedPlatformAppEngagement(t, st, "eng-1")
	return ctx, st, art
}

func seedPlatformAppEngagement(t *testing.T, st *store.Store, id string) {
	t.Helper()
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID:           id,
		Name:         "engagement " + id,
		Client:       "owner",
		AuthorizedBy: "owner",
		Status:       domain.EngagementDraft,
		CreatedAt:    now,
		UpdatedAt:    now,
	}))
}

func testAPKBytes() []byte {
	return []byte("PK\x03\x04pwnix-v4-fixture-apk-payload")
}

func testAPKParts(t *testing.T, payload []byte) (string, int64) {
	t.Helper()
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), int64(len(payload))
}

func TestAppArtifactIngestAPK(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	svc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}

	apkBytes := testAPKBytes()
	got, err := svc.Ingest(ctx, "eng-1", "fixture.apk", "mobile_android", bytes.NewReader(apkBytes), "owner authorized")
	require.NoError(t, err)

	wantSHA, wantSize := testAPKParts(t, apkBytes)
	require.NotEmpty(t, got.ID)
	require.Equal(t, "eng-1", got.EngagementID)
	require.NotEmpty(t, got.ArtifactID)
	require.Equal(t, "apk", got.Kind)
	require.Equal(t, domain.AppTargetMobileAndroid, got.TargetKind)
	require.Equal(t, "fixture.apk", got.Filename)
	require.Equal(t, wantSHA, got.SHA256)
	require.Equal(t, wantSize, got.SizeBytes)
	require.Equal(t, string(domain.ArtifactUntrusted), got.Trust)
	require.Equal(t, domain.AppArtifactValidated, got.Status)
	require.Contains(t, got.MetadataJSON, `"source":"upload"`)
	require.Contains(t, got.MetadataJSON, `"detected_kind":"apk"`)
	require.Contains(t, got.MetadataJSON, `"authorization_note":"owner authorized"`)

	require.NoError(t, svc.Validate(ctx, got.ID))

	stored, err := st.GetAppArtifact(ctx, got.ID)
	require.NoError(t, err)
	require.Equal(t, denormalizeAppArtifact(got), denormalizeAppArtifact(*stored))

	rec, err := st.GetArtifact(ctx, got.ArtifactID)
	require.NoError(t, err)
	require.Equal(t, wantSHA, rec.SHA256)
	require.Equal(t, wantSize, rec.Size)
	require.Equal(t, string(domain.ArtifactUntrusted), rec.Trust)
	require.Equal(t, "application/vnd.android.package-archive", rec.MediaType)
	require.Equal(t, "v4:app_artifact:eng-1", rec.Provenance)

	data, readRec, err := art.Read(ctx, got.ArtifactID, wantSize+1)
	require.NoError(t, err)
	require.Equal(t, apkBytes, data)
	require.Equal(t, rec.ID, readRec.ID)
	info, err := os.Stat(rec.Path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	require.True(t, strings.HasPrefix(rec.Path, filepath.Clean(art.Dir)+string(filepath.Separator)))
}

// denormalizeAppArtifact keeps test comparisons independent from timestamps
// that the store normalizes; production code returns the persisted row.
func denormalizeAppArtifact(a domain.AppArtifact) domain.AppArtifact {
	a.CreatedAt = time.Time{}
	a.UpdatedAt = time.Time{}
	return a
}

func TestAppArtifactRejectsWrongType(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	svc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}

	cases := []struct {
		name       string
		filename   string
		targetKind string
		data       []byte
	}{
		{"text with apk extension", "fixture.apk", "mobile_android", []byte("not a zip archive")},
		{"zip with wrong extension", "fixture.txt", "mobile_android", []byte("PK\x03\x04random")},
		{"text ipa", "fixture.ipa", "mobile_ios", []byte("plain text")},
		{"text asar", "fixture.asar", "desktop_electron", []byte("plain text")},
		{"text native binary", "fixture.exe", "desktop_native", []byte("plain text")},
		{"text game fixture", "fixture.zip", "game_iap", []byte("plain text")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.Ingest(ctx, "eng-1", tc.filename, tc.targetKind, bytes.NewReader(tc.data), "owner authorized")
			require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err))
		})
	}

	list, err := st.ListAppArtifacts(ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestAppArtifactTooLarge(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	svc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}

	_, err := svc.Ingest(ctx, "eng-1", "big.apk", "mobile_android", bytes.NewReader(make([]byte, 33<<20)), "owner authorized")
	require.Equal(t, platform.CodeAppArtifactTooLarge, platform.Code(err))

	// The cap is checked while streaming, before type detection.
	list, err := st.ListAppArtifacts(ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, list)

	apkBytes := testAPKBytes()
	exactSvc := ArtifactService{Store: st, Artifacts: art, MaxBytes: int64(len(apkBytes))}
	got, err := exactSvc.Ingest(ctx, "eng-1", "exact.apk", "mobile_android", bytes.NewReader(apkBytes), "owner authorized")
	require.NoError(t, err)
	require.Equal(t, domain.AppArtifactValidated, got.Status)

	_, err = exactSvc.Ingest(ctx, "eng-1", "over.apk", "mobile_android", bytes.NewReader(append(apkBytes, 'x')), "owner authorized")
	require.Equal(t, platform.CodeAppArtifactTooLarge, platform.Code(err))
}

func TestAppArtifactDefaultMaxBytes(t *testing.T) {
	require.Equal(t, int64(2<<30), defaultMaxAppArtifactBytes)
}

func TestAppArtifactSanitizesFilename(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	svc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}

	cases := []struct {
		raw  string
		want string
	}{
		{"../../etc/evil.apk", "evil.apk"},
		{`C:\temp\dir\evil.apk`, "evil.apk"},
		{"bad\x00\x1fname.apk", "badname.apk"},
	}
	for i, tc := range cases {
		payload := append(testAPKBytes(), byte('a'+i))
		got, err := svc.Ingest(ctx, "eng-1", tc.raw, "mobile_android", bytes.NewReader(payload), "owner authorized")
		require.NoError(t, err)
		require.Equal(t, tc.want, got.Filename)
		require.NotContains(t, got.Filename, "/")
		require.NotContains(t, got.Filename, `\`)
		for _, r := range got.Filename {
			require.False(t, r < 0x20 || r == 0x7f, "unsafe control rune in %q", got.Filename)
		}
	}
	require.Equal(t, "artifact", sanitizeFilename(".."))
	require.Equal(t, "artifact", sanitizeFilename(""))
	require.Equal(t, "artifact", sanitizeFilename("..."))
}

func TestAppArtifactSanitizesLongFilename(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	svc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}

	long := strings.Repeat("a", 300) + ".apk"
	got, err := svc.Ingest(ctx, "eng-1", long, "mobile_android", bytes.NewReader(testAPKBytes()), "owner authorized")
	require.NoError(t, err)
	require.LessOrEqual(t, len(got.Filename), 255)
	require.True(t, strings.HasSuffix(got.Filename, ".apk"))
}

func TestAppArtifactRequiresEngagementAndAuthorization(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	svc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}

	_, err := svc.Ingest(ctx, "missing-eng", "fixture.apk", "mobile_android", bytes.NewReader(testAPKBytes()), "owner authorized")
	require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err))

	_, err = svc.Ingest(ctx, "eng-1", "fixture.apk", "mobile_android", bytes.NewReader(testAPKBytes()), "")
	require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err))

	_, err = svc.Ingest(ctx, "eng-1", "fixture.apk", "mobile_android", bytes.NewReader(nil), "owner authorized")
	require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err))
}

func TestAppArtifactValidateFailsClosed(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	svc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}

	require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(svc.Validate(ctx, "")))
	require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(svc.Validate(ctx, "missing")))

	got, err := svc.Ingest(ctx, "eng-1", "fixture.apk", "mobile_android", bytes.NewReader(testAPKBytes()), "owner authorized")
	require.NoError(t, err)
	require.NoError(t, svc.Validate(ctx, got.ID))

	// Tampered content must fail hash verification.
	rec, err := st.GetArtifact(ctx, got.ArtifactID)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(rec.Path, []byte("tampered"), 0o600))
	require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(svc.Validate(ctx, got.ID)))

	// Missing content file must fail closed.
	second := append(testAPKBytes(), '2')
	got2, err := svc.Ingest(ctx, "eng-1", "second.apk", "mobile_android", bytes.NewReader(second), "owner authorized")
	require.NoError(t, err)
	rec2, err := st.GetArtifact(ctx, got2.ArtifactID)
	require.NoError(t, err)
	require.NoError(t, os.Remove(rec2.Path))
	require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(svc.Validate(ctx, got2.ID)))

	// A row that never reached validated status must not validate.
	rec3, err := art.Put(ctx, "", "v4:test", domain.ArtifactUntrusted, "application/octet-stream", []byte("PK\x03\x04uploaded-only"))
	require.NoError(t, err)
	now := time.Date(2026, 12, 20, 9, 5, 0, 0, time.UTC)
	require.NoError(t, st.CreateAppArtifact(ctx, domain.AppArtifact{
		ID:           "app-uploaded-only",
		EngagementID: "eng-1",
		ArtifactID:   rec3.ID,
		Kind:         "apk",
		TargetKind:   domain.AppTargetMobileAndroid,
		Filename:     "uploaded.apk",
		SHA256:       rec3.SHA256,
		SizeBytes:    rec3.Size,
		Trust:        string(domain.ArtifactUntrusted),
		Status:       domain.AppArtifactUploaded,
		MetadataJSON: "{}",
		CreatedAt:    now,
		UpdatedAt:    now,
	}))
	require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(svc.Validate(ctx, "app-uploaded-only")))
}

func TestAppArtifactIngestAtomicRollbackAndRetry(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	svc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}

	_, err := st.DB().ExecContext(ctx, `CREATE TRIGGER fail_app_artifact_insert
		BEFORE INSERT ON app_artifacts
		WHEN NEW.filename = 'retry.apk'
		BEGIN SELECT RAISE(ABORT, 'injected app artifact insert failure'); END`)
	require.NoError(t, err)

	apkBytes := testAPKBytes()
	_, err = svc.Ingest(ctx, "eng-1", "retry.apk", "mobile_android", bytes.NewReader(apkBytes), "owner authorized")
	require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err))

	apps, err := st.ListAppArtifacts(ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, apps)
	var appCount, artifactCount int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM app_artifacts`).Scan(&appCount))
	require.Zero(t, appCount)
	require.NoError(t, st.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM artifacts WHERE provenance=?`, "v4:app_artifact:eng-1").Scan(&artifactCount))
	require.Zero(t, artifactCount)
	entries, err := os.ReadDir(art.Dir)
	require.NoError(t, err)
	require.Empty(t, entries, "failed ingest must not leave backing files")

	_, err = st.DB().ExecContext(ctx, `DROP TRIGGER fail_app_artifact_insert`)
	require.NoError(t, err)
	got, err := svc.Ingest(ctx, "eng-1", "retry.apk", "mobile_android", bytes.NewReader(apkBytes), "owner authorized")
	require.NoError(t, err)
	require.Equal(t, domain.AppArtifactValidated, got.Status)
	require.NoError(t, svc.Validate(ctx, got.ID))
}

func TestArtifactFailureCleanupSurvivesCanceledContext(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	rec, err := art.Put(ctx, "", "v4:test", domain.ArtifactUntrusted, "application/octet-stream", []byte("PK\x03\x04orphan"))
	require.NoError(t, err)

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, canceled.Err(), context.Canceled)
	cleanupBackingArtifact(canceled, art, rec.ID)

	_, err = st.GetArtifact(ctx, rec.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = os.Stat(rec.Path)
	require.True(t, os.IsNotExist(err), "backing file should be removed despite canceled request context")
}

func TestAppArtifactDuplicateValidatesBacking(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(string) error
	}{
		{
			name: "tampered backing file",
			tamper: func(path string) error {
				return os.WriteFile(path, []byte("tampered"), 0o600)
			},
		},
		{
			name: "deleted backing file",
			tamper: func(path string) error {
				return os.Remove(path)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, st, art := newPlatformAppTestStores(t)
			svc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}
			apkBytes := testAPKBytes()
			got, err := svc.Ingest(ctx, "eng-1", "fixture.apk", "mobile_android", bytes.NewReader(apkBytes), "owner authorized")
			require.NoError(t, err)
			rec, err := st.GetArtifact(ctx, got.ArtifactID)
			require.NoError(t, err)
			require.NoError(t, tc.tamper(rec.Path))

			_, err = svc.Ingest(ctx, "eng-1", "fixture.apk", "mobile_android", bytes.NewReader(apkBytes), "owner authorized")
			require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err))

			var appCount, artifactCount int
			require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM app_artifacts`).Scan(&appCount))
			require.Equal(t, 1, appCount)
			require.NoError(t, st.DB().QueryRowContext(ctx,
				`SELECT COUNT(*) FROM artifacts WHERE provenance=?`, "v4:app_artifact:eng-1").Scan(&artifactCount))
			require.Equal(t, 1, artifactCount)
		})
	}
}

func TestAppArtifactDuplicateReturnsValidatedExisting(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	svc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}
	apkBytes := testAPKBytes()

	first, err := svc.Ingest(ctx, "eng-1", "fixture.apk", "mobile_android", bytes.NewReader(apkBytes), "owner authorized")
	require.NoError(t, err)
	second, err := svc.Ingest(ctx, "eng-1", "fixture.apk", "mobile_android", bytes.NewReader(apkBytes), "owner authorized")
	require.NoError(t, err)
	require.Equal(t, first.ID, second.ID)
	require.NoError(t, svc.Validate(ctx, second.ID))

	var appCount, artifactCount int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM app_artifacts`).Scan(&appCount))
	require.Equal(t, 1, appCount)
	require.NoError(t, st.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM artifacts WHERE provenance=?`, "v4:app_artifact:eng-1").Scan(&artifactCount))
	require.Equal(t, 1, artifactCount)
}

func TestAppArtifactSupportedKinds(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	svc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}

	asar := make([]byte, 32)
	asar[0] = 4
	asar[4] = 28
	asar[8] = 24
	cases := []struct {
		filename   string
		targetKind string
		data       []byte
		wantKind   string
	}{
		{"app.aab", "mobile_android", []byte("PK\x03\x04aab"), "aab"},
		{"app.ipa", "mobile_ios", []byte("PK\x03\x04ipa"), "ipa"},
		{"app.asar", "desktop_electron", asar, "asar"},
		{"app.zip", "desktop_electron", []byte("PK\x03\x04zip"), "zip"},
		{"app.exe", "desktop_native", []byte("MZ\x90\x00native"), "pe"},
		{"app.elf", "desktop_native", []byte("\x7fELF\x02\x01\x01"), "elf"},
		{"app.apk", "game_iap", []byte("PK\x03\x04game"), "apk"},
		{"fixture.zip", "game_iap", []byte("PK\x03\x04fixture"), "zip"},
	}
	for i, tc := range cases {
		payload := append(tc.data, byte('0'+i))
		got, err := svc.Ingest(ctx, "eng-1", tc.filename, tc.targetKind, bytes.NewReader(payload), "owner authorized")
		require.NoError(t, err, tc.filename)
		require.Equal(t, tc.wantKind, got.Kind, tc.filename)
		require.NoError(t, svc.Validate(ctx, got.ID), tc.filename)
	}
}
