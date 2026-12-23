package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

const testPassphrase = "correct-horse-battery-staple-1"

type backupFixture struct {
	Dir             string
	DataDir         string
	Passphrase      []byte
	Now             time.Time
	MasterKey       []byte
	AuthToken       string
	Sealer          *secrets.Sealer
	St              *store.Store
	ProviderPlain   string
	BotTokenPlain   string
	BlobPlain       []byte
	BlobID          string
	ArtifactBytes   []byte
	ArtifactSHA     string
	ReportBytes     []byte
	NestedReport    []byte
	LogBytes        []byte
	RotatedLogBytes []byte
	UnmanagedBytes  []byte
	BackupSentinel  []byte
}

func testKeyBytes(b byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = b + byte(i*3)
	}
	return key
}

func shaHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func newBackupFixture(t *testing.T) *backupFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	require.NoError(t, os.MkdirAll(dataDir, 0o700))
	now := time.Date(2026, 12, 24, 10, 30, 0, 0, time.UTC)
	fx := &backupFixture{
		Dir:             dir,
		DataDir:         dataDir,
		Passphrase:      []byte(testPassphrase),
		Now:             now,
		MasterKey:       testKeyBytes(11),
		AuthToken:       "auth-token-sentinel-0123456789abcdef",
		ProviderPlain:   "provider-api-key-sentinel-abc123456789",
		BotTokenPlain:   "987654:U8BotTokenSentinel-abcdefghijkl",
		BlobPlain:       []byte("U7 encrypted blob plaintext sentinel: do-not-leak-0123456789"),
		ArtifactBytes:   []byte("shared artifact content sentinel: referenced-by-two-rows"),
		ReportBytes:     []byte("# Fixture Report\n\nreport sentinel body\n"),
		NestedReport:    []byte(`{"report":"nested sentinel"}`),
		LogBytes:        []byte("{\"msg\":\"rtd log sentinel\"}\n"),
		RotatedLogBytes: []byte("{\"msg\":\"rtw rotated log sentinel\"}\n"),
		UnmanagedBytes:  []byte("unmanaged data dir file sentinel"),
		BackupSentinel:  []byte("RTBAKV1-fake-backup-sentinel-must-not-be-archived"),
	}
	sealer, err := secrets.New(fx.MasterKey)
	require.NoError(t, err)
	fx.Sealer = sealer
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "master.key"), fx.MasterKey, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "auth.token"), []byte(fx.AuthToken), 0o600))

	st, err := store.Open(ctx, filepath.Join(dataDir, "rt.db"))
	require.NoError(t, err)
	fx.St = st
	t.Cleanup(func() { _ = st.Close() })

	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "Fixture Engagement", AuthorizedBy: "tester",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-1", EngagementID: "eng-1", Goal: "fixture goal", Origin: domain.OriginAPI,
		Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now,
	}))

	apiKeySealed, err := sealer.Seal([]byte(fx.ProviderPlain))
	require.NoError(t, err)
	extraSealed, err := sealer.Seal([]byte(`{"X-Fixture":"1"}`))
	require.NoError(t, err)
	require.NoError(t, st.CreateProviderProfile(ctx, domain.ProviderProfile{
		ID: "prov-1", Name: "Fixture Provider", Protocol: domain.ProtocolAnthropicMessages,
		BaseURL: "https://api.example.invalid/v1", APIKeyEncrypted: apiKeySealed,
		AuthStyle: domain.AuthXAPIKey, ExtraHeadersEncrypted: extraSealed,
		DefaultModel: "fixture-model", Models: []string{"fixture-model"}, Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}))

	for i, kind := range []string{"fixture_event_one", "fixture_event_two"} {
		_, err = st.AppendEvent(ctx, domain.Event{
			Ts: now.Add(time.Duration(i) * time.Second), Kind: kind, ActorType: "fixture", ActorID: "fixture",
			PayloadJSON: `{"seq":` + string(rune('1'+i)) + `}`,
		})
		require.NoError(t, err)
	}

	ts := now.Format("2006-01-02T15:04:05.000000000Z")
	_, err = st.DB().ExecContext(ctx, `INSERT INTO kb_cves (id, cve_id, title, summary, description, status, created_at, updated_at)
		VALUES ('kb-1','CVE-2026-0001','Fixture CVE','summary','description','ready',?,?)`, ts, ts)
	require.NoError(t, err)

	require.NoError(t, st.CreateReportRun(ctx, domain.ReportRun{
		ID: "report-run-1", EngagementID: "eng-1", RunID: "run-1",
		Profile: domain.ReportProfileBugBounty, Language: domain.ReportLanguageEN,
		InputHash: shaHex([]byte("report-input")), Status: domain.ReportRunStatusRendered,
		ArtifactID: "", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateReportExport(ctx, domain.ReportExport{
		ID: "report-export-1", ReportRunID: "report-run-1", Format: domain.ReportFormatMD,
		ArtifactID: "", SHA256: shaHex(fx.ReportBytes), SizeBytes: int64(len(fx.ReportBytes)), CreatedAt: now,
	}))

	_, err = st.DB().ExecContext(ctx, `INSERT INTO findings (id, engagement_id, title, severity, created_at, updated_at)
		VALUES ('finding-1','eng-1','Fixture Finding','high',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO pocs (id, finding_id, title, language, created_at, updated_at)
		VALUES ('poc-1','finding-1','Fixture PoC','python',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO poc_packages (id, finding_id, poc_id, package_artifact_id, manifest_sha256, entrypoint, language, status, created_at, updated_at)
		VALUES ('poc-pkg-1','finding-1','poc-1','artifact-pkg-sha','manifest-sha','run.py','python','packaged',?,?)`, ts, ts)
	require.NoError(t, err)

	blobDir := filepath.Join(dataDir, "blobs", "objects")
	require.NoError(t, os.MkdirAll(blobDir, 0o700))
	fx.BlobID = shaHex(fx.BlobPlain)
	sealedBlob, err := sealer.Seal(fx.BlobPlain)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(blobDir, fx.BlobID), append([]byte("RTENC1"), sealedBlob...), 0o600))
	_, err = st.DB().ExecContext(ctx, `INSERT INTO trajectories (id, engagement_id, run_id, thread_id, profile, environment, teacher_model, prompt_version, harness_version, status, outcome, reward_json, created_at, updated_at, source)
		VALUES ('traj-1','eng-1','run-1','','web','production','','','','recorded','ok','{}',?,?,'run')`, ts, ts)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO dataset_exports (id, name, kind, filter_json, schema_version, manifest_artifact_id, row_count, hash, created_at)
		VALUES ('export-1','fixture-export','sft','{}','v1',?,1,?,?)`, fx.BlobID, fx.BlobID, ts)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO knowledge_items (id, kind, title, content_artifact_id, sha256, provenance_json, license_note, trust, source_ref, version, visibility, created_at, updated_at)
		VALUES ('knowledge-1','source_doc','Fixture Knowledge',?,?,'{}','','untrusted','fixture',1,'published',?,?)`, fx.BlobID, fx.BlobID, ts, ts)
	require.NoError(t, err)

	sealedBot, err := sealer.Seal([]byte(fx.BotTokenPlain))
	require.NoError(t, err)
	require.NoError(t, st.CreateNotificationChannel(ctx, domain.NotificationChannel{
		ID: "chan-1", Name: "Fixture Channel", Kind: "telegram",
		BotTokenEncrypted: sealedBot, ChatIDsJSON: `["12345"]`, Enabled: true,
		MinSeverity: domain.SeverityLow, NotifyOnJSON: domain.DefaultNotifyOnJSON,
		EngagementFilterJSON: `[]`, CreatedAt: now, UpdatedAt: now,
	}))

	artifactsDir := filepath.Join(dataDir, "artifacts")
	require.NoError(t, os.MkdirAll(artifactsDir, 0o700))
	fx.ArtifactSHA = shaHex(fx.ArtifactBytes)
	artifactPath := filepath.Join(artifactsDir, fx.ArtifactSHA)
	require.NoError(t, os.WriteFile(artifactPath, fx.ArtifactBytes, 0o600))
	for i, id := range []string{"artifact-row-1", "artifact-row-2"} {
		require.NoError(t, st.CreateArtifact(ctx, domain.Artifact{
			ID: id, RunID: "run-1", Path: artifactPath, MediaType: "text/plain",
			Size: int64(len(fx.ArtifactBytes)), SHA256: fx.ArtifactSHA,
			Provenance: "fixture", Trust: domain.ArtifactTrusted, CreatedAt: now.Add(time.Duration(i) * time.Second),
		}))
	}

	reportsDir := filepath.Join(dataDir, "reports")
	require.NoError(t, os.MkdirAll(filepath.Join(reportsDir, "2026"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(reportsDir, "report.md"), fx.ReportBytes, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(reportsDir, "2026", "report.json"), fx.NestedReport, 0o600))

	logsDir := filepath.Join(dataDir, "logs")
	require.NoError(t, os.MkdirAll(logsDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(logsDir, "rtd.jsonl"), fx.LogBytes, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(logsDir, "rtw.jsonl.1"), fx.RotatedLogBytes, 0o600))

	require.NoError(t, os.MkdirAll(filepath.Join(dataDir, "custom"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "custom", "notes.txt"), fx.UnmanagedBytes, 0o600))

	require.NoError(t, os.MkdirAll(filepath.Join(dataDir, "backups"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "backups", "rt-backup-old.rtbak"), fx.BackupSentinel, 0o600))
	return fx
}

func TestBackupCreateVerifyInspectRoundTrip(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	backupDir := filepath.Join(fx.Dir, "new-backups")
	archivePath := filepath.Join(backupDir, "fixture.rtbak")
	manifest, err := Create(ctx, Options{
		DataDir: fx.DataDir, OutPath: archivePath, BackupDir: backupDir,
		Passphrase: fx.Passphrase, KDFIterations: 10000, IncludeLogs: true, Now: func() time.Time { return fx.Now },
	})
	require.NoError(t, err)
	require.Equal(t, ManifestSchemaVersion, manifest.SchemaVersion)
	require.Equal(t, store.ExpectedSchemaVersion(), manifest.DBSchemaVersion)
	require.Equal(t, fx.Now, manifest.CreatedAt)
	require.NotEmpty(t, manifest.ToolVersion)
	require.Len(t, manifest.Entries, len(manifest.Entries))
	require.GreaterOrEqual(t, len(manifest.Entries), 10)

	var sum int64
	paths := map[string]Entry{}
	for _, e := range manifest.Entries {
		paths[e.Path] = e
		sum += e.Size
		require.Len(t, e.SHA256, 64)
		require.GreaterOrEqual(t, e.Size, int64(0))
	}
	require.Equal(t, sum, manifest.TotalBytes)
	for _, required := range []string{"rt.db", "master.key", "auth.token", "reports/report.md", "reports/2026/report.json", "logs/rtd.jsonl", "logs/rtw.jsonl.1", "custom/notes.txt", "artifacts/" + fx.ArtifactSHA, "blobs/objects/" + fx.BlobID} {
		_, ok := paths[required]
		require.True(t, ok, "manifest missing %s", required)
	}
	for _, forbidden := range []string{"rt.db-wal", "rt.db-shm", "backups/rt-backup-old.rtbak"} {
		_, ok := paths[forbidden]
		require.False(t, ok, "manifest must exclude %s", forbidden)
	}
	require.NotContains(t, paths, "manifest.json")
	require.Equal(t, KindDatabase, paths["rt.db"].Kind)
	require.Equal(t, KindArtifact, paths["artifacts/"+fx.ArtifactSHA].Kind)
	require.Equal(t, KindReport, paths["reports/report.md"].Kind)
	require.Equal(t, KindLog, paths["logs/rtd.jsonl"].Kind)
	require.Equal(t, KindDataset, paths["blobs/objects/"+fx.BlobID].Kind)

	info, err := os.Stat(archivePath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	dirInfo, err := os.Stat(backupDir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())

	raw, err := os.ReadFile(archivePath)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(raw, []byte(archiveMagic)))
	for _, secret := range [][]byte{
		[]byte(fx.ProviderPlain), []byte(fx.BotTokenPlain), fx.BlobPlain,
		fx.MasterKey, []byte(fx.AuthToken), []byte(fx.Passphrase),
	} {
		require.False(t, bytes.Contains(raw, secret), "raw archive leaked plaintext secret")
	}
	require.False(t, bytes.Contains(raw, fx.BackupSentinel), "backups directory must not be archived")

	require.NoError(t, Verify(ctx, archivePath, fx.Passphrase, VerifyOptions{}))
	inspected, err := Inspect(ctx, archivePath, fx.Passphrase)
	require.NoError(t, err)
	require.Equal(t, manifest, inspected)

	_, err = Create(ctx, Options{
		DataDir: fx.DataDir, OutPath: archivePath, Passphrase: fx.Passphrase,
		KDFIterations: 10000, IncludeLogs: true, Now: func() time.Time { return fx.Now },
	})
	require.ErrorIs(t, err, ErrArchiveExists)
}

func TestBackupCreateGeneratedBackupDirNameAndExcludesLogsOption(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	backupDir := filepath.Join(fx.Dir, "generated-backups")
	manifest, err := Create(ctx, Options{
		DataDir: fx.DataDir, BackupDir: backupDir, Passphrase: fx.Passphrase,
		KDFIterations: 10000, IncludeLogs: false, Now: func() time.Time { return fx.Now },
	})
	require.NoError(t, err)
	require.NotEmpty(t, manifest.Entries)
	var ArchiveName string
	entries, err := os.ReadDir(backupDir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	ArchiveName = entries[0].Name()
	require.True(t, strings.HasPrefix(ArchiveName, "rt-backup-"))
	require.True(t, strings.HasSuffix(ArchiveName, ".rtbak"))
	info, err := os.Stat(filepath.Join(backupDir, ArchiveName))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	for _, e := range manifest.Entries {
		require.False(t, strings.HasPrefix(e.Path, "logs/"), "IncludeLogs=false must omit logs")
	}
}

func TestBackupCreateRejectsWeakOrMissingPassphraseWithoutEcho(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	for _, tc := range []struct {
		name string
		pass []byte
	}{
		{"empty", nil},
		{"short", []byte("short-pass")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(fx.Dir, tc.name+".rtbak")
			_, err := Create(ctx, Options{DataDir: fx.DataDir, OutPath: out, Passphrase: tc.pass, KDFIterations: 10000})
			require.Error(t, err)
			require.ErrorIs(t, err, ErrInvalidPassphrase)
			if len(tc.pass) > 0 {
				require.NotContains(t, err.Error(), string(tc.pass))
			}
			_, statErr := os.Stat(out)
			require.Error(t, statErr)
		})
	}
}

func TestBackupCreateRejectsInvalidKDFIterations(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	for _, iterations := range []int{-1, 5000, MaxKDFIterations + 1} {
		_, err := Create(ctx, Options{
			DataDir: fx.DataDir, OutPath: filepath.Join(fx.Dir, "bad-kdf.rtbak"),
			Passphrase: fx.Passphrase, KDFIterations: iterations,
		})
		require.Error(t, err)
	}
}

func TestBackupCreateRejectsTamperedArtifactAndSymlinks(t *testing.T) {
	ctx := context.Background()
	t.Run("artifact_hash_mismatch", func(t *testing.T) {
		fx := newBackupFixture(t)
		require.NoError(t, os.WriteFile(filepath.Join(fx.DataDir, "artifacts", fx.ArtifactSHA), []byte("corrupted artifact bytes"), 0o600))
		_, err := Create(ctx, Options{
			DataDir: fx.DataDir, OutPath: filepath.Join(fx.Dir, "bad-artifact.rtbak"),
			Passphrase: fx.Passphrase, KDFIterations: 10000, IncludeLogs: true,
		})
		require.ErrorIs(t, err, ErrHashMismatch)
		_, statErr := os.Stat(filepath.Join(fx.Dir, "bad-artifact.rtbak"))
		require.Error(t, statErr)
	})
	t.Run("symlink_in_managed_root", func(t *testing.T) {
		fx := newBackupFixture(t)
		require.NoError(t, os.Symlink(filepath.Join(fx.DataDir, "custom", "notes.txt"), filepath.Join(fx.DataDir, "reports", "link.md")))
		_, err := Create(ctx, Options{
			DataDir: fx.DataDir, OutPath: filepath.Join(fx.Dir, "symlink.rtbak"),
			Passphrase: fx.Passphrase, KDFIterations: 10000, IncludeLogs: true,
		})
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "symlink")
	})
	t.Run("symlink_in_data_root", func(t *testing.T) {
		fx := newBackupFixture(t)
		require.NoError(t, os.Symlink("/etc/passwd", filepath.Join(fx.DataDir, "custom", "escape")))
		_, err := Create(ctx, Options{
			DataDir: fx.DataDir, OutPath: filepath.Join(fx.Dir, "symlink-root.rtbak"),
			Passphrase: fx.Passphrase, KDFIterations: 10000, IncludeLogs: true,
		})
		require.Error(t, err)
	})
}

func TestBackupCreateDatasetDirEnvOverride(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	external := filepath.Join(fx.Dir, "external-datasets")
	require.NoError(t, os.MkdirAll(filepath.Join(external, "objects"), 0o700))
	blobPlain := []byte("external dataset object plaintext sentinel")
	sealed, err := fx.Sealer.Seal(blobPlain)
	require.NoError(t, err)
	// U7 encrypted object filename is the plaintext sha256.
	blobID := shaHex(blobPlain)
	require.NoError(t, os.WriteFile(filepath.Join(external, "objects", blobID), append([]byte("RTENC1"), sealed...), 0o600))
	t.Setenv("PWNIX_DATASET_DIR", external)
	archivePath := filepath.Join(fx.Dir, "datasets-env.rtbak")
	manifest, err := Create(ctx, Options{
		DataDir: fx.DataDir, OutPath: archivePath, Passphrase: fx.Passphrase,
		KDFIterations: 10000, IncludeLogs: true, Now: func() time.Time { return fx.Now },
	})
	require.NoError(t, err)
	found := false
	for _, e := range manifest.Entries {
		if e.Path == "datasets/objects/"+blobID {
			found = true
			require.Equal(t, KindDataset, e.Kind)
			require.Equal(t, shaHex(append([]byte("RTENC1"), sealed...)), e.SHA256)
		}
	}
	require.True(t, found, "PWNIX_DATASET_DIR objects must be archived")
	require.NoError(t, Verify(ctx, archivePath, fx.Passphrase, VerifyOptions{}))
}

func TestBackupCreateRejectsBadDatasetObjectName(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	objDir := filepath.Join(fx.DataDir, "datasets", "objects")
	require.NoError(t, os.MkdirAll(objDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(objDir, "not-a-hash.txt"), []byte("x"), 0o600))
	_, err := Create(ctx, Options{
		DataDir: fx.DataDir, OutPath: filepath.Join(fx.Dir, "bad-dataset.rtbak"),
		Passphrase: fx.Passphrase, KDFIterations: 10000, IncludeLogs: true,
	})
	require.Error(t, err)
}

func TestBackupCreateDefaultKDFAndChunkHeader(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	archivePath := filepath.Join(fx.Dir, "defaults.rtbak")
	_, err := Create(ctx, Options{
		DataDir: fx.DataDir, OutPath: archivePath, Passphrase: fx.Passphrase,
		IncludeLogs: true, Now: func() time.Time { return fx.Now },
	})
	require.NoError(t, err)
	raw, err := os.ReadFile(archivePath)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(raw), headerSize)
	header, err := parseHeader(raw[:headerSize])
	require.NoError(t, err)
	require.Equal(t, uint32(DefaultKDFIterations), header.Iterations)
	require.Equal(t, uint32(DefaultChunkSize), header.ChunkSize)
}

func TestBackupManifestJSONContainsNoSecrets(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	archivePath := filepath.Join(fx.Dir, "manifest.rtbak")
	manifest, err := Create(ctx, Options{
		DataDir: fx.DataDir, OutPath: archivePath, Passphrase: fx.Passphrase,
		KDFIterations: 10000, IncludeLogs: true, Now: func() time.Time { return fx.Now },
	})
	require.NoError(t, err)
	raw, err := json.Marshal(manifest)
	require.NoError(t, err)
	for _, secret := range []string{fx.ProviderPlain, fx.BotTokenPlain, string(fx.BlobPlain), string(fx.MasterKey), fx.AuthToken} {
		require.NotContains(t, string(raw), secret)
	}
}
