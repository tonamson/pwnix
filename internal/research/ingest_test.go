package research

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type ingestEnv struct {
	t           *testing.T
	ctx         context.Context
	root        string
	dbPath      string
	artifactDir string
	uploadDir   string
	st          *store.Store
	arts        *artifacts.Store
	svc         *IngestService
	engID       string
	now         time.Time
}

func newIngestEnv(t *testing.T) *ingestEnv {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	engID := "eng-u5-ingest"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "research ingest", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(root, "artifacts"), Now: func() time.Time { return now }}
	uploadDir := filepath.Join(root, "tmp", "research-uploads")
	svc := &IngestService{
		Store: st, Artifacts: arts, Redactor: vault.NewRedactor(),
		Limits: DefaultLimits(), UploadTmpDir: uploadDir, Now: func() time.Time { return now },
	}
	return &ingestEnv{
		t: t, ctx: ctx, root: root, dbPath: dbPath,
		artifactDir: filepath.Join(root, "artifacts"), uploadDir: uploadDir,
		st: st, arts: arts, svc: svc, engID: engID, now: now,
	}
}

func (e *ingestEnv) writeUpload(name string, data []byte) string {
	e.t.Helper()
	require.NoError(e.t, os.MkdirAll(e.uploadDir, 0o700))
	path := filepath.Join(e.uploadDir, name)
	require.NoError(e.t, os.WriteFile(path, data, 0o600))
	return path
}

func (e *ingestEnv) createEngagement(id string, status domain.EngagementStatus, from, to time.Time) {
	e.t.Helper()
	require.NoError(e.t, e.st.CreateEngagement(e.ctx, domain.Engagement{
		ID: id, Name: id, Status: status, ValidFrom: from, ValidTo: to,
		CreatedAt: e.now, UpdatedAt: e.now,
	}))
}

func (e *ingestEnv) eventsByKind(kind, actorID string) []domain.Event {
	e.t.Helper()
	evs, err := e.st.ListEventsByKindAndActor(e.ctx, kind, actorID)
	require.NoError(e.t, err)
	return evs
}

func (e *ingestEnv) assetRows() int {
	e.t.Helper()
	var n int
	require.NoError(e.t, e.st.DB().QueryRowContext(e.ctx, `SELECT COUNT(*) FROM source_assets`).Scan(&n))
	return n
}

func (e *ingestEnv) artifactRows() int {
	e.t.Helper()
	var n int
	require.NoError(e.t, e.st.DB().QueryRowContext(e.ctx, `SELECT COUNT(*) FROM artifacts`).Scan(&n))
	return n
}

func (e *ingestEnv) artifactRecords() []domain.Artifact {
	e.t.Helper()
	rows, err := e.st.DB().QueryContext(e.ctx, `SELECT id, run_id, path, media_type, size, sha256, provenance, trust, created_at FROM artifacts ORDER BY provenance, id`)
	require.NoError(e.t, err)
	defer rows.Close()
	out := []domain.Artifact{}
	for rows.Next() {
		var a domain.Artifact
		var created string
		require.NoError(e.t, rows.Scan(&a.ID, &a.RunID, &a.Path, &a.MediaType, &a.Size, &a.SHA256, &a.Provenance, &a.Trust, &created))
		out = append(out, a)
	}
	require.NoError(e.t, rows.Err())
	return out
}

func (e *ingestEnv) artifactFileCount() int {
	e.t.Helper()
	n := 0
	_ = filepath.WalkDir(e.artifactDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			n++
		}
		return nil
	})
	return n
}

func (e *ingestEnv) findingsByAsset(assetID string) []domain.SourceFinding {
	e.t.Helper()
	out, err := e.st.ListSourceFindingsByAsset(e.ctx, assetID)
	require.NoError(e.t, err)
	return out
}

func (e *ingestEnv) checkpoint() {
	e.t.Helper()
	_, err := e.st.DB().ExecContext(e.ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	require.NoError(e.t, err)
}

func (e *ingestEnv) assertNoSentinelsUnder(sentinels ...string) {
	e.t.Helper()
	e.checkpoint()
	err := filepath.WalkDir(e.root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		for _, sentinel := range sentinels {
			require.NotContainsf(e.t, string(data), sentinel, "sentinel leaked into %s", p)
		}
		return nil
	})
	require.NoError(e.t, err)
}

type manifestFileView struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	ArtifactID string `json:"artifact_id"`
}

type manifestCountsView struct {
	Files         int   `json:"files"`
	SkippedBinary int   `json:"skipped_binary"`
	Truncated     int   `json:"truncated"`
	Findings      int   `json:"findings"`
	Bytes         int64 `json:"bytes"`
}

type manifestView struct {
	Files         []manifestFileView `json:"files"`
	SkippedBinary []string           `json:"skipped_binary"`
	Truncated     []string           `json:"truncated"`
	Counts        manifestCountsView `json:"counts"`
}

func readManifest(t *testing.T, env *ingestEnv, asset *domain.SourceAsset) (manifestView, []byte) {
	t.Helper()
	raw, rec, err := env.arts.Read(env.ctx, asset.ArtifactID, domain.MaxSourceContentBytes)
	require.NoError(t, err)
	require.Equal(t, asset.ArtifactID, rec.ID)
	var m manifestView
	require.NoError(t, json.Unmarshal(raw, &m))
	return m, raw
}

func TestIngestArchiveBoundedSanitizedAndLocalOnly(t *testing.T) {
	env := newIngestEnv(t)

	awsLine := `const awsAccessKey = "` + testAWSAccessKey + `"`
	githubLine := `const ghToken = "` + testGitHubToken + `"`
	jwtLine := `const jwtToken = "` + testJWT + `"`
	passwordLine := `password = "` + testPassword + `"`
	bearerLine := "Authorization: Bearer " + testBearerToken
	secretLine := `aws_secret_access_key = "` + testAWSSecretKey + `"`
	pemLines := []string{
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEAoSENTINELPRIVATEKEYDATA",
		"-----END RSA PRIVATE KEY-----",
	}
	longLine := `long := "` + strings.Repeat("b", 450) + `"`
	aGoLines := []string{"package main", awsLine, githubLine, jwtLine, passwordLine, bearerLine, secretLine}
	aGoLines = append(aGoLines, pemLines...)
	aGoLines = append(aGoLines, longLine)
	aGo := strings.Join(aGoLines, "\n") + "\n"
	notes := "alpha\r\nbeta\x01\x02\r\ngamma\n"
	bin := []byte{0x00, 0x01, 0xff, 0xfe, 'A'}

	archive := buildZipBytes(t,
		zipTestEntry{Name: "bin/blob.bin", Body: bin},
		zipTestEntry{Name: "dir/notes.txt", Body: []byte(notes)},
		zipTestEntry{Name: "src/a.go", Body: []byte(aGo)},
	)
	uploadPath := env.writeUpload("upload-u5.zip", archive)

	asset, err := env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
		EngagementID: env.engID, ArchivePath: uploadPath, ArchiveName: "upload-u5.zip",
		License: "  MIT  ", AuthorizationNote: "  operator lab fixture  ",
	})
	require.NoError(t, err)
	require.NotNil(t, asset)
	require.Equal(t, domain.SourceKindArchive, asset.Kind)
	require.Equal(t, domain.SourceStatusUploaded, asset.Status)
	require.Equal(t, "MIT", asset.License)
	require.Equal(t, "operator lab fixture", asset.AuthorizationNote)
	require.Equal(t, "archive:upload-u5.zip", asset.URI)
	require.Empty(t, asset.RefCommit)
	require.NotEmpty(t, asset.ArtifactID)

	// Upload temp file and all extraction workspaces are removed.
	_, statErr := os.Stat(uploadPath)
	require.True(t, os.IsNotExist(statErr), "raw upload must be deleted")
	info, err := os.Stat(env.uploadDir)
	require.NoError(t, err)
	require.True(t, info.IsDir())
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	entries, err := os.ReadDir(env.uploadDir)
	require.NoError(t, err)
	require.Empty(t, entries, "no temp archive/workspace files may remain")

	// Manifest artifact only is referenced by the asset; one artifact per
	// sanitized text file plus the manifest, never the binary or raw archive.
	require.Equal(t, 1, env.assetRows())
	require.Equal(t, 3, env.artifactRows())
	require.Equal(t, 3, env.artifactFileCount())
	manifest, manifestRaw := readManifest(t, env, asset)
	require.Len(t, manifest.Files, 2)
	require.Equal(t, []string{"bin/blob.bin"}, manifest.SkippedBinary)
	require.Equal(t, []string{"src/a.go"}, manifest.Truncated)
	require.Equal(t, 2, manifest.Counts.Files)
	require.Equal(t, 1, manifest.Counts.SkippedBinary)
	require.Equal(t, 1, manifest.Counts.Truncated)
	require.Greater(t, manifest.Counts.Bytes, int64(0))
	require.Equal(t, "dir/notes.txt", manifest.Files[0].Path)
	require.Equal(t, "src/a.go", manifest.Files[1].Path)
	for _, sentinel := range []string{
		testAWSAccessKey, testGitHubToken, testJWT, testPassword, testBearerToken,
		testAWSSecretKey, "SENTINELPRIVATEKEYDATA",
	} {
		require.NotContains(t, string(manifestRaw), sentinel)
	}

	readArtifacts := map[string]string{}
	seenManifest := false
	for _, mf := range manifest.Files {
		data, rec, err := env.arts.Read(env.ctx, mf.ArtifactID, domain.MaxSourceContentBytes+1024)
		require.NoError(t, err)
		require.Equal(t, "untrusted", rec.Trust)
		require.Equal(t, "text/plain; charset=utf-8", rec.MediaType)
		require.Equal(t, "source:"+asset.ID+":"+mf.Path, rec.Provenance)
		require.Equal(t, int64(len(data)), rec.Size)
		require.Equal(t, mf.Size, rec.Size)
		require.Equal(t, mf.SHA256, rec.SHA256)
		require.Equal(t, sha256Hex(string(data)), mf.SHA256)
		require.LessOrEqual(t, len(data), domain.MaxSourceContentBytes)
		readArtifacts[mf.Path] = string(data)
	}
	for _, rec := range env.artifactRecords() {
		if rec.ID == asset.ArtifactID {
			seenManifest = true
			require.Equal(t, "source:"+asset.ID+":manifest", rec.Provenance)
			require.Equal(t, "untrusted", rec.Trust)
			require.Equal(t, "application/json", rec.MediaType)
		}
		for _, mf := range manifest.Files {
			if rec.ID == mf.ArtifactID {
				require.NotEqual(t, rec.ID, asset.ArtifactID)
			}
		}
	}
	require.True(t, seenManifest, "manifest artifact record missing")

	aGoSanitized := readArtifacts["src/a.go"]
	require.Contains(t, aGoSanitized, "[REDACTED_SECRET:aws_access_key:2]")
	require.Contains(t, aGoSanitized, "[REDACTED_SECRET:github_token:3]")
	require.Contains(t, aGoSanitized, "[REDACTED_SECRET:jwt:4]")
	require.Contains(t, aGoSanitized, "[REDACTED_SECRET:password:5]")
	require.Contains(t, aGoSanitized, "[REDACTED_SECRET:bearer:6]")
	require.Contains(t, aGoSanitized, "[REDACTED_SECRET:aws_secret_key:7]")
	require.Contains(t, aGoSanitized, "[REDACTED_SECRET:private_key:8]")
	require.Contains(t, aGoSanitized, "…[truncated-line]")
	require.Equal(t, "alpha\r\nbeta\r\ngamma\n", readArtifacts["dir/notes.txt"])
	for _, sentinel := range []string{
		testAWSAccessKey, testGitHubToken, testJWT, testPassword, testBearerToken,
		testAWSSecretKey, "SENTINELPRIVATEKEYDATA",
	} {
		require.NotContains(t, aGoSanitized, sentinel)
	}

	// Masked secret findings only; no plaintext in title/description/provenance.
	findings := env.findingsByAsset(asset.ID)
	require.NotEmpty(t, findings)
	require.Equal(t, len(findings), manifest.Counts.Findings)
	findingTypes := map[string]bool{}
	for _, f := range findings {
		require.Equal(t, "secret", f.Kind)
		require.Contains(t, []string{"info", "medium"}, string(f.Severity))
		require.Equal(t, domain.SourceFindingStatusNew, f.Status)
		require.Equal(t, "src/a.go", f.Path)
		require.NotEmpty(t, f.Confidence)
		for _, sentinel := range []string{
			testAWSAccessKey, testGitHubToken, testJWT, testPassword, testBearerToken,
			testAWSSecretKey, "SENTINELPRIVATEKEYDATA",
		} {
			require.NotContains(t, f.Title, sentinel)
			require.NotContains(t, f.Description, sentinel)
			require.NotContains(t, f.ProvenanceJSON, sentinel)
		}
		var prov struct {
			Type          string `json:"type"`
			Line          int    `json:"line"`
			SnippetHash   string `json:"snippet_hash"`
			MaskedPreview string `json:"masked_preview"`
		}
		require.NoError(t, json.Unmarshal([]byte(f.ProvenanceJSON), &prov))
		require.NotEmpty(t, prov.Type)
		require.Greater(t, prov.Line, 0)
		require.Len(t, prov.SnippetHash, 64)
		require.NotEmpty(t, prov.MaskedPreview)
		visible := strings.ReplaceAll(prov.MaskedPreview, "*", "")
		require.LessOrEqual(t, utf8.RuneCountInString(visible), 6)
		findingTypes[prov.Type] = true
	}
	for _, typ := range []string{
		"aws_access_key", "github_token", "jwt", "password", "bearer",
		"aws_secret_key", "private_key",
	} {
		require.True(t, findingTypes[typ], "missing finding type %q", typ)
	}
	for _, f := range findings {
		var prov struct {
			Type        string `json:"type"`
			Line        int    `json:"line"`
			SnippetHash string `json:"snippet_hash"`
		}
		require.NoError(t, json.Unmarshal([]byte(f.ProvenanceJSON), &prov))
		switch prov.Type {
		case "aws_access_key":
			require.Equal(t, 2, f.Line)
			require.Equal(t, sha256Hex(strings.TrimSpace(awsLine)), prov.SnippetHash)
		case "password":
			require.Equal(t, 5, f.Line)
			require.Equal(t, sha256Hex(strings.TrimSpace(passwordLine)), prov.SnippetHash)
		}
	}

	// Ingested event carries IDs/counts/bytes only.
	ingested := env.eventsByKind("research_source_ingested", env.engID)
	require.Len(t, ingested, 1)
	require.Empty(t, env.eventsByKind("research_source_rejected", env.engID))
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ingested[0].PayloadJSON), &payload))
	require.Equal(t, asset.ID, payload["asset_id"])
	require.Len(t, payload, 6)
	require.Equal(t, float64(2), payload["files"])
	require.Equal(t, float64(1), payload["skipped_binary"])
	require.Equal(t, float64(1), payload["truncated"])
	require.Equal(t, float64(len(findings)), payload["findings"])
	require.Equal(t, float64(manifest.Counts.Bytes), payload["bytes"])
	for _, forbidden := range []string{
		"sources", "src/a.go", "bin/blob.bin", "upload-u5.zip", "operator lab fixture", "MIT",
		testAWSAccessKey, testPassword,
	} {
		require.NotContains(t, string(ingested[0].PayloadJSON), forbidden)
	}

	// Sentinel scan across all artifact files, SQLite DB bytes, events,
	// findings and manifest proves raw secrets were never persisted.
	env.assertNoSentinelsUnder(
		testAWSAccessKey, testGitHubToken, testJWT, testPassword, testBearerToken,
		testAWSSecretKey, "SENTINELPRIVATEKEYDATA",
	)
}

func TestIngestArchiveRejectsInvalidAuthorizationAndUnsafeInputs(t *testing.T) {
	validZip := buildZipBytes(t, zipTestEntry{Name: "src/a.go", Body: []byte("package main\n")})
	draftEng := "eng-draft"
	expiredEng := "eng-expired"
	futureEng := "eng-future"

	t.Run("license-auth-note-engagement", func(t *testing.T) {
		env := newIngestEnv(t)
		env.createEngagement(draftEng, domain.EngagementDraft, env.now.Add(-time.Hour), env.now.Add(time.Hour))
		env.createEngagement(expiredEng, domain.EngagementActive, env.now.Add(-2*time.Hour), env.now.Add(-time.Minute))
		env.createEngagement(futureEng, domain.EngagementActive, env.now.Add(time.Hour), env.now.Add(2*time.Hour))

		cases := []struct {
			name    string
			req     func(path string) IngestArchiveRequest
			wantErr error
		}{
			{"missing-license", func(p string) IngestArchiveRequest {
				return IngestArchiveRequest{EngagementID: env.engID, ArchivePath: p, ArchiveName: "a.zip", License: "  ", AuthorizationNote: "authorized"}
			}, ErrLicenseRequired},
			{"oversize-license", func(p string) IngestArchiveRequest {
				return IngestArchiveRequest{EngagementID: env.engID, ArchivePath: p, ArchiveName: "a.zip", License: strings.Repeat("l", MaxLicenseRunes+1), AuthorizationNote: "authorized"}
			}, ErrLicenseRequired},
			{"missing-auth-note", func(p string) IngestArchiveRequest {
				return IngestArchiveRequest{EngagementID: env.engID, ArchivePath: p, ArchiveName: "a.zip", License: "MIT", AuthorizationNote: " "}
			}, ErrEngagementNotAuthorized},
			{"oversize-auth-note", func(p string) IngestArchiveRequest {
				return IngestArchiveRequest{EngagementID: env.engID, ArchivePath: p, ArchiveName: "a.zip", License: "MIT", AuthorizationNote: strings.Repeat("n", MaxAuthorizationNoteRunes+1)}
			}, ErrEngagementNotAuthorized},
			{"draft-engagement", func(p string) IngestArchiveRequest {
				return IngestArchiveRequest{EngagementID: draftEng, ArchivePath: p, ArchiveName: "a.zip", License: "MIT", AuthorizationNote: "authorized"}
			}, ErrEngagementNotAuthorized},
			{"expired-engagement", func(p string) IngestArchiveRequest {
				return IngestArchiveRequest{EngagementID: expiredEng, ArchivePath: p, ArchiveName: "a.zip", License: "MIT", AuthorizationNote: "authorized"}
			}, ErrEngagementNotAuthorized},
			{"future-engagement", func(p string) IngestArchiveRequest {
				return IngestArchiveRequest{EngagementID: futureEng, ArchivePath: p, ArchiveName: "a.zip", License: "MIT", AuthorizationNote: "authorized"}
			}, ErrEngagementNotAuthorized},
			{"missing-engagement", func(p string) IngestArchiveRequest {
				return IngestArchiveRequest{EngagementID: "eng-missing", ArchivePath: p, ArchiveName: "a.zip", License: "MIT", AuthorizationNote: "authorized"}
			}, ErrEngagementNotAuthorized},
		}
		for _, tc := range cases {
			path := env.writeUpload(tc.name+".zip", validZip)
			_, err := env.svc.IngestArchive(env.ctx, tc.req(path))
			require.Error(t, err, tc.name)
			require.True(t, errors.Is(err, tc.wantErr), "%s err=%v", tc.name, err)
			require.NotContains(t, err.Error(), "src/a.go")
			_, statErr := os.Stat(path)
			require.True(t, os.IsNotExist(statErr), "%s upload must be deleted", tc.name)
			require.Equal(t, 0, env.assetRows())
			require.Equal(t, 0, env.artifactRows())
		}
		rejected := env.eventsByKind("research_source_rejected", env.engID)
		require.Len(t, rejected, 4)
		for _, ev := range rejected {
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			require.Len(t, payload, 1)
			require.NotEmpty(t, payload["reason"])
			require.NotContains(t, ev.PayloadJSON, "src/a.go")
		}
		for _, actor := range []string{draftEng, expiredEng, futureEng, "eng-missing"} {
			require.Len(t, env.eventsByKind("research_source_rejected", actor), 1, actor)
		}
	})

	t.Run("path-and-format-rejections", func(t *testing.T) {
		env := newIngestEnv(t)

		// Archive outside UploadTmpDir is rejected and not deleted.
		outside := filepath.Join(env.root, "outside.zip")
		require.NoError(t, os.WriteFile(outside, validZip, 0o600))
		_, err := env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
			EngagementID: env.engID, ArchivePath: outside, ArchiveName: "outside.zip",
			License: "MIT", AuthorizationNote: "authorized",
		})
		require.ErrorIs(t, err, ErrArchiveRejected)
		_, statErr := os.Stat(outside)
		require.NoError(t, statErr, "outside file must not be deleted")

		// Symlink inside UploadTmpDir pointing outside is rejected.
		target := filepath.Join(env.root, "real.zip")
		require.NoError(t, os.WriteFile(target, validZip, 0o600))
		require.NoError(t, os.MkdirAll(env.uploadDir, 0o700))
		linkPath := filepath.Join(env.uploadDir, "link.zip")
		require.NoError(t, os.Symlink(target, linkPath))
		_, err = env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
			EngagementID: env.engID, ArchivePath: linkPath, ArchiveName: "link.zip",
			License: "MIT", AuthorizationNote: "authorized",
		})
		require.ErrorIs(t, err, ErrArchiveRejected)
		_, statErr = os.Stat(target)
		require.NoError(t, statErr, "symlink target must not be deleted")

		// Directory path is rejected.
		dirPath := filepath.Join(env.uploadDir, "subdir")
		require.NoError(t, os.MkdirAll(dirPath, 0o700))
		_, err = env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
			EngagementID: env.engID, ArchivePath: dirPath, ArchiveName: "subdir",
			License: "MIT", AuthorizationNote: "authorized",
		})
		require.ErrorIs(t, err, ErrArchiveRejected)

		// Oversized archive.
		bigPath := env.writeUpload("big.zip", validZip)
		env.svc.Limits.MaxArchiveBytes = int64(len(validZip) - 1)
		_, err = env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
			EngagementID: env.engID, ArchivePath: bigPath, ArchiveName: "big.zip",
			License: "MIT", AuthorizationNote: "authorized",
		})
		require.ErrorIs(t, err, ErrArchiveTooLarge)
		_, statErr = os.Stat(bigPath)
		require.True(t, os.IsNotExist(statErr), "oversized upload must be deleted")
		env.svc.Limits = DefaultLimits()

		// Unsupported format.
		textPath := env.writeUpload("plain.txt", []byte("not an archive"))
		_, err = env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
			EngagementID: env.engID, ArchivePath: textPath, ArchiveName: "plain.txt",
			License: "MIT", AuthorizationNote: "authorized",
		})
		require.ErrorIs(t, err, ErrArchiveRejected)
		_, statErr = os.Stat(textPath)
		require.True(t, os.IsNotExist(statErr))

		// Traversal entry carrying sentinel bytes in name/body must reject
		// with only a reason code in the error/event.
		traversal := buildZipBytes(t, zipTestEntry{Name: "../SENTINEL-EVIL.txt", Body: []byte(testAWSAccessKey)})
		travPath := env.writeUpload("traversal.zip", traversal)
		_, err = env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
			EngagementID: env.engID, ArchivePath: travPath, ArchiveName: "traversal.zip",
			License: "MIT", AuthorizationNote: "authorized",
		})
		require.ErrorIs(t, err, ErrArchiveRejected)
		require.NotContains(t, err.Error(), "SENTINEL-EVIL")
		require.NotContains(t, err.Error(), testAWSAccessKey)
		_, statErr = os.Stat(travPath)
		require.True(t, os.IsNotExist(statErr))

		require.Equal(t, 0, env.assetRows())
		require.Equal(t, 0, env.artifactRows())
		require.Equal(t, 0, env.artifactFileCount())
		rejected := env.eventsByKind("research_source_rejected", env.engID)
		require.Len(t, rejected, 6)
		for _, ev := range rejected {
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			require.Len(t, payload, 1)
			require.NotEmpty(t, payload["reason"])
			require.NotContains(t, ev.PayloadJSON, "SENTINEL-EVIL")
			require.NotContains(t, ev.PayloadJSON, testAWSAccessKey)
		}
		// No extraction workspaces left behind; symlink/outside leftovers are
		// only test fixtures created above.
		for _, entry := range []string{"big.zip", "plain.txt", "traversal.zip"} {
			_, statErr := os.Stat(filepath.Join(env.uploadDir, entry))
			require.True(t, os.IsNotExist(statErr), "%s must be removed", entry)
		}
		env.assertNoSentinelsUnder(testAWSAccessKey)
	})

	t.Run("bounded-extraction-errors-audited", func(t *testing.T) {
		env := newIngestEnv(t)
		cases := []struct {
			name    string
			data    []byte
			limits  func(*Limits)
			wantErr error
			reason  string
		}{
			{
				name: "file-count",
				data: buildZipBytes(t,
					zipTestEntry{Name: "a.txt", Body: []byte("a")},
					zipTestEntry{Name: "b.txt", Body: []byte("b")},
				),
				limits:  func(l *Limits) { l.MaxFiles = 1 },
				wantErr: ErrArchiveRejected,
				reason:  "file_count",
			},
			{
				name: "entry-count",
				data: buildZipBytes(t,
					zipTestEntry{Name: "a.txt", Body: []byte("a")},
					zipTestEntry{Name: "b.txt", Body: []byte("b")},
					zipTestEntry{Name: "c.txt", Body: []byte("c")},
				),
				limits:  func(l *Limits) { l.MaxArchiveEntries = 2 },
				wantErr: ErrArchiveRejected,
				reason:  "entry_count",
			},
			{
				name:    "compression-ratio",
				data:    buildZipBytes(t, zipTestEntry{Name: "bomb.txt", Body: bytes.Repeat([]byte("A"), 100000)}),
				limits:  func(l *Limits) { l.MaxCompressionRatio = 5 },
				wantErr: ErrArchiveRejected,
				reason:  "compression_ratio",
			},
			{
				name:    "file-too-large",
				data:    buildZipBytes(t, zipTestEntry{Name: "big.txt", Body: []byte("12345")}),
				limits:  func(l *Limits) { l.MaxFileBytes = 4; l.MaxCompressionRatio = 10000 },
				wantErr: ErrArchiveTooLarge,
				reason:  "file",
			},
			{
				name: "case-collision",
				data: buildZipBytes(t,
					zipTestEntry{Name: "A.go", Body: []byte("a")},
					zipTestEntry{Name: "a.go", Body: []byte("b")},
				),
				wantErr: ErrArchiveRejected,
				reason:  "collision",
			},
			{
				name:    "traversal",
				data:    buildZipBytes(t, zipTestEntry{Name: "../evil.txt", Body: []byte("x")}),
				wantErr: ErrArchiveRejected,
				reason:  "path",
			},
			{
				name:    "symlink",
				data:    buildZipBytes(t, zipTestEntry{Name: "link", Body: []byte("target"), Mode: os.ModeSymlink | 0o777}),
				wantErr: ErrArchiveRejected,
				reason:  "symlink",
			},
			{
				name: "duplicate",
				data: buildZipBytes(t,
					zipTestEntry{Name: "dup.txt", Body: []byte("a")},
					zipTestEntry{Name: "dup.txt", Body: []byte("b")},
				),
				wantErr: ErrArchiveRejected,
				reason:  "duplicate",
			},
		}
		for i, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env.svc.Limits = DefaultLimits()
				if tc.limits != nil {
					tc.limits(&env.svc.Limits)
				}
				path := env.writeUpload(tc.name+".zip", tc.data)
				_, err := env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
					EngagementID: env.engID, ArchivePath: path, ArchiveName: tc.name + ".zip",
					License: "MIT", AuthorizationNote: "authorized",
				})
				require.Error(t, err)
				require.True(t, errors.Is(err, tc.wantErr), "%s err=%v", tc.name, err)
				require.Contains(t, err.Error(), tc.reason)
				_, statErr := os.Stat(path)
				require.True(t, os.IsNotExist(statErr))
				rejected := env.eventsByKind("research_source_rejected", env.engID)
				require.Len(t, rejected, i+1)
				var payload map[string]any
				require.NoError(t, json.Unmarshal([]byte(rejected[len(rejected)-1].PayloadJSON), &payload))
				require.Len(t, payload, 1)
				require.Contains(t, payload["reason"], tc.reason)
				require.Equal(t, 0, env.assetRows())
				require.Equal(t, 0, env.artifactRows())
				require.Equal(t, 0, env.artifactFileCount())
			})
		}
	})
}

func TestIngestArchiveDeletesUploadOnEarlyFailures(t *testing.T) {
	validZip := buildZipBytes(t, zipTestEntry{Name: "src/a.go", Body: []byte("package main\n")})

	t.Run("missing-deps", func(t *testing.T) {
		env := newIngestEnv(t)
		path := env.writeUpload("deps.zip", validZip)
		env.svc.Store = nil
		_, err := env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
			EngagementID: env.engID, ArchivePath: path, ArchiveName: "deps.zip",
			License: "MIT", AuthorizationNote: "authorized",
		})
		require.Error(t, err)
		_, statErr := os.Stat(path)
		require.True(t, os.IsNotExist(statErr), "upload must be deleted when dependencies are missing")
	})

	t.Run("canceled-context", func(t *testing.T) {
		env := newIngestEnv(t)
		path := env.writeUpload("cancel.zip", validZip)
		ctx, cancel := context.WithCancel(env.ctx)
		cancel()
		_, err := env.svc.IngestArchive(ctx, IngestArchiveRequest{
			EngagementID: env.engID, ArchivePath: path, ArchiveName: "cancel.zip",
			License: "MIT", AuthorizationNote: "authorized",
		})
		require.Error(t, err)
		_, statErr := os.Stat(path)
		require.True(t, os.IsNotExist(statErr), "upload must be deleted when context is canceled")
	})

	t.Run("upload-dir-invalid", func(t *testing.T) {
		env := newIngestEnv(t)
		realDir := filepath.Join(env.root, "real-uploads")
		require.NoError(t, os.MkdirAll(realDir, 0o700))
		path := filepath.Join(realDir, "symlink-dir.zip")
		require.NoError(t, os.WriteFile(path, validZip, 0o600))
		linkDir := filepath.Join(env.root, "link-uploads")
		require.NoError(t, os.Symlink(realDir, linkDir))
		env.svc.UploadTmpDir = linkDir
		_, err := env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
			EngagementID: env.engID, ArchivePath: path, ArchiveName: "symlink-dir.zip",
			License: "MIT", AuthorizationNote: "authorized",
		})
		require.Error(t, err)
		_, statErr := os.Stat(path)
		require.True(t, os.IsNotExist(statErr), "best-effort cleanup must remove upload after upload dir failure")
	})
}

func TestManifestSizeLimitAndLargeLimitsIngestion(t *testing.T) {
	def := manifestSizeLimit(DefaultLimits())
	require.Greater(t, def, int64(16<<20))
	require.LessOrEqual(t, def, maxSourceManifestBytes)
	big := manifestSizeLimit(Limits{MaxFiles: 20000, MaxPathLen: 4096})
	require.Equal(t, maxSourceManifestBytes, big)
	small := manifestSizeLimit(Limits{MaxFiles: 1, MaxPathLen: 1})
	require.GreaterOrEqual(t, small, minSourceManifestBytes)
	require.Less(t, small, def)

	env := newIngestEnv(t)
	env.svc.Limits = Limits{
		MaxArchiveBytes: 512 << 20, MaxExtractedBytes: 1024 << 20,
		MaxFileBytes: 16 << 20, MaxFiles: 20000, MaxPathLen: 4096,
		MaxLineRunes: 10000, MaxArchiveEntries: 10000, MaxCompressionRatio: 1000,
	}
	longPath := "src/" + strings.Repeat("d", 300) + "/main.go"
	data := buildZipBytes(t, zipTestEntry{Name: longPath, Body: []byte("package main\n")})
	path := env.writeUpload("large-limits.zip", data)
	asset, err := env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
		EngagementID: env.engID, ArchivePath: path, ArchiveName: "large-limits.zip",
		License: "MIT", AuthorizationNote: "authorized",
	})
	require.NoError(t, err)
	manifest, _ := readManifest(t, env, asset)
	require.Len(t, manifest.Files, 1)
	require.Equal(t, longPath, manifest.Files[0].Path)
	require.LessOrEqual(t, manifest.Counts.Bytes, int64(domain.MaxSourceContentBytes))
}

func TestIngestArchiveManifestCapReturnsTypedErrorAndCleansUp(t *testing.T) {
	env := newIngestEnv(t)
	env.svc.manifestCap = 64
	path := env.writeUpload("manifest-cap.zip", buildZipBytes(t,
		zipTestEntry{Name: "src/a.go", Body: []byte("package main\n")},
	))
	asset, err := env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
		EngagementID: env.engID, ArchivePath: path, ArchiveName: "manifest-cap.zip",
		License: "MIT", AuthorizationNote: "authorized",
	})
	require.Nil(t, asset)
	require.ErrorIs(t, err, ErrArchiveTooLarge)
	require.Contains(t, err.Error(), "manifest_too_large")
	require.Equal(t, 0, env.assetRows())
	require.Equal(t, 0, env.artifactRows())
	require.Equal(t, 0, env.artifactFileCount())
	rejected := env.eventsByKind("research_source_rejected", env.engID)
	require.Len(t, rejected, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(rejected[0].PayloadJSON), &payload))
	require.Equal(t, "manifest_too_large", payload["reason"])
	_, statErr := os.Stat(path)
	require.True(t, os.IsNotExist(statErr))
}

func TestIngestArchiveCleansUpArtifactsAfterPersistenceFailure(t *testing.T) {
	env := newIngestEnv(t)
	// Pre-create an asset with the fixed ID the service will try to insert so
	// persistence fails after sanitized file artifacts have already been written.
	require.NoError(t, env.st.CreateSourceAsset(env.ctx, domain.SourceAsset{
		ID: "fixed-asset", EngagementID: env.engID,
		Kind: domain.SourceKindArchive, Status: domain.SourceStatusUploaded,
	}))
	env.svc.newID = func() string { return "fixed-asset" }
	path := env.writeUpload("cleanup.zip", buildZipBytes(t,
		zipTestEntry{Name: "a.go", Body: []byte("package a\nconst key = \"" + testAWSAccessKey + "\"\n")},
	))
	_, err := env.svc.IngestArchive(env.ctx, IngestArchiveRequest{
		EngagementID: env.engID, ArchivePath: path, ArchiveName: "cleanup.zip",
		License: "MIT", AuthorizationNote: "authorized",
	})
	require.Error(t, err)
	require.NotContains(t, err.Error(), testAWSAccessKey)
	require.Equal(t, 1, env.assetRows(), "only the pre-existing asset row remains")
	require.Equal(t, 0, env.artifactRows(), "compensating cleanup must delete written artifacts")
	require.Equal(t, 0, env.artifactFileCount(), "compensating cleanup must remove artifact files")
	_, statErr := os.Stat(path)
	require.True(t, os.IsNotExist(statErr))
	rejected := env.eventsByKind("research_source_rejected", env.engID)
	require.Len(t, rejected, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(rejected[0].PayloadJSON), &payload))
	require.Len(t, payload, 1)
	require.NotEmpty(t, payload["reason"])
	require.Empty(t, env.eventsByKind("research_source_ingested", env.engID))
	env.assertNoSentinelsUnder(testAWSAccessKey)
}

type fakeCloner struct {
	calls int
	req   CloneRequest
	res   CloneResult
	err   error
}

func (f *fakeCloner) Clone(_ context.Context, req CloneRequest) (CloneResult, error) {
	f.calls++
	f.req = req
	if f.err != nil {
		return CloneResult{}, f.err
	}
	return f.res, nil
}

func TestParseRepoAllowlistValidation(t *testing.T) {
	allow, err := ParseRepoAllowlist([]string{" GitHub.com/acme ", "*.Example.org/org/", "gitlab.com"})
	require.NoError(t, err)
	require.Equal(t, []string{"github.com/acme", "*.example.org/org", "gitlab.com"}, allow.Hosts)
	require.Empty(t, allow.PathPrefixes)

	empty, err := ParseRepoAllowlist(nil)
	require.NoError(t, err)
	require.Empty(t, empty.Hosts)

	for _, bad := range []string{
		"", "http://github.com/acme", "user@github.com/acme", "github.com/../acme",
		"github.com/a//b", "github.com/acme?x=1", `github.com/acme\evil`, "*", "*.",
	} {
		_, err := ParseRepoAllowlist([]string{bad})
		require.Error(t, err, bad)
	}
}

func TestIngestRepoRequiresAllowlistAndClonerAvailability(t *testing.T) {
	allow, err := ParseRepoAllowlist([]string{"github.com/acme", "*.example.org/org", "gitlab.com"})
	require.NoError(t, err)

	t.Run("urls-rejected", func(t *testing.T) {
		env := newIngestEnv(t)
		env.svc.Allowlist = allow
		cloner := &fakeCloner{}
		env.svc.Cloner = cloner
		badURLs := []string{
			"http://github.com/acme/repo",
			"ssh://git@github.com/acme/repo",
			"git://github.com/acme/repo",
			"git@github.com:acme/repo",
			"https://user:pass@github.com/acme/repo",
			"https://github.com/acme/repo?token=" + testAWSAccessKey,
			"https://github.com/acme/repo#fragment",
			"https://localhost/acme/repo",
			"https://127.0.0.1/acme/repo",
			"https://10.1.2.3/acme/repo",
			"https://192.168.1.5/acme/repo",
			"https://169.254.169.254/acme/repo",
			"https://100.100.100.200/acme/repo",
			"https://[fd00:ec2::254]/acme/repo",
			"https://metadata.google.internal/acme/repo",
			"https://evil.example.com/acme/repo",
			"https://github.com/other/repo",
			"https://github.com/acmeevil/repo",
			"https://github.com/acme/repo/../x",
			"https://github.com/acme//repo",
			"https://github.com:8443/acme/repo",
			"ftp://github.com/acme/repo",
			"not-a-url",
		}
		for i, raw := range badURLs {
			_, err := env.svc.IngestRepo(env.ctx, RepoRequest{
				EngagementID: env.engID, URL: raw, Ref: "main",
				License: "MIT", AuthorizationNote: "authorized",
			})
			require.Error(t, err, raw)
			require.ErrorIs(t, err, ErrRepoNotAllowed, raw)
			require.NotContains(t, err.Error(), testAWSAccessKey)
			require.Equal(t, 0, cloner.calls, "cloner must not be called for rejected URL %s", raw)
			require.Equal(t, 0, env.assetRows())
			require.Equal(t, 0, env.artifactRows())
			require.Equal(t, 0, env.artifactFileCount())
			rejected := env.eventsByKind("research_source_failed", env.engID)
			require.Len(t, rejected, i+1)
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(rejected[len(rejected)-1].PayloadJSON), &payload))
			require.Len(t, payload, 1)
			require.NotEmpty(t, payload["reason"])
			require.NotContains(t, rejected[len(rejected)-1].PayloadJSON, testAWSAccessKey)
			require.NotContains(t, rejected[len(rejected)-1].PayloadJSON, "github.com")
		}
		require.Equal(t, 0, cloner.calls)
	})

	t.Run("empty-allowlist-denies-all", func(t *testing.T) {
		env := newIngestEnv(t)
		// Allowlist intentionally empty.
		_, err := env.svc.IngestRepo(env.ctx, RepoRequest{
			EngagementID: env.engID, URL: "https://github.com/acme/repo",
			License: "MIT", AuthorizationNote: "authorized",
		})
		require.ErrorIs(t, err, ErrRepoNotAllowed)
	})

	t.Run("wildcard-and-prefix-matching", func(t *testing.T) {
		env := newIngestEnv(t)
		env.svc.Allowlist = allow
		// Allowed hosts/paths proceed to the nil-cloner check.
		for _, raw := range []string{
			"https://sub.example.org/org/repo",
			"https://a.b.example.org/org/repo",
			"https://gitlab.com/any/path",
		} {
			_, err := env.svc.IngestRepo(env.ctx, RepoRequest{
				EngagementID: env.engID, URL: raw,
				License: "MIT", AuthorizationNote: "authorized",
			})
			require.ErrorIs(t, err, ErrClonerUnavailable, raw)
		}
		for _, raw := range []string{
			"https://example.org/org/repo", // wildcard requires a subdomain
			"https://sub.example.org/other/repo",
		} {
			_, err := env.svc.IngestRepo(env.ctx, RepoRequest{
				EngagementID: env.engID, URL: raw,
				License: "MIT", AuthorizationNote: "authorized",
			})
			require.ErrorIs(t, err, ErrRepoNotAllowed, raw)
		}
	})

	t.Run("license-and-engagement-required", func(t *testing.T) {
		env := newIngestEnv(t)
		env.svc.Allowlist = allow
		env.svc.Cloner = &fakeCloner{}
		expired := "eng-repo-expired"
		env.createEngagement(expired, domain.EngagementActive, env.now.Add(-2*time.Hour), env.now.Add(-time.Minute))

		_, err := env.svc.IngestRepo(env.ctx, RepoRequest{
			EngagementID: env.engID, URL: "https://github.com/acme/repo",
			License: " ", AuthorizationNote: "authorized",
		})
		require.ErrorIs(t, err, ErrLicenseRequired)
		_, err = env.svc.IngestRepo(env.ctx, RepoRequest{
			EngagementID: env.engID, URL: "https://github.com/acme/repo",
			License: "MIT", AuthorizationNote: " ",
		})
		require.ErrorIs(t, err, ErrEngagementNotAuthorized)
		_, err = env.svc.IngestRepo(env.ctx, RepoRequest{
			EngagementID: expired, URL: "https://github.com/acme/repo",
			License: "MIT", AuthorizationNote: "authorized",
		})
		require.ErrorIs(t, err, ErrEngagementNotAuthorized)
		require.Equal(t, 0, env.assetRows())
		require.Equal(t, 0, env.artifactRows())
	})

	t.Run("nil-cloner", func(t *testing.T) {
		env := newIngestEnv(t)
		env.svc.Allowlist = allow
		env.svc.Cloner = nil
		_, err := env.svc.IngestRepo(env.ctx, RepoRequest{
			EngagementID: env.engID, URL: "https://github.com/acme/repo",
			Ref: "main", License: " MIT ", AuthorizationNote: " authorized ",
		})
		require.ErrorIs(t, err, ErrClonerUnavailable)
		require.Equal(t, 0, env.assetRows())
		require.Equal(t, 0, env.artifactRows())
		require.Equal(t, 0, env.artifactFileCount())
		events := env.eventsByKind("research_source_failed", env.engID)
		require.Len(t, events, 1)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
		require.Len(t, payload, 1)
		require.NotEmpty(t, payload["reason"])
		require.NotContains(t, events[0].PayloadJSON, "github.com")
	})

	t.Run("cloner-error-sanitized", func(t *testing.T) {
		env := newIngestEnv(t)
		env.svc.Allowlist = allow
		env.svc.Cloner = &fakeCloner{err: errors.New("clone failed: " + testAWSAccessKey + " " + testPassword)}
		_, err := env.svc.IngestRepo(env.ctx, RepoRequest{
			EngagementID: env.engID, URL: "https://github.com/acme/repo",
			License: "MIT", AuthorizationNote: "authorized",
		})
		require.Error(t, err)
		require.NotContains(t, err.Error(), testAWSAccessKey)
		require.NotContains(t, err.Error(), testPassword)
		require.Equal(t, 0, env.assetRows())
		require.Equal(t, 0, env.artifactRows())
		events := env.eventsByKind("research_source_failed", env.engID)
		require.Len(t, events, 1)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
		require.Len(t, payload, 1)
		require.NotEmpty(t, payload["reason"])
		require.NotContains(t, events[0].PayloadJSON, testAWSAccessKey)
		env.assertNoSentinelsUnder(testAWSAccessKey, testPassword)
	})

	t.Run("repo-path-conflicts", func(t *testing.T) {
		cases := []struct {
			name   string
			files  []CloneFile
			reason string
		}{
			{"duplicate", []CloneFile{{Path: "a.txt", Content: []byte("a")}, {Path: "a.txt", Content: []byte("b")}}, "duplicate_path"},
			{"case-collision", []CloneFile{{Path: "A.go", Content: []byte("a")}, {Path: "a.go", Content: []byte("b")}}, "case_collision"},
			{"ancestor-file", []CloneFile{{Path: "dir", Content: []byte("a")}, {Path: "dir/file.go", Content: []byte("b")}}, "path_conflict"},
			{"descendant-file", []CloneFile{{Path: "A/file.go", Content: []byte("a")}, {Path: "a", Content: []byte("b")}}, "path_conflict"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := newIngestEnv(t)
				env.svc.Allowlist = allow
				env.svc.Cloner = &fakeCloner{res: CloneResult{RefCommit: "deadbeef", Files: tc.files}}
				asset, err := env.svc.IngestRepo(env.ctx, RepoRequest{
					EngagementID: env.engID, URL: "https://github.com/acme/repo",
					License: "MIT", AuthorizationNote: "authorized",
				})
				require.Nil(t, asset)
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.reason)
				require.Equal(t, 0, env.assetRows())
				require.Equal(t, 0, env.artifactRows())
				require.Equal(t, 0, env.artifactFileCount())
				failed := env.eventsByKind("research_source_failed", env.engID)
				require.Len(t, failed, 1)
				var payload map[string]any
				require.NoError(t, json.Unmarshal([]byte(failed[0].PayloadJSON), &payload))
				require.Equal(t, tc.reason, payload["reason"])
			})
		}
	})

	t.Run("fake-cloner-success-sanitized-and-git-excluded", func(t *testing.T) {
		env := newIngestEnv(t)
		env.svc.Allowlist = allow
		appGo := strings.Join([]string{
			"package app",
			`const aws = "` + testAWSAccessKey + `"`,
			`password = "` + testPassword + `"`,
			`aws_secret_access_key = "` + testAWSSecretKey + `"`,
		}, "\n") + "\n"
		cloner := &fakeCloner{res: CloneResult{
			RefCommit: "0123456789abcdef0123456789abcdef01234567",
			Files: []CloneFile{
				{Path: ".git/config", Content: []byte("[core]\n token = " + testGitHubToken + "\n")},
				{Path: "nested/.git/HEAD", Content: []byte("ref: " + testJWT + "\n")},
				{Path: "src/app.go", Content: []byte(appGo)},
				{Path: "docs/readme.md", Content: []byte("intro\r\nbody\x01\r\n")},
				{Path: "bin/blob.bin", Content: []byte{0x00, 0xff, 0xfe, 'A'}},
			},
		}}
		env.svc.Cloner = cloner

		asset, err := env.svc.IngestRepo(env.ctx, RepoRequest{
			EngagementID: env.engID, URL: "https://github.com/acme/repo.git",
			Ref: "main", License: " Apache-2.0 ", AuthorizationNote: " authorized repo ",
		})
		require.NoError(t, err)
		require.Equal(t, 1, cloner.calls)
		require.Equal(t, env.engID, cloner.req.EngagementID)
		require.Equal(t, "https://github.com/acme/repo.git", cloner.req.RepoURL)
		require.Equal(t, "main", cloner.req.Ref)
		require.Equal(t, DefaultLimits().MaxExtractedBytes, cloner.req.MaxBytes)

		require.Equal(t, domain.SourceKindRepo, asset.Kind)
		require.Equal(t, domain.SourceStatusUploaded, asset.Status)
		require.Equal(t, "https://github.com/acme/repo.git", asset.URI)
		require.Equal(t, cloner.res.RefCommit, asset.RefCommit)
		require.Equal(t, "Apache-2.0", asset.License)
		require.Equal(t, "authorized repo", asset.AuthorizationNote)
		require.NotEmpty(t, asset.ArtifactID)

		require.Equal(t, 1, env.assetRows())
		require.Equal(t, 3, env.artifactRows())
		manifest, manifestRaw := readManifest(t, env, asset)
		require.Len(t, manifest.Files, 2)
		require.Equal(t, "docs/readme.md", manifest.Files[0].Path)
		require.Equal(t, "src/app.go", manifest.Files[1].Path)
		require.Equal(t, []string{"bin/blob.bin"}, manifest.SkippedBinary)
		require.NotContains(t, string(manifestRaw), ".git")
		require.NotContains(t, string(manifestRaw), testGitHubToken)
		require.NotContains(t, string(manifestRaw), testJWT)

		contents := map[string]string{}
		for _, mf := range manifest.Files {
			data, rec, err := env.arts.Read(env.ctx, mf.ArtifactID, domain.MaxSourceContentBytes+1024)
			require.NoError(t, err)
			require.Equal(t, "untrusted", rec.Trust)
			require.Equal(t, "text/plain; charset=utf-8", rec.MediaType)
			require.Equal(t, "source:"+asset.ID+":"+mf.Path, rec.Provenance)
			contents[mf.Path] = string(data)
		}
		require.Equal(t, "intro\r\nbody\r\n", contents["docs/readme.md"])
		require.Contains(t, contents["src/app.go"], "[REDACTED_SECRET:aws_access_key:2]")
		require.Contains(t, contents["src/app.go"], "[REDACTED_SECRET:password:3]")
		require.Contains(t, contents["src/app.go"], "[REDACTED_SECRET:aws_secret_key:4]")

		findings := env.findingsByAsset(asset.ID)
		require.NotEmpty(t, findings)
		for _, f := range findings {
			require.Equal(t, "src/app.go", f.Path)
			require.NotContains(t, f.Description, testAWSAccessKey)
			require.NotContains(t, f.ProvenanceJSON, testAWSAccessKey)
		}

		ingested := env.eventsByKind("research_source_ingested", env.engID)
		require.Len(t, ingested, 1)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ingested[0].PayloadJSON), &payload))
		require.Equal(t, asset.ID, payload["asset_id"])
		require.Len(t, payload, 6)
		require.Equal(t, float64(2), payload["files"])
		require.Equal(t, float64(1), payload["skipped_binary"])
		require.Equal(t, float64(len(findings)), payload["findings"])
		require.NotContains(t, ingested[0].PayloadJSON, "github.com")
		require.NotContains(t, ingested[0].PayloadJSON, ".git")

		// Clone workspace is deleted.
		entries, err := os.ReadDir(env.uploadDir)
		if err == nil {
			require.Empty(t, entries)
		} else {
			require.True(t, os.IsNotExist(err))
		}

		// Sensitive content from .git files and source secrets must not exist
		// anywhere in artifacts, SQLite DB, events, findings or manifest.
		env.assertNoSentinelsUnder(
			testAWSAccessKey, testAWSSecretKey, testPassword, testGitHubToken, testJWT,
		)
	})
}
