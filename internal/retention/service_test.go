package retention

import (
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

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

type retentionFixture struct {
	t            *testing.T
	ctx          context.Context
	dir          string
	dataDir      string
	artifactsDir string
	logsDir      string
	backupsDir   string
	datasetDir   string
	blobsDir     string
	st           *store.Store
	art          *artifacts.Store
	now          time.Time
	svc          *Service
}

func newRetentionFixture(t *testing.T) *retentionFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	arts := filepath.Join(dataDir, "artifacts")
	logs := filepath.Join(dataDir, "logs")
	backups := filepath.Join(dataDir, "backups")
	datasets := filepath.Join(dataDir, "datasets")
	blobs := filepath.Join(dataDir, "blobs")
	for _, d := range []string{dataDir, arts, logs, backups, datasets, filepath.Join(datasets, "objects"), filepath.Join(blobs, "objects")} {
		require.NoError(t, os.MkdirAll(d, 0o700))
	}
	st, err := store.Open(ctx, filepath.Join(dataDir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	art := &artifacts.Store{Records: st, Dir: arts, Now: func() time.Time { return now }}
	svc := &Service{
		Store: st, Artifacts: art,
		DataDir: dataDir, LogDir: logs, BackupDir: backups, DatasetDir: datasets,
		Now: func() time.Time { return now },
	}
	fx := &retentionFixture{
		t: t, ctx: ctx, dir: dir, dataDir: dataDir, artifactsDir: arts,
		logsDir: logs, backupsDir: backups, datasetDir: datasets, blobsDir: blobs,
		st: st, art: art, now: now, svc: svc,
	}
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-ret", Name: "retention fixture", AuthorizedBy: "tester",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentProduction,
		ValidFrom:   now.Add(-365 * 24 * time.Hour), ValidTo: now.Add(365 * 24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-ret", EngagementID: "eng-ret", Goal: "retention", Origin: domain.OriginAPI,
		Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	return fx
}

func policyOnly(mutate func(*domain.RetentionPolicy)) domain.RetentionPolicy {
	p := domain.RetentionPolicy{ScheduleEnabled: true}
	if mutate != nil {
		mutate(&p)
	}
	return p
}

func shaHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeFixtureFile(t *testing.T, path string, data []byte, mtime time.Time, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, data, mode))
	if !mtime.IsZero() {
		require.NoError(t, os.Chtimes(path, mtime, mtime))
	}
}

func (fx *retentionFixture) seedArtifact(id string, data []byte, createdAt time.Time) string {
	fx.t.Helper()
	sha := shaHex(data)
	path := filepath.Join(fx.artifactsDir, sha)
	writeFixtureFile(fx.t, path, data, createdAt, 0o600)
	require.NoError(fx.t, fx.st.CreateArtifact(fx.ctx, domain.Artifact{
		ID: id, RunID: "run-ret", Path: path, MediaType: "application/octet-stream",
		Size: int64(len(data)), SHA256: sha, Provenance: "fixture",
		Trust: domain.ArtifactUntrusted, CreatedAt: createdAt,
	}))
	return sha
}

func (fx *retentionFixture) seedArtifactWithPath(id, path string, data []byte, createdAt time.Time) {
	fx.t.Helper()
	require.NoError(fx.t, fx.st.CreateArtifact(fx.ctx, domain.Artifact{
		ID: id, RunID: "run-ret", Path: path, MediaType: "application/octet-stream",
		Size: int64(len(data)), SHA256: shaHex(data), Provenance: "fixture",
		Trust: domain.ArtifactUntrusted, CreatedAt: createdAt,
	}))
}

func (fx *retentionFixture) eventCounts() map[string]int {
	fx.t.Helper()
	events, err := fx.st.ListEventsFiltered(fx.ctx, store.EventFilter{Limit: 1000})
	require.NoError(fx.t, err)
	out := map[string]int{}
	for _, ev := range events {
		out[ev.Kind]++
	}
	return out
}

func TestRetentionPlanDryRunMatchesApplyAndMakesNoMutations(t *testing.T) {
	fx := newRetentionFixture(t)
	old := fx.now.AddDate(0, 0, -60)
	writeFixtureFile(t, filepath.Join(fx.backupsDir, "rt-backup-20260101T000000Z.rtbak"), []byte("old backup"), old, 0o600)
	writeFixtureFile(t, filepath.Join(fx.logsDir, "rtd.jsonl.1"), []byte("old rotated"), old, 0o600)
	oldOrphan := shaHex([]byte("orphan-old"))
	writeFixtureFile(t, filepath.Join(fx.artifactsDir, oldOrphan), []byte("orphan-old"), old, 0o600)
	oldBlob := shaHex([]byte("blob-old"))
	writeFixtureFile(t, filepath.Join(fx.datasetDir, "objects", oldBlob), []byte("blob-old"), old, 0o600)
	oldArt := fx.seedArtifact("art-old-plan", []byte("old-artifact-plan"), old)
	oldArtPath := filepath.Join(fx.artifactsDir, oldArt)

	beforeEvents := fx.eventCounts()
	beforeLast, err := fx.st.GetRetentionLastRun(fx.ctx)
	require.ErrorIs(t, err, store.ErrNotFound)
	require.Empty(t, beforeLast)

	policy := domain.DefaultRetentionPolicy()
	policy.ReportDays = 0
	plan, err := fx.svc.Plan(fx.ctx, policy)
	require.NoError(t, err)
	require.True(t, plan.DryRun)
	require.Equal(t, 1, plan.ArtifactsRowsDeleted)
	require.Equal(t, 1, plan.ArtifactFilesDeleted)
	require.Equal(t, 1, plan.OrphanFilesDeleted)
	require.Equal(t, 1, plan.DatasetBlobFilesDeleted)
	require.Equal(t, 1, plan.BackupsDeleted)
	require.Equal(t, 1, plan.LogsDeleted)

	// Dry-run must not mutate rows, files, events or settings.
	_, err = fx.st.GetArtifact(fx.ctx, "art-old-plan")
	require.NoError(t, err)
	for _, p := range []string{
		oldArtPath,
		filepath.Join(fx.artifactsDir, oldOrphan),
		filepath.Join(fx.datasetDir, "objects", oldBlob),
		filepath.Join(fx.backupsDir, "rt-backup-20260101T000000Z.rtbak"),
		filepath.Join(fx.logsDir, "rtd.jsonl.1"),
	} {
		_, statErr := os.Stat(p)
		require.NoError(t, statErr, "dry-run removed %s", p)
	}
	require.Equal(t, beforeEvents, fx.eventCounts())
	require.NoError(t, fx.st.VerifyEventChain(fx.ctx))

	apply, err := fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.False(t, apply.DryRun)
	require.Equal(t, plan.ArtifactsRowsDeleted, apply.ArtifactsRowsDeleted)
	require.Equal(t, plan.ArtifactFilesDeleted, apply.ArtifactFilesDeleted)
	require.Equal(t, plan.ArtifactBytesDeleted, apply.ArtifactBytesDeleted)
	require.Equal(t, plan.OrphanFilesDeleted, apply.OrphanFilesDeleted)
	require.Equal(t, plan.OrphanBytesDeleted, apply.OrphanBytesDeleted)
	require.Equal(t, plan.DatasetBlobFilesDeleted, apply.DatasetBlobFilesDeleted)
	require.Equal(t, plan.DatasetBlobBytesDeleted, apply.DatasetBlobBytesDeleted)
	require.Equal(t, plan.BackupsDeleted, apply.BackupsDeleted)
	require.Equal(t, plan.BackupsKept, apply.BackupsKept)
	require.Equal(t, plan.LogsDeleted, apply.LogsDeleted)
	require.Equal(t, plan.KBEntriesDeleted, apply.KBEntriesDeleted)
	require.Equal(t, plan.ReportItemsDeleted, apply.ReportItemsDeleted)
	require.Equal(t, plan.SkippedReferenced, apply.SkippedReferenced)
	require.Equal(t, plan.Errors, apply.Errors)

	_, err = fx.st.GetArtifact(fx.ctx, "art-old-plan")
	require.ErrorIs(t, err, store.ErrNotFound)
	for _, p := range []string{
		oldArtPath,
		filepath.Join(fx.artifactsDir, oldOrphan),
		filepath.Join(fx.datasetDir, "objects", oldBlob),
		filepath.Join(fx.backupsDir, "rt-backup-20260101T000000Z.rtbak"),
		filepath.Join(fx.logsDir, "rtd.jsonl.1"),
	} {
		_, statErr := os.Stat(p)
		require.True(t, os.IsNotExist(statErr), "apply left %s", p)
	}
	require.Equal(t, 1, fx.eventCounts()[EventRetentionCompleted])
	events, err := fx.st.ListEventsFiltered(fx.ctx, store.EventFilter{Kind: EventRetentionCompleted, Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.NotContains(t, events[0].PayloadJSON, fx.dir)
	require.NotContains(t, events[0].PayloadJSON, "old-artifact-plan")
	require.Contains(t, events[0].PayloadJSON, `"dry_run":false`)
	require.NoError(t, fx.st.VerifyEventChain(fx.ctx))
}

func TestArtifactSafetyReferencesSharedOrphansAndTraversal(t *testing.T) {
	fx := newRetentionFixture(t)
	old := fx.now.AddDate(0, 0, -60)
	recent := fx.now.AddDate(0, 0, -2)
	policy := policyOnly(func(p *domain.RetentionPolicy) { p.ArtifactsOrphanDays = 30 })

	// Old unreferenced row+file deleted; recent kept.
	unreferenced := fx.seedArtifact("art-free", []byte("free-artifact"), old)
	newArt := fx.seedArtifact("art-new", []byte("new-artifact"), recent)
	fx.seedArtifact("art-ref", []byte("referenced-artifact"), old)
	refPath := filepath.Join(fx.artifactsDir, shaHex([]byte("referenced-artifact")))
	require.NoError(t, fx.st.CreateCaseItem(fx.ctx, domain.CaseItem{
		ID: "case-ref", RunID: "run-ret", Kind: domain.CaseNote, Trust: domain.CaseTrustUntrusted,
		Status: domain.CaseStatusOpen, Title: "ref", ContentJSON: "{}",
		ArtifactRefsJSON: `["art-ref"]`, CreatedAt: old, UpdatedAt: old,
	}))
	repo, err := fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, 1, repo.ArtifactsRowsDeleted)
	require.Equal(t, 1, repo.ArtifactFilesDeleted)
	require.Equal(t, int64(len("free-artifact")), repo.ArtifactBytesDeleted)
	require.GreaterOrEqual(t, repo.SkippedReferenced, 1)
	_, err = fx.st.GetArtifact(fx.ctx, "art-free")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr := os.Stat(filepath.Join(fx.artifactsDir, unreferenced))
	require.True(t, os.IsNotExist(statErr))
	_, err = fx.st.GetArtifact(fx.ctx, "art-new")
	require.NoError(t, err)
	_, statErr = os.Stat(filepath.Join(fx.artifactsDir, newArt))
	require.NoError(t, statErr)
	_, err = fx.st.GetArtifact(fx.ctx, "art-ref")
	require.NoError(t, err)
	_, statErr = os.Stat(refPath)
	require.NoError(t, statErr)

	// Delete the case reference -> old artifact row+file now pruned.
	_, err = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM case_items WHERE id='case-ref'`)
	require.NoError(t, err)
	repo, err = fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, 1, repo.ArtifactsRowsDeleted)
	require.Equal(t, 1, repo.ArtifactFilesDeleted)
	_, err = fx.st.GetArtifact(fx.ctx, "art-ref")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr = os.Stat(refPath)
	require.True(t, os.IsNotExist(statErr))

	// Shared SHA: deleting one old row keeps the physical file while a newer
	// metadata row remains; deleting the last row removes the file.
	sharedData := []byte("shared-content")
	sharedSHA := shaHex(sharedData)
	sharedPath := filepath.Join(fx.artifactsDir, sharedSHA)
	writeFixtureFile(t, sharedPath, sharedData, old, 0o600)
	require.NoError(t, fx.st.CreateArtifact(fx.ctx, domain.Artifact{
		ID: "art-shared-old", RunID: "run-ret", Path: sharedPath, MediaType: "text/plain",
		Size: int64(len(sharedData)), SHA256: sharedSHA, Provenance: "fixture", Trust: domain.ArtifactUntrusted, CreatedAt: old,
	}))
	require.NoError(t, fx.st.CreateArtifact(fx.ctx, domain.Artifact{
		ID: "art-shared-new", RunID: "run-ret", Path: sharedPath, MediaType: "text/plain",
		Size: int64(len(sharedData)), SHA256: sharedSHA, Provenance: "fixture", Trust: domain.ArtifactUntrusted, CreatedAt: recent,
	}))
	repo, err = fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, 1, repo.ArtifactsRowsDeleted)
	require.Equal(t, 0, repo.ArtifactFilesDeleted)
	_, err = fx.st.GetArtifact(fx.ctx, "art-shared-old")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = fx.st.GetArtifact(fx.ctx, "art-shared-new")
	require.NoError(t, err)
	_, statErr = os.Stat(sharedPath)
	require.NoError(t, statErr)
	_, err = fx.st.DB().ExecContext(fx.ctx, `UPDATE artifacts SET created_at=? WHERE id='art-shared-new'`, formatRetentionTime(old))
	require.NoError(t, err)
	repo, err = fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, 1, repo.ArtifactsRowsDeleted)
	require.Equal(t, 1, repo.ArtifactFilesDeleted)
	_, statErr = os.Stat(sharedPath)
	require.True(t, os.IsNotExist(statErr))

	// Orphan old file deleted, new kept, symlink skipped unchanged.
	orphanOld := shaHex([]byte("orphan-old-file"))
	orphanNew := shaHex([]byte("orphan-new-file"))
	writeFixtureFile(t, filepath.Join(fx.artifactsDir, orphanOld), []byte("orphan-old-file"), old, 0o600)
	writeFixtureFile(t, filepath.Join(fx.artifactsDir, orphanNew), []byte("orphan-new-file"), recent, 0o600)
	outside := filepath.Join(fx.dir, "outside-secret.txt")
	writeFixtureFile(t, outside, []byte("outside-secret"), old, 0o600)
	symlinkName := shaHex([]byte("symlink-orphan"))
	require.NoError(t, os.Symlink(outside, filepath.Join(fx.artifactsDir, symlinkName)))
	nonHex := filepath.Join(fx.artifactsDir, "notes.txt")
	writeFixtureFile(t, nonHex, []byte("not hex"), old, 0o600)

	// Path traversal artifact row points outside managed directory.
	victim := filepath.Join(fx.dir, "victim.txt")
	writeFixtureFile(t, victim, []byte("victim-content"), old, 0o600)
	fx.seedArtifactWithPath("art-traversal", victim, []byte("victim-content"), old)

	repo, err = fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.GreaterOrEqual(t, repo.OrphanFilesDeleted, 1)
	_, statErr = os.Stat(filepath.Join(fx.artifactsDir, orphanOld))
	require.True(t, os.IsNotExist(statErr))
	_, statErr = os.Stat(filepath.Join(fx.artifactsDir, orphanNew))
	require.NoError(t, statErr)
	_, statErr = os.Stat(filepath.Join(fx.artifactsDir, symlinkName))
	require.NoError(t, statErr)
	_, statErr = os.Stat(outside)
	require.NoError(t, statErr)
	_, statErr = os.Stat(nonHex)
	require.NoError(t, statErr)
	require.GreaterOrEqual(t, repo.Errors, 1)
	_, statErr = os.Stat(victim)
	require.NoError(t, statErr, "path traversal artifact record must never delete outside file")
	_, err = fx.st.GetArtifact(fx.ctx, "art-traversal")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestArtifactReferencedByRealTablesPreserved(t *testing.T) {
	fx := newRetentionFixture(t)
	old := fx.now.AddDate(0, 0, -60)
	ts := formatRetentionTime(old)
	policy := policyOnly(func(p *domain.RetentionPolicy) { p.ArtifactsOrphanDays = 30 })

	type refCase struct {
		name  string
		table string
		seed  func(artifactID string)
		clean func()
	}
	cases := []refCase{
		{
			name: "tool_invocations", table: "tool_invocations",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO tool_invocations (id, run_id, tool_name, stdout_artifact_id, created_at, updated_at) VALUES ('ti-ref','run-ret','http_fetch',?,?,?)`, id, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM tool_invocations WHERE id='ti-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "kb_sources", table: "kb_sources",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO kb_cves (id,cve_id,title,status,created_at,updated_at) VALUES ('kb-ref','CVE-2026-2001','t','ready',?,?)`, ts, ts)
				require.NoError(t, err)
				_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO kb_sources (id,cve_id,kind,artifact_id) VALUES ('kbs-ref','CVE-2026-2001','writeup',?)`, id)
				require.NoError(t, err)
			},
			clean: func() {
				_, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM kb_cves WHERE cve_id='CVE-2026-2001'`)
			},
		},
		{
			name: "sessions", table: "sessions",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO sessions (id, engagement_id, provider, kind, status, image_ref, logs_artifact_id, created_at, updated_at) VALUES ('sess-ref','eng-ret','dind','shell','running','img',?,?,?)`, id, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM sessions WHERE id='sess-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "loot_items", table: "loot_items",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO loot_items (id, engagement_id, kind, title, artifact_id, secret_encrypted, created_at, updated_at) VALUES ('loot-ref','eng-ret','file','t',?,x'',?,?)`, id, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM loot_items WHERE id='loot-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "llm_calls", table: "llm_calls",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO llm_calls (id, kind, request_artifact_id, created_at) VALUES ('llm-ref','chat',?,?)`, id, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM llm_calls WHERE id='llm-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "trajectory_steps", table: "trajectory_steps",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO trajectories (id, engagement_id, run_id, thread_id, profile, environment, teacher_model, prompt_version, harness_version, status, outcome, reward_json, created_at, updated_at, source)
					VALUES ('traj-ref','eng-ret','run-ret','','web','production','','','','recorded','ok','{}',?,?,'run')`, ts, ts)
				require.NoError(t, err)
				_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO trajectory_steps (id, trajectory_id, seq, kind, content_artifact_id, created_at) VALUES ('ts-ref','traj-ref',0,'user',?,?)`, id, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM trajectories WHERE id='traj-ref'`)
			},
		},
		{
			name: "knowledge_items", table: "knowledge_items",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO knowledge_items (id, kind, title, content_artifact_id, sha256, provenance_json, license_note, trust, source_ref, version, visibility, created_at, updated_at)
					VALUES ('ki-ref','source_doc','t',?,?,'{}','','untrusted','ref',1,'published',?,?)`, id, id, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM knowledge_items_fts WHERE rowid IN (SELECT rowid FROM knowledge_items WHERE id='ki-ref')`)
				_, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM knowledge_items WHERE id='ki-ref'`)
			},
		},
		{
			name: "dataset_exports", table: "dataset_exports",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO dataset_exports (id, name, kind, filter_json, schema_version, manifest_artifact_id, row_count, hash, created_at) VALUES ('de-ref','n','raw','{}','v1',?,0,?,?)`, id, id, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM dataset_exports WHERE id='de-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "report_runs", table: "report_runs",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO report_runs (id, engagement_id, run_id, profile, language, input_hash, status, artifact_id, created_at, updated_at)
					VALUES ('rr-ref','eng-ret','run-ret','bug_bounty','en','h','rendered',?,?,?)`, id, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM report_runs WHERE id='rr-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "finding_chain_steps", table: "finding_chain_steps",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO finding_chains (id, engagement_id, run_id, title, verification_artifact_id, created_at, updated_at) VALUES ('chain-ref','eng-ret','run-ret','t',?,?,?)`, id, ts, ts)
				require.NoError(t, err)
				_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO finding_chain_steps (id, chain_id, seq, finding_id, evidence_ref_json) VALUES ('step-ref','chain-ref',1,'f',?)`, `["`+id+`"]`)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM finding_chains WHERE id='chain-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "app_artifacts", table: "app_artifacts",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO app_artifacts (id, engagement_id, artifact_id, kind, target_kind, filename, sha256, created_at, updated_at) VALUES ('app-ref','eng-ret',?,'apk','mobile_android','x.apk',?,?,?)`, id, id, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM app_artifacts WHERE id='app-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "source_assets", table: "source_assets",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO source_assets (id, engagement_id, kind, artifact_id, created_at, updated_at) VALUES ('sa-ref','eng-ret','archive',?,?,?)`, id, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM source_assets WHERE id='sa-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "approvals_proposed_action_json", table: "approvals",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO approvals (id, proposed_action_json, requested_at, expires_at) VALUES ('apr-ref',?,?,?)`, `{"artifact_id":"`+id+`"}`, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM approvals WHERE id='apr-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "campaign_labs_spec_json", table: "campaign_labs",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO campaign_labs (id, engagement_id, status, spec_json, created_at, updated_at) VALUES ('cl-ref','eng-ret','planned',?,?,?)`, `{"source_artifact_id":"`+id+`"}`, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM campaign_labs WHERE id='cl-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "lab_service_actions_input_json", table: "lab_service_actions",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO lab_services (id, engagement_id, service_name, image_ref, status, created_at, updated_at) VALUES ('ls-ref','eng-ret','lab','image','running',?,?)`, ts, ts)
				require.NoError(t, err)
				_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO lab_service_actions (id, service_id, engagement_id, action, status, input_json, created_at) VALUES ('lsa-ref','ls-ref','eng-ret','step','pending',?,?)`, `{"artifact_id":"`+id+`"}`, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM lab_services WHERE id='ls-ref'`)
			},
		},
		{
			name: "sessions_metadata_json", table: "sessions",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO sessions (id, engagement_id, provider, kind, status, image_ref, metadata_json, created_at, updated_at) VALUES ('sess-json-ref','eng-ret','dind','shell','running','img',?,?,?)`, `{"artifact_id":"`+id+`"}`, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM sessions WHERE id='sess-json-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "finding_chains_verification_record_json", table: "finding_chains",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO finding_chains (id, engagement_id, run_id, title, verification_record_json, created_at, updated_at) VALUES ('chain-json-ref','eng-ret','run-ret','t',?,?,?)`, `{"artifact_id":"`+id+`"}`, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM finding_chains WHERE id='chain-json-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "source_findings_provenance_json", table: "source_findings",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO source_assets (id, engagement_id, kind, created_at, updated_at) VALUES ('sa-json-ref','eng-ret','archive',?,?)`, ts, ts)
				require.NoError(t, err)
				_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO source_findings (id, source_asset_id, kind, title, provenance_json, created_at, updated_at) VALUES ('sf-json-ref','sa-json-ref','sast','f',?,?,?)`, `{"artifact_id":"`+id+`"}`, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM source_assets WHERE id='sa-json-ref'`)
				require.NoError(t, err)
			},
		},
		{
			name: "fuzz_campaigns_coverage_json", table: "fuzz_campaigns",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO fuzz_campaigns (id, engagement_id, engine, coverage_json, created_at, updated_at) VALUES ('fz-json-ref','eng-ret','libfuzzer',?,?,?)`, `{"artifact_id":"`+id+`"}`, ts, ts)
				require.NoError(t, err)
			},
			clean: func() {
				_, err := fx.st.DB().ExecContext(fx.ctx, `DELETE FROM fuzz_campaigns WHERE id='fz-json-ref'`)
				require.NoError(t, err)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			artID := "art-ref-" + tc.name
			data := []byte("referenced by " + tc.name)
			fx.seedArtifact(artID, data, old)
			artPath := filepath.Join(fx.artifactsDir, shaHex(data))
			tc.seed(artID)
			repo, err := fx.svc.Run(fx.ctx, policy, false)
			require.NoError(t, err)
			require.GreaterOrEqual(t, repo.SkippedReferenced, 1)
			_, err = fx.st.GetArtifact(fx.ctx, artID)
			require.NoError(t, err, "%s reference must preserve artifact row", tc.table)
			_, statErr := os.Stat(artPath)
			require.NoError(t, statErr, "%s reference must preserve physical file", tc.table)
			tc.clean()
			repo, err = fx.svc.Run(fx.ctx, policy, false)
			require.NoError(t, err)
			require.GreaterOrEqual(t, repo.ArtifactsRowsDeleted, 1)
			_, err = fx.st.GetArtifact(fx.ctx, artID)
			require.ErrorIs(t, err, store.ErrNotFound)
			_, statErr = os.Stat(artPath)
			require.True(t, os.IsNotExist(statErr))
		})
	}
}

func TestU7DatasetBlobsPreservedUntilLastReference(t *testing.T) {
	fx := newRetentionFixture(t)
	old := fx.now.AddDate(0, 0, -60)
	recent := fx.now.AddDate(0, 0, -1)
	ts := formatRetentionTime(old)
	policy := policyOnly(func(p *domain.RetentionPolicy) { p.ArtifactsOrphanDays = 30 })

	writeBlob := func(data []byte, mtime time.Time) string {
		name := shaHex(data)
		writeFixtureFile(t, filepath.Join(fx.datasetDir, "objects", name), data, mtime, 0o600)
		return name
	}
	blobLLM := writeBlob([]byte("blob-llm"), old)
	blobStep := writeBlob([]byte("blob-step"), old)
	blobKnowledge := writeBlob([]byte("blob-knowledge"), old)
	blobExport := writeBlob([]byte("blob-export"), old)
	blobShared := writeBlob([]byte("blob-shared"), old)
	blobOrphan := writeBlob([]byte("blob-orphan"), old)
	blobNew := writeBlob([]byte("blob-new"), recent)

	_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO llm_calls (id, kind, request_artifact_id, response_artifact_id, created_at) VALUES ('llm-1','chat',?,?,?)`, blobLLM, blobShared, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO trajectories (id, engagement_id, run_id, thread_id, profile, environment, teacher_model, prompt_version, harness_version, status, outcome, reward_json, created_at, updated_at, source)
		VALUES ('traj-blob','eng-ret','run-ret','','web','production','','','','recorded','ok','{}',?,?,'run')`, ts, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO llm_calls (id, kind, reasoning_artifact_id, created_at) VALUES ('llm-2','chat',?,?)`, blobShared, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO trajectory_steps (id, trajectory_id, seq, kind, content_artifact_id, created_at) VALUES ('step-blob','traj-blob',0,'user',?,?)`, blobStep, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO knowledge_items (id, kind, title, content_artifact_id, sha256, provenance_json, license_note, trust, source_ref, version, visibility, created_at, updated_at)
		VALUES ('ki-blob','source_doc','t',?,?,'{}','','untrusted','ref',1,'published',?,?)`, blobKnowledge, blobKnowledge, ts, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO dataset_exports (id, name, kind, filter_json, schema_version, manifest_artifact_id, row_count, hash, created_at) VALUES ('de-blob','n','raw','{}','v1',?,0,?,?)`, blobExport, blobExport, ts)
	require.NoError(t, err)

	repo, err := fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, 1, repo.DatasetBlobFilesDeleted)
	require.Equal(t, int64(len("blob-orphan")), repo.DatasetBlobBytesDeleted)
	require.GreaterOrEqual(t, repo.SkippedReferenced, 5)
	for _, name := range []string{blobLLM, blobStep, blobKnowledge, blobExport, blobShared, blobNew} {
		_, statErr := os.Stat(filepath.Join(fx.datasetDir, "objects", name))
		require.NoError(t, statErr, "referenced/new blob %s must be preserved", name)
	}
	_, statErr := os.Stat(filepath.Join(fx.datasetDir, "objects", blobOrphan))
	require.True(t, os.IsNotExist(statErr))

	// Shared blob preserved with one ref, deleted after the last ref goes.
	_, err = fx.st.DB().ExecContext(fx.ctx, `UPDATE llm_calls SET response_artifact_id='' WHERE id='llm-1'`)
	require.NoError(t, err)
	repo, err = fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, 0, repo.DatasetBlobFilesDeleted)
	_, statErr = os.Stat(filepath.Join(fx.datasetDir, "objects", blobShared))
	require.NoError(t, statErr)
	_, err = fx.st.DB().ExecContext(fx.ctx, `UPDATE llm_calls SET reasoning_artifact_id='' WHERE id='llm-2'`)
	require.NoError(t, err)
	repo, err = fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, 1, repo.DatasetBlobFilesDeleted)
	_, statErr = os.Stat(filepath.Join(fx.datasetDir, "objects", blobShared))
	require.True(t, os.IsNotExist(statErr))
}

func TestRetentionNeverPrunesProtectedTablesAndAppendsChainedEvent(t *testing.T) {
	fx := newRetentionFixture(t)
	old := fx.now.AddDate(0, 0, -120)
	ts := formatRetentionTime(old)
	_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO notification_channels (id, name, kind, bot_token_encrypted, created_at, updated_at) VALUES ('chan-protect','chan','telegram',x'0102',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO notification_deliveries (id, channel_id, dedupe_key, status, created_at, updated_at) VALUES ('del-protect','chan-protect','dk','sent',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO rtnet_audit_cursors (engagement_id, last_seq, updated_at) VALUES ('eng-ret', 7, ?)`, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO cloud_accounts (id, engagement_id, provider, account_id, created_at, updated_at) VALUES ('acct-protect','eng-ret','aws','123',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO cloud_credentials (id, engagement_id, cloud_account_id, provider, credential_type, secret_encrypted, created_at, updated_at) VALUES ('cred-protect','eng-ret','acct-protect','aws','access_key',x'0102',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO lab_services (id, engagement_id, service_name, image_ref, status, created_at, updated_at) VALUES ('lab-protect','eng-ret','lab','image','running',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO checkpoints (id, run_id, seq, state_json, created_at) VALUES ('cp-protect','run-ret',1,'{}',?)`, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO approvals (id, run_id, description, proposed_action_json, status, requested_at, expires_at) VALUES ('apr-protect','run-ret','d','{}','approved',?,?)`, ts, ts)
	require.NoError(t, err)
	fx.seedArtifact("art-protect-ref", []byte("protected by chain"), old)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO finding_chains (id, engagement_id, run_id, title, verification_artifact_id, created_at, updated_at) VALUES ('chain-protect','eng-ret','run-ret','t',?,?,?)`, "art-protect-ref", ts, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO finding_chain_steps (id, chain_id, seq, finding_id, evidence_ref_json) VALUES ('step-protect','chain-protect',1,'f','[]')`)
	require.NoError(t, err)

	_, err = fx.st.AppendEvent(fx.ctx, domain.Event{
		Ts: old, Kind: "fixture_old_event", ActorType: "test", ActorID: "fixture", PayloadJSON: `{"keep":true}`,
	})
	require.NoError(t, err)
	policy := domain.DefaultRetentionPolicy()
	policy.KBPendingDays = 30
	policy.ReportDays = 30
	report, err := fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, 0, report.Errors)

	checks := []string{
		`SELECT COUNT(*) FROM notification_channels WHERE id='chan-protect'`,
		`SELECT COUNT(*) FROM notification_deliveries WHERE id='del-protect'`,
		`SELECT COUNT(*) FROM rtnet_audit_cursors WHERE engagement_id='eng-ret'`,
		`SELECT COUNT(*) FROM cloud_accounts WHERE id='acct-protect'`,
		`SELECT COUNT(*) FROM cloud_credentials WHERE id='cred-protect'`,
		`SELECT COUNT(*) FROM lab_services WHERE id='lab-protect'`,
		`SELECT COUNT(*) FROM checkpoints WHERE id='cp-protect'`,
		`SELECT COUNT(*) FROM approvals WHERE id='apr-protect'`,
		`SELECT COUNT(*) FROM finding_chains WHERE id='chain-protect'`,
		`SELECT COUNT(*) FROM finding_chain_steps WHERE id='step-protect'`,
	}
	for _, q := range checks {
		var count int
		require.NoError(t, fx.st.DB().QueryRowContext(fx.ctx, q).Scan(&count), q)
		require.Equal(t, 1, count, q)
	}
	counts := fx.eventCounts()
	require.Equal(t, 1, counts["fixture_old_event"])
	require.Equal(t, 1, counts[EventRetentionCompleted])
	require.NoError(t, fx.st.VerifyEventChain(fx.ctx))
}

func TestRetentionBackupsAndRotatedLogs(t *testing.T) {
	fx := newRetentionFixture(t)
	day := func(n int) time.Time { return fx.now.Add(-time.Duration(n) * 24 * time.Hour) }
	// Backups: 5 matching files; newest 2 kept by count, old-age removes D/E.
	backupFiles := map[string]int{"rt-backup-A.rtbak": 0, "rt-backup-B.rtbak": 1, "rt-backup-C.rtbak": 2, "rt-backup-D.rtbak": 40, "rt-backup-E.rtbak": 50}
	for name, age := range backupFiles {
		writeFixtureFile(t, filepath.Join(fx.backupsDir, name), []byte(name), day(age), 0o600)
	}
	writeFixtureFile(t, filepath.Join(fx.backupsDir, "notes.txt"), []byte("keep"), day(90), 0o600)
	outside := filepath.Join(fx.dir, "backup-outside.rtbak")
	writeFixtureFile(t, outside, []byte("outside"), day(90), 0o600)
	require.NoError(t, os.Symlink(outside, filepath.Join(fx.backupsDir, "rt-backup-link.rtbak")))
	require.NoError(t, os.MkdirAll(filepath.Join(fx.backupsDir, "rt-backup-dir.rtbak"), 0o700))

	// Logs: rotated old deleted, active/new/nonmatching/symlink kept.
	writeFixtureFile(t, filepath.Join(fx.logsDir, "rtd.jsonl.1"), []byte("r1"), day(40), 0o600)
	writeFixtureFile(t, filepath.Join(fx.logsDir, "rtw.jsonl.12"), []byte("r12"), day(40), 0o600)
	writeFixtureFile(t, filepath.Join(fx.logsDir, "rtd.jsonl.2"), []byte("r2"), day(1), 0o600)
	writeFixtureFile(t, filepath.Join(fx.logsDir, "rtd.jsonl"), []byte("active-r"), day(90), 0o600)
	writeFixtureFile(t, filepath.Join(fx.logsDir, "rtw.jsonl"), []byte("active-w"), day(90), 0o600)
	writeFixtureFile(t, filepath.Join(fx.logsDir, "other.log.1"), []byte("other"), day(90), 0o600)
	outLog := filepath.Join(fx.logsDir, "outside.log")
	writeFixtureFile(t, outLog, []byte("outside-log"), day(90), 0o600)
	require.NoError(t, os.Symlink(outLog, filepath.Join(fx.logsDir, "rtd.jsonl.3")))

	policy := policyOnly(func(p *domain.RetentionPolicy) {
		p.BackupKeepCount = 2
		p.BackupMaxAgeDays = 30
		p.LogsMaxAgeDays = 30
	})
	plan, err := fx.svc.Plan(fx.ctx, policy)
	require.NoError(t, err)
	require.Equal(t, 3, plan.BackupsDeleted)
	require.Equal(t, 2, plan.BackupsKept)
	require.Equal(t, 2, plan.LogsDeleted)
	apply, err := fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, plan.BackupsDeleted, apply.BackupsDeleted)
	require.Equal(t, plan.BackupsKept, apply.BackupsKept)
	require.Equal(t, plan.LogsDeleted, apply.LogsDeleted)
	for _, name := range []string{"rt-backup-A.rtbak", "rt-backup-B.rtbak"} {
		_, err := os.Stat(filepath.Join(fx.backupsDir, name))
		require.NoError(t, err, name)
	}
	for _, name := range []string{"rt-backup-C.rtbak", "rt-backup-D.rtbak", "rt-backup-E.rtbak"} {
		_, err := os.Stat(filepath.Join(fx.backupsDir, name))
		require.True(t, os.IsNotExist(err), name)
	}
	for _, p := range []string{
		filepath.Join(fx.backupsDir, "notes.txt"),
		filepath.Join(fx.backupsDir, "rt-backup-link.rtbak"),
		filepath.Join(fx.backupsDir, "rt-backup-dir.rtbak"),
		outside,
		filepath.Join(fx.logsDir, "rtd.jsonl.2"),
		filepath.Join(fx.logsDir, "rtd.jsonl"),
		filepath.Join(fx.logsDir, "rtw.jsonl"),
		filepath.Join(fx.logsDir, "other.log.1"),
		filepath.Join(fx.logsDir, "rtd.jsonl.3"),
		outLog,
	} {
		_, err := os.Stat(p)
		require.NoError(t, err, p)
	}
	for _, p := range []string{filepath.Join(fx.logsDir, "rtd.jsonl.1"), filepath.Join(fx.logsDir, "rtw.jsonl.12")} {
		_, err := os.Stat(p)
		require.True(t, os.IsNotExist(err), p)
	}

	// Disabled rules keep everything.
	fx2 := newRetentionFixture(t)
	writeFixtureFile(t, filepath.Join(fx2.backupsDir, "rt-backup-A.rtbak"), []byte("a"), fx2.now.AddDate(0, 0, -1), 0o600)
	writeFixtureFile(t, filepath.Join(fx2.backupsDir, "rt-backup-B.rtbak"), []byte("b"), fx2.now.AddDate(0, 0, -90), 0o600)
	writeFixtureFile(t, filepath.Join(fx2.logsDir, "rtd.jsonl.1"), []byte("r"), fx2.now.AddDate(0, 0, -90), 0o600)
	disabled := policyOnly(nil)
	report, err := fx2.svc.Run(fx.ctx, disabled, false)
	require.NoError(t, err)
	require.Equal(t, 0, report.BackupsDeleted)
	require.Equal(t, 2, report.BackupsKept)
	require.Equal(t, 0, report.LogsDeleted)
	_, err = os.Stat(filepath.Join(fx2.backupsDir, "rt-backup-B.rtbak"))
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(fx2.logsDir, "rtd.jsonl.1"))
	require.NoError(t, err)
}

func TestRetentionKBPendingCleanupAndNoOtherStatus(t *testing.T) {
	fx := newRetentionFixture(t)
	old := fx.now.AddDate(0, 0, -60)
	recent := fx.now.AddDate(0, 0, -1)
	artData := []byte("kb-pending-artifact")
	artPath := filepath.Join(fx.artifactsDir, shaHex(artData))
	writeFixtureFile(t, artPath, artData, old, 0o600)
	require.NoError(t, fx.st.CreateArtifact(fx.ctx, domain.Artifact{
		ID: "art-kb-pending", RunID: "run-ret", Path: artPath, MediaType: "text/plain",
		Size: int64(len(artData)), SHA256: shaHex(artData), Provenance: "kb", Trust: domain.ArtifactUntrusted, CreatedAt: old,
	}))

	upsert := func(cveID, status string, at time.Time) {
		t.Helper()
		_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO kb_cves (id, cve_id, title, status, created_at, updated_at) VALUES (?,?,?,?,?,?)`,
			"id-"+cveID, cveID, "title", status, formatRetentionTime(at), formatRetentionTime(at))
		require.NoError(t, err)
	}
	upsert("CVE-2026-3001", "pending", old)
	upsert("CVE-2026-3002", "pending", recent)
	upsert("CVE-2026-3003", "ready", old)
	upsert("CVE-2026-3004", "needs_review", old)
	upsert("CVE-2026-3005", "stale", old)
	upsert("CVE-2026-3006", "reviewed", old)
	_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO kb_sources (id, cve_id, kind, artifact_id) VALUES ('src-kb','CVE-2026-3001','writeup',?)`, "art-kb-pending")
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO kb_products (id, cve_id, vendor, product) VALUES ('prod-kb','CVE-2026-3001','v','p')`)
	require.NoError(t, err)

	policy := policyOnly(func(p *domain.RetentionPolicy) { p.KBPendingDays = 30 })
	plan, err := fx.svc.Plan(fx.ctx, policy)
	require.NoError(t, err)
	require.Equal(t, 1, plan.KBEntriesDeleted)
	require.Equal(t, 1, plan.ArtifactsRowsDeleted)
	require.Equal(t, 1, plan.ArtifactFilesDeleted)
	apply, err := fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, plan.KBEntriesDeleted, apply.KBEntriesDeleted)
	require.Equal(t, plan.ArtifactsRowsDeleted, apply.ArtifactsRowsDeleted)
	require.Equal(t, plan.ArtifactFilesDeleted, apply.ArtifactFilesDeleted)
	var count int
	require.NoError(t, fx.st.DB().QueryRowContext(fx.ctx, `SELECT COUNT(*) FROM kb_cves WHERE cve_id='CVE-2026-3001'`).Scan(&count))
	require.Equal(t, 0, count)
	require.NoError(t, fx.st.DB().QueryRowContext(fx.ctx, `SELECT COUNT(*) FROM kb_products WHERE cve_id='CVE-2026-3001'`).Scan(&count))
	require.Equal(t, 0, count)
	require.NoError(t, fx.st.DB().QueryRowContext(fx.ctx, `SELECT COUNT(*) FROM kb_sources WHERE cve_id='CVE-2026-3001'`).Scan(&count))
	require.Equal(t, 0, count)
	_, err = fx.st.GetArtifact(fx.ctx, "art-kb-pending")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr := os.Stat(artPath)
	require.True(t, os.IsNotExist(statErr))
	for _, cve := range []string{"CVE-2026-3002", "CVE-2026-3003", "CVE-2026-3004", "CVE-2026-3005", "CVE-2026-3006"} {
		require.NoError(t, fx.st.DB().QueryRowContext(fx.ctx, `SELECT COUNT(*) FROM kb_cves WHERE cve_id=?`, cve).Scan(&count))
		require.Equal(t, 1, count, cve)
	}

	// Disabled policy keeps old pending rows and artifacts.
	fx2 := newRetentionFixture(t)
	_, err = fx2.st.DB().ExecContext(fx2.ctx, `INSERT INTO kb_cves (id, cve_id, title, status, created_at, updated_at) VALUES ('id-old','CVE-2026-3007','t','pending',?,?)`, formatRetentionTime(old), formatRetentionTime(old))
	require.NoError(t, err)
	report, err := fx2.svc.Run(fx2.ctx, policyOnly(nil), false)
	require.NoError(t, err)
	require.Equal(t, 0, report.KBEntriesDeleted)
	require.NoError(t, fx2.st.DB().QueryRowContext(fx2.ctx, `SELECT COUNT(*) FROM kb_cves WHERE cve_id='CVE-2026-3007'`).Scan(&count))
	require.Equal(t, 1, count)
}

func TestRetentionReportsKeepLatestPerRunAndPreserveFindings(t *testing.T) {
	fx := newRetentionFixture(t)
	old := fx.now.AddDate(0, 0, -90)
	mid := fx.now.AddDate(0, 0, -60)
	ts := formatRetentionTime(old)
	tsMid := formatRetentionTime(mid)

	mkReportItem := func(id, runID string, at time.Time, reportKind bool) {
		t.Helper()
		content := `{"note":"plain observation"}`
		if reportKind {
			content = `{"report_kind":"report","title":"generated"}`
		}
		require.NoError(t, fx.st.CreateCaseItem(fx.ctx, domain.CaseItem{
			ID: id, RunID: runID, Kind: domain.CaseNote, Trust: domain.CaseTrustUntrusted,
			Status: domain.CaseStatusOpen, Title: id, ContentJSON: content,
			ProvenanceAgent: "reporter", ArtifactRefsJSON: `[]`,
			CreatedAt: at, UpdatedAt: at,
		}))
	}
	mkReportItem("rc-old-1", "run-ret", old, true)
	mkReportItem("rc-latest", "run-ret", mid, true)
	mkReportItem("rc-newer-late", "run-other", fx.now.AddDate(0, 0, -5), true)
	mkReportItem("nonreport-note", "run-ret", old, false)
	nonReportCustom := domain.CaseItem{
		ID: "nonreport-obs", RunID: "run-ret", Kind: domain.CaseObservation, Trust: domain.CaseTrustUntrusted,
		Status: domain.CaseStatusOpen, Title: "obs", ContentJSON: `{"report_kind":"report"}`,
		ProvenanceAgent: "reporter", ArtifactRefsJSON: `[]`, CreatedAt: old, UpdatedAt: old,
	}
	require.NoError(t, fx.st.CreateCaseItem(fx.ctx, nonReportCustom))

	seedReportArtifact := func(id string, data []byte) (string, string) {
		path := filepath.Join(fx.artifactsDir, shaHex(data))
		writeFixtureFile(t, path, data, old, 0o600)
		require.NoError(t, fx.st.CreateArtifact(fx.ctx, domain.Artifact{
			ID: id, RunID: "run-ret", Path: path, MediaType: "text/plain",
			Size: int64(len(data)), SHA256: shaHex(data), Provenance: "report", Trust: domain.ArtifactGenerated, CreatedAt: old,
		}))
		return id, path
	}
	runArtA, runPathA := seedReportArtifact("art-report-run-a", []byte("report run A"))
	expArtA, expPathA := seedReportArtifact("art-report-exp-a", []byte("report export A"))
	runArtB, runPathB := seedReportArtifact("art-report-run-b", []byte("report run B"))
	expArtB, expPathB := seedReportArtifact("art-report-exp-b", []byte("report export B"))

	_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO report_runs (id, engagement_id, run_id, profile, language, input_hash, status, artifact_id, created_at, updated_at)
		VALUES ('rr-a','eng-ret','run-ret','bug_bounty','en','h1','rendered',?,?,?)`, runArtA, ts, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO report_runs (id, engagement_id, run_id, profile, language, input_hash, status, artifact_id, created_at, updated_at)
		VALUES ('rr-b','eng-ret','run-ret','bug_bounty','en','h2','rendered',?,?,?)`, runArtB, tsMid, tsMid)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO report_exports (id, report_run_id, format, artifact_id, sha256, size_bytes, created_at)
		VALUES ('rex-a','rr-a','md',?,?,1,?)`, expArtA, shaHex([]byte("report export A")), ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO report_exports (id, report_run_id, format, artifact_id, sha256, size_bytes, created_at)
		VALUES ('rex-b','rr-b','md',?,?,1,?)`, expArtB, shaHex([]byte("report export B")), ts)
	require.NoError(t, err)

	// Findings/evidence/PoC packages must never be pruned and evidence-linked
	// artifact must be preserved.
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO findings (id, engagement_id, run_id, title, severity, created_at, updated_at)
		VALUES ('find-old','eng-ret','run-ret','old finding','high',?,?)`, ts, ts)
	require.NoError(t, err)
	evArt, evPath := seedReportArtifact("art-evidence", []byte("evidence artifact"))
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO evidence (id, engagement_id, run_id, finding_id, kind, artifact_id, created_at)
		VALUES ('ev-old','eng-ret','run-ret','find-old','artifact',?,?)`, evArt, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO pocs (id, finding_id, title, language, created_at, updated_at)
		VALUES ('poc-old','find-old','t','python',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO poc_packages (id, finding_id, poc_id, package_artifact_id, status, created_at, updated_at)
		VALUES ('pkg-old','find-old','poc-old',?,'packaged',?,?)`, evArt, ts, ts)
	require.NoError(t, err)

	policy := policyOnly(func(p *domain.RetentionPolicy) { p.ReportDays = 30 })
	plan, err := fx.svc.Plan(fx.ctx, policy)
	require.NoError(t, err)
	// deleted: rc-old-1 (case item), rr-a (run), rex-a (export) = 3
	require.Equal(t, 3, plan.ReportItemsDeleted)
	require.Equal(t, 2, plan.ArtifactsRowsDeleted) // run A + export A artifacts
	require.Equal(t, 2, plan.ArtifactFilesDeleted)
	apply, err := fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, plan.ReportItemsDeleted, apply.ReportItemsDeleted)
	require.Equal(t, plan.ArtifactsRowsDeleted, apply.ArtifactsRowsDeleted)
	require.Equal(t, plan.ArtifactFilesDeleted, apply.ArtifactFilesDeleted)

	checkCount := func(q string, want int, args ...any) {
		t.Helper()
		var n int
		require.NoError(t, fx.st.DB().QueryRowContext(fx.ctx, q, args...).Scan(&n))
		require.Equal(t, want, n, q)
	}
	checkCount(`SELECT COUNT(*) FROM case_items WHERE id='rc-old-1'`, 0)
	checkCount(`SELECT COUNT(*) FROM case_items WHERE id='rc-latest'`, 1)
	checkCount(`SELECT COUNT(*) FROM case_items WHERE id='rc-newer-late'`, 1)
	checkCount(`SELECT COUNT(*) FROM case_items WHERE id='nonreport-note'`, 1)
	checkCount(`SELECT COUNT(*) FROM case_items WHERE id='nonreport-obs'`, 1)
	checkCount(`SELECT COUNT(*) FROM report_runs WHERE id='rr-a'`, 0)
	checkCount(`SELECT COUNT(*) FROM report_runs WHERE id='rr-b'`, 1)
	checkCount(`SELECT COUNT(*) FROM report_exports WHERE id='rex-a'`, 0)
	checkCount(`SELECT COUNT(*) FROM report_exports WHERE id='rex-b'`, 1)
	checkCount(`SELECT COUNT(*) FROM findings WHERE id='find-old'`, 1)
	checkCount(`SELECT COUNT(*) FROM evidence WHERE id='ev-old'`, 1)
	checkCount(`SELECT COUNT(*) FROM pocs WHERE id='poc-old'`, 1)
	checkCount(`SELECT COUNT(*) FROM poc_packages WHERE id='pkg-old'`, 1)
	for _, p := range []string{runPathA, expPathA} {
		_, statErr := os.Stat(p)
		require.True(t, os.IsNotExist(statErr), p)
	}
	for _, p := range []string{runPathB, expPathB, evPath} {
		_, statErr := os.Stat(p)
		require.NoError(t, statErr, p)
	}
	_, err = fx.st.GetArtifact(fx.ctx, runArtA)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = fx.st.GetArtifact(fx.ctx, expArtA)
	require.ErrorIs(t, err, store.ErrNotFound)
	for _, id := range []string{runArtB, expArtB, evArt} {
		_, err = fx.st.GetArtifact(fx.ctx, id)
		require.NoError(t, err, id)
	}

	// Disabled report cleanup keeps old report items/runs.
	fx2 := newRetentionFixture(t)
	mk := func(id string, at time.Time) {
		require.NoError(t, fx2.st.CreateCaseItem(fx2.ctx, domain.CaseItem{
			ID: id, RunID: "run-ret", Kind: domain.CaseNote, Trust: domain.CaseTrustUntrusted,
			Status: domain.CaseStatusOpen, Title: id, ContentJSON: `{"report_kind":"report"}`,
			ProvenanceAgent: "reporter", ArtifactRefsJSON: `[]`, CreatedAt: at, UpdatedAt: at,
		}))
	}
	mk("old-r1", old)
	mk("old-r2", mid)
	report, err := fx2.svc.Run(fx2.ctx, policyOnly(nil), false)
	require.NoError(t, err)
	require.Equal(t, 0, report.ReportItemsDeleted)
	var remaining int
	require.NoError(t, fx2.st.DB().QueryRowContext(fx2.ctx, `SELECT COUNT(*) FROM case_items WHERE id IN ('old-r1','old-r2')`).Scan(&remaining))
	require.Equal(t, 2, remaining)
}

func TestRetentionEmptyAndMissingDirsZeroResults(t *testing.T) {
	fx := newRetentionFixture(t)
	fx.st.DB().SetMaxOpenConns(4)
	fx.svc.LogDir = filepath.Join(fx.dir, "missing-logs")
	fx.svc.BackupDir = filepath.Join(fx.dir, "missing-backups")
	fx.svc.DatasetDir = filepath.Join(fx.dir, "missing-datasets")
	// Empty artifacts dir.
	require.NoError(t, os.RemoveAll(fx.artifactsDir))
	policy := domain.DefaultRetentionPolicy()
	policy.KBPendingDays = 10
	policy.ReportDays = 10
	plan, err := fx.svc.Plan(fx.ctx, policy)
	require.NoError(t, err)
	require.Equal(t, 0, plan.ArtifactsRowsDeleted)
	require.Equal(t, 0, plan.ArtifactFilesDeleted)
	require.Equal(t, 0, plan.OrphanFilesDeleted)
	require.Equal(t, 0, plan.DatasetBlobFilesDeleted)
	require.Equal(t, 0, plan.BackupsDeleted)
	require.Equal(t, 0, plan.BackupsKept)
	require.Equal(t, 0, plan.LogsDeleted)
	require.Equal(t, 0, plan.KBEntriesDeleted)
	require.Equal(t, 0, plan.ReportItemsDeleted)
	require.Equal(t, 0, plan.Errors)
	apply, err := fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, plan.Errors, apply.Errors)
	require.Equal(t, plan.ArtifactsRowsDeleted, apply.ArtifactsRowsDeleted)
	require.Equal(t, 1, fx.eventCounts()[EventRetentionCompleted])
	require.NoError(t, fx.st.VerifyEventChain(fx.ctx))
}

func TestRetentionReportJSONHasNoPathsOrSecrets(t *testing.T) {
	fx := newRetentionFixture(t)
	old := fx.now.AddDate(0, 0, -60)
	secret := "RETENTION_SECRET_SENTINEL_value_0123456789"
	fx.seedArtifact("art-secret", []byte(secret), old)
	repo, err := fx.svc.Run(fx.ctx, policyOnly(func(p *domain.RetentionPolicy) { p.ArtifactsOrphanDays = 30 }), false)
	require.NoError(t, err)
	raw, err := json.Marshal(repo)
	require.NoError(t, err)
	require.NotContains(t, string(raw), secret)
	require.NotContains(t, string(raw), fx.dir)
	events, err := fx.st.ListEventsFiltered(fx.ctx, store.EventFilter{Kind: EventRetentionCompleted, Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.NotContains(t, events[0].PayloadJSON, secret)
	require.NotContains(t, events[0].PayloadJSON, fx.dir)
	require.NotContains(t, strings.ToLower(events[0].PayloadJSON), "path")
}

func TestRetentionDistillAndResearchJSONRefsPreserved(t *testing.T) {
	fx := newRetentionFixture(t)
	old := fx.now.AddDate(0, 0, -60)
	ts := formatRetentionTime(old)
	policy := policyOnly(func(p *domain.RetentionPolicy) { p.ArtifactsOrphanDays = 30 })
	_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO kb_cves (id, cve_id, title, status, created_at, updated_at) VALUES ('kb-json-ref','CVE-2026-8101','json refs','ready',?,?)`, ts, ts)
	require.NoError(t, err)

	type jsonRefCase struct {
		name  string
		seed  func(artifactID string)
		clean func()
	}
	cases := []jsonRefCase{
		{
			name: "cve_distill_docs.sources_json",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO cve_distill_docs (id, cve_id, sources_json) VALUES ('kdoc_ref','CVE-2026-8101',?)`, `[{"artifact_id":"`+id+`","sha256":"`+strings.Repeat("c", 64)+`"}]`)
				require.NoError(t, err)
			},
			clean: func() { _, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM cve_distill_docs WHERE id='kdoc_ref'`) },
		},
		{
			name: "cve_distill_docs.references_json",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO cve_distill_docs (id, cve_id, references_json) VALUES ('kdoc_ref','CVE-2026-8101',?)`, `[{"url":"https://example.test/advisory","artifact_id":"`+id+`"}]`)
				require.NoError(t, err)
			},
			clean: func() { _, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM cve_distill_docs WHERE id='kdoc_ref'`) },
		},
		{
			name: "cve_distill_docs.doc_json",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO cve_distill_docs (id, cve_id, doc_json) VALUES ('kdoc_ref','CVE-2026-8101',?)`, `{"schema_version":"1","references":[{"artifact_id":"`+id+`"}],"attack_ideas":[{"citations":[{"artifact_id":"`+id+`"}]}]}`)
				require.NoError(t, err)
			},
			clean: func() { _, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM cve_distill_docs WHERE id='kdoc_ref'`) },
		},
		{
			name: "cve_distill_docs.provenance_json",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO cve_distill_docs (id, cve_id, provenance_json) VALUES ('kdoc_ref','CVE-2026-8101',?)`, `{"source":{"artifact_id":"`+id+`"}}`)
				require.NoError(t, err)
			},
			clean: func() { _, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM cve_distill_docs WHERE id='kdoc_ref'`) },
		},
		{
			name: "cve_attack_ideas.citations_json",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO cve_distill_docs (id, cve_id) VALUES ('kdoc_idea_ref','CVE-2026-8101')`)
				require.NoError(t, err)
				_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO cve_attack_ideas (id, doc_id, cve_id, title, pattern_type, citations_json) VALUES ('idea_ref','kdoc_idea_ref','CVE-2026-8101','idea','root_cause',?)`, `[{"title":"t","url":"https://example.test/a","artifact_id":"`+id+`","sha256":"`+strings.Repeat("d", 64)+`"}]`)
				require.NoError(t, err)
			},
			clean: func() { _, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM cve_distill_docs WHERE id='kdoc_idea_ref'`) },
		},
		{
			name: "cve_attack_ideas.provenance_json",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO cve_distill_docs (id, cve_id) VALUES ('kdoc_idea_ref','CVE-2026-8101')`)
				require.NoError(t, err)
				_, err = fx.st.DB().ExecContext(fx.ctx, `INSERT INTO cve_attack_ideas (id, doc_id, cve_id, title, pattern_type, provenance_json) VALUES ('idea_ref','kdoc_idea_ref','CVE-2026-8101','idea','root_cause',?)`, `{"idea_id":"idea_ref","artifact_id":"`+id+`"}`)
				require.NoError(t, err)
			},
			clean: func() { _, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM cve_distill_docs WHERE id='kdoc_idea_ref'`) },
		},
		{
			name: "cve_research_runs.claims_json",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO cve_research_runs (id, cve_id, trigger, claims_json, created_at, updated_at) VALUES ('cres_ref','CVE-2026-8101','manual',?,?,?)`, `[{"claim_id":"clm_1","evidence_ids":["ev_1"],"citations":[{"title":"t","url":"https://example.test/a","artifact_id":"`+id+`","sha256":"`+strings.Repeat("e", 64)+`"}]}]`, ts, ts)
				require.NoError(t, err)
			},
			clean: func() { _, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM cve_research_runs WHERE id='cres_ref'`) },
		},
		{
			name: "cve_research_runs.evidence_ids_json",
			seed: func(id string) {
				_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO cve_research_runs (id, cve_id, trigger, evidence_ids_json, created_at, updated_at) VALUES ('cres_ref','CVE-2026-8101','manual',?,?,?)`, `["`+id+`"]`, ts, ts)
				require.NoError(t, err)
			},
			clean: func() { _, _ = fx.st.DB().ExecContext(fx.ctx, `DELETE FROM cve_research_runs WHERE id='cres_ref'`) },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			artID := "art-json-" + strings.ReplaceAll(tc.name, ".", "-")
			data := []byte("content-" + tc.name)
			fx.seedArtifact(artID, data, old)
			artPath := filepath.Join(fx.artifactsDir, shaHex(data))
			tc.seed(artID)
			repo, err := fx.svc.Run(fx.ctx, policy, false)
			require.NoError(t, err)
			require.GreaterOrEqual(t, repo.SkippedReferenced, 1, "JSON reference must be seen by retention")
			_, err = fx.st.GetArtifact(fx.ctx, artID)
			require.NoError(t, err, "JSON reference must preserve artifact row")
			_, statErr := os.Stat(artPath)
			require.NoError(t, statErr, "JSON reference must preserve artifact file")
			tc.clean()
			repo, err = fx.svc.Run(fx.ctx, policy, false)
			require.NoError(t, err)
			require.GreaterOrEqual(t, repo.ArtifactsRowsDeleted, 1)
			_, err = fx.st.GetArtifact(fx.ctx, artID)
			require.ErrorIs(t, err, store.ErrNotFound)
			_, statErr = os.Stat(artPath)
			require.True(t, os.IsNotExist(statErr))
		})
	}
}

func TestU7ConfiguredTrajectoryBlobDirScan(t *testing.T) {
	fx := newRetentionFixture(t)
	customBlobRoot := filepath.Join(fx.dir, "custom-trajectory-blobs")
	objectsDir := filepath.Join(customBlobRoot, "objects")
	require.NoError(t, os.MkdirAll(objectsDir, 0o700))
	fx.svc.TrajectoryBlobDir = customBlobRoot
	old := fx.now.AddDate(0, 0, -60)
	recent := fx.now.AddDate(0, 0, -1)
	ts := formatRetentionTime(old)
	writeObj := func(data []byte, mtime time.Time) string {
		name := shaHex(data)
		writeFixtureFile(t, filepath.Join(objectsDir, name), data, mtime, 0o600)
		return name
	}
	referenced := writeObj([]byte("custom-referenced-blob"), old)
	orphan := writeObj([]byte("custom-orphan-blob"), old)
	fresh := writeObj([]byte("custom-fresh-blob"), recent)
	_, err := fx.st.DB().ExecContext(fx.ctx, `INSERT INTO llm_calls (id, kind, request_artifact_id, created_at) VALUES ('llm-custom-blob','chat',?,?)`, referenced, ts)
	require.NoError(t, err)
	policy := policyOnly(func(p *domain.RetentionPolicy) { p.ArtifactsOrphanDays = 30 })
	plan, err := fx.svc.Plan(fx.ctx, policy)
	require.NoError(t, err)
	require.Equal(t, 1, plan.DatasetBlobFilesDeleted)
	require.Equal(t, int64(len("custom-orphan-blob")), plan.DatasetBlobBytesDeleted)
	require.GreaterOrEqual(t, plan.SkippedReferenced, 1)
	apply, err := fx.svc.Run(fx.ctx, policy, false)
	require.NoError(t, err)
	require.Equal(t, plan.DatasetBlobFilesDeleted, apply.DatasetBlobFilesDeleted)
	require.Equal(t, plan.DatasetBlobBytesDeleted, apply.DatasetBlobBytesDeleted)
	_, statErr := os.Stat(filepath.Join(objectsDir, referenced))
	require.NoError(t, statErr, "referenced custom trajectory blob must be preserved")
	_, statErr = os.Stat(filepath.Join(objectsDir, orphan))
	require.True(t, os.IsNotExist(statErr), "unreferenced old custom trajectory blob must be pruned")
	_, statErr = os.Stat(filepath.Join(objectsDir, fresh))
	require.NoError(t, statErr, "recent custom trajectory blob must be preserved")
}
