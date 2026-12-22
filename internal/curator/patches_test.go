package curator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/research"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const patchPackSecretSentinel = "PackSecretSentinel123!"

type patchCuratorTestEnv struct {
	ctx      context.Context
	root     string
	st       *store.Store
	arts     *artifacts.Store
	patchSvc *research.PatchService
	packSvc  *research.PatchPackService
	now      time.Time
}

func newPatchCuratorTestEnv(t *testing.T) *patchCuratorTestEnv {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(root, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(root, "artifacts"), Now: clock}
	patchSvc := &research.PatchService{Store: st, Artifacts: arts, Redactor: vault.NewRedactor(), Now: clock}
	packSvc := &research.PatchPackService{Patches: patchSvc, Now: clock}
	return &patchCuratorTestEnv{
		ctx: ctx, root: root, st: st, arts: arts, patchSvc: patchSvc, packSvc: packSvc, now: now,
	}
}

func copyPatchPackFixture(t *testing.T, dst string) {
	t.Helper()
	src := filepath.Join("..", "research", "testdata", "patch-pack")
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(src, p)
		if rerr != nil {
			return rerr
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		if werr := os.MkdirAll(filepath.Dir(target), 0o700); werr != nil {
			return werr
		}
		return os.WriteFile(target, data, 0o600)
	})
	require.NoError(t, err)
}

func readPackManifest(t *testing.T, dir string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "patch-pack.json"))
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(data, &m))
	return m
}

func writePackManifest(t *testing.T, dir string, m map[string]any) {
	t.Helper()
	data, err := json.MarshalIndent(m, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "patch-pack.json"), data, 0o600))
}

func patchSyncEvents(t *testing.T, env *patchCuratorTestEnv) []string {
	t.Helper()
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: "research_patch_sync", Limit: 100})
	require.NoError(t, err)
	out := make([]string, 0, len(events))
	for _, ev := range events {
		out = append(out, ev.PayloadJSON)
	}
	return out
}

func TestCuratorOfflinePatchPackRefresh(t *testing.T) {
	env := newPatchCuratorTestEnv(t)
	packDir := filepath.Join(t.TempDir(), "pack-a")
	copyPatchPackFixture(t, packDir)
	cur := &PatchCurator{
		Store: env.st, Importer: env.packSvc, PackDirs: []string{packDir},
		Now: func() time.Time { return env.now },
	}

	first, err := cur.Refresh(env.ctx)
	require.NoError(t, err)
	require.Equal(t, 2, first.Imported)
	require.Equal(t, 0, first.Existing)
	require.Equal(t, 0, first.Failed)
	require.Equal(t, []string{"CVE-2024-1001", "CVE-2024-1002"}, first.CVEs)
	require.Len(t, first.Dirs, 1)
	require.Equal(t, packDir, first.Dirs[0].Dir)
	require.Equal(t, 2, first.Dirs[0].Imported)
	require.Empty(t, first.Errors)

	patches, err := env.st.ListPatches(env.ctx)
	require.NoError(t, err)
	require.Len(t, patches, 2)

	p1, err := env.st.FindPatchByCVE(env.ctx, "cve-2024-1001")
	require.NoError(t, err)
	require.Equal(t, "MIT", p1.License)
	require.Equal(t, "Fixture pack license", p1.LicenseNote)
	require.Equal(t, "curated", string(p1.Trust))
	require.Contains(t, p1.ProvenanceJSON, "operator-fixture")
	require.Equal(t, "commit-cve-2024-1001", p1.PatchRef)

	p2, err := env.st.FindPatchByCVE(env.ctx, "CVE-2024-1002")
	require.NoError(t, err)
	require.Equal(t, "Apache-2.0", p2.License)
	require.Contains(t, p2.ProvenanceJSON, "CVE-2024-1002")
	require.NotEqual(t, p1.DiffSHA256, p2.DiffSHA256)

	// Secret in pack diff is redacted before persistence; DiffSHA256 matches
	// the redacted artifact bytes.
	redacted, art, err := env.arts.Read(env.ctx, p2.DiffArtifactID, 0)
	require.NoError(t, err)
	require.NotNil(t, art)
	require.NotContains(t, string(redacted), patchPackSecretSentinel)
	require.Contains(t, string(redacted), "[REDACTED")
	sum := sha256.Sum256(redacted)
	require.Equal(t, hex.EncodeToString(sum[:]), p2.DiffSHA256)

	// FTS populated via triggers/Rebuild and sanitized query works.
	hits, err := env.patchSvc.SearchPatchesFTS(env.ctx, "unsafe", 10)
	require.NoError(t, err)
	require.NotEmpty(t, hits)
	foundP1 := false
	for _, hit := range hits {
		if hit.ID == p1.ID {
			foundP1 = true
		}
	}
	require.True(t, foundP1)
	cmdHits, err := env.patchSvc.SearchPatchesFTS(env.ctx, "command", 10)
	require.NoError(t, err)
	require.NotEmpty(t, cmdHits)
	for _, raw := range []string{`unsafe" OR "1"="1`, `CVE-2024-1001 OR DROP TABLE`, `***`} {
		_, err := env.patchSvc.SearchPatchesFTS(env.ctx, raw, 10)
		require.NoError(t, err, raw)
	}

	// Events carry IDs/counts only: no content, license provenance or secrets.
	syncEvents := patchSyncEvents(t, env)
	require.Len(t, syncEvents, 1)
	var syncPayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(syncEvents[0]), &syncPayload))
	require.Len(t, syncPayload, 5, "research_patch_sync payload must only contain dir/imported/existing/failed/cves")
	require.Equal(t, packDir, syncPayload["dir"])
	require.Equal(t, float64(2), syncPayload["imported"])
	require.Equal(t, float64(0), syncPayload["existing"])
	require.Equal(t, float64(0), syncPayload["failed"])
	require.Equal(t, []any{"CVE-2024-1001", "CVE-2024-1002"}, syncPayload["cves"])
	for _, raw := range syncEvents {
		require.NotContains(t, raw, patchPackSecretSentinel)
		require.NotContains(t, raw, "strncpy")
		require.NotContains(t, raw, "operator-fixture")
		require.NotContains(t, raw, "unsafe")
	}
	importedEvents, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: "research_patch_imported", Limit: 100})
	require.NoError(t, err)
	require.NotEmpty(t, importedEvents)
	for _, ev := range importedEvents {
		require.NotContains(t, ev.PayloadJSON, patchPackSecretSentinel)
		require.NotContains(t, ev.PayloadJSON, "strncpy")
		require.NotContains(t, ev.PayloadJSON, "operator-fixture")
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.NotNil(t, payload["imported"])
		require.NotNil(t, payload["existing"])
		require.NotNil(t, payload["failed"])
		require.NotNil(t, payload["cve_ids"])
	}

	// No raw secret anywhere in persisted DB/artifacts.
	_, err = env.st.DB().ExecContext(env.ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	require.NoError(t, err)
	err = filepath.WalkDir(env.root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		require.NotContains(t, string(data), patchPackSecretSentinel, p)
		return nil
	})
	require.NoError(t, err)

	// Second refresh is idempotent: same patch rows, no duplicate artifacts,
	// existing counts, same CVEs and FTS still works.
	var artifactsBefore int
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM artifacts`).Scan(&artifactsBefore))
	second, err := cur.Refresh(env.ctx)
	require.NoError(t, err)
	require.Equal(t, 0, second.Imported)
	require.Equal(t, 2, second.Existing)
	require.Equal(t, 0, second.Failed)
	require.Equal(t, []string{"CVE-2024-1001", "CVE-2024-1002"}, second.CVEs)
	patchesAfter, err := env.st.ListPatches(env.ctx)
	require.NoError(t, err)
	require.Len(t, patchesAfter, 2)
	var artifactsAfter int
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM artifacts`).Scan(&artifactsAfter))
	require.Equal(t, artifactsBefore, artifactsAfter)
	require.Len(t, patchSyncEvents(t, env), 2)
	hitsAgain, err := env.patchSvc.SearchPatchesFTS(env.ctx, "unsafe", 10)
	require.NoError(t, err)
	require.NotEmpty(t, hitsAgain)
}

func TestCuratorPatchPackValidationFailures(t *testing.T) {
	t.Run("missing license is per-entry failure", func(t *testing.T) {
		env := newPatchCuratorTestEnv(t)
		packDir := filepath.Join(t.TempDir(), "pack")
		copyPatchPackFixture(t, packDir)
		m := readPackManifest(t, packDir)
		delete(m, "license")
		delete(m, "license_note")
		writePackManifest(t, packDir, m)
		cur := &PatchCurator{Store: env.st, Importer: env.packSvc, PackDirs: []string{packDir}, Now: func() time.Time { return env.now }}
		res, err := cur.Refresh(env.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, res.Imported)
		require.Equal(t, 1, res.Failed)
		require.Len(t, res.Dirs, 1)
		require.Len(t, res.Dirs[0].Failures, 1)
		require.Equal(t, "patches/cve-2024-1001.diff", res.Dirs[0].Failures[0].Path)
		require.NotEmpty(t, res.Dirs[0].Failures[0].Reason)
		_, err = env.st.FindPatchByCVE(env.ctx, "CVE-2024-1001")
		require.ErrorIs(t, err, store.ErrNotFound)
		_, err = env.st.FindPatchByCVE(env.ctx, "CVE-2024-1002")
		require.NoError(t, err)
	})
	t.Run("missing provenance is per-entry failure", func(t *testing.T) {
		env := newPatchCuratorTestEnv(t)
		packDir := filepath.Join(t.TempDir(), "pack")
		copyPatchPackFixture(t, packDir)
		m := readPackManifest(t, packDir)
		delete(m, "provenance")
		writePackManifest(t, packDir, m)
		cur := &PatchCurator{Store: env.st, Importer: env.packSvc, PackDirs: []string{packDir}, Now: func() time.Time { return env.now }}
		res, err := cur.Refresh(env.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, res.Imported)
		require.Equal(t, 1, res.Failed)
		require.Len(t, res.Dirs[0].Failures, 1)
		_, err = env.st.FindPatchByCVE(env.ctx, "CVE-2024-1001")
		require.ErrorIs(t, err, store.ErrNotFound)
		_, err = env.st.FindPatchByCVE(env.ctx, "CVE-2024-1002")
		require.NoError(t, err)
	})
	t.Run("invalid trust is per-entry failure", func(t *testing.T) {
		env := newPatchCuratorTestEnv(t)
		packDir := filepath.Join(t.TempDir(), "pack")
		copyPatchPackFixture(t, packDir)
		m := readPackManifest(t, packDir)
		patches := m["patches"].([]any)
		patches[1].(map[string]any)["trust"] = "super-trusted"
		writePackManifest(t, packDir, m)
		cur := &PatchCurator{Store: env.st, Importer: env.packSvc, PackDirs: []string{packDir}, Now: func() time.Time { return env.now }}
		res, err := cur.Refresh(env.ctx)
		require.NoError(t, err)
		require.Equal(t, 1, res.Imported)
		require.Equal(t, 1, res.Failed)
		require.Contains(t, res.Dirs[0].Failures[0].Reason, "trust")
		_, err = env.st.FindPatchByCVE(env.ctx, "CVE-2024-1002")
		require.ErrorIs(t, err, store.ErrNotFound)
	})
	t.Run("invalid diff and traversal inside diff are per-entry failures", func(t *testing.T) {
		for name, content := range map[string]string{
			"missing hunk":   "not a unified diff\n",
			"traversal path": "--- a/../escape\n+++ b/../escape\n@@ -1 +1 @@\n-a\n+b\n",
			"binary nul":     "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\x00b\n+c\n",
		} {
			t.Run(name, func(t *testing.T) {
				env := newPatchCuratorTestEnv(t)
				packDir := filepath.Join(t.TempDir(), "pack")
				copyPatchPackFixture(t, packDir)
				require.NoError(t, os.WriteFile(filepath.Join(packDir, "patches", "cve-2024-1001.diff"), []byte(content), 0o600))
				cur := &PatchCurator{Store: env.st, Importer: env.packSvc, PackDirs: []string{packDir}, Now: func() time.Time { return env.now }}
				res, err := cur.Refresh(env.ctx)
				require.NoError(t, err)
				require.Equal(t, 1, res.Imported)
				require.Equal(t, 1, res.Failed)
				require.NotEmpty(t, res.Dirs[0].Failures)
				_, err = env.st.FindPatchByCVE(env.ctx, "CVE-2024-1001")
				require.ErrorIs(t, err, store.ErrNotFound)
			})
		}
	})
	t.Run("pack manifest and path violations fail closed before import", func(t *testing.T) {
		type packCase struct {
			name   string
			mutate func(t *testing.T, dir string, env *patchCuratorTestEnv)
		}
		cases := []packCase{
			{"entry path traversal", func(t *testing.T, dir string, env *patchCuratorTestEnv) {
				m := readPackManifest(t, dir)
				patches := m["patches"].([]any)
				patches[0].(map[string]any)["path"] = "../outside.diff"
				writePackManifest(t, dir, m)
			}},
			{"entry path absolute", func(t *testing.T, dir string, env *patchCuratorTestEnv) {
				m := readPackManifest(t, dir)
				patches := m["patches"].([]any)
				patches[0].(map[string]any)["path"] = "/etc/passwd"
				writePackManifest(t, dir, m)
			}},
			{"entry symlink", func(t *testing.T, dir string, env *patchCuratorTestEnv) {
				outside := filepath.Join(t.TempDir(), "outside.diff")
				require.NoError(t, os.WriteFile(outside, []byte("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n"), 0o600))
				link := filepath.Join(dir, "patches", "cve-2024-1001.diff")
				require.NoError(t, os.Remove(link))
				require.NoError(t, os.Symlink(outside, link))
			}},
			{"entry directory symlink", func(t *testing.T, dir string, env *patchCuratorTestEnv) {
				outsideDir := t.TempDir()
				require.NoError(t, os.WriteFile(filepath.Join(outsideDir, "cve-2024-1001.diff"), []byte("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n"), 0o600))
				patchesDir := filepath.Join(dir, "patches")
				require.NoError(t, os.RemoveAll(patchesDir))
				require.NoError(t, os.Symlink(outsideDir, patchesDir))
			}},
			{"missing diff file", func(t *testing.T, dir string, env *patchCuratorTestEnv) {
				require.NoError(t, os.Remove(filepath.Join(dir, "patches", "cve-2024-1001.diff")))
			}},
			{"oversized diff file", func(t *testing.T, dir string, env *patchCuratorTestEnv) {
				big := bytes.Repeat([]byte("+a\n"), (research.MaxPatchDiffBytes/3)+8)
				require.NoError(t, os.WriteFile(filepath.Join(dir, "patches", "cve-2024-1001.diff"), big, 0o600))
			}},
			{"oversized pack total", func(t *testing.T, dir string, env *patchCuratorTestEnv) {
				env.packSvc.MaxPackBytes = 128
			}},
			{"oversized manifest", func(t *testing.T, dir string, env *patchCuratorTestEnv) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "patch-pack.json"), bytes.Repeat([]byte(" "), (1<<20)+1), 0o600))
			}},
			{"unknown manifest field", func(t *testing.T, dir string, env *patchCuratorTestEnv) {
				m := readPackManifest(t, dir)
				m["unexpected"] = true
				writePackManifest(t, dir, m)
			}},
			{"missing manifest", func(t *testing.T, dir string, env *patchCuratorTestEnv) {
				require.NoError(t, os.Remove(filepath.Join(dir, "patch-pack.json")))
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := newPatchCuratorTestEnv(t)
				packDir := filepath.Join(t.TempDir(), "pack")
				copyPatchPackFixture(t, packDir)
				tc.mutate(t, packDir, env)
				cur := &PatchCurator{Store: env.st, Importer: env.packSvc, PackDirs: []string{packDir}, Now: func() time.Time { return env.now }}
				_, err := cur.Refresh(env.ctx)
				require.Error(t, err)
				require.ErrorIs(t, err, ErrPatchRefreshFailed)
				require.NotContains(t, err.Error(), patchPackSecretSentinel)
				patches, lerr := env.st.ListPatches(env.ctx)
				require.NoError(t, lerr)
				require.Empty(t, patches, "fail-closed pack violation must not partially import")
			})
		}
	})
}

type failingPatchImporter struct {
	results map[string]research.PatchPackResult
	errs    map[string]error
	calls   []string
}

func (f *failingPatchImporter) IngestPack(_ context.Context, packDir string) (research.PatchPackResult, error) {
	f.calls = append(f.calls, packDir)
	if err, ok := f.errs[packDir]; ok {
		return f.results[packDir], err
	}
	return f.results[packDir], nil
}

func TestCuratorPatchRefreshDirValidationAndAggregation(t *testing.T) {
	env := newPatchCuratorTestEnv(t)
	validA := filepath.Join(t.TempDir(), "valid-a")
	copyPatchPackFixture(t, validA)
	validB := filepath.Join(t.TempDir(), "valid-b")
	copyPatchPackFixture(t, validB)
	missing := filepath.Join(t.TempDir(), "missing")
	realDir := t.TempDir()
	symlinkDir := filepath.Join(t.TempDir(), "symlink-pack")
	require.NoError(t, os.Symlink(realDir, symlinkDir))
	traversalDir := filepath.Join(validA, "..", "escape")

	cur := &PatchCurator{
		Store: env.st, Importer: env.packSvc,
		PackDirs: []string{validA, missing, symlinkDir, traversalDir, validB},
		Now:      func() time.Time { return env.now },
	}
	res, err := cur.Refresh(env.ctx)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPatchRefreshFailed)
	require.Equal(t, 2, res.Imported)
	require.Equal(t, 2, res.Existing)
	require.Equal(t, 0, res.Failed)
	require.Equal(t, []string{"CVE-2024-1001", "CVE-2024-1002"}, res.CVEs)
	require.Len(t, res.Dirs, 2)
	require.Len(t, res.Errors, 3)
	for _, de := range res.Errors {
		require.NotEmpty(t, de.Reason)
		require.NotContains(t, de.Reason, "\n")
		require.NotContains(t, de.Reason, patchPackSecretSentinel)
	}
	require.Len(t, patchSyncEvents(t, env), 2)
	patches, err := env.st.ListPatches(env.ctx)
	require.NoError(t, err)
	require.Len(t, patches, 2)

	// Empty PackDirs disables refresh without error or side effects.
	empty := &PatchCurator{Store: env.st, Importer: env.packSvc, Now: func() time.Time { return env.now }}
	emptyRes, err := empty.Refresh(env.ctx)
	require.NoError(t, err)
	require.Zero(t, emptyRes.Imported)
	require.Empty(t, emptyRes.CVEs)

	// Nil importer with configured dirs fails closed with sanitized error.
	nilImp := &PatchCurator{Store: env.st, PackDirs: []string{validA}, Now: func() time.Time { return env.now }}
	_, err = nilImp.Refresh(env.ctx)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPatchRefreshFailed)

	// Per-dir errors do not mask other dirs; cross-check surfaces missing KB
	// CVEs; raw error text is never echoed in errors or events.
	dirA := t.TempDir()
	dirB := t.TempDir()
	importer := &failingPatchImporter{
		results: map[string]research.PatchPackResult{
			dirA: {Name: "stub-a", Imported: 1, CVEIDs: []string{"CVE-2099-0001"}},
		},
		errs: map[string]error{
			dirB: errors.New("raw backend detail TOPSECRET-DETAIL"),
		},
	}
	curStub := &PatchCurator{
		Store: env.st, Importer: importer, PackDirs: []string{dirA, dirB},
		Now: func() time.Time { return env.now },
	}
	stubRes, err := curStub.Refresh(env.ctx)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPatchRefreshFailed)
	require.Equal(t, []string{dirA, dirB}, importer.calls)
	require.Equal(t, 1, stubRes.Imported)
	require.Contains(t, stubRes.CVEs, "CVE-2099-0001")
	require.NotEmpty(t, stubRes.Errors)
	var reasons []string
	for _, de := range stubRes.Errors {
		reasons = append(reasons, de.Reason)
	}
	joined := strings.Join(reasons, ",")
	require.Contains(t, joined, "patch")
	require.Contains(t, joined, "ingest")
	require.NotContains(t, err.Error(), "TOPSECRET-DETAIL")
	require.NotContains(t, joined, "TOPSECRET-DETAIL")
	events := patchSyncEvents(t, env)
	require.NotEmpty(t, events)
	for _, raw := range events {
		require.NotContains(t, raw, "TOPSECRET-DETAIL")
		require.NotContains(t, raw, patchPackSecretSentinel)
	}
}
