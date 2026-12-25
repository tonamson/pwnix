package detection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/curator"
	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
	"pwnix/internal/store"
)

// Compile-time contract: IngestSigmaDir keeps the planned signature, and
// IngestResult exposes the documented fields. Task 11's coverage Result type is
// declared separately in the same package, so no `Result` symbol is defined in
// Task 10 files.
var _ func(context.Context, Ingester, string, PackMeta, map[string]bool) (IngestResult, error) = IngestSigmaDir

func init() {
	var r IngestResult
	_ = r.Manifest
	_ = r.Created
	_ = r.Updated
	_ = r.Skipped
	_ = r.ManifestPath
}

func knownTechniqueSet() map[string]bool {
	ids := playbooks.VerifiedTechniqueIDs()
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

func fixtureRule(t *testing.T, name string) Rule {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "sigma", name))
	require.NoError(t, err)
	r, err := ParseSigma(data)
	require.NoError(t, err)
	return r
}

func TestToKBPackCountsAndEntries(t *testing.T) {
	rules := []Rule{
		fixtureRule(t, "proc_powershell.yml"),  // T1059.001 known -> ingested
		fixtureRule(t, "net_service_scan.yml"), // T1046 known -> ingested
		fixtureRule(t, "unknown_tech.yml"),     // T9999 -> unknown technique
		fixtureRule(t, "unsupported_agg.yml"),  // aggregation -> unsupported
	}
	meta := PackMeta{PackID: "SigmaHQ Windows", Name: "SigmaHQ", Version: "", License: "DRL-1.1",
		Commit: "abc123", FetchedAt: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)}

	packs, manifest, err := ToKBPack(rules, meta, knownTechniqueSet())
	require.NoError(t, err)
	require.Equal(t, 4, manifest.Rules)
	require.Equal(t, 2, manifest.DetectionRules)
	require.Equal(t, 1, manifest.SkippedUnknownTechnique)
	require.Equal(t, 1, manifest.SkippedUnsupported)
	require.Equal(t, 1, manifest.Packs)
	require.Len(t, packs, 1)
	require.Equal(t, "abc123", manifest.Commit)

	// pack_id was sanitized to the curator pattern.
	require.Regexp(t, `^[a-z0-9][a-z0-9._-]{0,127}$`, manifest.PackIDs[0])

	// The generated pack round-trips through the strict U2 decoder.
	st := openDetectionStore(t)
	o := &curator.OfflinePackStore{Store: st, Dir: t.TempDir()}
	res, err := o.IngestPack(context.Background(), "sigma:test", packs[0])
	require.NoError(t, err)
	require.Equal(t, 2, res.DetectionRules.Created)
	require.Equal(t, "untrusted", res.Trust)
}

func TestToKBPackMultiTechniqueEmitsPerTechnique(t *testing.T) {
	raw := `title: Multi technique rule
id: multi-1
level: low
logsource:
  product: windows
detection:
  selection:
    a: b
  condition: selection
tags:
  - attack.t1046
  - attack.t1018
`
	r, err := ParseSigma([]byte(raw))
	require.NoError(t, err)
	_, manifest, err := ToKBPack([]Rule{r}, PackMeta{PackID: "p", Version: "1"}, knownTechniqueSet())
	require.NoError(t, err)
	require.Equal(t, 2, manifest.DetectionRules) // one entry per technique
	require.Equal(t, 1, manifest.Rules)
	require.ElementsMatch(t, []string{"T1046", "T1018"}, manifest.Entries[0].TechniqueIDs)
}

func TestToKBPackChunksOver200Rules(t *testing.T) {
	var rules []Rule
	for i := 0; i < 250; i++ {
		raw := fmt.Sprintf("title: Rule number %d\nid: id-%d\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    a: b\n  condition: selection\ntags:\n  - attack.t1046\n", i, i)
		r, err := ParseSigma([]byte(raw))
		require.NoError(t, err)
		rules = append(rules, r)
	}
	packs, manifest, err := ToKBPack(rules, PackMeta{PackID: "bulk", Version: "1"}, knownTechniqueSet())
	require.NoError(t, err)
	require.Equal(t, 250, manifest.DetectionRules)
	require.Equal(t, 2, manifest.Packs)
	require.Len(t, packs, 2)
	require.Len(t, manifest.PackIDs, 2)
}

func TestIngestSigmaDirEndToEnd(t *testing.T) {
	ctx := context.Background()
	src := filepath.Join("testdata", "sigma")
	dir := t.TempDir()
	entries, err := os.ReadDir(src)
	require.NoError(t, err)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(src, e.Name()))
		require.NoError(t, rerr)
		require.NoError(t, os.WriteFile(filepath.Join(dir, e.Name()), data, 0o600))
	}

	st := openDetectionStore(t)
	o := &curator.OfflinePackStore{Store: st, Dir: t.TempDir()}
	meta := PackMeta{PackID: "sigmahq-windows", Name: "SigmaHQ Windows", Version: "1",
		License: "DRL-1.1", SourceURL: "https://github.com/SigmaHQ/sigma", Commit: "deadbeef"}

	result, err := IngestSigmaDir(ctx, o, dir, meta, knownTechniqueSet())
	require.NoError(t, err)
	require.Equal(t, 4, result.Manifest.Rules)
	require.Equal(t, 2, result.Manifest.DetectionRules)
	require.Equal(t, 1, result.Manifest.SkippedUnknownTechnique)
	require.Equal(t, 1, result.Manifest.SkippedUnsupported)
	require.Equal(t, 2, result.Created)
	require.Equal(t, 0, result.Updated)

	// Manifest written next to the packs dir, not into the committed tree.
	require.Equal(t, filepath.Join(dir, ManifestFileName), result.ManifestPath)
	require.FileExists(t, result.ManifestPath)

	// The rules are searchable through the existing U2 KB surface.
	rules, err := st.SearchDetectionRules(ctx, "powershell", 10)
	require.NoError(t, err)
	require.NotEmpty(t, rules)
	var found domain.DetectionRule
	for _, r := range rules {
		if r.TechniqueID == "T1059.001" {
			found = r
		}
	}
	require.Equal(t, "T1059.001", found.TechniqueID)
	require.Equal(t, "sigma", found.Source)
	require.Equal(t, domain.PlaybookTrustUntrusted, found.Trust)

	// Re-ingest is idempotent: same content updates, never duplicates.
	result2, err := IngestSigmaDir(ctx, o, dir, meta, knownTechniqueSet())
	require.NoError(t, err)
	require.Equal(t, 0, result2.Created)
}

func openDetectionStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "detection.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// fakeIngester fails on a chosen 1-based pack index and otherwise reports the
// pack's detection-rule count as created.
type fakeIngester struct {
	calls  int
	failOn int
}

func (f *fakeIngester) IngestPack(_ context.Context, _ string, data []byte) (curator.PackIngestResult, error) {
	f.calls++
	if f.calls == f.failOn {
		return curator.PackIngestResult{}, errors.New("simulated pack failure")
	}
	var pack curator.KBPack
	if err := json.Unmarshal(data, &pack); err != nil {
		return curator.PackIngestResult{}, err
	}
	return curator.PackIngestResult{DetectionRules: curator.PackEntryCounts{Created: len(pack.DetectionRules)}}, nil
}

func TestToKBPackUniqueNamesForDuplicateTitles(t *testing.T) {
	mk := func(id string) Rule {
		raw := "title: Same Title\nid: " + id + "\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    a: b\n  condition: selection\ntags:\n  - attack.t1046\n"
		r, err := ParseSigma([]byte(raw))
		require.NoError(t, err)
		return r
	}
	rules := []Rule{mk("dup-a"), mk("dup-b")}
	packs, manifest, err := ToKBPack(rules, PackMeta{PackID: "dup", Version: "1"}, knownTechniqueSet())
	require.NoError(t, err)
	require.Equal(t, 2, manifest.DetectionRules)
	require.Len(t, packs, 1)

	// Same title + technique, but distinct names, so the curator accepts both.
	st := openDetectionStore(t)
	o := &curator.OfflinePackStore{Store: st, Dir: t.TempDir()}
	res, err := o.IngestPack(context.Background(), "sigma:dup", packs[0])
	require.NoError(t, err)
	require.Equal(t, 2, res.DetectionRules.Created)
}

func TestToKBPackSkipsBadContent(t *testing.T) {
	// A hand-built rule whose raw content carries a control character the KB
	// envelope rejects is skipped individually (not ingested, not faked), rather
	// than failing a whole pack.
	bad := Rule{
		ID:        "bad-1",
		Title:     "Bad content rule",
		Tags:      []string{"attack.t1046"},
		Detection: map[string]any{"condition": "selection"},
		RawYAML:   []byte("title: ok\x01\ncondition: selection\n"),
	}
	good := Rule{
		ID:        "good-1",
		Title:     "Good rule",
		Tags:      []string{"attack.t1046"},
		Detection: map[string]any{"condition": "selection"},
		RawYAML:   []byte("title: ok\ncondition: selection\n"),
	}
	packs, manifest, err := ToKBPack([]Rule{bad, good}, PackMeta{PackID: "bc", Version: "1"}, knownTechniqueSet())
	require.NoError(t, err)
	require.Equal(t, 1, manifest.SkippedBadContent)
	require.Equal(t, 1, manifest.DetectionRules)
	require.Len(t, packs, 1)
}

func TestIngestSigmaDirReconcilesFailedPack(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		raw := fmt.Sprintf("title: Rule %d\nid: rid-%d\nlevel: low\nlogsource:\n  product: windows\ndetection:\n  selection:\n    a: b\n  condition: selection\ntags:\n  - attack.t1046\n", i, i)
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("r%d.yml", i)), []byte(raw), 0o600))
	}
	meta := PackMeta{PackID: "recon", Version: "1"}

	// First pack fails: the manifest must not claim those rules landed.
	result, err := IngestSigmaDir(ctx, &fakeIngester{failOn: 1}, dir, meta, knownTechniqueSet())
	require.NoError(t, err)
	require.Equal(t, 3, result.Manifest.Rules)
	require.Equal(t, 0, result.Manifest.DetectionRules) // reconciled down from 3
	require.Equal(t, 3, result.Manifest.IngestFailed)
	require.Equal(t, 0, result.Manifest.Packs)
	require.Equal(t, 0, result.Created)
	for _, e := range result.Manifest.Entries {
		require.Equal(t, StatusIngestFailed, e.Status)
	}

	// Control: no failure -> all three ingested.
	ok, err := IngestSigmaDir(ctx, &fakeIngester{failOn: 0}, dir, meta, knownTechniqueSet())
	require.NoError(t, err)
	require.Equal(t, 3, ok.Manifest.DetectionRules)
	require.Equal(t, 0, ok.Manifest.IngestFailed)
	require.Equal(t, 3, ok.Created)
}
