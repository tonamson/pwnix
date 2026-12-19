package curator

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/playbooks"
	"rtresearch/internal/store"
)

func newPackTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "packs.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func readPackFixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "packs", "apt-ttp-v1.json"))
	require.NoError(t, err)
	return data
}

func fixedPackNow() time.Time {
	return time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC)
}

func minimalPack(extra string) []byte {
	return []byte(`{"format_version":1,"pack_id":"minimal-pack","name":"Minimal pack",` +
		`"version":"1","license":"Apache-2.0","trust":"untrusted",` +
		`"provenance":{"source":"unit-fixture"}` + extra + `}`)
}

func TestOfflinePackIngestFixtureProvenanceAndReingest(t *testing.T) {
	ctx := context.Background()
	st := newPackTestStore(t)
	now := fixedPackNow()
	o := &OfflinePackStore{Store: st, Dir: t.TempDir(), Now: func() time.Time { return now }}
	data := readPackFixture(t)

	result, err := o.IngestPack(ctx, "apt-ttp-v1.json", data)
	require.NoError(t, err)
	require.Equal(t, 1, result.FormatVersion)
	require.Equal(t, "apt-ttp-demo", result.PackID)
	require.Equal(t, PackEntryCounts{Created: 1}, result.TTPs)
	require.Equal(t, PackEntryCounts{Created: 1}, result.DetectionRules)
	require.Equal(t, PackEntryCounts{Created: 1}, result.Playbooks)
	require.Equal(t, "untrusted", result.Trust)
	require.Equal(t, "apt-ttp-v1.json", result.Source)

	ttp, err := st.GetTTPByTechniquePlatform(ctx, "T1046", "linux")
	require.NoError(t, err)
	require.Equal(t, "Network Service Discovery", ttp.Name)
	require.Equal(t, domain.PlaybookTrustUntrusted, ttp.Trust)
	require.Equal(t, "Apache-2.0", ttp.License)
	require.Contains(t, ttp.ProvenanceJSON, `"pack_id":"apt-ttp-demo"`)
	require.Contains(t, ttp.DetectionRefsJSON, "sigma-network-service-scan")
	require.Len(t, ttp.ContentHash, 64)
	require.WithinDuration(t, now, ttp.CreatedAt, time.Second)

	rule, err := st.GetDetectionRule(ctx, "T1046", "sigma", "Network Service Scan Detection")
	require.NoError(t, err)
	require.Contains(t, rule.Content, "EventID: 5156")
	require.Equal(t, domain.PlaybookTrustUntrusted, rule.Trust)
	require.Len(t, rule.ContentHash, 64)

	book, err := st.GetPlaybookByNameVersion(ctx, "kb-apt-ttp-demo", "1")
	require.NoError(t, err)
	require.False(t, book.Enabled, "pack playbooks require explicit operator enablement")
	require.Equal(t, domain.PlaybookTrustUntrusted, book.Trust)
	require.Equal(t, "apt", string(book.Profile))
	_, err = playbooks.ParseSpec([]byte(book.SpecJSON))
	require.NoError(t, err)

	events, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: AuditKBPackIngested, Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, `"pack_id":"apt-ttp-demo"`)
	require.Contains(t, events[0].PayloadJSON, `"playbooks_created":1`)
	require.NotContains(t, events[0].PayloadJSON, "Network Service Scan Detection")
	require.NotContains(t, events[0].PayloadJSON, "EventID")

	again, err := o.IngestPack(ctx, "apt-ttp-v1.json", data)
	require.NoError(t, err)
	require.Equal(t, PackEntryCounts{Updated: 1}, again.TTPs)
	require.Equal(t, PackEntryCounts{Updated: 1}, again.DetectionRules)
	require.Equal(t, PackEntryCounts{Skipped: 1}, again.Playbooks, "already-ingested playbook is idempotent")

	// Verified content and operator-enabled playbooks are never downgraded.
	verifiedTTP, err := st.UpsertTTPForce(ctx, domain.KB_TTP{
		TechniqueID: "T1046", Tactic: "discovery", Platform: "linux",
		Name: "Verified TTP", Description: "verified", Trust: domain.PlaybookTrustVerified,
	}, true)
	require.NoError(t, err)
	_, err = st.UpsertDetectionRuleForce(ctx, domain.DetectionRule{
		TechniqueID: "T1046", Source: "sigma", Name: "Network Service Scan Detection",
		Description: "verified", Content: "verified", Trust: domain.PlaybookTrustVerified,
	}, true)
	require.NoError(t, err)
	require.NoError(t, st.SetPlaybookEnabled(ctx, book.ID, true))

	protected, err := o.IngestPack(ctx, "apt-ttp-v1.json", data)
	require.NoError(t, err)
	require.Equal(t, PackEntryCounts{Skipped: 1}, protected.TTPs)
	require.Equal(t, PackEntryCounts{Skipped: 1}, protected.DetectionRules)
	require.Equal(t, PackEntryCounts{Skipped: 1}, protected.Playbooks)

	currentTTP, err := st.GetTTP(ctx, verifiedTTP.ID)
	require.NoError(t, err)
	require.Equal(t, "verified", currentTTP.Description)
	require.Equal(t, domain.PlaybookTrustVerified, currentTTP.Trust)
	currentBook, err := st.GetPlaybook(ctx, book.ID)
	require.NoError(t, err)
	require.True(t, currentBook.Enabled)
	require.Equal(t, domain.PlaybookTrustUntrusted, currentBook.Trust)
}

func TestOfflinePackMinimalTTPOptionalLists(t *testing.T) {
	ctx := context.Background()
	st := newPackTestStore(t)
	o := &OfflinePackStore{Store: st, Dir: t.TempDir(), Now: fixedPackNow}
	data := minimalPack(`,"ttps":[{"technique_id":"T1046","platform":"linux","name":"Minimal TTP"}]`)

	result, err := o.IngestPack(ctx, "minimal.json", data)
	require.NoError(t, err)
	require.Equal(t, PackEntryCounts{Created: 1}, result.TTPs)
	ttp, err := st.GetTTPByTechniquePlatform(ctx, "T1046", "linux")
	require.NoError(t, err)
	require.Equal(t, "[]", ttp.DetectionRefsJSON)
	require.Equal(t, "[]", ttp.PlaybookIDsJSON)
	require.Equal(t, "discovery", ttp.Tactic, "tactic defaults from the verified ATT&CK map")
}

func TestOfflinePackPlaybookProfileUpdateAndTrustGuard(t *testing.T) {
	ctx := context.Background()
	st := newPackTestStore(t)
	o := &OfflinePackStore{Store: st, Dir: t.TempDir(), Now: fixedPackNow}
	data := readPackFixture(t)

	first, err := o.IngestPack(ctx, "profile-v1.json", data)
	require.NoError(t, err)
	require.Equal(t, PackEntryCounts{Created: 1}, first.Playbooks)
	book, err := st.GetPlaybookByNameVersion(ctx, "kb-apt-ttp-demo", "1")
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookProfileAPT, book.Profile)

	var pack map[string]any
	require.NoError(t, json.Unmarshal(data, &pack))
	playbooks := pack["playbooks"].([]any)
	playbooks[0].(map[string]any)["profile"] = "web"
	modified, err := json.Marshal(pack)
	require.NoError(t, err)
	updated, err := o.IngestPack(ctx, "profile-v2.json", modified)
	require.NoError(t, err)
	require.Equal(t, PackEntryCounts{Updated: 1}, updated.Playbooks)
	book, err = st.GetPlaybookByNameVersion(ctx, "kb-apt-ttp-demo", "1")
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookProfileWeb, book.Profile)

	// A lower-trust pack cannot overwrite a derived playbook.
	st2 := newPackTestStore(t)
	o2 := &OfflinePackStore{Store: st2, Dir: t.TempDir(), Now: fixedPackNow}
	_, err = st2.UpsertPlaybook(ctx, domain.Playbook{
		ID: "pb-derived", Name: "kb-apt-ttp-demo", Version: "1",
		Profile: domain.PlaybookProfileAPT, Description: "derived content",
		SpecJSON: `{"name":"kb-apt-ttp-demo"}`, License: "Apache-2.0",
		Trust: domain.PlaybookTrustDerived, ProvenanceJSON: `{"source":"seed"}`,
		ContentHash: strings.Repeat("c", 64), Enabled: false,
	})
	require.NoError(t, err)
	guarded, err := o2.IngestPack(ctx, "lower-trust.json", data)
	require.NoError(t, err)
	require.Equal(t, PackEntryCounts{Skipped: 1}, guarded.Playbooks)
	derived, err := st2.GetPlaybookByNameVersion(ctx, "kb-apt-ttp-demo", "1")
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookTrustDerived, derived.Trust)
	require.Equal(t, "derived content", derived.Description)
}

func TestReadBoundedPackFileRejectsTOCTOUReplacement(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.json")
	second := filepath.Join(dir, "second.json")
	require.NoError(t, os.WriteFile(first, []byte(`{"first":true}`), 0o600))
	require.NoError(t, os.WriteFile(second, []byte(`{"second":true}`), 0o600))
	firstInfo, err := os.Stat(first)
	require.NoError(t, err)

	data, err := readBoundedPackFile(first, firstInfo)
	require.NoError(t, err)
	require.JSONEq(t, `{"first":true}`, string(data))

	_, err = readBoundedPackFile(second, firstInfo)
	require.ErrorIs(t, err, ErrInvalidPack)
	require.Contains(t, err.Error(), "changed during refresh")
}

func TestOfflinePackRejectsBadSchemaSecretsAndUnknownRefs(t *testing.T) {
	ctx := context.Background()
	st := newPackTestStore(t)
	o := &OfflinePackStore{Store: st, Dir: t.TempDir()}

	cases := []struct {
		name string
		data []byte
	}{
		{"unknown top-level field", minimalPack(`,"bogus":true`)},
		{"unknown technique", minimalPack(`,"ttps":[{"technique_id":"T9999","platform":"linux","name":"Unknown"}]`)},
		{"unknown playbook", minimalPack(`,"ttps":[{"technique_id":"T1046","platform":"linux","name":"Ref","playbook_ids":["missing-playbook"]}]`)},
		{"secret literal", minimalPack(`,"ttps":[{"technique_id":"T1046","platform":"linux","name":"Leak","description":"password=SuperSecret123"}]`)},
		{"control character", minimalPack(`,"ttps":[{"technique_id":"T1046","platform":"linux","name":"Ctrl","description":"bad\u0000value"}]`)},
		{"bad source url", []byte(`{"format_version":1,"pack_id":"bad-url","name":"Bad URL","version":"1","license":"Apache-2.0","trust":"untrusted","provenance":{"source":"fixture","source_url":"javascript:alert(1)"}}`)},
		{"bad format version", []byte(`{"format_version":2,"pack_id":"bad-version","name":"Bad version","version":"1","license":"Apache-2.0","trust":"untrusted","provenance":{"source":"fixture"}}`)},
		{"verified trust", []byte(`{"format_version":1,"pack_id":"bad-trust","name":"Bad trust","version":"1","license":"Apache-2.0","trust":"verified","provenance":{"source":"fixture"}}`)},
		{"duplicate ttp key", minimalPack(`,"ttps":[{"technique_id":"T1046","platform":"linux","name":"One"},{"technique_id":"T1046","platform":"linux","name":"Two"}]`)},
		{"oversize tactic", minimalPack(`,"ttps":[{"technique_id":"T1046","platform":"linux","name":"Tactic","tactic":"` + strings.Repeat("a", 129) + `"}]`)},
		{"secret tactic", minimalPack(`,"ttps":[{"technique_id":"T1046","platform":"linux","name":"Tactic","tactic":"password=SuperSecret123"}]`)},
		{"control tactic", minimalPack(`,"ttps":[{"technique_id":"T1046","platform":"linux","name":"Tactic","tactic":"discovery\u0000"}]`)},
		{"secret detection content", minimalPack(`,"detection_rules":[{"technique_id":"T1046","source":"sigma","name":"Rule","content":"password=SuperSecret123"}]`)},
		{"secret detection ref", minimalPack(`,"ttps":[{"technique_id":"T1046","platform":"linux","name":"Ref","detection_refs":["token=SuperSecret123"]}]`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := o.IngestPack(ctx, "case.json", tc.data)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrInvalidPack)
			require.NotContains(t, err.Error(), "SuperSecret123")
		})
	}

	// Oversize documents are rejected before JSON decoding.
	oversize := bytes.Repeat([]byte("x"), KBMaxPackBytes+1)
	_, err := o.IngestPack(ctx, "big.json", oversize)
	require.ErrorIs(t, err, ErrPackTooLarge)

	// A nested unknown playbook-spec field is rejected by DisallowUnknownFields.
	fixture := string(readPackFixture(t))
	nested := strings.Replace(fixture, `"risk": "low",`, `"risk": "low", "bogus": 1,`, 1)
	_, err = o.IngestPack(ctx, "nested.json", []byte(nested))
	require.ErrorIs(t, err, ErrInvalidPack)

	invalidEnv := strings.Replace(fixture, `"environment": "lab"`, `"environment": "bogus"`, 1)
	_, err = o.IngestPack(ctx, "env.json", []byte(invalidEnv))
	require.ErrorIs(t, err, ErrInvalidPack)

	leakedPlaybook := strings.Replace(fixture,
		"Use nmap_scan against the authorized lab target only.",
		"password=SuperSecret123", 1)
	_, err = o.IngestPack(ctx, "leak.json", []byte(leakedPlaybook))
	require.ErrorIs(t, err, ErrInvalidPack)
	require.NotContains(t, err.Error(), "SuperSecret123")

	var many strings.Builder
	many.WriteString(`{"format_version":1,"pack_id":"many","name":"Many","version":"1","license":"Apache-2.0","trust":"untrusted","provenance":{"source":"fixture"},"ttps":[`)
	for i := 0; i < MaxTTPsPerPack+1; i++ {
		if i > 0 {
			many.WriteByte(',')
		}
		many.WriteString(`{"technique_id":"T1046","platform":"linux","name":"Entry"}`)
	}
	many.WriteString(`]}`)
	_, err = o.IngestPack(ctx, "many.json", []byte(many.String()))
	require.ErrorIs(t, err, ErrInvalidPack)
}

func TestOfflinePackRefreshSortedBoundedAndErrors(t *testing.T) {
	ctx := context.Background()
	st := newPackTestStore(t)
	dir := t.TempDir()
	data := readPackFixture(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.json"), data, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.json"), data, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored"), 0o600))

	o := &OfflinePackStore{Store: st, Dir: dir, Now: fixedPackNow}
	result, err := o.Refresh(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, result.Files)
	require.Len(t, result.Packs, 2)
	require.Equal(t, "a.json", result.Packs[0].Source)
	require.Equal(t, "b.json", result.Packs[1].Source)
	require.Equal(t, PackEntryCounts{Created: 1, Updated: 1}, result.TTPs)
	require.Equal(t, PackEntryCounts{Created: 1, Updated: 1}, result.DetectionRules)
	require.Equal(t, PackEntryCounts{Created: 1, Skipped: 1}, result.Playbooks)

	emptyDir := t.TempDir()
	empty := &OfflinePackStore{Store: st, Dir: emptyDir}
	res, err := empty.Refresh(ctx)
	require.NoError(t, err)
	require.Zero(t, res.Files)
	require.Empty(t, res.Packs)

	noDir := &OfflinePackStore{Store: st}
	_, err = noDir.Refresh(ctx)
	require.ErrorIs(t, err, ErrNoPackDir)

	missingDir := &OfflinePackStore{Store: st, Dir: filepath.Join(t.TempDir(), "missing")}
	_, err = missingDir.Refresh(ctx)
	require.ErrorIs(t, err, ErrNoPackDir)

	badNameDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(badNameDir, "BAD NAME.json"), data, 0o600))
	_, err = (&OfflinePackStore{Store: st, Dir: badNameDir}).Refresh(ctx)
	require.ErrorIs(t, err, ErrInvalidPack)

	bigDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bigDir, "big.json"),
		bytes.Repeat([]byte("x"), KBMaxPackBytes+1), 0o600))
	_, err = (&OfflinePackStore{Store: st, Dir: bigDir}).Refresh(ctx)
	require.ErrorIs(t, err, ErrPackTooLarge)

	if err := os.Symlink(filepath.Join(dir, "a.json"), filepath.Join(bigDir, "link.json")); err == nil {
		_, err = (&OfflinePackStore{Store: st, Dir: bigDir}).Refresh(ctx)
		require.ErrorIs(t, err, ErrInvalidPack)
	}
}

func TestOfflinePackIngestIsDeterministic(t *testing.T) {
	ctx := context.Background()
	st := newPackTestStore(t)
	o := &OfflinePackStore{Store: st, Dir: t.TempDir(), Now: fixedPackNow}
	data := readPackFixture(t)

	require.NoError(t, st.RebuildKBTTPSFTS(ctx))
	require.NoError(t, st.RebuildKBDetectionRulesFTS(ctx))
	require.NoError(t, st.RebuildKBPlaybooksFTS(ctx))

	_, err := o.IngestPack(ctx, "first.json", data)
	require.NoError(t, err)
	first, err := st.GetTTPByTechniquePlatform(ctx, "T1046", "linux")
	require.NoError(t, err)

	_, err = o.IngestPack(ctx, "second.json", data)
	require.NoError(t, err)
	second, err := st.GetTTPByTechniquePlatform(ctx, "T1046", "linux")
	require.NoError(t, err)
	require.Equal(t, first.ID, second.ID)
	require.Equal(t, first.CreatedAt, second.CreatedAt)
	require.Equal(t, first.ContentHash, second.ContentHash)

	// Compacting the audit chain is out of scope; the event payload is stable
	// JSON with only identifiers/counts.
	events, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: AuditKBPackIngested, Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 2)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.Equal(t, "apt-ttp-demo", payload["pack_id"])
}
