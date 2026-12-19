package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/curator"
	"rtresearch/internal/domain"
	"rtresearch/internal/kb"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

type fakeKBRefreshEnqueuer struct {
	jobID string
	err   error
	calls int
}

func (f *fakeKBRefreshEnqueuer) EnqueueKBPackRefresh(context.Context) (string, error) {
	f.calls++
	return f.jobID, f.err
}

func newKBPackAPIEnv(t *testing.T) (*httptest.Server, *Server, *store.Store, string, *fakeKBRefreshEnqueuer) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New([]byte(strings.Repeat("k", 32)))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	refresh := &fakeKBRefreshEnqueuer{jobID: "job-pack-1"}
	packsDir := filepath.Join(dir, "packs")
	require.NoError(t, os.MkdirAll(packsDir, 0o700))
	srv := New(Deps{
		Store:     st,
		Sealer:    sealer,
		Auth:      NewAuth(token),
		KBPacks:   &curator.OfflinePackStore{Store: st, Dir: packsDir, Now: time.Now},
		KBRefresh: refresh,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, srv, st, token, refresh
}

func readKBPackAPIFixture(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "curator", "testdata", "packs", "apt-ttp-v1.json"))
	require.NoError(t, err)
	var pack map[string]any
	require.NoError(t, json.Unmarshal(data, &pack))
	return pack
}

func TestKBPacksAPIAuthValidationAndNoSecrets(t *testing.T) {
	ts, srv, _, token, _ := newKBPackAPIEnv(t)
	_ = srv

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/kb/ttps"},
		{http.MethodGet, "/api/v1/kb/detection-rules"},
		{http.MethodGet, "/api/v1/kb/playbooks"},
		{http.MethodPost, "/api/v1/kb/packs/ingest"},
		{http.MethodPost, "/api/v1/kb/packs/refresh"},
	} {
		resp, _ := doJSON(t, tc.method, ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "%s %s", tc.method, tc.path)
	}

	resp, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/ttps?limit=0", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/ttps?limit=101", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/ttps?q="+strings.Repeat("x", 257), token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/playbooks?profile=bogus", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/ingest", token, map[string]any{"source": "x"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/ingest", token, map[string]any{
		"source": "x", "pack": map[string]any{"format_version": 1}, "bogus": true,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	secretPack := map[string]any{
		"format_version": 1, "pack_id": "secret-pack", "name": "Secret pack", "version": "1",
		"license": "Apache-2.0", "trust": "untrusted",
		"provenance": map[string]any{"source": "unit"},
		"ttps": []map[string]any{{
			"technique_id": "T1046", "platform": "linux", "name": "Leak",
			"description": "password=SuperSecret123",
		}},
	}
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/ingest", token, map[string]any{
		"source": "api-test", "pack": secretPack,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.NotContains(t, string(data), "SuperSecret123")

	unknownTech := map[string]any{
		"format_version": 1, "pack_id": "unknown-tech", "name": "Unknown", "version": "1",
		"license": "Apache-2.0", "trust": "untrusted",
		"provenance": map[string]any{"source": "unit"},
		"ttps":       []map[string]any{{"technique_id": "T9999", "platform": "linux", "name": "X"}},
	}
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/ingest", token, map[string]any{
		"source": "api-test", "pack": unknownTech,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// A body over the 2 MiB cap returns 413 before JSON decoding.
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/ingest", token, map[string]any{
		"source": "big", "pack": strings.Repeat("x", curator.KBMaxPackBytes),
	})
	require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
}

func TestKBPacksAPIIngestSearchRefreshAndAudit(t *testing.T) {
	ts, srv, st, token, refresh := newKBPackAPIEnv(t)
	pack := readKBPackAPIFixture(t)

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/ingest", token, map[string]any{
		"source": "api-test", "pack": pack,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var ingested curator.PackIngestResult
	require.NoError(t, json.Unmarshal(data, &ingested))
	require.Equal(t, "apt-ttp-demo", ingested.PackID)
	require.Equal(t, 1, ingested.TTPs.Created)
	require.Equal(t, 1, ingested.DetectionRules.Created)
	require.Equal(t, 1, ingested.Playbooks.Created)
	require.NotContains(t, string(data), "EventID")

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/ttps?q=Network&limit=5", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	var ttps kb.TTPListResult
	require.NoError(t, json.Unmarshal(data, &ttps))
	require.Len(t, ttps.Items, 1)
	require.True(t, ttps.Items[0].Untrusted)
	require.Equal(t, "untrusted", ttps.Items[0].Trust)
	require.Equal(t, "apt-ttp-demo", ttps.Items[0].Provenance["pack_id"])
	require.Equal(t, "ttp", ttps.Items[0].Citation.Type)
	require.NotContains(t, string(data), "EventID")

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/detection-rules?q=Network", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var rules kb.DetectionRuleListResult
	require.NoError(t, json.Unmarshal(data, &rules))
	require.Len(t, rules.Items, 1)
	require.Contains(t, rules.Items[0].Content, "EventID: 5156")
	require.NotEmpty(t, rules.Items[0].Snippet)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/playbooks?q=kb-apt&profile=apt&limit=5", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var books kb.PlaybookKBListResult
	require.NoError(t, json.Unmarshal(data, &books))
	require.Len(t, books.Items, 1)
	require.Equal(t, "kb-apt-ttp-demo", books.Items[0].Name)
	require.False(t, books.Items[0].Enabled)
	require.NotContains(t, string(data), "nmap_scan")

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/playbooks?profile=web", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.JSONEq(t, `{"items":[],"total":0,"limit":20}`, string(data))

	// Direct seeded hostile text is returned as JSON text, never raw HTML.
	_, err := st.UpsertTTP(context.Background(), domain.KB_TTP{
		TechniqueID: "T1046", Tactic: "discovery", Platform: "windows",
		Name: "APIXSS", Description: "<script>alert(1)</script> zzapihtml",
		Trust: domain.PlaybookTrustUntrusted,
	})
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/ttps?q=zzapihtml", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NotContains(t, string(data), "<script>")
	require.Contains(t, string(data), "zzapihtml")

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/refresh", token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, 1, refresh.calls)
	var queued map[string]any
	require.NoError(t, json.Unmarshal(data, &queued))
	require.Equal(t, "job-pack-1", queued["job_id"])
	require.Equal(t, "queued", queued["status"])
	requested := eventsByKind(allEvents(t, st), kbPackAuditRefreshRequested)
	require.Len(t, requested, 1)
	require.Contains(t, requested[0].PayloadJSON, "job-pack-1")
	require.NotContains(t, requested[0].PayloadJSON, "packs")

	// Refresh fails closed without a configured/missing directory or enqueuer.
	srv.deps.KBPacks.Dir = ""
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/refresh", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	srv.deps.KBPacks.Dir = filepath.Join(t.TempDir(), "missing")
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/refresh", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	srv.deps.KBRefresh = nil
	srv.deps.KBPacks.Dir = t.TempDir()
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/refresh", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)

	audit := eventsByKind(allEvents(t, st), curator.AuditKBPackIngested)
	require.Len(t, audit, 1)
	require.NotContains(t, audit[0].PayloadJSON, "password")
}

func TestKBPacksAPIMinimalTTPAndTacticValidation(t *testing.T) {
	ts, _, _, token, _ := newKBPackAPIEnv(t)
	minimal := map[string]any{
		"format_version": 1, "pack_id": "minimal-api", "name": "Minimal API",
		"version": "1", "license": "Apache-2.0", "trust": "untrusted",
		"provenance": map[string]any{"source": "unit"},
		"ttps": []map[string]any{{
			"technique_id": "T1046", "platform": "darwin", "name": "Minimal API TTP",
		}},
	}
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/ingest", token, map[string]any{
		"source": "api-test", "pack": minimal,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var ingested curator.PackIngestResult
	require.NoError(t, json.Unmarshal(data, &ingested))
	require.Equal(t, 1, ingested.TTPs.Created)
	require.Zero(t, ingested.TTPs.Skipped)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/ttps?q=Minimal", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var ttps kb.TTPListResult
	require.NoError(t, json.Unmarshal(data, &ttps))
	require.Len(t, ttps.Items, 1)
	require.Empty(t, ttps.Items[0].DetectionRefs)
	require.Empty(t, ttps.Items[0].PlaybookIDs)

	for _, tactic := range []string{
		strings.Repeat("a", 129),
		"password=SuperSecret123",
		"discovery\x00",
	} {
		pack := map[string]any{
			"format_version": 1, "pack_id": "bad-tactic", "name": "Bad tactic",
			"version": "1", "license": "Apache-2.0", "trust": "untrusted",
			"provenance": map[string]any{"source": "unit"},
			"ttps": []map[string]any{{
				"technique_id": "T1046", "platform": "windows",
				"name": "Bad tactic TTP", "tactic": tactic,
			}},
		}
		resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/ingest", token, map[string]any{
			"source": "api-test", "pack": pack,
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "tactic %q", tactic)
		require.NotContains(t, string(data), "SuperSecret123")
	}
}

func TestKBPacksAPIPlaybookProfileBeyondCandidateCap(t *testing.T) {
	ts, _, st, token, _ := newKBPackAPIEnv(t)
	for i := 0; i < 105; i++ {
		_, err := st.UpsertPlaybook(context.Background(), domain.Playbook{
			ID: fmt.Sprintf("pb-web-%03d", i), Name: fmt.Sprintf("web-%03d", i), Version: "1",
			Profile: domain.PlaybookProfileWeb, Description: "candidate cap playbook",
			SpecJSON: fmt.Sprintf(`{"name":"web-%03d"}`, i), License: "Apache-2.0",
			Trust: domain.PlaybookTrustDerived, ProvenanceJSON: `{"source":"seed"}`,
			ContentHash: strings.Repeat("a", 64), Enabled: true,
		})
		require.NoError(t, err)
	}
	_, err := st.UpsertPlaybook(context.Background(), domain.Playbook{
		ID: "pb-apt-late", Name: "zzz-apt-late", Version: "1",
		Profile: domain.PlaybookProfileAPT, Description: "late apt playbook",
		SpecJSON: `{"name":"zzz-apt-late"}`, License: "Apache-2.0",
		Trust: domain.PlaybookTrustDerived, ProvenanceJSON: `{"source":"seed"}`,
		ContentHash: strings.Repeat("b", 64), Enabled: true,
	})
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodGet,
		ts.URL+"/api/v1/kb/playbooks?profile=apt&limit=5", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var books kb.PlaybookKBListResult
	require.NoError(t, json.Unmarshal(data, &books))
	require.Len(t, books.Items, 1)
	require.Equal(t, "zzz-apt-late", books.Items[0].Name)
	require.Equal(t, 5, books.Limit)
}

func TestKBPacksAPIUnwiredFailsClosed(t *testing.T) {
	ts, srv, _, token, _ := newKBPackAPIEnv(t)
	srv.deps.KBPacks = nil
	resp, _ := doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/ingest", token, map[string]any{
		"source": "x", "pack": readKBPackAPIFixture(t),
	})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/kb/packs/refresh", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	srv.deps.KB = nil
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/kb/ttps", token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}
