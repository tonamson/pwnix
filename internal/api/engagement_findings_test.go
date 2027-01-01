package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestListEngagementFindings(t *testing.T) {
	env := newMapTestEnv(t, false) // evidence service is not needed for the list
	env.seedEngagement("eng-f")
	env.seedEngagement("eng-other")

	seed := func(id, engID, runID string) {
		require.NoError(t, env.st.CreateFinding(env.ctx, domain.Finding{
			ID: id, EngagementID: engID, RunID: runID, Title: id, Severity: domain.SeverityHigh,
			VulnClass: "rce", Status: domain.FindingStatusVerified, CreatedAt: env.now, UpdatedAt: env.now,
		}))
	}
	poc := func(findingID string) {
		require.NoError(t, env.st.CreatePOC(env.ctx, domain.POC{
			ID: "poc-" + findingID, FindingID: findingID, Title: "poc", Language: domain.POCLanguagePython,
			ScriptArtifactID: "art-1", Entrypoint: "poc.py", ExpectedCheckJSON: "{}",
		}))
	}
	seed("f-poc", "eng-f", "run-1")
	poc("f-poc")
	seed("f-nopoc", "eng-f", "run-2")
	seed("f-norun", "eng-f", "") // retest resolves the engagement through the run
	poc("f-norun")
	seed("f-fixed", "eng-f", "run-1")
	for i, id := range []string{"rt-a", "rt-b"} {
		require.NoError(t, env.st.CreateFindingRetestOutcome(env.ctx, domain.FindingRetestOutcome{
			ID: id, FindingID: "f-fixed", RunID: "run-1", EngagementID: "eng-f",
			Outcome: domain.RetestOutcomeFail, At: env.now.Add(time.Duration(i-2) * time.Hour),
		}))
	}
	require.NoError(t, env.st.CreateFinding(env.ctx, domain.Finding{
		ID: "f-rejected", EngagementID: "eng-f", RunID: "run-1", Title: "f-rejected", Severity: domain.SeverityHigh,
		VulnClass: "rce", Status: domain.FindingStatusRejected, CreatedAt: env.now, UpdatedAt: env.now,
	}))
	poc("f-rejected")
	// Retest takes the newest PoC only; an older supported one is no fallback.
	seed("f-other", "eng-f", "run-1")
	for i, lang := range []domain.POCLanguage{domain.POCLanguagePython, domain.POCLanguageOther} {
		require.NoError(t, env.st.CreatePOC(env.ctx, domain.POC{
			ID: "poc-other-" + string(lang), FindingID: "f-other", Title: "poc", Language: lang,
			ScriptArtifactID: "art-1", Entrypoint: "poc.py", ExpectedCheckJSON: "{}",
			CreatedAt: env.now.Add(time.Duration(i) * time.Hour),
		}))
	}
	seed("f-foreign", "eng-other", "run-9")

	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/engagements/eng-f/findings", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %s", string(data))
	var out struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &out))
	rows := map[string]map[string]any{}
	for _, row := range out.Data {
		rows[row["id"].(string)] = row
	}
	require.Len(t, rows, 6, "only this engagement's findings")

	for id, want := range map[string]struct {
		runnable, active bool
		lifecycle        string
	}{
		"f-poc":      {true, true, "verified"},
		"f-nopoc":    {false, true, "verified"},
		"f-norun":    {false, true, "verified"},
		"f-fixed":    {false, false, "fixed"},
		"f-rejected": {false, false, "rejected"},
		"f-other":    {false, true, "verified"},
	} {
		row := rows[id]
		require.Equal(t, want.runnable, row["runnable_poc"], id)
		require.Equal(t, want.active, row["active"], id)
		require.Equal(t, want.lifecycle, row["lifecycle"], id)
		require.Equal(t, "high", row["severity"], id)
		status := "verified"
		if id == "f-rejected" {
			status = "rejected"
		}
		require.Equal(t, status, row["status"], "canonical status untouched: %s", id)
	}

	resp, _ = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/engagements/missing/findings", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}
