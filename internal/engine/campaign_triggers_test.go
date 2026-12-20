package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/campaign"
	"rtresearch/internal/domain"
	"rtresearch/internal/oast"
	"rtresearch/internal/oasttools"
	"rtresearch/internal/policy"
	"rtresearch/internal/store"
	"rtresearch/internal/vault"
)

func TestEmitCampaignTriggerValidatesRedactsAndDedupes(t *testing.T) {
	env := newLabReplayEnv(t)
	trig := domain.CampaignTrigger{
		EngagementID: env.engID,
		Phase:        domain.TriggerPhaseLab,
		Kind:         domain.TriggerChainMilestone,
		LabID:        "lab-1",
		RunID:        "run-1",
		NodeID:       "node-1",
		DedupeKey:    "lab:lab-1:milestone-1",
		PayloadRedactedJSON: `{"milestone":"admin_to_rce","detail":"secret ` + labTestSecret + `","password":"inline-secret",` +
			`"token":"tok-secret","payload":"payload-secret","request_payload":"request-payload-secret"}`,
	}
	id, err := env.eng.EmitCampaignTrigger(env.ctx, trig)
	require.NoError(t, err)
	require.NotEmpty(t, id)
	stored, err := env.store.GetCampaignTrigger(env.ctx, id)
	require.NoError(t, err)
	require.Equal(t, domain.TriggerPhaseLab, stored.Phase)
	require.Equal(t, domain.TriggerChainMilestone, stored.Kind)
	require.NotContains(t, stored.PayloadRedactedJSON, labTestSecret)
	require.NotContains(t, stored.PayloadRedactedJSON, "inline-secret")
	require.NotContains(t, stored.PayloadRedactedJSON, "tok-secret")
	require.NotContains(t, stored.PayloadRedactedJSON, "payload-secret")
	require.NotContains(t, stored.PayloadRedactedJSON, "request-payload-secret")
	require.Contains(t, stored.PayloadRedactedJSON, vault.RedactionMarker)
	require.NotEmpty(t, stored.NotifiedAt)
	require.Equal(t, 1, env.sender.Calls())
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(stored.PayloadRedactedJSON), &payload))
	require.Equal(t, env.engID, payload["engagement_id"])
	require.Equal(t, "lab", payload["phase"])
	require.Equal(t, "chain_milestone", payload["kind"])
	require.Equal(t, "lab:lab-1:milestone-1", payload["dedupe_key"])
	require.Equal(t, "admin_to_rce", payload["milestone"])
	require.NotEmpty(t, env.events("campaign_trigger"))

	// Same dedupe key returns the existing trigger without re-sending.
	id2, err := env.eng.EmitCampaignTrigger(env.ctx, trig)
	require.NoError(t, err)
	require.Equal(t, id, id2)
	trigs := env.triggers()
	require.Len(t, trigs, 1)
	require.Equal(t, 1, env.sender.Calls())

	// Validation failures are fail-closed and safe.
	invalid := []domain.CampaignTrigger{
		{EngagementID: "", Phase: domain.TriggerPhaseLab, Kind: domain.TriggerVictimTrigger, DedupeKey: "d", PayloadRedactedJSON: `{}`},
		{EngagementID: "missing-eng", Phase: domain.TriggerPhaseLab, Kind: domain.TriggerVictimTrigger, DedupeKey: "d", PayloadRedactedJSON: `{}`},
		{EngagementID: env.engID, Phase: "bogus", Kind: domain.TriggerVictimTrigger, DedupeKey: "d", PayloadRedactedJSON: `{}`},
		{EngagementID: env.engID, Phase: domain.TriggerPhaseLab, Kind: "bogus", DedupeKey: "d", PayloadRedactedJSON: `{}`},
		{EngagementID: env.engID, Phase: domain.TriggerPhaseLab, Kind: domain.TriggerVictimTrigger, DedupeKey: "", PayloadRedactedJSON: `{}`},
		{EngagementID: env.engID, Phase: domain.TriggerPhaseLab, Kind: domain.TriggerVictimTrigger, DedupeKey: "d2", PayloadRedactedJSON: `not-json`},
		{EngagementID: env.engID, Phase: domain.TriggerPhaseLab, Kind: domain.TriggerVictimTrigger, DedupeKey: "d3", PayloadRedactedJSON: `[]`},
	}
	for i, bad := range invalid {
		_, err := env.eng.EmitCampaignTrigger(env.ctx, bad)
		require.Error(t, err, "case %d", i)
	}

	// A trigger for a non-existent engagement fails closed without touching
	// the store.
	legacy := newLabReplayEnv(t)
	legacy.eng.Notifier = nil
	legacy.eng.LabService = nil
	_, err = legacy.eng.EmitCampaignTrigger(legacy.ctx, domain.CampaignTrigger{
		EngagementID: "missing-eng", Phase: domain.TriggerPhaseLive,
		Kind: domain.TriggerVictimTrigger, DedupeKey: "live:x", PayloadRedactedJSON: `{}`,
	})
	require.Error(t, err)
	legacyTrigs, err := legacy.store.ListCampaignTriggersByEngagement(legacy.ctx, "missing-eng")
	require.NoError(t, err)
	require.Empty(t, legacyTrigs)

	// A legacy engagement without campaign state is rejected by the direct
	// emitter (the live OAST hook skips legacy engagements before calling it).
	legacyCtx := context.Background()
	st2, err := store.Open(legacyCtx, filepath.Join(t.TempDir(), "legacy-trigger.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st2.Close() })
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	require.NoError(t, st2.CreateEngagement(legacyCtx, domain.Engagement{
		ID: "legacy-eng", Name: "Legacy", Status: domain.EngagementActive,
		CreatedAt: now, UpdatedAt: now,
	}))
	legacyEng := New(Config{Store: st2, Now: func() time.Time { return now }, Redactor: vault.NewRedactor()})
	_, err = legacyEng.EmitCampaignTrigger(legacyCtx, domain.CampaignTrigger{
		EngagementID: "legacy-eng", Phase: domain.TriggerPhaseLive,
		Kind: domain.TriggerVictimTrigger, DedupeKey: "live:legacy", PayloadRedactedJSON: `{}`,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "campaign state")
	legacyTriggers, err := st2.ListCampaignTriggersByEngagement(legacyCtx, "legacy-eng")
	require.NoError(t, err)
	require.Empty(t, legacyTriggers)

	// Live OAST hook skips legacy engagements without campaign state: verify
	// directly through the hook helper (the full worker path is covered below).
	h := newHarness(t)
	h.seedEngagement()
	run, node := newInternalRunNode(h, agents.RoleRecon)
	hookOutput := `{"status":"oast_polled","action":"poll","interactions":[{"unique_id":"legacy-int","protocol":"http"}]}`
	require.NoError(t, h.eng.emitLiveOASTCampaignTriggers(h.ctx, run, node, oasttools.ToolName, `{"action":"poll","correlation_id":"cid"}`, hookOutput))
	trigs, err = h.st.ListCampaignTriggersByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Empty(t, trigs)
}

func TestEmitCampaignTriggerWithoutNotifierPersistsUndeliveredEvent(t *testing.T) {
	env := newLabReplayEnv(t)
	env.eng.Notifier = nil
	env.eng.LabService.Notifier = nil
	id, err := env.eng.EmitCampaignTrigger(env.ctx, domain.CampaignTrigger{
		EngagementID: env.engID, Phase: domain.TriggerPhaseLive,
		Kind: domain.TriggerVictimTrigger, RunID: "run-1", NodeID: "node-1",
		DedupeKey:           "live:run-1:node-1:int-1",
		PayloadRedactedJSON: `{"milestone":"oast_interaction","detail":"` + labTestSecret + `"}`,
	})
	require.NoError(t, err)
	require.NotEmpty(t, id)
	stored, err := env.store.GetCampaignTrigger(env.ctx, id)
	require.NoError(t, err)
	require.True(t, stored.NotifiedAt.IsZero(), "no notifier means event persisted but not delivered")
	require.NotContains(t, stored.PayloadRedactedJSON, labTestSecret)
	require.Contains(t, stored.PayloadRedactedJSON, vault.RedactionMarker)
	require.Equal(t, 0, env.sender.Calls())
	require.NotEmpty(t, env.events("campaign_trigger"))

	// Retrying same dedupe returns the existing row.
	id2, err := env.eng.EmitCampaignTrigger(env.ctx, domain.CampaignTrigger{
		EngagementID: env.engID, Phase: domain.TriggerPhaseLive,
		Kind: domain.TriggerVictimTrigger, RunID: "run-1", NodeID: "node-1",
		DedupeKey:           "live:run-1:node-1:int-1",
		PayloadRedactedJSON: `{"milestone":"oast_interaction"}`,
	})
	require.NoError(t, err)
	require.Equal(t, id, id2)
	require.Len(t, env.triggers(), 1)
}

func TestLiveOASTTriggerDedupeAndRedaction(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = []string{policy.PackWebPhase2}
	})
	now := *h.now
	require.NoError(t, h.st.CreateCampaignState(h.ctx, domain.CampaignState{
		EngagementID: testEngagementID, State: domain.CampaignIterating,
		ConvergenceJSON: "{}", WaiverJSON: "{}", UpdatedAt: now,
	}))
	red := vault.NewRedactor()
	red.AddSecret("OastS3cret!")
	sender := &labFakeSender{}
	notify := &campaign.NotifyService{Store: h.st, Redactor: red, Sender: sender, Now: func() time.Time { return now }}
	h.eng.Redactor = red
	h.eng.Notifier = notify

	const token = "engine-oast-token-secret-xyz"
	var mu sync.Mutex
	pollBody := `{"data":[],"extra":[],"aes_key":"","tlddata":[]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/register":
			_, _ = w.Write([]byte(`{"message":"registration successful","capabilities":{}}`))
		case "/poll":
			mu.Lock()
			body := pollBody
			mu.Unlock()
			_, _ = w.Write([]byte(body))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	seedOASTIntelAllowlist(t, h.st, "127.0.0.1")
	svc, _ := newOASTEngineService(t, h)
	_, err := svc.UpdateConfig(h.ctx, oast.UpdateInput{
		Enabled: true, ServerURL: server.URL, AllowPrivate: true, Token: token,
	})
	require.NoError(t, err)
	h.eng.OAST = svc
	sandboxCalls := guardNoSandbox(h)

	run, node := newInternalRunNode(h, agents.RoleAnalyst)
	runApproved := func(args string) agents.ToolCallOutcome {
		t.Helper()
		call := internalToolCall(oasttools.ToolName, args)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
		require.NotEmpty(t, outcome.ApprovalID)
		require.NoError(t, h.st.DecideApproval(h.ctx, outcome.ApprovalID, domain.ApprovalApproved, "ok", *h.now))
		outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, outcome.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		return outcome
	}
	regOut := runApproved(`{"action":"register"}`)
	var reg map[string]any
	require.NoError(t, json.Unmarshal([]byte(regOut.Output), &reg))
	cid, _ := reg["correlation_id"].(string)
	require.NotEmpty(t, cid)

	interaction := map[string]any{
		"protocol":       "http",
		"unique-id":      "int-1",
		"full-id":        "int-1.oast.local",
		"raw-request":    "GET /OastS3cret! HTTP/1.1\r\nHost: callback",
		"raw-response":   "HTTP/1.1 200 OK",
		"remote-address": "127.0.0.1",
		"timestamp":      "2026-12-20T12:00:00Z",
	}
	rawInteraction, err := json.Marshal(interaction)
	require.NoError(t, err)
	encodedInteraction, err := json.Marshal([]string{string(rawInteraction)})
	require.NoError(t, err)
	mu.Lock()
	pollBody = `{"data":[],"extra":` + string(encodedInteraction) + `,"aes_key":"","tlddata":[]}`
	mu.Unlock()

	pollArgs := `{"action":"poll","correlation_id":"` + cid + `"}`
	out1 := runApproved(pollArgs)
	require.Contains(t, out1.Output, `"status":"oast_polled"`)
	trigs, err := h.st.ListCampaignTriggersByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Len(t, trigs, 1)
	trig := trigs[0]
	require.Equal(t, domain.TriggerPhaseLive, trig.Phase)
	require.Equal(t, domain.TriggerVictimTrigger, trig.Kind)
	require.Equal(t, run.ID, trig.RunID)
	require.Equal(t, node.ID, trig.NodeID)
	require.Equal(t, "live:"+run.ID+":"+node.ID+":int-1", trig.DedupeKey)
	require.NotContains(t, trig.PayloadRedactedJSON, "OastS3cret!")
	require.NotContains(t, trig.PayloadRedactedJSON, "raw-request")
	require.NotEmpty(t, trig.NotifiedAt)
	require.Equal(t, 1, sender.Calls())
	for _, text := range sender.Texts() {
		require.NotContains(t, text, "OastS3cret!")
	}
	var p map[string]any
	require.NoError(t, json.Unmarshal([]byte(trig.PayloadRedactedJSON), &p))
	require.Equal(t, "live", p["phase"])
	require.Equal(t, "victim_trigger", p["kind"])
	require.Equal(t, "oast_interaction", p["milestone"])
	require.Equal(t, "int-1", p["interaction_id"])

	// Polling the same interaction again dedupes and does not re-send.
	_ = runApproved(pollArgs)
	trigs, err = h.st.ListCampaignTriggersByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Len(t, trigs, 1)
	require.Equal(t, 1, sender.Calls())
	require.Equal(t, 0, *sandboxCalls, "OAST trigger hook must never touch the sandbox")

	// No secret leak in any event row.
	events, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Limit: 1000})
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "OastS3cret!")
	}
}
