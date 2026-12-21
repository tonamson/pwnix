package engine

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/report"
)

func TestReporterNarratorWiresToolLessReporterAndSanitizesErrors(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	run := domain.Run{ID: "run-narr", EngagementID: testEngagementID, Goal: "narrate", Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: *h.now}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	var captured gateway.CallRequest
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		captured = req
		return gateway.CallResult{Text: "Persistence was not performed."}, nil
	}
	n := &ReporterNarrator{Agents: h.eng.Agents, Router: h.router, Store: h.st, Now: func() time.Time { return *h.now }}
	res, err := n.Narrate(h.ctx, report.NarrativeRequest{
		EngagementID: testEngagementID, RunID: run.ID, Profile: domain.ReportProfileClientRedteam,
		Language: "en", Digest: "DIGEST_SECRET_TOKEN", ValidationErrors: []string{"blocks[0]: VALIDATION_ERROR_TOKEN"}, Attempt: 2,
	})
	require.NoError(t, err)
	require.Contains(t, res.Narrative, "Persistence was not performed")
	require.Equal(t, agents.RoleReporter, captured.AgentRole)
	require.Empty(t, captured.Req.Tools)
	text := ""
	text += captured.Req.System
	for _, m := range captured.Req.Messages {
		for _, p := range m.Content {
			text += p.Text + p.Output + p.Arguments
		}
	}
	require.Contains(t, text, "<<<UNTRUSTED:")
	require.Contains(t, text, "DIGEST_SECRET_TOKEN")
	require.Contains(t, text, "VALIDATION_ERROR_TOKEN")
	require.NotContains(t, captured.Req.System, "DIGEST_SECRET_TOKEN")
	require.NotContains(t, captured.Req.System, "VALIDATION_ERROR_TOKEN")
	// Gateway error is sanitized and does not leak raw content.
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{}, errors.New("RAW_SECRET_GATEWAY_ERROR")
	}
	_, err = n.Narrate(h.ctx, report.NarrativeRequest{EngagementID: testEngagementID, RunID: run.ID, Profile: domain.ReportProfileAPTAttack, Language: "en", Digest: "x"})
	require.Error(t, err)
	require.False(t, strings.Contains(err.Error(), "RAW_SECRET_GATEWAY_ERROR"))
}
