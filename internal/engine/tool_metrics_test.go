package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/impactmax"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const h9MetricSecretSentinel = "METRIC_SECRET_SENTINEL_4c2a"

func h9MetricEvents(t *testing.T, h *harness, runID string) []domain.Event {
	t.Helper()
	evs, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{RunID: runID, Kind: EventKindToolMetric, Limit: 1000})
	require.NoError(t, err)
	return evs
}

func h9AssertMetricEventSafe(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	require.Equal(t, EventKindToolMetric, ev.Kind)
	require.Equal(t, domain.EventActorTool, ev.ActorType)
	require.NotContains(t, ev.PayloadJSON, h9MetricSecretSentinel)
	require.NotContains(t, ev.PayloadJSON, "raw-output-SENTINEL")
	require.NotContains(t, ev.PayloadJSON, "raw-args-SENTINEL")
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	require.Equal(t, ToolMetricsSchemaVersion, payload["schema_version"])
	allowed := map[string]bool{
		"schema_version": true, "metric": true, "tool": true, "role": true,
		"outcome": true, "error_code": true, "retryable": true, "truncated": true,
		"provenance_linked": true, "invocation_id": true, "approval_id": true,
		"approval_kind": true, "artifact_refs": true, "evidence_refs": true,
	}
	for key := range payload {
		require.True(t, allowed[key], "unexpected metric payload field %q", key)
	}
	metric, _ := payload["metric"].(string)
	require.Contains(t, []string{
		ToolMetricSuccess, ToolMetricError, ToolMetricApprovalPause,
		ToolMetricLoopStop, ToolMetricEvidenceBound, ToolMetricTruncated,
		ToolMetricArtifact,
	}, metric)
	return payload
}

func TestToolMetricsSuccessErrorApprovalLoopEvidenceTruncatedCounts(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		name := fmt.Sprintf("metrics_success_%d", internalToolTestSeq.Add(1))
		registerProtocolTool(t, h, name, policy.ToolMeta{Risk: "low"}, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: `{"ok":true}`}, nil
		})
		run, node := newInternalRunNode(h, agents.RoleRecon)
		out, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"raw-args-SENTINEL"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
		snap := h.eng.ToolMetrics()
		require.Equal(t, ToolMetricsSchemaVersion, snap.SchemaVersion)
		require.Equal(t, 1, snap.Total.Success)
		require.Equal(t, 0, snap.Total.Error)
		require.Equal(t, 0, snap.Total.ApprovalPause)
		require.Equal(t, 0, snap.Total.LoopStop)
		require.Equal(t, 1, snap.ByTool[name].Success)
		require.Empty(t, snap.ErrorsByCode)
		evs := h9MetricEvents(t, h, run.ID)
		require.Len(t, evs, 1)
		payload := h9AssertMetricEventSafe(t, evs[0])
		require.Equal(t, ToolMetricSuccess, payload["metric"])
		require.Equal(t, name, payload["tool"])
		require.Equal(t, agents.RoleRecon, payload["role"])
		require.Equal(t, agents.ToolStatusDone, payload["outcome"])
		require.NotEmpty(t, payload["invocation_id"])
		agg, err := AggregateToolMetrics(h.events(run.ID))
		require.NoError(t, err)
		require.Equal(t, snap, agg)
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("error error_code and retryable", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		h.eng.Redactor = vault.NewRedactor()
		h.eng.Redactor.AddSecret(h9MetricSecretSentinel)
		name := fmt.Sprintf("metrics_error_%d", internalToolTestSeq.Add(1))
		registerProtocolTool(t, h, name, policy.ToolMeta{Risk: "low"}, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{}, errors.New("failure timeout " + h9MetricSecretSentinel)
		})
		run, node := newInternalRunNode(h, agents.RoleRecon)
		out, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"raw-args-SENTINEL"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusFailed, out.Status)
		snap := h.eng.ToolMetrics()
		require.Equal(t, 1, snap.Total.Error)
		require.Equal(t, 0, snap.Total.Success)
		require.Equal(t, 1, snap.ByTool[name].Error)
		require.NotEmpty(t, out.ErrorCode)
		require.Equal(t, 1, snap.ErrorsByCode[out.ErrorCode])
		evs := h9MetricEvents(t, h, run.ID)
		require.Len(t, evs, 1)
		payload := h9AssertMetricEventSafe(t, evs[0])
		require.Equal(t, ToolMetricError, payload["metric"])
		require.Equal(t, out.ErrorCode, payload["error_code"])
		require.Equal(t, out.Retryable, payload["retryable"])
		agg, err := AggregateToolMetrics(h.events(run.ID))
		require.NoError(t, err)
		require.Equal(t, snap, agg)
		for _, ev := range h.events(run.ID) {
			require.NotContains(t, ev.PayloadJSON, h9MetricSecretSentinel)
		}
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("approval pause then approved resume success", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		name := fmt.Sprintf("metrics_approval_%d", internalToolTestSeq.Add(1))
		registerProtocolTool(t, h, name, policy.ToolMeta{Risk: "low", RequiresApproval: true}, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: `{"approved":true}`}, nil
		})
		run, node := newInternalRunNode(h, agents.RoleRecon)
		call := internalToolCall(name, `{"note":"raw-args-SENTINEL"}`)
		pending, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, pending.Status, pending.Error)
		require.NotEmpty(t, pending.ApprovalID)
		snap := h.eng.ToolMetrics()
		require.Equal(t, 1, snap.Total.ApprovalPause)
		require.Equal(t, 0, snap.Total.Success)
		require.Equal(t, 0, snap.Total.Error)
		require.Equal(t, 1, snap.ByTool[name].ApprovalPause)
		evs := h9MetricEvents(t, h, run.ID)
		require.Len(t, evs, 1)
		payload := h9AssertMetricEventSafe(t, evs[0])
		require.Equal(t, ToolMetricApprovalPause, payload["metric"])
		require.Equal(t, string(domain.ApprovalKindToolInvocation), payload["approval_kind"])
		require.Equal(t, pending.ApprovalID, payload["approval_id"])

		require.NoError(t, h.st.DecideApproval(h.ctx, pending.ApprovalID, domain.ApprovalApproved, "ok", *h.now))
		resumed, err := h.eng.executeApprovedToolCall(h.ctx, run, node, call, pending.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, resumed.Status, resumed.Error)
		snap = h.eng.ToolMetrics()
		require.Equal(t, 1, snap.Total.ApprovalPause)
		require.Equal(t, 1, snap.Total.Success)
		require.Equal(t, 2, len(h9MetricEvents(t, h, run.ID)))
		agg, err := AggregateToolMetrics(h.events(run.ID))
		require.NoError(t, err)
		require.Equal(t, snap, agg)
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("loop stop duplicate guard", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		name := fmt.Sprintf("metrics_loop_%d", internalToolTestSeq.Add(1))
		registerProtocolTool(t, h, name, policy.ToolMeta{Risk: "low"}, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: `{"ok":true}`}, nil
		})
		run, node := newInternalRunNode(h, agents.RoleRecon)
		call := internalToolCall(name, `{"note":"raw-args-SENTINEL"}`)
		for i := 0; i < 2; i++ {
			out, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
		}
		dup, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, dup.Status)
		require.Equal(t, "duplicate_tool_call", dup.ErrorCode)
		snap := h.eng.ToolMetrics()
		require.Equal(t, 2, snap.Total.Success)
		require.Equal(t, 1, snap.Total.LoopStop)
		require.Equal(t, 0, snap.Total.Error)
		require.Equal(t, 1, snap.ByTool[name].LoopStop)
		evs := h9MetricEvents(t, h, run.ID)
		require.Len(t, evs, 3)
		last := h9AssertMetricEventSafe(t, evs[len(evs)-1])
		require.Equal(t, ToolMetricLoopStop, last["metric"])
		require.Equal(t, "duplicate_tool_call", last["error_code"])
		require.Equal(t, false, last["retryable"])
		agg, err := AggregateToolMetrics(h.events(run.ID))
		require.NoError(t, err)
		require.Equal(t, snap, agg)
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("evidence-bound provenance success and truncated artifact", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		arts := &artifacts.Store{Records: h.st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return *h.now }}
		h.eng.Artifacts = arts
		run, node := newInternalRunNode(h, agents.RoleRecon)
		art, err := arts.Put(h.ctx, run.ID, "tool:metrics-artifact-source", domain.ArtifactUntrusted, "text/plain", []byte("artifact result payload"))
		require.NoError(t, err)
		name := fmt.Sprintf("metrics_evidence_%d", internalToolTestSeq.Add(1))
		registerProtocolTool(t, h, name, policy.ToolMeta{Risk: "low"}, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: `{"ok":true}`, ArtifactIDs: []string{art.ID}, EvidenceIDs: []string{"ev-metric-1"}}, nil
		})
		out, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"raw-args-SENTINEL"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
		require.Contains(t, out.ArtifactRefs, art.ID)
		snap := h.eng.ToolMetrics()
		require.Equal(t, 1, snap.Total.Success)
		require.Equal(t, 1, snap.Total.EvidenceBound)
		require.Equal(t, 1, snap.Total.Artifact)
		require.Equal(t, 0, snap.Total.Truncated)
		require.Equal(t, 1, snap.ByTool[name].EvidenceBound)
		require.Equal(t, 1, snap.ByTool[name].Artifact)
		var sawEvidence, sawArtifact bool
		for _, ev := range h9MetricEvents(t, h, run.ID) {
			payload := h9AssertMetricEventSafe(t, ev)
			switch payload["metric"] {
			case ToolMetricEvidenceBound:
				sawEvidence = true
				require.Equal(t, true, payload["provenance_linked"])
				require.Contains(t, payload["artifact_refs"], art.ID)
				require.Contains(t, payload["evidence_refs"], "ev-metric-1")
			case ToolMetricArtifact:
				sawArtifact = true
				require.Contains(t, payload["artifact_refs"], art.ID)
			}
		}
		require.True(t, sawEvidence)
		require.True(t, sawArtifact)
		agg, err := AggregateToolMetrics(h.events(run.ID))
		require.NoError(t, err)
		require.Equal(t, snap, agg)

		// Oversized output is bounded, marked truncated and stored as an
		// artifact; the metric records truncated + artifact flags only.
		h2 := newHarness(t)
		seedIntelPolicy(t, h2, nil)
		arts2 := &artifacts.Store{Records: h2.st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return *h2.now }}
		h2.eng.Artifacts = arts2
		bigName := fmt.Sprintf("metrics_truncated_%d", internalToolTestSeq.Add(1))
		registerProtocolTool(t, h2, bigName, policy.ToolMeta{Risk: "low"}, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: "raw-output-SENTINEL " + strings.Repeat("Z", DefaultToolResultMaxBytes+1024)}, nil
		})
		bigRun, bigNode := newInternalRunNode(h2, agents.RoleRecon)
		bigOut, err := h2.eng.executeToolCall(h2.ctx, bigRun, bigNode, internalToolCall(bigName, `{"note":"raw-args-SENTINEL"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, bigOut.Status, bigOut.Error)
		require.True(t, bigOut.Truncated)
		require.NotEmpty(t, bigOut.ArtifactRefs)
		bigSnap := h2.eng.ToolMetrics()
		require.Equal(t, 1, bigSnap.Total.Success)
		require.Equal(t, 1, bigSnap.Total.Truncated)
		require.Equal(t, 1, bigSnap.Total.Artifact)
		require.Equal(t, 1, bigSnap.ByTool[bigName].Truncated)
		bigAgg, err := AggregateToolMetrics(h2.events(bigRun.ID))
		require.NoError(t, err)
		require.Equal(t, bigSnap, bigAgg)
		require.NoError(t, h2.st.VerifyEventChain(h2.ctx))
	})
}

func TestToolMetricsNoDuplicateA7ScorecardAndDurableAggregation(t *testing.T) {
	// A7's Scorecard schema is intentionally unchanged; engine tool metrics are
	// a separate operational read-model/event stream for future A7/U6 use.
	scJSON, err := impactmax.MarshalScorecard(impactmax.Scorecard{})
	require.NoError(t, err)
	var scorecard map[string]any
	require.NoError(t, json.Unmarshal(scJSON, &scorecard))
	require.ElementsMatch(t, []string{
		"iterations", "actions", "verified_impact", "candidate_impact",
		"verified_chains", "attack_coverage", "time_to_impact", "interventions",
		"cleanup_attestation_complete", "fake_claim_rejects", "loop_stalls",
		"budget_exhausted", "live_skips",
	}, h9MapKeys(scorecard))
	for key := range scorecard {
		require.False(t, strings.HasPrefix(key, "tool_"), "A7 scorecard must not duplicate tool metrics")
	}

	// Engine snapshot/event kinds are distinct from the A7 planner ledger event
	// family; consumers can aggregate tool metrics without changing scorecard
	// fields. Mapping: tool_approval_pause is operationally related to A7
	// interventions and tool_loop_stop to A7 loop_stalls, but A7 derives
	// scorecard values from impactplanner ledger records only.
	require.Equal(t, "tool_metric", EventKindToolMetric)
	require.NotEqual(t, "impact_planner_iteration", EventKindToolMetric)
	snapJSON, err := json.Marshal(ToolMetricsSnapshot{SchemaVersion: ToolMetricsSchemaVersion})
	require.NoError(t, err)
	var snapMap map[string]any
	require.NoError(t, json.Unmarshal(snapJSON, &snapMap))
	for key := range scorecard {
		require.NotContains(t, snapMap, key, "engine tool metrics must not duplicate A7 scorecard field %s", key)
	}
	require.NotContains(t, snapMap, "tool_approval_pause")
	require.Contains(t, snapMap, "total")
	require.Contains(t, snapMap, "by_tool")

	// Durable aggregation is bounded and deterministic; non-metric events are
	// ignored and malformed metric events fail closed.
	evs := []domain.Event{
		{Kind: "tool_result", PayloadJSON: `{"tool_name":"x"}`},
		{Kind: EventKindToolMetric, PayloadJSON: `{"schema_version":"` + ToolMetricsSchemaVersion + `","metric":"tool_success","tool":"alpha","role":"recon","outcome":"done"}`},
		{Kind: EventKindToolMetric, PayloadJSON: `{"schema_version":"` + ToolMetricsSchemaVersion + `","metric":"tool_error","tool":"alpha","role":"recon","outcome":"failed","error_code":"tool_error","retryable":false}`},
		{Kind: EventKindToolMetric, PayloadJSON: `{"schema_version":"` + ToolMetricsSchemaVersion + `","metric":"tool_error","tool":"beta","role":"exploit","outcome":"failed","error_code":"scope_denied","retryable":false}`},
	}
	agg, err := AggregateToolMetrics(evs)
	require.NoError(t, err)
	require.Equal(t, 1, agg.Total.Success)
	require.Equal(t, 2, agg.Total.Error)
	require.Equal(t, 1, agg.ErrorsByCode["tool_error"])
	require.Equal(t, 1, agg.ErrorsByCode["scope_denied"])
	require.Equal(t, 1, agg.ByTool["alpha"].Success)
	require.Equal(t, 1, agg.ByTool["alpha"].Error)
	require.Equal(t, 1, agg.ByTool["beta"].Error)
	agg2, err := AggregateToolMetrics(append([]domain.Event(nil), evs...))
	require.NoError(t, err)
	require.Equal(t, agg, agg2)

	_, err = AggregateToolMetrics([]domain.Event{{Kind: EventKindToolMetric, PayloadJSON: `{`}})
	require.Error(t, err)
	_, err = AggregateToolMetrics([]domain.Event{{Kind: EventKindToolMetric, PayloadJSON: `{"schema_version":"bad","metric":"tool_success"}`}})
	require.Error(t, err)
	_, err = AggregateToolMetrics([]domain.Event{{Kind: EventKindToolMetric, PayloadJSON: `{"schema_version":"` + ToolMetricsSchemaVersion + `","metric":"unknown_metric"}`}})
	require.Error(t, err)
}

func h9MapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for key := range m {
		out = append(out, key)
	}
	return out
}

// Ensure the test helper constants stay linked to the engine metric constants.
var _ = []string{
	ToolMetricSuccess, ToolMetricError, ToolMetricApprovalPause,
	ToolMetricLoopStop, ToolMetricEvidenceBound, ToolMetricTruncated,
	ToolMetricArtifact,
}
