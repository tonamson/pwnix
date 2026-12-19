package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/playbooks"
	"rtresearch/internal/policy"
	"rtresearch/internal/providers"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
)

func capsToolTurns(h *harness, t *testing.T, calls []providers.ToolCall, beforeCall func(n int)) {
	t.Helper()
	turn := 0
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon, agents.RoleExploit, agents.RoleAnalyst:
			if turn < len(calls) {
				if beforeCall != nil {
					beforeCall(turn)
				}
				call := calls[turn]
				turn++
				return gateway.CallResult{ToolCalls: []providers.ToolCall{call}}, nil
			}
			return gateway.CallResult{Text: workerReportJSON(t)}, nil
		case agents.RoleVerifier:
			return gateway.CallResult{Text: reportJSON(t, "verified", []string{"ok"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "done"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
}

func TestCapsEnforcedAtPlaybookDispatch(t *testing.T) {
	t.Run("actions cap blocks the second sandbox call", func(t *testing.T) {
		h := playbookHarness(t)
		upsertTestPlaybook(t, h, "test-caps-actions", "lab", []playbooks.PlaybookTechnique{nmapTechnique("Caps scan")})
		seedCapsPolicy(t, h, `{"max_actions":1}`)
		capsToolTurns(h, t, []providers.ToolCall{
			{ID: "c1", Name: "nmap_scan", Arguments: `{"targets":["10.0.0.10"],"ports":"445"}`},
			{ID: "c2", Name: "nmap_scan", Arguments: `{"targets":["10.0.0.10"],"ports":"445"}`},
		}, nil)
		var sandboxCalls int
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
			sandboxCalls++
			return toolCallWithArtifact(fmt.Sprintf("caps-%d", idx), req.RunID, req.NodeID, req.ToolName), nil
		}
		run, _, err := h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-caps-actions", "", "{}", domain.OriginAPI)
		require.NoError(t, err)
		require.NoError(t, handleRunJob(t, h))
		h.requireRunStatus(run.ID, domain.RunPaused)
		require.Equal(t, 1, sandboxCalls)
		count, err := h.st.GetCapCounter(h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, 1, count)
		payload := findEventPayload(t, h.events(run.ID), "cap_reached")
		require.Equal(t, domain.CapMetricActions, payload["metric"])
		require.Equal(t, float64(1), payload["limit"])
	})

	t.Run("hosts cap blocks a second distinct target", func(t *testing.T) {
		h := playbookHarness(t)
		seedTopologyAsset(t, h, "dc2", "10.0.0.11")
		upsertTestPlaybook(t, h, "test-caps-hosts", "lab", []playbooks.PlaybookTechnique{nmapTechnique("Host caps scan")})
		seedCapsPolicy(t, h, `{"max_hosts":1}`)
		capsToolTurns(h, t, []providers.ToolCall{
			{ID: "h1", Name: "nmap_scan", Arguments: `{"targets":["10.0.0.10"],"ports":"445"}`},
			{ID: "h2", Name: "nmap_scan", Arguments: `{"targets":["10.0.0.11"],"ports":"445"}`},
		}, nil)
		var sandboxCalls int
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
			sandboxCalls++
			return toolCallWithArtifact(fmt.Sprintf("host-%d", idx), req.RunID, req.NodeID, req.ToolName), nil
		}
		run, _, err := h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-caps-hosts", "", "{}", domain.OriginAPI)
		require.NoError(t, err)
		require.NoError(t, handleRunJob(t, h))
		h.requireRunStatus(run.ID, domain.RunPaused)
		require.Equal(t, 1, sandboxCalls)
		payload := findEventPayload(t, h.events(run.ID), "cap_reached")
		require.Equal(t, domain.CapMetricHosts, payload["metric"])
	})

	t.Run("domain-only bloodhound args count toward hosts cap", func(t *testing.T) {
		h := playbookHarness(t)
		seedCapsPolicy(t, h, `{"max_hosts":1}`)
		run, node := newInternalRunNode(h, agents.RoleExploit)
		input, err := json.Marshal(workerNodeInput{
			Instructions: "collect domain data", SuccessCriteria: "done",
			PlaybookNode: true, AllowedTools: []string{"bloodhound_collect"},
			PlaybookContext: map[string]string{"technique_id": "T1087.002", "tactic": "discovery"},
		})
		require.NoError(t, err)
		node.InputJSON = string(input)
		require.NoError(t, h.st.UpdateNode(h.ctx, *node))
		var sandboxCalls int
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
			sandboxCalls++
			return toolCallWithArtifact(fmt.Sprintf("domain-%d", idx), req.RunID, req.NodeID, req.ToolName), nil
		}
		first := providers.ToolCall{ID: "d1", Name: "bloodhound_collect", Arguments: `{"domain":"acme.test","collection":"default","zip":false,"credential_ref":"cred-1"}`}
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, first, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		second := providers.ToolCall{ID: "d2", Name: "bloodhound_collect", Arguments: `{"domain":"evil.test","collection":"default","zip":false,"credential_ref":"cred-1"}`}
		_, err = h.eng.executeToolCall(h.ctx, run, node, second, "nonce", "")
		require.ErrorIs(t, err, errPaused)
		require.Equal(t, 1, sandboxCalls, "second domain must be blocked before the sandbox")
		count, cerr := h.st.GetCapCounter(h.ctx, testEngagementID, run.ID, domain.CapMetricHosts)
		require.NoError(t, cerr)
		require.Equal(t, 1, count)
		payload := findEventPayload(t, h.events(run.ID), "cap_reached")
		require.Equal(t, domain.CapMetricHosts, payload["metric"])
	})

	t.Run("accounts cap blocks a second credential_ref", func(t *testing.T) {
		h := playbookHarness(t)
		upsertTestPlaybook(t, h, "test-caps-accounts", "lab", []playbooks.PlaybookTechnique{{
			ID: "T1021.006", Tactic: "lateral-movement", Name: "Windows Remote Management",
			NodeRole: agents.RoleExploit, Title: "WinRM lateral movement",
			Instructions: "Run the allowlisted WinRM command.", ToolAllowlist: []string{"winrm_powershell"},
			Inputs: map[string]any{"target": "10.0.0.10", "script": "whoami", "credential_ref": "{{credential_ref}}"},
			Risk:   "medium", ApprovalHint: "none", Verification: "command output recorded",
		}})
		seedCapsPolicy(t, h, `{"max_accounts":1}`)
		capsToolTurns(h, t, []providers.ToolCall{
			{ID: "a1", Name: "winrm_powershell", Arguments: `{"target":"10.0.0.10","script":"whoami","credential_ref":"cred-1"}`},
			{ID: "a2", Name: "winrm_powershell", Arguments: `{"target":"10.0.0.10","script":"whoami","credential_ref":"cred-2"}`},
		}, nil)
		var sandboxCalls int
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
			sandboxCalls++
			return toolCallWithArtifact(fmt.Sprintf("acct-%d", idx), req.RunID, req.NodeID, req.ToolName), nil
		}
		run, _, err := h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-caps-accounts", "", `{"credential_ref":"cred-1"}`, domain.OriginAPI)
		require.NoError(t, err)
		require.NoError(t, handleRunJob(t, h))
		h.requireRunStatus(run.ID, domain.RunPaused)
		require.Equal(t, 1, sandboxCalls)
		payload := findEventPayload(t, h.events(run.ID), "cap_reached")
		require.Equal(t, domain.CapMetricAccounts, payload["metric"])
	})

	t.Run("time box emits cap_reached before the sandbox call", func(t *testing.T) {
		h := playbookHarness(t)
		upsertTestPlaybook(t, h, "test-caps-time", "lab", []playbooks.PlaybookTechnique{nmapTechnique("Time box scan")})
		seedCapsPolicy(t, h, `{"time_box_minutes":1}`)
		capsToolTurns(h, t, []providers.ToolCall{{
			ID: "t1", Name: "nmap_scan", Arguments: `{"targets":["10.0.0.10"],"ports":"445"}`,
		}}, func(n int) {
			*h.now = h.now.Add(2 * time.Minute)
		})
		var sandboxCalls int
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
			sandboxCalls++
			return toolCallWithArtifact("time-1", req.RunID, req.NodeID, req.ToolName), nil
		}
		run, _, err := h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-caps-time", "", "{}", domain.OriginAPI)
		require.NoError(t, err)
		require.NoError(t, handleRunJob(t, h))
		h.requireRunStatus(run.ID, domain.RunPaused)
		require.Equal(t, 0, sandboxCalls)
		payload := findEventPayload(t, h.events(run.ID), "cap_reached")
		require.Equal(t, domain.CapMetricTimeBox, payload["metric"])
	})

	t.Run("counter store error fails dispatch closed", func(t *testing.T) {
		h := playbookHarness(t)
		upsertTestPlaybook(t, h, "test-caps-broken", "lab", []playbooks.PlaybookTechnique{nmapTechnique("Broken caps scan")})
		h.eng.Caps = &policy.CapTracker{Store: nil}
		_, _, err := h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-caps-broken", "", "{}", domain.OriginAPI)
		require.Error(t, err)
		evs, lerr := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: "cap_counter_error", Limit: 5})
		require.NoError(t, lerr)
		require.NotEmpty(t, evs)
	})
}
