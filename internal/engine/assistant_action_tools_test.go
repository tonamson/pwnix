package engine

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
	"pwnix/internal/vault"
)

const assistantActionThreadID = "thread-1"

func seedAssistantActionThread(t *testing.T, h *harness) {
	t.Helper()
	require.NoError(t, h.st.CreateAssistantThread(h.ctx, domain.AssistantThread{
		ID: assistantActionThreadID, Title: "Action thread", ContextJSON: `{"page_path":"/engagements","locale":"en"}`,
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}))
}

func seedAssistantActionRun(t *testing.T, h *harness, id, engagementID string, status domain.RunStatus) {
	t.Helper()
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: id, EngagementID: engagementID, Goal: "Validate the external web surface for " + engagementID,
		Origin: domain.OriginAPI, Status: status, ModelRoutingJSON: "{}", CreatedAt: *h.now,
	}))
}

func seedAssistantActionPlaybooks(t *testing.T, h *harness) {
	t.Helper()
	h.eng.Playbooks = playbooks.NewService(h.st, func() time.Time { return *h.now })
	_, err := h.eng.Playbooks.SyncCatalog(h.ctx)
	require.NoError(t, err)
}

func assistantThreadActionCount(t *testing.T, h *harness, threadID string) int {
	t.Helper()
	rows, err := h.st.ListAssistantActionsByThread(h.ctx, threadID, nil, 50)
	require.NoError(t, err)
	return len(rows)
}

func assistantActionByID(t *testing.T, h *harness, id string) *domain.AssistantAction {
	t.Helper()
	action, err := h.st.GetAssistantAction(h.ctx, id)
	require.NoError(t, err)
	return action
}

func assistantArgs(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	require.NoError(t, err)
	return string(raw)
}

func assistantPolicyArgsAllFields() map[string]any {
	return map[string]any{
		"engagement_id":                 testEngagementID,
		"approval_mode":                 "strict",
		"passive_sources_enabled":       []string{"crt.sh", "dns"},
		"allowed_packs_tools":           []string{"web-mvp"},
		"max_rate_per_min":              120,
		"auto_web_research":             true,
		"cve_watch_enabled":             true,
		"default_budget_tokens":         50000,
		"l3_gateway_enabled":            true,
		"l3_max_packets_per_second":     101,
		"l3_max_packet_burst":           102,
		"l3_max_connections_per_minute": 103,
		"l3_max_connection_burst":       104,
		"l3_max_concurrent":             5,
		"l3_dns_queries_per_minute":     105,
		"l3_dns_burst":                  106,
		"cloud_enabled":                 true,
		"phase3_enabled":                true,
		"lab_profiles":                  []string{"lab-cloud", "lab-isolated"},
		"campaign_rules_json":           `[]`,
		"caps_json":                     `{"max_actions":100}`,
		"step_up_classes_json":          `["credential_dump"]`,
		"allowed_capabilities_json":     `["l3_gateway"]`,
	}
}

func assistantRoutingArgs(count int) map[string]any {
	routing := map[string]any{}
	for i := 0; i < count; i++ {
		routing["role-"+twoDigits(i)] = map[string]any{
			"provider_profile_id": "provider-" + twoDigits(i),
			"model":               "model-" + twoDigits(i),
		}
	}
	return routing
}

func twoDigits(i int) string {
	if i < 10 {
		return "0" + string(rune('0'+i))
	}
	return string(rune('0'+i/10)) + string(rune('0'+i%10))
}

func assistantPlaybookParams(count int) map[string]string {
	params := make(map[string]string, count)
	for i := 0; i < count; i++ {
		params["param_"+twoDigits(i)] = "value-" + twoDigits(i)
	}
	return params
}

func assistantSummaryFieldKeys(t *testing.T, summaryJSON string) map[string]bool {
	t.Helper()
	var summary domain.AssistantActionSummary
	require.NoError(t, json.Unmarshal([]byte(summaryJSON), &summary))
	require.True(t, summary.Complete)
	keys := make(map[string]bool, len(summary.Fields))
	for _, field := range summary.Fields {
		keys[field.Key] = true
	}
	return keys
}

func TestAssistantActionProposalsCreatePendingCardsAndDoNotMutate(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAssistantActionThread(t, h)
	seedAssistantActionRun(t, h, "run-1", testEngagementID, domain.RunCompleted)
	seedAssistantActionPlaybooks(t, h)
	setLabEngagement(t, h)
	tools := newAssistantTools(t, h)
	tools.contextJSON = `{"page_path":"/engagements","locale":"en"}`

	engagementsBefore, err := h.st.ListEngagements(h.ctx)
	require.NoError(t, err)
	engagementBefore, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	scopeBefore, err := h.st.ListScopeRules(h.ctx, testEngagementID)
	require.NoError(t, err)
	policyBefore, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)
	runsBefore, err := h.st.ListRunsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)

	tests := []struct {
		name               string
		tool               string
		args               map[string]any
		actionType         string
		targetKey          string
		targetKind         string
		expectedFieldCount int
	}{
		{
			name: "create engagement", tool: "propose_create_engagement",
			args: map[string]any{
				"name": "New Campaign", "client": "Acme", "notes": "draft only",
				"profile": "web", "environment": "production", "trace_capture_mode": "metadata",
			},
			actionType: domain.AssistantActionEngagementCreate, targetKey: "engagement:new:new campaign",
			targetKind: domain.AssistantActionTargetEngagement, expectedFieldCount: 13,
		},
		{
			name: "update engagement", tool: "propose_update_engagement",
			args:       map[string]any{"engagement_id": testEngagementID, "name": "Updated Name", "notes": "updated notes"},
			actionType: domain.AssistantActionEngagementUpdate, targetKey: "engagement:" + testEngagementID,
			targetKind: domain.AssistantActionTargetEngagement, expectedFieldCount: 2,
		},
		{
			name: "activate engagement", tool: "propose_activate_engagement",
			args:       map[string]any{"engagement_id": testEngagementID},
			actionType: domain.AssistantActionEngagementActivate, targetKey: "engagement:" + testEngagementID,
			targetKind: domain.AssistantActionTargetEngagement, expectedFieldCount: 3,
		},
		{
			name: "archive engagement", tool: "propose_archive_engagement",
			args:       map[string]any{"engagement_id": testEngagementID},
			actionType: domain.AssistantActionEngagementArchive, targetKey: "engagement:" + testEngagementID,
			targetKind: domain.AssistantActionTargetEngagement, expectedFieldCount: 3,
		},
		{
			name: "add scope", tool: "propose_add_scope_rule",
			args: map[string]any{
				"engagement_id": testEngagementID, "type": "domain", "value": "New.Example", "ports": "443", "note": "new host",
			},
			actionType: domain.AssistantActionScopeAdd, targetKey: "scope:" + testEngagementID + ":domain:new.example:443",
			targetKind: domain.AssistantActionTargetScope, expectedFieldCount: 4,
		},
		{
			name: "delete scope", tool: "propose_delete_scope_rule",
			args:       map[string]any{"engagement_id": testEngagementID, "rule_id": "scope-1"},
			actionType: domain.AssistantActionScopeDelete, targetKey: "scope-rule:scope-1",
			targetKind: domain.AssistantActionTargetScope, expectedFieldCount: 4,
		},
		{
			name: "update policy", tool: "propose_update_policy",
			args:       assistantPolicyArgsAllFields(),
			actionType: domain.AssistantActionPolicyUpdate, targetKey: "engagement:" + testEngagementID,
			targetKind: domain.AssistantActionTargetPolicy, expectedFieldCount: 22,
		},
		{
			name: "start run", tool: "propose_start_run",
			args: map[string]any{
				"engagement_id": testEngagementID, "goal": "Find the external attack surface", "model_routing": assistantRoutingArgs(20),
			},
			actionType: domain.AssistantActionRunStart, targetKey: "run:new:" + testEngagementID,
			targetKind: domain.AssistantActionTargetRun, expectedFieldCount: 21,
		},
		{
			name: "run playbook", tool: "propose_run_playbook",
			args: map[string]any{
				"engagement_id": testEngagementID, "playbook": "ad-enumeration", "version": "1",
				"params": assistantPlaybookParams(50),
			},
			actionType: domain.AssistantActionPlaybookRun,
			targetKey:  "playbook:" + testEngagementID + ":ad-enumeration:1",
			targetKind: domain.AssistantActionTargetPlaybook, expectedFieldCount: 52,
		},
		{
			name: "request report", tool: "propose_request_report",
			args:       map[string]any{"run_id": "run-1"},
			actionType: domain.AssistantActionReportRequest, targetKey: "report:run-1",
			targetKind: domain.AssistantActionTargetReport, expectedFieldCount: 2,
		},
		{
			name: "run control", tool: "propose_run_control",
			args:       map[string]any{"run_id": "run-1", "action": "pause", "reason": "operator pause"},
			actionType: domain.AssistantActionRunControl, targetKey: "run-control:run-1",
			targetKind: domain.AssistantActionTargetRun, expectedFieldCount: 3,
		},
		{
			name: "cleanup", tool: "propose_cleanup",
			args:       map[string]any{"engagement_id": testEngagementID, "run_id": "run-1", "reason": "remove lab artifacts"},
			actionType: domain.AssistantActionCleanupPropose, targetKey: "cleanup:run-1",
			targetKind: domain.AssistantActionTargetCleanup, expectedFieldCount: 3,
		},
	}

	actionIDs := make([]string, 0, len(tests))
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := assistantThreadActionCount(t, h, assistantActionThreadID)
			payload, isErr := invokeAssistantTool(t, tools, tc.tool, assistantArgs(t, tc.args))
			require.False(t, isErr, payload)
			require.Equal(t, true, payload["confirmation_required"])
			require.Equal(t, false, payload["deduplicated"])
			actionID, _ := payload["action_id"].(string)
			require.NotEmpty(t, actionID)
			actionIDs = append(actionIDs, actionID)
			require.Equal(t, before+1, assistantThreadActionCount(t, h, assistantActionThreadID))

			action := assistantActionByID(t, h, actionID)
			require.Equal(t, tc.actionType, action.ActionType)
			require.Equal(t, tc.targetKey, action.TargetKey)
			require.Equal(t, domain.AssistantActionPending, action.Status)
			require.Equal(t, domain.HashAssistantActionPayload([]byte(action.PayloadJSON)), action.PayloadHash)
			require.Equal(t, `{"locale":"en","page_path":"/engagements"}`, action.ContextJSON)
			require.True(t, action.ExpiresAt.Equal(h.now.Add(domain.AssistantActionTTL)), action.ExpiresAt)
			require.True(t, json.Valid([]byte(action.SummaryJSON)))

			var summary domain.AssistantActionSummary
			require.NoError(t, json.Unmarshal([]byte(action.SummaryJSON), &summary))
			require.True(t, summary.Complete)
			require.Equal(t, tc.targetKind, summary.Target.Kind)
			require.Len(t, summary.Fields, tc.expectedFieldCount)
			require.NotEmpty(t, summary.Consequences)
		})
	}

	policyAction := assistantActionByID(t, h, actionIDs[6])
	policyKeys := assistantSummaryFieldKeys(t, policyAction.SummaryJSON)
	for _, key := range []string{
		"approval_mode", "passive_sources_enabled", "allowed_packs_tools", "max_rate_per_min",
		"auto_web_research", "cve_watch_enabled", "default_budget_tokens", "l3_gateway_enabled",
		"l3_max_packets_per_second", "l3_max_packet_burst", "l3_max_connections_per_minute",
		"l3_max_connection_burst", "l3_max_concurrent", "l3_dns_queries_per_minute",
		"l3_dns_burst", "cloud_enabled", "phase3_enabled", "lab_profiles",
		"campaign_rules_json", "caps_json", "step_up_classes_json", "allowed_capabilities_json",
	} {
		require.True(t, policyKeys[key], "policy summary missing %s", key)
	}
	runAction := assistantActionByID(t, h, actionIDs[7])
	runKeys := assistantSummaryFieldKeys(t, runAction.SummaryJSON)
	require.True(t, runKeys["goal"])
	for i := 0; i < 20; i++ {
		require.True(t, runKeys["model_routing.role-"+twoDigits(i)], "routing role %d missing", i)
	}
	playbookAction := assistantActionByID(t, h, actionIDs[8])
	playbookKeys := assistantSummaryFieldKeys(t, playbookAction.SummaryJSON)
	require.True(t, playbookKeys["playbook"])
	require.True(t, playbookKeys["version"])
	for i := 0; i < 50; i++ {
		require.True(t, playbookKeys["params.param_"+twoDigits(i)], "playbook param %d missing", i)
	}
	updateAction := assistantActionByID(t, h, actionIDs[1])
	require.Contains(t, updateAction.SummaryJSON, `"from":"Test Engagement"`)
	require.Contains(t, updateAction.SummaryJSON, `"to":"Updated Name"`)

	engagementsAfter, err := h.st.ListEngagements(h.ctx)
	require.NoError(t, err)
	engagementAfter, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	scopeAfter, err := h.st.ListScopeRules(h.ctx, testEngagementID)
	require.NoError(t, err)
	policyAfter, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)
	runsAfter, err := h.st.ListRunsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Equal(t, engagementsBefore, engagementsAfter)
	require.Equal(t, engagementBefore, engagementAfter)
	require.Equal(t, scopeBefore, scopeAfter)
	require.Equal(t, policyBefore, policyAfter)
	require.Equal(t, runsBefore, runsAfter)
	require.NotContains(t, engagementNames(engagementsAfter), "New Campaign")

	events, err := h.st.ListRecentEvents(h.ctx, nil, 200)
	require.NoError(t, err)
	proposalEvents := 0
	for _, event := range events {
		if event.Kind != "assistant_action_proposed" {
			continue
		}
		proposalEvents++
		require.Equal(t, assistantEventActorAssistant, event.ActorType)
		require.NotContains(t, event.PayloadJSON, "payload_json")
		require.NotContains(t, event.PayloadJSON, "summary")
		require.NotContains(t, event.PayloadJSON, "Find the external attack surface")
	}
	require.Equal(t, len(tests), proposalEvents)
}

func engagementNames(engagements []domain.Engagement) []string {
	out := make([]string, 0, len(engagements))
	for _, engagement := range engagements {
		out = append(out, engagement.Name)
	}
	return out
}

func TestAssistantActionProposalValidationFailuresCreateNoRows(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAssistantActionThread(t, h)
	seedAssistantActionRun(t, h, "run-1", testEngagementID, domain.RunCompleted)
	seedAssistantActionPlaybooks(t, h)

	now := *h.now
	require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
		ID: "eng-inactive", Name: "Inactive", Status: domain.EngagementDraft,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
		ID: "eng-expired", Name: "Expired", Status: domain.EngagementActive,
		ValidFrom: now.Add(-2 * time.Hour), ValidTo: now.Add(-time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-other", EngagementID: "eng-inactive", Type: domain.ScopeDomain,
		Value: "other.example", CreatedAt: now,
	}))
	seedAssistantActionRun(t, h, "run-other", "eng-inactive", domain.RunQueued)
	disabled, err := h.st.GetPlaybookByNameVersion(h.ctx, "ad-enumeration", "1")
	require.NoError(t, err)
	require.NoError(t, h.eng.Playbooks.SetEnabled(h.ctx, disabled.ID, false))

	tools := newAssistantTools(t, h)
	tests := []struct {
		name, tool string
		args       any
		code       string
	}{
		{"create empty name", "propose_create_engagement", map[string]any{}, "invalid_argument"},
		{"create bad date", "propose_create_engagement", map[string]any{"name": "Bad", "valid_from": "not-a-date"}, "invalid_argument"},
		{"update no fields", "propose_update_engagement", map[string]any{"engagement_id": testEngagementID}, "invalid_argument"},
		{"update missing", "propose_update_engagement", map[string]any{"engagement_id": "missing", "name": "x"}, "not_found"},
		{"activate missing", "propose_activate_engagement", map[string]any{"engagement_id": "missing"}, "not_found"},
		{"archive missing", "propose_archive_engagement", map[string]any{"engagement_id": "missing"}, "not_found"},
		{"scope invalid type", "propose_add_scope_rule", map[string]any{"engagement_id": testEngagementID, "type": "bogus", "value": "x"}, "invalid_argument"},
		{"scope missing engagement", "propose_add_scope_rule", map[string]any{"engagement_id": "missing", "type": "domain", "value": "x"}, "not_found"},
		{"scope delete cross engagement", "propose_delete_scope_rule", map[string]any{"engagement_id": testEngagementID, "rule_id": "scope-other"}, "not_found"},
		{"policy no fields", "propose_update_policy", map[string]any{"engagement_id": testEngagementID}, "invalid_argument"},
		{"policy negative", "propose_update_policy", map[string]any{"engagement_id": testEngagementID, "max_rate_per_min": -1}, "invalid_argument"},
		{"policy bad JSON", "propose_update_policy", map[string]any{"engagement_id": testEngagementID, "caps_json": "not-json"}, "invalid_argument"},
		{"run missing engagement", "propose_start_run", map[string]any{"engagement_id": "missing", "goal": "x"}, "not_found"},
		{"run inactive engagement", "propose_start_run", map[string]any{"engagement_id": "eng-inactive", "goal": "x"}, "unauthorized"},
		{"run expired engagement", "propose_start_run", map[string]any{"engagement_id": "eng-expired", "goal": "x"}, "unauthorized"},
		{"run empty goal", "propose_start_run", map[string]any{"engagement_id": testEngagementID, "goal": ""}, "invalid_argument"},
		{"run too many routes", "propose_start_run", map[string]any{"engagement_id": testEngagementID, "goal": "x", "model_routing": assistantRoutingArgs(21)}, "invalid_argument"},
		{"playbook missing", "propose_run_playbook", map[string]any{"engagement_id": testEngagementID, "playbook": "missing"}, "not_found"},
		{"playbook disabled", "propose_run_playbook", map[string]any{"engagement_id": testEngagementID, "playbook": "ad-enumeration", "version": "1"}, "invalid_argument"},
		{"playbook environment", "propose_run_playbook", map[string]any{"engagement_id": testEngagementID, "playbook": "ad-credential-access", "version": "1"}, "invalid_argument"},
		{"playbook inactive engagement", "propose_run_playbook", map[string]any{"engagement_id": "eng-inactive", "playbook": "ad-credential-access", "version": "1"}, "unauthorized"},
		{"playbook expired engagement", "propose_run_playbook", map[string]any{"engagement_id": "eng-expired", "playbook": "ad-credential-access", "version": "1"}, "unauthorized"},
		{"playbook too many params", "propose_run_playbook", map[string]any{"engagement_id": testEngagementID, "playbook": "ad-lateral-movement-lab", "version": "1", "params": assistantPlaybookParams(51)}, "invalid_argument"},
		{"playbook long value", "propose_run_playbook", map[string]any{"engagement_id": testEngagementID, "playbook": "ad-lateral-movement-lab", "version": "1", "params": map[string]string{"domain": strings.Repeat("x", 257)}}, "invalid_argument"},
		{"playbook secret param", "propose_run_playbook", map[string]any{"engagement_id": testEngagementID, "playbook": "ad-lateral-movement-lab", "version": "1", "params": map[string]string{"note": "password=supersecretvalue"}}, "invalid_argument"},
		{"report missing run", "propose_request_report", map[string]any{"run_id": "missing"}, "not_found"},
		{"control missing run", "propose_run_control", map[string]any{"run_id": "missing", "action": "pause"}, "not_found"},
		{"control bad action", "propose_run_control", map[string]any{"run_id": "run-1", "action": "reboot"}, "invalid_argument"},
		{"control long reason", "propose_run_control", map[string]any{"run_id": "run-1", "action": "pause", "reason": strings.Repeat("r", 301)}, "invalid_argument"},
		{"cleanup cross engagement", "propose_cleanup", map[string]any{"engagement_id": testEngagementID, "run_id": "run-other", "reason": "clean"}, "invalid_argument"},
		{"cleanup missing run", "propose_cleanup", map[string]any{"engagement_id": testEngagementID, "run_id": "missing", "reason": "clean"}, "not_found"},
		{"cleanup empty reason", "propose_cleanup", map[string]any{"engagement_id": testEngagementID, "run_id": "run-1", "reason": ""}, "invalid_argument"},
		{"get missing action", "get_assistant_action", map[string]any{"action_id": "missing"}, "not_found"},
		{"list invalid status", "list_assistant_actions", map[string]any{"status": "bogus"}, "invalid_argument"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := assistantThreadActionCount(t, h, assistantActionThreadID)
			payload, isErr := invokeAssistantTool(t, tools, tc.tool, assistantArgs(t, tc.args))
			require.True(t, isErr, payload)
			require.Equal(t, tc.code, payload["error"], payload)
			require.Equal(t, before, assistantThreadActionCount(t, h, assistantActionThreadID))
		})
	}
}

func TestAssistantActionProposalSummaryIncompleteCreatesNoRow(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAssistantActionThread(t, h)
	tools := newAssistantTools(t, h)

	largeJSON := `{"padding":"` + strings.Repeat("x", 1900) + `"}`
	largeList := make([]string, 50)
	for i := range largeList {
		largeList[i] = strings.Repeat(string(rune('a'+i%26)), 128)
	}
	args := map[string]any{
		"engagement_id": testEngagementID, "passive_sources_enabled": largeList,
		"allowed_packs_tools": largeList, "lab_profiles": []string{"lab-cloud"},
		"campaign_rules_json": largeJSON, "caps_json": largeJSON,
		"step_up_classes_json": largeJSON, "allowed_capabilities_json": largeJSON,
	}
	before := assistantThreadActionCount(t, h, assistantActionThreadID)
	payload, isErr := invokeAssistantTool(t, tools, "propose_update_policy", assistantArgs(t, args))
	require.True(t, isErr, payload)
	require.Equal(t, "invalid_argument", payload["error"])
	require.Equal(t, "summary_incomplete", payload["detail"])
	require.Equal(t, before, assistantThreadActionCount(t, h, assistantActionThreadID))
}

func TestAssistantActionProposalDedupeAndSupersede(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAssistantActionThread(t, h)
	tools := newAssistantTools(t, h)

	args := map[string]any{"name": "Duplicate Campaign", "notes": "same"}
	first, isErr := invokeAssistantTool(t, tools, "propose_create_engagement", assistantArgs(t, args))
	require.False(t, isErr, first)
	second, isErr := invokeAssistantTool(t, tools, "propose_create_engagement", assistantArgs(t, args))
	require.False(t, isErr, second)
	require.Equal(t, first["action_id"], second["action_id"])
	require.Equal(t, true, second["deduplicated"])
	require.Equal(t, 1, assistantThreadActionCount(t, h, assistantActionThreadID))

	changed := map[string]any{"name": "Duplicate Campaign", "notes": "different"}
	third, isErr := invokeAssistantTool(t, tools, "propose_create_engagement", assistantArgs(t, changed))
	require.False(t, isErr, third)
	require.NotEqual(t, first["action_id"], third["action_id"])
	require.Equal(t, false, third["deduplicated"])
	require.Equal(t, 2, assistantThreadActionCount(t, h, assistantActionThreadID))

	old := assistantActionByID(t, h, first["action_id"].(string))
	fresh := assistantActionByID(t, h, third["action_id"].(string))
	require.Equal(t, domain.AssistantActionSuperseded, old.Status)
	require.Equal(t, domain.AssistantActionPending, fresh.Status)
}

func TestAssistantActionReadToolsAreThreadScoped(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAssistantActionThread(t, h)
	require.NoError(t, h.st.CreateAssistantThread(h.ctx, domain.AssistantThread{
		ID: "thread-2", Title: "Other", ContextJSON: `{}`,
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}))
	tools := newAssistantTools(t, h)
	payload, isErr := invokeAssistantTool(t, tools, "propose_create_engagement", `{"name":"Scoped Campaign"}`)
	require.False(t, isErr, payload)
	actionID := payload["action_id"].(string)

	other := &assistantTools{engine: h.eng, threadID: "thread-2", requestMessageID: "message-2"}
	getOther, isErr := invokeAssistantTool(t, other, "get_assistant_action", assistantArgs(t, map[string]any{"action_id": actionID}))
	require.True(t, isErr)
	require.Equal(t, "not_found", getOther["error"])
	listOther, isErr := invokeAssistantTool(t, other, "list_assistant_actions", `{}`)
	require.False(t, isErr)
	require.Equal(t, float64(0), listOther["count"])

	getOwn, isErr := invokeAssistantTool(t, tools, "get_assistant_action", assistantArgs(t, map[string]any{"action_id": actionID}))
	require.False(t, isErr, getOwn)
	require.Equal(t, domain.AssistantActionEngagementCreate, getOwn["action_type"])
	require.NotContains(t, getOwn, "payload_json")
	listOwn, isErr := invokeAssistantTool(t, tools, "list_assistant_actions", `{"status":"pending"}`)
	require.False(t, isErr)
	require.Equal(t, float64(1), listOwn["count"])
	require.NotContains(t, listOwn, "payload_json")
	listed := listOwn["data"].([]any)
	require.Len(t, listed, 1)
	require.NotContains(t, listed[0], "payload_json")
	require.NotContains(t, listed[0], "payload_hash")
}

func TestAssistantActionProposalSecretMaterialIsRejected(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAssistantActionThread(t, h)
	seedAssistantActionRun(t, h, "run-1", testEngagementID, domain.RunCompleted)
	seedAssistantActionPlaybooks(t, h)
	setLabEngagement(t, h)
	redactor := vault.NewRedactor()
	redactor.AddSecret("supersecretvalue")
	h.eng.Redactor = redactor
	tools := newAssistantTools(t, h)

	cases := []struct {
		name, tool string
		args       any
	}{
		{"engagement notes", "propose_create_engagement", map[string]any{"name": "Secret Campaign", "notes": "password=supersecretvalue"}},
		{"policy JSON", "propose_update_policy", map[string]any{"engagement_id": testEngagementID, "caps_json": `{"token":"supersecretvalue"}`}},
		{"playbook params", "propose_run_playbook", map[string]any{"engagement_id": testEngagementID, "playbook": "ad-enumeration", "version": "1", "params": map[string]string{"note": "token=supersecretvalue"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := assistantThreadActionCount(t, h, assistantActionThreadID)
			payload, isErr := invokeAssistantTool(t, tools, tc.tool, assistantArgs(t, tc.args))
			require.True(t, isErr, payload)
			require.Equal(t, "invalid_argument", payload["error"])
			require.NotContains(t, payload, "supersecretvalue")
			require.Equal(t, before, assistantThreadActionCount(t, h, assistantActionThreadID))
		})
	}

	payload, isErr := invokeAssistantTool(t, tools, "propose_create_engagement", `{"name":"Clean Campaign","notes":"clean notes"}`)
	require.False(t, isErr, payload)
	action := assistantActionByID(t, h, payload["action_id"].(string))
	require.NotContains(t, action.PayloadJSON, "supersecretvalue")
	require.NotContains(t, action.SummaryJSON, "supersecretvalue")
	view, isErr := invokeAssistantTool(t, tools, "get_assistant_action", assistantArgs(t, map[string]any{"action_id": action.ID}))
	require.False(t, isErr, view)
	encoded, err := json.Marshal(view)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "supersecretvalue")
	require.NotContains(t, string(encoded), "payload_json")
}

func TestAssistantActionProposalNoConfirmOrExecuteTool(t *testing.T) {
	specs := agents.AssistantToolSpecs()
	require.Len(t, specs, 50)
	names := make(map[string]bool, len(specs))
	for _, spec := range specs {
		names[spec.Name] = true
	}
	for _, name := range []string{"confirm_assistant_action", "reject_assistant_action", "execute_assistant_action"} {
		require.False(t, names[name])
	}

	h := newHarness(t)
	h.seedAll(0)
	seedAssistantActionThread(t, h)
	tools := newAssistantTools(t, h)
	before := assistantThreadActionCount(t, h, assistantActionThreadID)
	payload, isErr := invokeAssistantTool(t, tools, "confirm_assistant_action", `{"action_id":"missing"}`)
	require.True(t, isErr)
	require.Equal(t, "invalid_argument", payload["error"])
	require.Equal(t, before, assistantThreadActionCount(t, h, assistantActionThreadID))
}

func TestAssistantActionProposalDisabledPlaybookRejected(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAssistantActionThread(t, h)
	seedAssistantActionPlaybooks(t, h)
	setLabEngagement(t, h)
	playbook, err := h.st.GetPlaybookByNameVersion(h.ctx, "ad-enumeration", "1")
	require.NoError(t, err)
	require.NoError(t, h.eng.Playbooks.SetEnabled(h.ctx, playbook.ID, false))
	tools := newAssistantTools(t, h)
	payload, isErr := invokeAssistantTool(t, tools, "propose_run_playbook", assistantArgs(t, map[string]any{
		"engagement_id": testEngagementID, "playbook": "ad-enumeration", "version": "1",
	}))
	require.True(t, isErr, payload)
	require.Equal(t, "invalid_argument", payload["error"])
	require.Zero(t, assistantThreadActionCount(t, h, assistantActionThreadID))
}

func TestAssistantActionProposalStoresNoPayloadInToolViews(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAssistantActionThread(t, h)
	tools := newAssistantTools(t, h)
	payload, isErr := invokeAssistantTool(t, tools, "propose_create_engagement", `{"name":"View Campaign","notes":"view notes"}`)
	require.False(t, isErr, payload)
	action := assistantActionByID(t, h, payload["action_id"].(string))
	require.Contains(t, action.PayloadJSON, "View Campaign")
	require.NotContains(t, payload, "payload_json")
	require.NotContains(t, payload, "payload_hash")
}

func TestAssistantActionProposalSecretCheckDecodesJSONEscapes(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAssistantActionThread(t, h)
	redactor := vault.NewRedactor()
	for _, secret := range []string{"a&b", "x<y", `q"z`, `p\q`, "role&secret"} {
		redactor.AddSecret(secret)
	}
	h.eng.Redactor = redactor
	tools := newAssistantTools(t, h)

	for _, notes := range []string{"a&b", "x<y", `q"z`, `p\q`} {
		t.Run("value "+notes, func(t *testing.T) {
			before := assistantThreadActionCount(t, h, assistantActionThreadID)
			payload, isErr := invokeAssistantTool(t, tools, "propose_create_engagement", assistantArgs(t, map[string]any{
				"name": "Escaped Secret", "notes": notes,
			}))
			require.True(t, isErr, payload)
			require.Equal(t, "invalid_argument", payload["error"])
			require.Equal(t, "secret_material", payload["detail"])
			require.Equal(t, before, assistantThreadActionCount(t, h, assistantActionThreadID))
		})
	}

	before := assistantThreadActionCount(t, h, assistantActionThreadID)
	payload, isErr := invokeAssistantTool(t, tools, "propose_start_run", assistantArgs(t, map[string]any{
		"engagement_id": testEngagementID,
		"goal":          "route secret check",
		"model_routing": map[string]any{
			"role&secret": map[string]any{"provider_profile_id": "provider-1", "model": "model-1"},
		},
	}))
	require.True(t, isErr, payload)
	require.Equal(t, "invalid_argument", payload["error"])
	require.Equal(t, "secret_material", payload["detail"])
	require.Equal(t, before, assistantThreadActionCount(t, h, assistantActionThreadID))
}

func TestAssistantActionProposalPlaybookParamKeysAreNotTrimmed(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAssistantActionThread(t, h)
	tools := newAssistantTools(t, h)

	base := func(params map[string]string) map[string]any {
		return map[string]any{
			"engagement_id": testEngagementID,
			"playbook":      "ad-enumeration",
			"version":       "1",
			"params":        params,
		}
	}
	cases := []struct {
		name   string
		params map[string]string
	}{
		{name: "whitespace and trimmed collision", params: map[string]string{" port ": "1", "port": "2"}},
		{name: "leading whitespace", params: map[string]string{" port": "1"}},
		{name: "trailing whitespace", params: map[string]string{"port ": "1"}},
		{name: "empty key", params: map[string]string{"": "1"}},
		{name: "too many", params: assistantPlaybookParams(51)},
		{name: "secret value", params: map[string]string{"note": "token=supersecretvalue"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := assistantThreadActionCount(t, h, assistantActionThreadID)
			payload, isErr := invokeAssistantTool(t, tools, "propose_run_playbook", assistantArgs(t, base(tc.params)))
			require.True(t, isErr, payload)
			require.Equal(t, "invalid_argument", payload["error"])
			require.Equal(t, "params_invalid", payload["detail"])
			require.Equal(t, before, assistantThreadActionCount(t, h, assistantActionThreadID))
		})
	}

	payload, isErr := invokeAssistantTool(t, tools, "propose_start_run", assistantArgs(t, map[string]any{
		"engagement_id": testEngagementID,
		"goal":          "routing whitespace",
		"model_routing": map[string]any{
			" role-1 ": map[string]any{"provider_profile_id": "provider-1", "model": "model-1"},
		},
	}))
	require.True(t, isErr, payload)
	require.Equal(t, "invalid_argument", payload["error"])
}

func TestAssistantCreateEngagementProposalUsesDefaultTraceCaptureMode(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAssistantActionThread(t, h)
	tools := newAssistantTools(t, h)
	require.NoError(t, h.st.PutSetting(h.ctx, domain.DefaultTraceCaptureModeSetting, "metadata", *h.now))

	for _, tc := range []struct {
		args map[string]any
		want domain.TraceCaptureMode
	}{
		{map[string]any{"name": "Defaulted"}, domain.TraceCaptureMetadata},
		{map[string]any{"name": "Explicit", "trace_capture_mode": "full"}, domain.TraceCaptureFull},
	} {
		payload, isErr := invokeAssistantTool(t, tools, "propose_create_engagement", assistantArgs(t, tc.args))
		require.False(t, isErr, payload)
		action := assistantActionByID(t, h, payload["action_id"].(string))
		var create domain.AssistantEngagementCreatePayload
		require.NoError(t, json.Unmarshal([]byte(action.PayloadJSON), &create))
		require.Equal(t, tc.want, create.TraceCaptureMode)
	}
}
