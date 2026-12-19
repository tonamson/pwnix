package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/store"
	"rtresearch/internal/vault"
)

const (
	assistantToolTargetBytes = 24 << 10
	assistantToolHardBytes   = 32 << 10
)

// assistantTools dispatches the global assistant's read tools and its
// confirmation-gated action proposal tools. Proposal tools only persist a
// pending assistant_actions row; they never touch the sandbox, target network
// or operator action path. Each turn gets its own redactor clone so adding a
// secret cannot mutate the shared one.
type assistantTools struct {
	engine           *Engine
	threadID         string
	requestMessageID string
	contextJSON      string
	redactor         *vault.Redactor
}

func (t *assistantTools) Invoke(ctx context.Context, req agents.AssistantToolRequest) (agents.AssistantToolResult, error) {
	if t == nil || t.engine == nil || t.engine.Store == nil {
		return t.readError("unavailable"), nil
	}
	if err := ctx.Err(); err != nil {
		return agents.AssistantToolResult{}, err
	}
	if t.redactor == nil {
		t.redactor = t.engine.redactor().Clone()
	}
	switch req.Name {
	case "get_site_overview":
		return t.getSiteOverview(ctx, req.Args), nil
	case "get_usage_stats":
		return t.getUsageStats(ctx, req.Args), nil
	case "list_engagements":
		return t.listEngagements(ctx, req.Args), nil
	case "get_engagement":
		return t.getEngagement(ctx, req.Args), nil
	case "list_runs":
		return t.listRuns(ctx, req.Args), nil
	case "get_run":
		return t.getRun(ctx, req.Args), nil
	case "get_run_graph":
		return t.getRunGraph(ctx, req.Args), nil
	case "list_case_items":
		return t.listCaseItems(ctx, req.Args), nil
	case "list_findings":
		return t.listFindings(ctx, req.Args), nil
	case "get_finding":
		return t.getFinding(ctx, req.Args), nil
	case "list_reports":
		return t.listReports(ctx, req.Args), nil
	case "get_report_summary":
		return t.getReportSummary(ctx, req.Args), nil
	case "list_approvals":
		return t.listApprovals(ctx, req.Args), nil
	case "list_playbooks":
		return t.listPlaybooks(ctx, req.Args), nil
	case "list_attack_steps":
		return t.listAttackSteps(ctx, req.Args), nil
	case "get_topology":
		return t.getTopology(ctx, req.Args), nil
	case "list_tools":
		return t.listTools(ctx, req.Args), nil
	case "kb_search":
		return t.kbSearch(ctx, req.Args), nil
	case "kb_get":
		return t.kbGet(ctx, req.Args), nil
	case "kb_stats":
		return t.kbStats(ctx, req.Args), nil
	case "cve_curator_status":
		return t.cveCuratorStatus(ctx, req.Args), nil
	case "list_curator_runs":
		return t.listCuratorRuns(ctx, req.Args), nil
	case "cve_research_status":
		return t.cveResearchStatus(ctx, req.Args), nil
	case "list_audit_events":
		return t.listAuditEvents(ctx, req.Args), nil
	case "list_system_logs":
		return t.listSystemLogs(ctx, req.Args), nil
	case "list_vault_entries":
		return t.listVaultEntries(ctx, req.Args), nil
	case "list_loot":
		return t.listLoot(ctx, req.Args), nil
	case "list_providers":
		return t.listProviders(ctx, req.Args), nil
	case "list_lab_services":
		return t.listLabServices(ctx, req.Args), nil
	case "list_lab_settings":
		return t.listLabSettings(ctx, req.Args), nil
	case "list_cloud_settings":
		return t.listCloudSettings(ctx, req.Args), nil
	case "list_cloud_accounts":
		return t.listCloudAccounts(ctx, req.Args), nil
	case "list_cloud_credentials":
		return t.listCloudCredentials(ctx, req.Args), nil
	case "list_sessions":
		return t.listSessions(ctx, req.Args), nil
	case "get_policy_summary":
		return t.getPolicySummary(ctx, req.Args), nil
	case "list_rate_limits":
		return t.listRateLimits(ctx, req.Args), nil
	case "propose_create_engagement":
		return t.proposeCreateEngagement(ctx, req.Args)
	case "propose_update_engagement":
		return t.proposeUpdateEngagement(ctx, req.Args)
	case "propose_activate_engagement":
		return t.proposeEngagementStatus(ctx, req.Args, domain.AssistantActionEngagementActivate)
	case "propose_archive_engagement":
		return t.proposeEngagementStatus(ctx, req.Args, domain.AssistantActionEngagementArchive)
	case "propose_add_scope_rule":
		return t.proposeAddScopeRule(ctx, req.Args)
	case "propose_delete_scope_rule":
		return t.proposeDeleteScopeRule(ctx, req.Args)
	case "propose_update_policy":
		return t.proposeUpdatePolicy(ctx, req.Args)
	case "propose_start_run":
		return t.proposeStartRun(ctx, req.Args)
	case "propose_run_playbook":
		return t.proposeRunPlaybook(ctx, req.Args)
	case "propose_request_report":
		return t.proposeRequestReport(ctx, req.Args)
	case "propose_run_control":
		return t.proposeRunControl(ctx, req.Args)
	case "propose_cleanup":
		return t.proposeCleanup(ctx, req.Args)
	case "get_assistant_action":
		return t.getAssistantAction(ctx, req.Args), nil
	case "list_assistant_actions":
		return t.listAssistantActions(ctx, req.Args), nil
	default:
		return t.readError("invalid_argument"), nil
	}
}

func (t *assistantTools) readResult(v any) agents.AssistantToolResult {
	raw, err := t.boundedJSON(v, assistantToolHardBytes)
	if err != nil {
		return t.readError("unavailable")
	}
	redacted, err := t.redactPayload(raw)
	if err != nil || !json.Valid(redacted) {
		return t.readError("unavailable")
	}
	return agents.AssistantToolResult{Payload: redacted}
}

// readList trims a list response until it fits the target output budget. The
// tail is dropped and truncated/omitted_count describe the omitted rows.
func (t *assistantTools) readList(items []any, extra map[string]any) agents.AssistantToolResult {
	start := len(items)
	if start > 200 {
		start = 200
	}
	for n := start; n >= 0; n-- {
		payload := map[string]any{
			"data":  items[:n],
			"count": n,
		}
		for k, v := range extra {
			payload[k] = v
		}
		if n < len(items) {
			payload["truncated"] = true
			payload["omitted_count"] = len(items) - n
		}
		raw, err := t.boundedJSON(payload, assistantToolTargetBytes)
		if err == nil {
			if redacted, rerr := t.redactPayload(raw); rerr == nil && json.Valid(redacted) {
				return agents.AssistantToolResult{Payload: redacted}
			}
		}
	}
	return t.readError("unavailable")
}

func (t *assistantTools) readError(code string) agents.AssistantToolResult {
	raw, _ := json.Marshal(map[string]string{"error": code})
	return agents.AssistantToolResult{Payload: raw, IsError: true}
}

func (t *assistantTools) boundedJSON(v any, max int) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(raw) > max {
		return nil, fmt.Errorf("assistant tool payload exceeds %d bytes", max)
	}
	return raw, nil
}

// redactPayload redacts every JSON string value with the turn redactor. Map
// keys are structural and are never model-visible data, so they are preserved;
// only list_system_logs applies key redaction to parsed log entries.
func (t *assistantTools) redactPayload(raw []byte) ([]byte, error) {
	if t == nil || t.redactor == nil {
		return raw, nil
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, err
	}
	return json.Marshal(redactJSONValue(decoded, t.redactor))
}

func redactJSONValue(v any, redactor *vault.Redactor) any {
	switch value := v.(type) {
	case string:
		return redactor.RedactString(value)
	case []any:
		for i := range value {
			value[i] = redactJSONValue(value[i], redactor)
		}
		return value
	case map[string]any:
		for k, item := range value {
			value[k] = redactJSONValue(item, redactor)
		}
		return value
	default:
		return v
	}
}

// redactJSONKeysAndValues redacts both map keys and string values. It is used
// only for parsed system-log entries, whose field names come from log output
// rather than the assistant's stable JSON contract.
func redactJSONKeysAndValues(v any, redactor *vault.Redactor) any {
	switch value := v.(type) {
	case string:
		return redactor.RedactString(value)
	case []any:
		for i := range value {
			value[i] = redactJSONKeysAndValues(value[i], redactor)
		}
		return value
	case map[string]any:
		keys := make([]string, 0, len(value))
		for k := range value {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(value))
		used := make(map[string]bool, len(value))
		for _, k := range keys {
			key := redactor.RedactString(k)
			candidate := key
			for i := 2; used[candidate]; i++ {
				candidate = fmt.Sprintf("%s_%d", key, i)
			}
			used[candidate] = true
			out[candidate] = redactJSONKeysAndValues(value[k], redactor)
		}
		return out
	default:
		return v
	}
}

func (t *assistantTools) uiPath(kind, id string) string {
	id = strings.TrimSpace(id)
	if id == "" || strings.ContainsAny(id, "/\\?#") {
		return ""
	}
	switch kind {
	case "engagement":
		return "/engagements?id=" + id
	case "run":
		return "/runs?id=" + id
	case "finding":
		return "/findings?id=" + id
	case "report":
		return "/reports?report_id=" + id
	case "approval":
		return "/approvals?id=" + id
	case "vault":
		return "/vault?engagement_id=" + id
	case "playbook":
		return "/playbooks?id=" + id
	case "topology":
		return "/topology?engagement_id=" + id
	}
	return ""
}

func (t *assistantTools) storeError(err error) agents.AssistantToolResult {
	if errors.Is(err, store.ErrNotFound) {
		return t.readError("not_found")
	}
	return t.readError("unavailable")
}

// decodeArgs strictly decodes tool args: unknown fields, trailing data and
// null are rejected. Empty args mean an empty object.
func decodeArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return errors.New("args must be an object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

func effectiveLimit(limit *int, def, max int) (int, error) {
	if limit == nil {
		return def, nil
	}
	if *limit < 1 || *limit > max {
		return 0, fmt.Errorf("limit must be between 1 and %d", max)
	}
	return *limit, nil
}

func validID(id string) bool {
	id = strings.TrimSpace(id)
	return id != "" && len(id) <= 128
}

func validOptionalID(id string) bool {
	id = strings.TrimSpace(id)
	return id == "" || len(id) <= 128
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	utc := t.UTC()
	return &utc
}

// truncateBytes bounds a UTF-8 string by bytes without splitting a rune.
func truncateBytes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	cut := max - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if cut <= 0 {
		return ""
	}
	return s[:cut] + "..."
}
