package engine

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/report"
	"rtresearch/internal/store"
	"rtresearch/internal/toolcatalog"
)

type assistantEngagementSummary struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Client       string     `json:"client"`
	ContractRef  string     `json:"contract_ref"`
	AuthorizedBy string     `json:"authorized_by"`
	Status       string     `json:"status"`
	ValidFrom    *time.Time `json:"valid_from,omitempty"`
	ValidTo      *time.Time `json:"valid_to,omitempty"`
	Authorized   bool       `json:"authorized"`
	Profile      string     `json:"profile"`
	Environment  string     `json:"environment"`
	NotesExcerpt string     `json:"notes_excerpt,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

func assistantSummarizeEngagement(e domain.Engagement, now time.Time) assistantEngagementSummary {
	e = e.Normalize()
	return assistantEngagementSummary{
		ID:           e.ID,
		Name:         e.Name,
		Client:       e.Client,
		ContractRef:  e.ContractRef,
		AuthorizedBy: e.AuthorizedBy,
		Status:       string(e.Status),
		ValidFrom:    optTime(e.ValidFrom),
		ValidTo:      optTime(e.ValidTo),
		Authorized:   e.Authorized(now),
		Profile:      string(e.Profile),
		Environment:  string(e.Environment),
		NotesExcerpt: truncateBytes(e.Notes, 1024),
		CreatedAt:    e.CreatedAt.UTC(),
		UpdatedAt:    e.UpdatedAt.UTC(),
	}
}

func (t *assistantTools) now() time.Time {
	if t.engine != nil && t.engine.Now != nil {
		return t.engine.Now().UTC()
	}
	return time.Now().UTC()
}

func (t *assistantTools) getSiteOverview(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct{}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	counts, err := t.engine.Store.AssistantSiteCounts(ctx)
	if err != nil {
		return t.storeError(err)
	}
	runsByStatus, err := t.engine.Store.CountRunsByStatus(ctx)
	if err != nil {
		return t.storeError(err)
	}
	totals, err := t.engine.Store.UsageTotal(ctx, store.UsageFilter{})
	if err != nil {
		return t.storeError(err)
	}
	roles, err := t.engine.Store.UsageBreakdown(ctx, store.UsageQuery{GroupBy: store.UsageGroupByAgentRole, Limit: 20})
	if err != nil {
		return t.storeError(err)
	}
	kb, err := t.engine.Store.GetKBStats(ctx)
	if err != nil {
		return t.storeError(err)
	}
	return t.readResult(map[string]any{
		"generated_at":   t.now(),
		"worker_id":      t.engine.WorkerID,
		"counts":         counts,
		"runs_by_status": runsByStatus,
		"usage": map[string]any{
			"totals":    totals.UsageMetrics,
			"top_roles": usageRoleBuckets(roles),
		},
		"kb_stats": kbStatsSummary(kb),
	})
}

func usageRoleBuckets(buckets []store.UsageBucket) []map[string]any {
	out := make([]map[string]any, 0, len(buckets))
	for _, b := range buckets {
		out = append(out, map[string]any{
			"key":           b.AgentRole,
			"input_tokens":  b.InputTokens,
			"output_tokens": b.OutputTokens,
			"total_tokens":  b.TotalTokens,
			"requests":      b.Requests,
			"latency_ms":    b.LatencyMS,
		})
	}
	return out
}

func kbStatsSummary(s store.KBStats) map[string]any {
	return map[string]any{
		"total":        s.Total,
		"ready":        s.Ready,
		"pending":      s.Pending,
		"needs_review": s.NeedsReview,
		"stale":        s.Stale,
		"rejected":     0,
		"products":     s.Products,
		"sources":      s.Sources,
		"writeups":     s.Writeups,
		"pocs":         s.POCs,
		"kev":          s.KEV,
		"has_poc":      s.HasPOC,
		"has_writeup":  s.HasWriteup,
		"last_updated": optTime(s.LastUpdated),
		"last_checked": optTime(s.LastCheckedAt),
	}
}

func (t *assistantTools) getUsageStats(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		GroupBy *string `json:"group_by"`
		Since   *string `json:"since"`
		Until   *string `json:"until"`
		Limit   *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	groupBy := store.UsageGroupByAgentRole
	if args.GroupBy != nil {
		groupBy = strings.TrimSpace(*args.GroupBy)
	}
	switch groupBy {
	case store.UsageGroupByAgentRole, store.UsageGroupByProvider, store.UsageGroupByModel, store.UsageGroupByRun, store.UsageGroupByDay:
	default:
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	filter := store.UsageFilter{}
	if args.Since != nil {
		ts, perr := time.Parse(time.RFC3339, strings.TrimSpace(*args.Since))
		if perr != nil {
			return t.readError("invalid_argument")
		}
		filter.Since = &ts
	}
	if args.Until != nil {
		ts, perr := time.Parse(time.RFC3339, strings.TrimSpace(*args.Until))
		if perr != nil {
			return t.readError("invalid_argument")
		}
		filter.Until = &ts
	}
	if filter.Since != nil && filter.Until != nil && filter.Since.After(*filter.Until) {
		return t.readError("invalid_argument")
	}
	totals, err := t.engine.Store.UsageTotal(ctx, filter)
	if err != nil {
		return t.storeError(err)
	}
	buckets, err := t.engine.Store.UsageBreakdown(ctx, store.UsageQuery{GroupBy: groupBy, Filter: filter, Limit: min(limit, 20)})
	if err != nil {
		return t.storeError(err)
	}
	groups := make([]map[string]any, 0, len(buckets))
	for _, b := range buckets {
		key := b.AgentRole
		switch groupBy {
		case store.UsageGroupByProvider:
			key = b.ProviderProfileID
		case store.UsageGroupByModel:
			key = b.Model
		case store.UsageGroupByRun:
			key = b.RunID
		case store.UsageGroupByDay:
			key = b.Day
		}
		groups = append(groups, map[string]any{
			"key":           key,
			"input_tokens":  b.InputTokens,
			"output_tokens": b.OutputTokens,
			"total_tokens":  b.TotalTokens,
			"requests":      b.Requests,
			"latency_ms":    b.LatencyMS,
		})
	}
	return t.readResult(map[string]any{"totals": totals.UsageMetrics, "groups": groups, "group_by": groupBy})
}

func (t *assistantTools) listEngagements(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		Status *string `json:"status"`
		Limit  *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	status := ""
	if args.Status != nil {
		status = strings.TrimSpace(*args.Status)
		switch domain.EngagementStatus(status) {
		case domain.EngagementDraft, domain.EngagementActive, domain.EngagementArchived:
		default:
			return t.readError("invalid_argument")
		}
	}
	rows, err := t.engine.Store.ListEngagements(ctx)
	if err != nil {
		return t.storeError(err)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if !rows[i].CreatedAt.Equal(rows[j].CreatedAt) {
			return rows[i].CreatedAt.After(rows[j].CreatedAt)
		}
		return rows[i].ID > rows[j].ID
	})
	now := t.now()
	items := make([]any, 0, min(limit, len(rows)))
	for _, e := range rows {
		if status != "" && string(e.Status) != status {
			continue
		}
		if len(items) >= limit {
			break
		}
		items = append(items, assistantSummarizeEngagement(e, now))
	}
	return t.readList(items, nil)
}

func (t *assistantTools) getEngagement(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID string `json:"engagement_id"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.readError("invalid_argument")
	}
	eng, err := t.engine.Store.GetEngagement(ctx, strings.TrimSpace(args.EngagementID))
	if err != nil {
		return t.storeError(err)
	}
	scope, err := t.engine.Store.ListScopeRules(ctx, eng.ID)
	if err != nil {
		return t.storeError(err)
	}
	policy, err := t.buildPolicySummary(ctx, eng.ID)
	if err != nil {
		return t.storeError(err)
	}
	counts, err := t.engagementCounts(ctx, eng.ID)
	if err != nil {
		return t.storeError(err)
	}
	topo, err := t.engine.Store.GetTopology(ctx, eng.ID)
	if err != nil {
		return t.storeError(err)
	}
	if len(scope) > 50 {
		scope = scope[:50]
	}
	scopeItems := make([]any, 0, len(scope))
	for _, rule := range scope {
		scopeItems = append(scopeItems, map[string]any{
			"id": rule.ID, "type": rule.Type, "value": rule.Value,
			"ports": rule.Ports, "note": truncateBytes(rule.Note, 500),
			"created_at": optTime(rule.CreatedAt),
		})
	}
	assets := make([]map[string]any, 0, min(20, len(topo.Assets)))
	for _, a := range topo.Assets {
		if len(assets) >= 20 {
			break
		}
		assets = append(assets, map[string]any{
			"id": a.ID, "kind": a.Kind, "name": a.Name, "ip": a.IP,
			"hostname": a.Hostname, "status": a.Status, "segment_id": a.SegmentID,
		})
	}
	result := map[string]any{
		"engagement":  assistantSummarizeEngagement(*eng, t.now()),
		"scope_rules": scopeItems,
		"policy":      policy,
		"counts":      counts,
		"topology": map[string]any{
			"segments":        len(topo.Segments),
			"assets":          len(topo.Assets),
			"services":        topologyServiceCount(topo),
			"edges":           len(topo.Edges),
			"asset_summaries": assets,
		},
		"ui_path": t.uiPath("engagement", eng.ID),
	}
	payload, err := t.boundedJSON(result, assistantToolTargetBytes)
	if err != nil {
		delete(result, "scope_rules")
		delete(result, "policy")
		result["truncated"] = true
		payload, err = t.boundedJSON(result, assistantToolTargetBytes)
		if err != nil {
			return t.readError("unavailable")
		}
	}
	redacted, rerr := t.redactPayload(payload)
	if rerr != nil || !json.Valid(redacted) {
		return t.readError("unavailable")
	}
	return agents.AssistantToolResult{Payload: redacted}
}

func topologyServiceCount(topo domain.Topology) int {
	n := 0
	for _, services := range topo.ServicesByAsset {
		n += len(services)
	}
	return n
}

func (t *assistantTools) engagementCounts(ctx context.Context, engagementID string) (map[string]int, error) {
	runs, err := t.engine.Store.ListRunsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	findings, err := t.engine.Store.ListFindingsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	approvals, err := t.engine.Store.ListApprovalsLimited(ctx, "", engagementID, "", 200)
	if err != nil {
		return nil, err
	}
	sessions, err := t.engine.Store.ListSessionsByEngagementLimited(ctx, engagementID, "", 200)
	if err != nil {
		return nil, err
	}
	reports, err := t.engine.Store.ListReportCaseItemsLimited(ctx, engagementID, 200)
	if err != nil {
		return nil, err
	}
	return map[string]int{
		"runs": len(runs), "findings": len(findings), "approvals": len(approvals),
		"sessions": len(sessions), "reports": len(reports),
	}, nil
}

func (t *assistantTools) listRuns(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID *string `json:"engagement_id"`
		Status       *string `json:"status"`
		Limit        *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	engagementID, status := "", ""
	if args.EngagementID != nil {
		engagementID = strings.TrimSpace(*args.EngagementID)
		if !validID(engagementID) {
			return t.readError("invalid_argument")
		}
	}
	if args.Status != nil {
		status = strings.TrimSpace(*args.Status)
		if status == "" || len(status) > 32 {
			return t.readError("invalid_argument")
		}
	}
	runs, err := t.engine.Store.ListRunsForAssistant(ctx, engagementID, status, limit)
	if err != nil {
		return t.storeError(err)
	}
	items := make([]any, 0, len(runs))
	for _, run := range runs {
		items = append(items, map[string]any{
			"run_id": run.ID, "engagement_id": run.EngagementID,
			"goal_excerpt": truncateBytes(run.Goal, 500), "origin": run.Origin,
			"status": run.Status, "pause_requested": run.PauseRequested,
			"stop_requested": run.StopRequested, "budget_tokens": run.BudgetTokens,
			"error_excerpt": truncateBytes(run.Error, 500),
			"created_at":    run.CreatedAt.UTC(), "started_at": optTime(run.StartedAt),
			"ended_at": optTime(run.EndedAt), "ui_path": t.uiPath("run", run.ID),
		})
	}
	return t.readList(items, nil)
}

func (t *assistantTools) getRun(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		RunID string `json:"run_id"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.RunID) {
		return t.readError("invalid_argument")
	}
	run, err := t.engine.Store.GetRun(ctx, strings.TrimSpace(args.RunID))
	if err != nil {
		return t.storeError(err)
	}
	nodes, err := t.engine.Store.ListNodesByRun(ctx, run.ID)
	if err != nil {
		return t.storeError(err)
	}
	playbookRuns, err := t.engine.Store.ListPlaybookRunsByRun(ctx, run.ID)
	if err != nil {
		return t.storeError(err)
	}
	statusCounts := map[string]int{}
	nodeItems := make([]map[string]any, 0, min(20, len(nodes)))
	for i, node := range nodes {
		statusCounts[string(node.Status)]++
		if i < 20 {
			nodeItems = append(nodeItems, map[string]any{
				"id": node.ID, "type": node.Type, "agent_role": node.AgentRole,
				"status": node.Status, "title": truncateBytes(node.Title, 500),
			})
		}
	}
	playbooks := make([]map[string]any, 0, min(10, len(playbookRuns)))
	for i, pr := range playbookRuns {
		if i >= 10 {
			break
		}
		playbooks = append(playbooks, map[string]any{
			"id": pr.ID, "playbook_id": pr.PlaybookID, "status": pr.Status,
			"error_excerpt": truncateBytes(pr.Error, 500), "started_at": optTime(pr.StartedAt),
			"ended_at": optTime(pr.EndedAt),
		})
	}
	result := map[string]any{
		"run_id": run.ID, "engagement_id": run.EngagementID,
		"goal": truncateBytes(run.Goal, 2000), "origin": run.Origin,
		"status": run.Status, "pause_requested": run.PauseRequested,
		"stop_requested": run.StopRequested, "budget_tokens": run.BudgetTokens,
		"error_excerpt": truncateBytes(run.Error, 1024),
		"created_at":    run.CreatedAt.UTC(), "started_at": optTime(run.StartedAt),
		"ended_at":    optTime(run.EndedAt),
		"node_counts": statusCounts, "nodes": nodeItems,
		"playbook_runs": playbooks, "ui_path": t.uiPath("run", run.ID),
	}
	payload, err := t.boundedJSON(result, assistantToolTargetBytes)
	if err != nil {
		delete(result, "playbook_runs")
		result["truncated"] = true
		payload, err = t.boundedJSON(result, assistantToolTargetBytes)
		if err != nil {
			return t.readError("unavailable")
		}
	}
	redacted, rerr := t.redactPayload(payload)
	if rerr != nil || !json.Valid(redacted) {
		return t.readError("unavailable")
	}
	return agents.AssistantToolResult{Payload: redacted}
}

func (t *assistantTools) getRunGraph(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		RunID string `json:"run_id"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.RunID) {
		return t.readError("invalid_argument")
	}
	run, err := t.engine.Store.GetRun(ctx, strings.TrimSpace(args.RunID))
	if err != nil {
		return t.storeError(err)
	}
	nodes, err := t.engine.Store.ListNodesByRun(ctx, run.ID)
	if err != nil {
		return t.storeError(err)
	}
	edges, err := t.engine.Store.ListNodeEdgesByRun(ctx, run.ID)
	if err != nil {
		return t.storeError(err)
	}
	counts := map[string]int{}
	nodeItems := make([]any, 0, min(50, len(nodes)))
	for _, node := range nodes {
		counts[string(node.Status)]++
		if len(nodeItems) < 50 {
			nodeItems = append(nodeItems, map[string]any{
				"id": node.ID, "type": node.Type, "agent_role": node.AgentRole,
				"status": node.Status, "title": truncateBytes(node.Title, 500),
			})
		}
	}
	edgeItems := make([]map[string]any, 0, min(100, len(edges)))
	for _, edge := range edges {
		if len(edgeItems) >= 100 {
			break
		}
		edgeItems = append(edgeItems, map[string]any{
			"from": edge.FromNode, "to": edge.ToNode, "kind": edge.Kind,
		})
	}
	var snapshot any
	if snap, serr := t.engine.Store.GetLatestGraphSnapshot(ctx, run.ID); serr == nil {
		snapshot = map[string]any{
			"label": snap.Label, "seq": snap.Seq, "created_at": snap.CreatedAt.UTC(),
		}
	}
	result := map[string]any{
		"run_id": run.ID, "nodes": nodeItems, "edges": edgeItems,
		"status_counts": counts, "latest_snapshot": snapshot,
		"truncated": len(nodes) > 50 || len(edges) > 100,
	}
	payload, err := t.boundedJSON(result, assistantToolTargetBytes)
	if err != nil {
		delete(result, "edges")
		result["truncated"] = true
		payload, err = t.boundedJSON(result, assistantToolTargetBytes)
	}
	if err != nil {
		return t.readError("unavailable")
	}
	redacted, rerr := t.redactPayload(payload)
	if rerr != nil || !json.Valid(redacted) {
		return t.readError("unavailable")
	}
	return agents.AssistantToolResult{Payload: redacted}
}

func (t *assistantTools) listCaseItems(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		RunID string  `json:"run_id"`
		Kind  *string `json:"kind"`
		Limit *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.RunID) {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	kind := ""
	if args.Kind != nil {
		kind = strings.TrimSpace(*args.Kind)
		switch domain.CaseKind(kind) {
		case domain.CaseObservation, domain.CaseHypothesis, domain.CaseFinding, domain.CaseQuestion, domain.CaseNote:
		default:
			return t.readError("invalid_argument")
		}
	}
	runID := strings.TrimSpace(args.RunID)
	if _, err := t.engine.Store.GetRun(ctx, runID); err != nil {
		return t.storeError(err)
	}
	items, err := t.engine.Store.ListCaseItemsByRunLimited(ctx, runID, kind, limit)
	if err != nil {
		return t.storeError(err)
	}
	data := make([]any, 0, len(items))
	for _, item := range items {
		data = append(data, map[string]any{
			"id": item.ID, "kind": item.Kind, "title": item.Title,
			"status": item.Status, "trust": item.Trust,
			"provenance": map[string]any{
				"agent": item.ProvenanceAgent, "node": item.ProvenanceNode,
				"source": item.ProvenanceSource,
			},
			"content_excerpt": truncateBytes(item.ContentJSON, 2048),
			"created_at":      item.CreatedAt.UTC(), "updated_at": item.UpdatedAt.UTC(),
		})
	}
	return t.readList(data, nil)
}

func (t *assistantTools) listFindings(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID *string `json:"engagement_id"`
		RunID        *string `json:"run_id"`
		Severity     *string `json:"severity"`
		Status       *string `json:"status"`
		Limit        *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	ids := func(p *string) (string, bool) {
		if p == nil {
			return "", true
		}
		v := strings.TrimSpace(*p)
		return v, validID(v)
	}
	engagementID, ok := ids(args.EngagementID)
	if !ok {
		return t.readError("invalid_argument")
	}
	runID, ok := ids(args.RunID)
	if !ok {
		return t.readError("invalid_argument")
	}
	severity, status := "", ""
	if args.Severity != nil {
		severity = strings.TrimSpace(*args.Severity)
		if len(severity) > 32 {
			return t.readError("invalid_argument")
		}
	}
	if args.Status != nil {
		status = strings.TrimSpace(*args.Status)
		if len(status) > 32 {
			return t.readError("invalid_argument")
		}
	}
	findings, err := t.engine.Store.ListFindingsForAssistant(ctx, engagementID, runID, severity, status, limit)
	if err != nil {
		return t.storeError(err)
	}
	data := make([]any, 0, len(findings))
	for _, f := range findings {
		data = append(data, findingSummaryMap(f))
	}
	return t.readList(data, nil)
}

func findingSummaryMap(f domain.Finding) map[string]any {
	return map[string]any{
		"id": f.ID, "engagement_id": f.EngagementID, "run_id": f.RunID,
		"title": f.Title, "severity": f.Severity, "vuln_class": f.VulnClass,
		"status": f.Status, "cwe_ids": decodeStringList(f.CWEIDsJSON),
		"cve_ids":              decodeStringList(f.CVEIDsJSON),
		"attack_technique_ids": decodeStringList(f.AttackTechniqueIDsJSON),
		"confidence":           f.Confidence, "verification_policy": f.VerificationPolicy,
		"created_at": f.CreatedAt.UTC(), "updated_at": f.UpdatedAt.UTC(),
		"ui_path": uiPathForFinding(f.ID),
	}
}

func uiPathForFinding(id string) string {
	if id == "" || strings.ContainsAny(id, "/\\?#") {
		return ""
	}
	return "/findings?id=" + id
}

func (t *assistantTools) getFinding(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		FindingID string `json:"finding_id"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.FindingID) {
		return t.readError("invalid_argument")
	}
	f, err := t.engine.Store.GetFinding(ctx, strings.TrimSpace(args.FindingID))
	if err != nil {
		return t.storeError(err)
	}
	evidence, err := t.engine.Store.ListEvidenceByFinding(ctx, f.ID)
	if err != nil {
		return t.storeError(err)
	}
	result := map[string]any{
		"id": f.ID, "engagement_id": f.EngagementID, "run_id": f.RunID,
		"title": f.Title, "severity": f.Severity, "vuln_class": f.VulnClass,
		"status": f.Status, "summary_excerpt": truncateBytes(f.Summary, 4096),
		"impact_excerpt":       truncateBytes(f.Impact, 4096),
		"remediation_excerpt":  truncateBytes(f.Remediation, 4096),
		"cwe_ids":              decodeStringList(f.CWEIDsJSON),
		"cve_ids":              decodeStringList(f.CVEIDsJSON),
		"attack_technique_ids": decodeStringList(f.AttackTechniqueIDsJSON),
		"affected_asset_ids":   decodeStringList(f.AffectedAssetIDsJSON),
		"confidence":           f.Confidence, "provenance_agent": f.ProvenanceAgent,
		"provenance_node": f.ProvenanceNode, "verification_policy": f.VerificationPolicy,
		"evidence_count": len(evidence),
		"created_at":     f.CreatedAt.UTC(), "updated_at": f.UpdatedAt.UTC(),
		"ui_path": uiPathForFinding(f.ID),
	}
	payload, err := t.boundedJSON(result, assistantToolTargetBytes)
	if err != nil {
		delete(result, "impact_excerpt")
		delete(result, "remediation_excerpt")
		result["truncated"] = true
		payload, err = t.boundedJSON(result, assistantToolTargetBytes)
		if err != nil {
			return t.readError("unavailable")
		}
	}
	redacted, rerr := t.redactPayload(payload)
	if rerr != nil || !json.Valid(redacted) {
		return t.readError("unavailable")
	}
	return agents.AssistantToolResult{Payload: redacted}
}

func decodeStringList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

func nonNilStrings(in []string) []string {
	out := make([]string, 0, len(in))
	return append(out, in...)
}

func (t *assistantTools) listReports(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID *string `json:"engagement_id"`
		Limit        *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 20)
	if err != nil {
		return t.readError("invalid_argument")
	}
	engagementID := ""
	if args.EngagementID != nil {
		engagementID = strings.TrimSpace(*args.EngagementID)
		if !validID(engagementID) {
			return t.readError("invalid_argument")
		}
	}
	items, err := t.engine.Store.ListReportCaseItemsLimited(ctx, engagementID, limit)
	if err != nil {
		return t.storeError(err)
	}
	data := make([]any, 0, len(items))
	for _, item := range items {
		summary, _ := t.reportItemSummary(ctx, item)
		data = append(data, summary)
	}
	return t.readList(data, nil)
}

func (t *assistantTools) reportItemSummary(ctx context.Context, item domain.CaseItem) (map[string]any, error) {
	var content map[string]any
	_ = json.Unmarshal([]byte(item.ContentJSON), &content)
	engagementID := ""
	if run, err := t.engine.Store.GetRun(ctx, item.RunID); err == nil {
		engagementID = run.EngagementID
	}
	summary := map[string]any{
		"report_id": item.ID, "run_id": item.RunID, "engagement_id": engagementID,
		"title": item.Title, "summary_excerpt": truncateBytes(stringMapValue(content, "summary"), 500),
		"language":            stringMapValue(content, "language"),
		"has_markdown":        stringMapValue(content, "markdown") != "" || stringMapValue(content, "markdown_en") != "" || stringMapValue(content, "markdown_vi") != "",
		"has_markdown_en":     stringMapValue(content, "markdown_en") != "" || stringMapValue(content, "markdown") != "",
		"has_markdown_vi":     stringMapValue(content, "markdown_vi") != "",
		"verified_findings":   intMapValue(content, "verified_findings"),
		"unverified_findings": intMapValue(content, "unverified_findings"),
		"rejected_findings":   intMapValue(content, "rejected_findings"),
		"persistence":         stringMapValue(content, "persistence"),
		"created_at":          item.CreatedAt.UTC(), "updated_at": item.UpdatedAt.UTC(),
		"ui_path": "/reports?report_id=" + item.ID,
	}
	return summary, nil
}

func stringMapValue(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func intMapValue(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	switch n := m[key].(type) {
	case float64:
		return int(n)
	case int:
		return n
	}
	return 0
}

func (t *assistantTools) getReportSummary(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		RunID          *string `json:"run_id"`
		ReportID       *string `json:"report_id"`
		IncludeExcerpt *bool   `json:"include_excerpt"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	hasRun := args.RunID != nil
	hasReport := args.ReportID != nil
	if hasRun == hasReport {
		return t.readError("invalid_argument")
	}
	var item *domain.CaseItem
	if hasReport {
		id := strings.TrimSpace(*args.ReportID)
		if !validID(id) {
			return t.readError("invalid_argument")
		}
		found, err := t.engine.Store.GetCaseItem(ctx, id)
		if err != nil {
			return t.storeError(err)
		}
		if !report.IsReportCaseItem(*found) {
			return t.readError("not_found")
		}
		item = found
	} else {
		runID := strings.TrimSpace(*args.RunID)
		if !validID(runID) {
			return t.readError("invalid_argument")
		}
		if _, err := t.engine.Store.GetRun(ctx, runID); err != nil {
			return t.storeError(err)
		}
		items, err := t.engine.Store.ListReportCaseItemsByRunLimited(ctx, runID, 1)
		if err != nil {
			return t.storeError(err)
		}
		if len(items) == 0 {
			return t.readError("not_found")
		}
		item = &items[0]
	}
	var content map[string]any
	_ = json.Unmarshal([]byte(item.ContentJSON), &content)
	engagementID := ""
	if run, err := t.engine.Store.GetRun(ctx, item.RunID); err == nil {
		engagementID = run.EngagementID
	}
	excerpt := ""
	excerptTruncated := false
	if args.IncludeExcerpt != nil && *args.IncludeExcerpt {
		rawText := stringMapValue(content, "markdown_en")
		if rawText == "" {
			rawText = stringMapValue(content, "markdown")
		}
		if rawText == "" {
			rawText = stringMapValue(content, "markdown_vi")
		}
		if rawText != "" {
			excerpt = truncateBytes(rawText, 8192)
			excerptTruncated = len(rawText) > len(excerpt)
		}
	}
	result := map[string]any{
		"report_id": item.ID, "run_id": item.RunID, "engagement_id": engagementID,
		"title": item.Title, "summary_excerpt": truncateBytes(stringMapValue(content, "summary"), 500),
		"language":            stringMapValue(content, "language"),
		"has_markdown_en":     stringMapValue(content, "markdown_en") != "" || stringMapValue(content, "markdown") != "",
		"has_markdown_vi":     stringMapValue(content, "markdown_vi") != "",
		"verified_findings":   intMapValue(content, "verified_findings"),
		"unverified_findings": intMapValue(content, "unverified_findings"),
		"rejected_findings":   intMapValue(content, "rejected_findings"),
		"persistence":         stringMapValue(content, "persistence"),
		"created_at":          item.CreatedAt.UTC(), "updated_at": item.UpdatedAt.UTC(),
		"ui_path": "/reports?report_id=" + item.ID,
	}
	if args.IncludeExcerpt != nil && *args.IncludeExcerpt {
		result["excerpt"] = excerpt
		result["truncated"] = excerptTruncated
		payload, err := t.boundedJSON(result, assistantToolTargetBytes)
		if err != nil {
			delete(result, "excerpt")
			result["truncated"] = true
			payload, err = t.boundedJSON(result, assistantToolTargetBytes)
			if err != nil {
				return t.readError("unavailable")
			}
		}
		redacted, rerr := t.redactPayload(payload)
		if rerr != nil || !json.Valid(redacted) {
			return t.readError("unavailable")
		}
		return agents.AssistantToolResult{Payload: redacted}
	}
	return t.readResult(result)
}

func (t *assistantTools) listApprovals(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		Status       *string `json:"status"`
		EngagementID *string `json:"engagement_id"`
		RunID        *string `json:"run_id"`
		ApprovalID   *string `json:"approval_id"`
		Limit        *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	status := ""
	if args.Status != nil {
		status = strings.TrimSpace(*args.Status)
		if !domain.ApprovalStatus(status).Valid() {
			return t.readError("invalid_argument")
		}
	}
	get := func(p *string) (string, bool) {
		if p == nil {
			return "", true
		}
		v := strings.TrimSpace(*p)
		return v, validID(v)
	}
	engagementID, ok := get(args.EngagementID)
	if !ok {
		return t.readError("invalid_argument")
	}
	runID, ok := get(args.RunID)
	if !ok {
		return t.readError("invalid_argument")
	}
	var rows []domain.Approval
	if args.ApprovalID != nil {
		id := strings.TrimSpace(*args.ApprovalID)
		if !validID(id) {
			return t.readError("invalid_argument")
		}
		a, err := t.engine.Store.GetApproval(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return t.readList([]any{}, nil)
		}
		if err != nil {
			return t.storeError(err)
		}
		rows = []domain.Approval{*a}
	} else {
		rows, err = t.engine.Store.ListApprovalsLimited(ctx, domain.ApprovalStatus(status), engagementID, runID, limit)
		if err != nil {
			return t.storeError(err)
		}
	}
	data := make([]any, 0, len(rows))
	for _, a := range rows {
		if status != "" && string(a.Status) != status {
			continue
		}
		if engagementID != "" && a.EngagementID != engagementID {
			continue
		}
		if runID != "" && a.RunID != runID {
			continue
		}
		data = append(data, map[string]any{
			"id": a.ID, "kind": a.ApprovalKind, "engagement_id": a.EngagementID,
			"run_id": a.RunID, "session_id": a.SessionID, "status": a.Status,
			"risk": a.Risk, "description_excerpt": truncateBytes(a.Description, 500),
			"reason_excerpt": truncateBytes(a.Reason, 500),
			"requested_at":   a.RequestedAt.UTC(), "expires_at": optTime(a.ExpiresAt),
			"decided_at": optTime(a.DecidedAt), "ui_path": t.uiPath("approval", a.ID),
		})
	}
	return t.readList(data, nil)
}

func (t *assistantTools) listPlaybooks(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		Profile     *string `json:"profile"`
		EnabledOnly *bool   `json:"enabled_only"`
		PlaybookID  *string `json:"playbook_id"`
		Limit       *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	profile := ""
	if args.Profile != nil {
		profile = strings.TrimSpace(*args.Profile)
		if !domain.PlaybookProfile(profile).Valid() {
			return t.readError("invalid_argument")
		}
	}
	var enabled *bool
	if args.EnabledOnly != nil && *args.EnabledOnly {
		v := true
		enabled = &v
	}
	var rows []domain.Playbook
	if args.PlaybookID != nil {
		id := strings.TrimSpace(*args.PlaybookID)
		if !validID(id) {
			return t.readError("invalid_argument")
		}
		p, err := t.engine.Store.GetPlaybook(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return t.readList([]any{}, nil)
		}
		if err != nil {
			return t.storeError(err)
		}
		rows = []domain.Playbook{*p}
	} else {
		rows, err = t.engine.Store.ListPlaybooks(ctx, profile, enabled)
		if err != nil {
			return t.storeError(err)
		}
	}
	data := make([]any, 0, len(rows))
	for _, p := range rows {
		if profile != "" && string(p.Profile) != profile {
			continue
		}
		if enabled != nil && p.Enabled != *enabled {
			continue
		}
		if len(data) >= limit {
			break
		}
		data = append(data, map[string]any{
			"id": p.ID, "name": p.Name, "version": p.Version, "profile": p.Profile,
			"description_excerpt": truncateBytes(p.Description, 500),
			"license":             p.License, "trust": p.EffectiveTrust(), "enabled": p.Enabled,
			"created_at": p.CreatedAt.UTC(), "updated_at": p.UpdatedAt.UTC(),
			"ui_path": t.uiPath("playbook", p.ID),
		})
	}
	return t.readList(data, nil)
}

func (t *assistantTools) listAttackSteps(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID *string `json:"engagement_id"`
		RunID        *string `json:"run_id"`
		TechniqueID  *string `json:"technique_id"`
		Limit        *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	engagementID, runID, technique := "", "", ""
	var rows []domain.AttackStep
	if args.EngagementID != nil {
		engagementID = strings.TrimSpace(*args.EngagementID)
		if !validID(engagementID) {
			return t.readError("invalid_argument")
		}
	}
	if args.RunID != nil {
		runID = strings.TrimSpace(*args.RunID)
		if !validID(runID) {
			return t.readError("invalid_argument")
		}
	}
	if args.TechniqueID != nil {
		technique = strings.TrimSpace(*args.TechniqueID)
		if !validID(technique) {
			return t.readError("invalid_argument")
		}
	}
	if engagementID == "" && runID == "" {
		engagements, eerr := t.engine.Store.ListEngagements(ctx)
		if eerr != nil {
			return t.storeError(eerr)
		}
		combined := []domain.AttackStep{}
		for _, eng := range engagements {
			steps, serr := t.engine.Store.ListAttackStepsByEngagementFiltered(ctx, eng.ID, technique, limit)
			if serr != nil {
				return t.storeError(serr)
			}
			combined = append(combined, steps...)
		}
		sort.SliceStable(combined, func(i, j int) bool {
			if !combined[i].Timestamp.Equal(combined[j].Timestamp) {
				return combined[i].Timestamp.After(combined[j].Timestamp)
			}
			return combined[i].ID > combined[j].ID
		})
		if len(combined) > limit {
			combined = combined[:limit]
		}
		rows = combined
	} else if runID != "" {
		rows, err = t.engine.Store.ListAttackStepsByRunFiltered(ctx, runID, technique, limit)
	} else {
		rows, err = t.engine.Store.ListAttackStepsByEngagementFiltered(ctx, engagementID, technique, limit)
	}
	if err != nil {
		return t.storeError(err)
	}
	data := make([]any, 0, len(rows))
	for _, step := range rows {
		if engagementID != "" && step.EngagementID != engagementID {
			continue
		}
		if runID != "" && step.RunID != runID {
			continue
		}
		data = append(data, map[string]any{
			"id": step.ID, "engagement_id": step.EngagementID, "run_id": step.RunID,
			"node_id": step.NodeID, "technique_id": step.TechniqueID,
			"technique_name": step.TechniqueName, "tactic": step.Tactic,
			"target": step.Target, "status": step.Outcome, "outcome": step.Outcome,
			"description_excerpt": truncateBytes(step.TechniqueName, 500),
			"timestamp":           step.Timestamp.UTC(),
		})
	}
	return t.readList(data, nil)
}

func (t *assistantTools) getTopology(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID string  `json:"engagement_id"`
		AssetID      *string `json:"asset_id"`
		AssetLimit   *int    `json:"asset_limit"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.readError("invalid_argument")
	}
	assetLimit, err := effectiveLimit(args.AssetLimit, 50, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	topo, err := t.engine.Store.GetTopology(ctx, strings.TrimSpace(args.EngagementID))
	if err != nil {
		return t.storeError(err)
	}
	segments := make([]any, 0, min(50, len(topo.Segments)))
	for _, seg := range topo.Segments {
		if len(segments) >= 50 {
			break
		}
		segments = append(segments, map[string]any{
			"id": seg.ID, "name": seg.Name, "zone": seg.Zone,
			"cidr": seg.CIDR, "profile": seg.Profile,
		})
	}
	assets := topo.Assets
	if args.AssetID != nil {
		id := strings.TrimSpace(*args.AssetID)
		if !validID(id) {
			return t.readError("invalid_argument")
		}
		var found *domain.Asset
		for i := range assets {
			if assets[i].ID == id {
				found = &assets[i]
				break
			}
		}
		if found == nil {
			return t.readError("not_found")
		}
		assets = []domain.Asset{*found}
	}
	assetItems := make([]any, 0, min(assetLimit, len(assets)))
	serviceItems := map[string]any{}
	for _, a := range assets {
		if len(assetItems) >= assetLimit {
			break
		}
		assetItems = append(assetItems, map[string]any{
			"id": a.ID, "kind": a.Kind, "name": a.Name, "ip": a.IP,
			"hostname": a.Hostname, "os": a.OS, "segment_id": a.SegmentID,
			"status": a.Status, "source": a.Source,
			"first_seen": optTime(a.FirstSeen), "last_seen": optTime(a.LastSeen),
		})
		services := topo.ServicesByAsset[a.ID]
		list := make([]any, 0, min(20, len(services)))
		for _, svc := range services {
			if len(list) >= 20 {
				break
			}
			list = append(list, map[string]any{
				"id": svc.ID, "asset_id": svc.AssetID, "port": svc.Port,
				"protocol": svc.Protocol, "banner_excerpt": truncateBytes(svc.Banner, 500),
				"tech": svc.Tech,
			})
		}
		serviceItems[a.ID] = list
	}
	edges := make([]any, 0, min(100, len(topo.Edges)))
	for _, edge := range topo.Edges {
		if len(edges) >= 100 {
			break
		}
		edges = append(edges, map[string]any{
			"id": edge.ID, "from_asset_id": edge.FromAssetID,
			"to_asset_id": edge.ToAssetID, "kind": edge.Kind,
			"evidence_ref": edge.EvidenceRef,
		})
	}
	result := map[string]any{
		"engagement_id": strings.TrimSpace(args.EngagementID),
		"segments":      segments, "assets": assetItems, "services": serviceItems,
		"edges": edges, "ui_path": t.uiPath("topology", strings.TrimSpace(args.EngagementID)),
	}
	payload, err := t.boundedJSON(result, assistantToolTargetBytes)
	if err != nil {
		delete(result, "services")
		result["truncated"] = true
		payload, err = t.boundedJSON(result, assistantToolTargetBytes)
	}
	if err != nil {
		delete(result, "edges")
		payload, err = t.boundedJSON(result, assistantToolTargetBytes)
	}
	if err != nil {
		return t.readError("unavailable")
	}
	redacted, rerr := t.redactPayload(payload)
	if rerr != nil || !json.Valid(redacted) {
		return t.readError("unavailable")
	}
	return agents.AssistantToolResult{Payload: redacted}
}

func (t *assistantTools) listTools(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		Query         *string `json:"query"`
		Name          *string `json:"name"`
		IncludeSchema *bool   `json:"include_schema"`
		Limit         *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	query, name := "", ""
	if args.Query != nil {
		query = strings.TrimSpace(*args.Query)
		if len(query) > 100 {
			return t.readError("invalid_argument")
		}
	}
	if args.Name != nil {
		name = strings.TrimSpace(*args.Name)
		if !validID(name) {
			return t.readError("invalid_argument")
		}
	}
	includeSchema := args.IncludeSchema != nil && *args.IncludeSchema
	manifests, err := toolcatalog.Load()
	if err != nil {
		return t.readError("unavailable")
	}
	type toolEntry struct {
		name, kind, pack, description, class, risk string
		roles                                      []string
		requiresApproval                           bool
		schema                                     json.RawMessage
	}
	entries := make([]toolEntry, 0, len(manifests))
	for _, m := range manifests {
		entries = append(entries, toolEntry{
			name: m.Name, kind: "sandbox", pack: m.Pack, description: m.Description,
			class: m.Class, risk: m.Risk, roles: append([]string(nil), m.AllowedRoles...),
			requiresApproval: m.RequiresApproval, schema: m.InputSchema,
		})
	}
	for _, spec := range ListInternalTools("") {
		roles := append([]string(nil), spec.Roles...)
		entries = append(entries, toolEntry{
			name: spec.Name, kind: "internal", description: spec.Description,
			roles: roles, schema: spec.Schema,
		})
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	data := make([]any, 0, min(limit, len(entries)))
	for _, entry := range entries {
		if name != "" && entry.name != name {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(entry.name+" "+entry.description+" "+entry.pack), strings.ToLower(query)) {
			continue
		}
		if len(data) >= limit {
			break
		}
		item := map[string]any{
			"name": entry.name, "kind": entry.kind, "pack": entry.pack,
			"description_excerpt": truncateBytes(entry.description, 300),
			"class":               entry.class, "risk": entry.risk, "roles": nonNilStrings(entry.roles),
			"requires_approval": entry.requiresApproval, "enabled": true,
		}
		if includeSchema && name != "" && entry.name == name && len(entry.schema) > 0 {
			if len(entry.schema) <= 4096 {
				item["schema"] = json.RawMessage(entry.schema)
			} else {
				item["schema_truncated"] = true
			}
		}
		data = append(data, item)
	}
	return t.readList(data, nil)
}
