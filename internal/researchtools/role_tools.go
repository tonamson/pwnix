package researchtools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/report"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

func isRoleTool(name string) bool {
	switch name {
	case ToolExperimentRecord, ToolExperimentStatus, ToolHarnessWrite,
		ToolVerificationRead, ToolReportRead, ToolCaseRead:
		return true
	}
	return false
}

func (d *Default) nowTime() time.Time {
	if d != nil && d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

func (d *Default) artifactsStore() (*artifacts.Store, error) {
	if d == nil {
		return nil, errors.New("researchtools: executor is not configured")
	}
	if d.Artifacts != nil {
		return d.Artifacts, nil
	}
	if d.Query != nil && d.Query.Artifacts != nil {
		return d.Query.Artifacts, nil
	}
	return nil, errors.New("researchtools: artifacts store is not configured")
}

func (d *Default) requireStore() error {
	if d == nil || d.Store == nil {
		return errors.New("researchtools: store is not configured")
	}
	return nil
}

func (d *Default) resolveRoleEngagement(reqEngagement, argEngagement string) (string, error) {
	req := strings.TrimSpace(reqEngagement)
	arg := strings.TrimSpace(argEngagement)
	if req != "" && arg != "" && req != arg {
		return "", fmt.Errorf("%w: engagement_id does not match the active request engagement", ErrScopeDenied)
	}
	id := req
	if id == "" {
		id = arg
	}
	if id == "" {
		return "", fmt.Errorf("%w: engagement_id is required", ErrScopeDenied)
	}
	return id, nil
}

func (d *Default) verifyRoleEngagement(ctx context.Context, engagementID string) (*domain.Engagement, error) {
	if err := d.requireStore(); err != nil {
		return nil, err
	}
	eng, err := d.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: engagement not found", ErrScopeDenied)
		}
		return nil, err
	}
	if eng == nil || eng.Status != domain.EngagementActive || !eng.Authorized(d.nowTime()) {
		return nil, fmt.Errorf("%w: engagement is not active or authorized", ErrScopeDenied)
	}
	return eng, nil
}

func (d *Default) verifyRoleRun(ctx context.Context, engagementID, runID string) (*domain.Run, error) {
	if err := d.requireStore(); err != nil {
		return nil, err
	}
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return nil, fmt.Errorf("%w: run_id is required", ErrScopeDenied)
	}
	run, err := d.Store.GetRun(ctx, runID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: run not found", ErrScopeDenied)
		}
		return nil, err
	}
	if run == nil || run.EngagementID != engagementID {
		return nil, fmt.Errorf("%w: run does not belong to the engagement", ErrScopeDenied)
	}
	return run, nil
}

func redactRoleValue(v any, redactor *vault.Redactor) any {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		keyMap := redactedKeyMap(keys, redactor)
		out := make(map[string]any, len(x))
		for _, k := range keys {
			out[keyMap[k]] = redactRoleValue(x[k], redactor)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = redactRoleValue(val, redactor)
		}
		return out
	case string:
		return redactPreservingMarkers(x, redactor)
	default:
		return v
	}
}

func canonicalRoleJSONObject(v any, redactor *vault.Redactor, maxBytes int) (string, error) {
	if v == nil {
		return "{}", nil
	}
	raw, err := json.Marshal(redactRoleValue(v, redactor))
	if err != nil {
		return "", fmt.Errorf("encode JSON object: %w", err)
	}
	if len(raw) > maxBytes {
		return "", errors.New("JSON object exceeds size bound")
	}
	canonical, err := policy.CanonicalApprovalJSON(json.RawMessage(raw))
	if err != nil {
		return "", fmt.Errorf("canonical JSON object: %w", err)
	}
	if len(canonical) == 0 || len(canonical) > maxBytes || canonical[0] != '{' {
		return "", errors.New("JSON object is invalid or exceeds size bound")
	}
	return string(canonical), nil
}

func canonicalRoleStringArray(values []string, redactor interface {
	RedactString(string) string
}, maxBytes int) (string, error) {
	if values == nil {
		return "[]", nil
	}
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, raw := range values {
		id := strings.TrimSpace(raw)
		if id == "" || len(id) > 128 || hasControlOrInvalidUTF8(id) {
			return "", errors.New("array entry must be a bounded non-empty string without control characters")
		}
		id = redactor.RedactString(id)
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("encode array: %w", err)
	}
	if len(raw) > maxBytes {
		return "", errors.New("array exceeds size bound")
	}
	return string(raw), nil
}

func experimentRoleView(exp domain.Experiment) map[string]any {
	return map[string]any{
		"id":                exp.ID,
		"run_id":            exp.RunID,
		"node_id":           exp.NodeID,
		"hypothesis_id":     exp.HypothesisID,
		"status":            string(exp.Status),
		"setup_json":        exp.SetupJSON,
		"result_json":       exp.ResultJSON,
		"evidence_ids_json": exp.EvidenceIDsJSON,
		"created_at":        exp.CreatedAt,
		"updated_at":        exp.UpdatedAt,
	}
}

func reportRunRoleView(rr domain.ReportRun) map[string]any {
	return map[string]any{
		"report_run_id": rr.ID,
		"engagement_id": rr.EngagementID,
		"run_id":        rr.RunID,
		"profile":       string(rr.Profile),
		"language":      string(rr.Language),
		"status":        string(rr.Status),
		"created_at":    rr.CreatedAt,
		"updated_at":    rr.UpdatedAt,
	}
}

func caseItemRoleView(item domain.CaseItem) map[string]any {
	view := map[string]any{
		"case_id":            item.ID,
		"run_id":             item.RunID,
		"kind":               string(item.Kind),
		"trust":              string(item.Trust),
		"status":             string(item.Status),
		"title":              item.Title,
		"content_json":       item.ContentJSON,
		"artifact_refs_json": item.ArtifactRefsJSON,
		"provenance_agent":   item.ProvenanceAgent,
		"provenance_node":    item.ProvenanceNode,
		"created_at":         item.CreatedAt,
		"updated_at":         item.UpdatedAt,
	}
	trimmed := strings.TrimSpace(item.ContentJSON)
	if trimmed != "" && len(trimmed) <= 8<<10 && json.Valid([]byte(trimmed)) {
		var parsed any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil && parsed != nil {
			view["content"] = parsed
		}
	}
	return view
}

type experimentRecordArgs struct {
	EngagementID string         `json:"engagement_id"`
	ExperimentID string         `json:"experiment_id"`
	HypothesisID string         `json:"hypothesis_id"`
	Status       string         `json:"status"`
	Summary      string         `json:"summary"`
	Setup        map[string]any `json:"setup"`
	Result       map[string]any `json:"result"`
	EvidenceIDs  []string       `json:"evidence_ids"`
}

type experimentStatusArgs struct {
	EngagementID string `json:"engagement_id"`
	ExperimentID string `json:"experiment_id"`
	Limit        int    `json:"limit"`
}

type harnessWriteArgs struct {
	EngagementID string `json:"engagement_id"`
	Name         string `json:"name"`
	Content      string `json:"content"`
	Engine       string `json:"engine"`
	Language     string `json:"language"`
}

type verificationReadArgs struct {
	EngagementID string `json:"engagement_id"`
	FindingID    string `json:"finding_id"`
	Limit        int    `json:"limit"`
}

type reportReadArgs struct {
	EngagementID string `json:"engagement_id"`
	ReportRunID  string `json:"report_run_id"`
	Limit        int    `json:"limit"`
}

type caseReadArgs struct {
	EngagementID string `json:"engagement_id"`
	CaseID       string `json:"case_id"`
	Limit        int    `json:"limit"`
}

func clampRoleLimit(limit, def, max int) int {
	if limit <= 0 {
		limit = def
	}
	if limit > max {
		limit = max
	}
	return limit
}

func (d *Default) executeRoleTool(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	if err := d.requireStore(); err != nil {
		return Result{}, err
	}
	switch req.ToolName {
	case ToolExperimentRecord:
		return d.recordExperiment(ctx, req, sanitized)
	case ToolExperimentStatus:
		return d.readExperimentStatus(ctx, req, sanitized)
	case ToolHarnessWrite:
		return d.writeHarness(ctx, req, sanitized)
	case ToolVerificationRead:
		return d.readVerification(ctx, req, sanitized)
	case ToolReportRead:
		return d.readReport(ctx, req, sanitized)
	case ToolCaseRead:
		return d.readCase(ctx, req, sanitized)
	default:
		return Result{}, fmt.Errorf("%w: %q", ErrUnknownTool, req.ToolName)
	}
}

func (d *Default) recordExperiment(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args experimentRecordArgs
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, err := d.resolveRoleEngagement(req.EngagementID, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if _, err := d.verifyRoleEngagement(ctx, engID); err != nil {
		return Result{}, err
	}
	run, err := d.verifyRoleRun(ctx, engID, req.RunID)
	if err != nil {
		return Result{}, err
	}
	status := domain.ExperimentStatus(strings.TrimSpace(args.Status))
	if !status.Valid() {
		return Result{}, errors.New("researchtools: invalid experiment status")
	}
	red := d.redactor()
	now := d.nowTime()
	var exp domain.Experiment
	if strings.TrimSpace(args.ExperimentID) != "" {
		id := strings.TrimSpace(args.ExperimentID)
		list, err := d.Store.ListExperimentsByRun(ctx, run.ID)
		if err != nil {
			return Result{}, err
		}
		var current *domain.Experiment
		for i := range list {
			if list[i].ID == id {
				current = &list[i]
				break
			}
		}
		if current == nil {
			return Result{}, fmt.Errorf("researchtools: experiment %q: %w", id, store.ErrNotFound)
		}
		exp = *current
		exp.Status = status
		exp.UpdatedAt = now
		if strings.TrimSpace(args.HypothesisID) != "" {
			exp.HypothesisID = strings.TrimSpace(args.HypothesisID)
		}
		if args.Setup != nil {
			setupJSON, err := canonicalRoleJSONObject(args.Setup, red, 64<<10)
			if err != nil {
				return Result{}, err
			}
			exp.SetupJSON = setupJSON
		}
		if args.Result != nil || strings.TrimSpace(args.Summary) != "" {
			existing := map[string]any{}
			if strings.TrimSpace(exp.ResultJSON) != "" {
				_ = json.Unmarshal([]byte(exp.ResultJSON), &existing)
				if existing == nil {
					existing = map[string]any{}
				}
			}
			for k, v := range args.Result {
				if existing == nil {
					existing = map[string]any{}
				}
				existing[k] = v
			}
			if summary := strings.TrimSpace(args.Summary); summary != "" {
				existing["summary"] = summary
			}
			resultJSON, err := canonicalRoleJSONObject(existing, red, 64<<10)
			if err != nil {
				return Result{}, err
			}
			exp.ResultJSON = resultJSON
		}
		if args.EvidenceIDs != nil {
			evJSON, err := canonicalRoleStringArray(args.EvidenceIDs, red, 16<<10)
			if err != nil {
				return Result{}, err
			}
			exp.EvidenceIDsJSON = evJSON
		}
		if err := d.Store.UpdateExperiment(ctx, exp); err != nil {
			return Result{}, err
		}
	} else {
		resultMap := map[string]any{}
		for k, v := range args.Result {
			resultMap[k] = v
		}
		if summary := strings.TrimSpace(args.Summary); summary != "" {
			resultMap["summary"] = summary
		}
		setupJSON, err := canonicalRoleJSONObject(args.Setup, red, 64<<10)
		if err != nil {
			return Result{}, err
		}
		resultJSON, err := canonicalRoleJSONObject(resultMap, red, 64<<10)
		if err != nil {
			return Result{}, err
		}
		evJSON, err := canonicalRoleStringArray(args.EvidenceIDs, red, 16<<10)
		if err != nil {
			return Result{}, err
		}
		exp = domain.Experiment{
			ID: uuid.NewString(), RunID: run.ID, NodeID: strings.TrimSpace(req.NodeID),
			HypothesisID: strings.TrimSpace(args.HypothesisID), SetupJSON: setupJSON,
			ResultJSON: resultJSON, EvidenceIDsJSON: evJSON, Status: status,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := d.Store.CreateExperiment(ctx, exp); err != nil {
			return Result{}, err
		}
	}
	return d.encodeEnvelope(map[string]any{"experiment": experimentRoleView(exp)})
}

func (d *Default) readExperimentStatus(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args experimentStatusArgs
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, err := d.resolveRoleEngagement(req.EngagementID, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if _, err := d.verifyRoleEngagement(ctx, engID); err != nil {
		return Result{}, err
	}
	run, err := d.verifyRoleRun(ctx, engID, req.RunID)
	if err != nil {
		return Result{}, err
	}
	experiments, err := d.Store.ListExperimentsByRun(ctx, run.ID)
	if err != nil {
		return Result{}, err
	}
	limit := clampRoleLimit(args.Limit, 10, MaxRoleToolResultItems)
	wanted := strings.TrimSpace(args.ExperimentID)
	views := make([]map[string]any, 0, limit)
	found := wanted == ""
	for _, exp := range experiments {
		if wanted != "" && exp.ID != wanted {
			continue
		}
		found = true
		views = append(views, experimentRoleView(exp))
		if len(views) >= limit {
			break
		}
	}
	if !found {
		return Result{}, fmt.Errorf("researchtools: experiment %q: %w", wanted, store.ErrNotFound)
	}
	return d.encodeEnvelope(map[string]any{"experiments": views})
}

func (d *Default) writeHarness(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args harnessWriteArgs
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, err := d.resolveRoleEngagement(req.EngagementID, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if _, err := d.verifyRoleEngagement(ctx, engID); err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(req.RunID) != "" {
		if _, err := d.verifyRoleRun(ctx, engID, req.RunID); err != nil {
			return Result{}, err
		}
	}
	name := strings.TrimSpace(args.Name)
	if name == "" || strings.ContainsAny(name, "\\\x00") || strings.HasPrefix(name, "/") {
		return Result{}, fmt.Errorf("%w: invalid harness artifact name", ErrScopeDenied)
	}
	if err := domain.ValidateSourcePath(name); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid harness path: %w", err)
	}
	content := args.Content
	if strings.TrimSpace(content) == "" {
		return Result{}, errors.New("researchtools: harness content is required")
	}
	if len(content) > MaxHarnessWriteBytes {
		return Result{}, errors.New("researchtools: harness content exceeds size bound")
	}
	arts, err := d.artifactsStore()
	if err != nil {
		return Result{}, err
	}
	redacted := d.redactor().RedactString(content)
	art, err := arts.Put(ctx, strings.TrimSpace(req.RunID), "research_harness:"+engID+":"+name,
		domain.ArtifactUntrusted, "text/plain; charset=utf-8", []byte(redacted))
	if err != nil {
		return Result{}, fmt.Errorf("researchtools: store harness artifact: %w", err)
	}
	res, err := d.encodeEnvelope(map[string]any{
		"artifact_id": art.ID, "sha256": art.SHA256, "size": art.Size,
		"name": name, "trust": art.Trust, "media_type": art.MediaType,
		"engine": strings.TrimSpace(args.Engine), "language": strings.TrimSpace(args.Language),
	})
	if err != nil {
		return Result{}, err
	}
	res.ArtifactIDs = []string{art.ID}
	return res, nil
}

func (d *Default) readVerification(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args verificationReadArgs
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, err := d.resolveRoleEngagement(req.EngagementID, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if _, err := d.verifyRoleEngagement(ctx, engID); err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(req.RunID) != "" {
		if _, err := d.verifyRoleRun(ctx, engID, req.RunID); err != nil {
			return Result{}, err
		}
	}
	var findings []domain.Finding
	if findingID := strings.TrimSpace(args.FindingID); findingID != "" {
		f, err := d.Store.GetFinding(ctx, findingID)
		if err != nil {
			return Result{}, err
		}
		if f.EngagementID != engID {
			return Result{}, fmt.Errorf("%w: finding does not belong to the engagement", ErrScopeDenied)
		}
		findings = []domain.Finding{*f}
	} else {
		var err error
		if strings.TrimSpace(req.RunID) != "" {
			findings, err = d.Store.ListFindingsByRun(ctx, strings.TrimSpace(req.RunID))
		} else {
			findings, err = d.Store.ListFindingsByEngagement(ctx, engID)
		}
		if err != nil {
			return Result{}, err
		}
	}
	limit := clampRoleLimit(args.Limit, 10, 20)
	red := d.redactor()
	views := make([]map[string]any, 0, limit)
	for i := range findings {
		if i >= limit {
			break
		}
		f := findings[i]
		if f.EngagementID != engID {
			continue
		}
		view := map[string]any{
			"finding_id":          f.ID,
			"title":               red.RedactString(f.Title),
			"severity":            string(f.Severity),
			"status":              string(f.Status),
			"verification_policy": string(domain.EffectiveVerificationPolicy(f.VerificationPolicy)),
		}
		if trimmed := strings.TrimSpace(f.VerificationRecordJSON); trimmed != "" {
			var parsed any
			if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil && parsed != nil {
				view["verification_record"] = parsed
			} else {
				view["verification_record"] = red.RedactString(trimmed)
			}
		}
		pocs, err := d.Store.ListPOCsByFinding(ctx, f.ID)
		if err != nil {
			return Result{}, err
		}
		pocViews := make([]map[string]any, 0, minRoleInt(len(pocs), 10))
		for j := range pocs {
			if j >= 10 {
				break
			}
			p := pocs[j]
			pocViews = append(pocViews, map[string]any{
				"poc_id":              p.ID,
				"status":              string(p.Status),
				"language":            string(p.Language),
				"entrypoint":          p.Entrypoint,
				"verification_hash":   p.VerificationHash,
				"expected_check_json": red.RedactString(p.ExpectedCheckJSON),
			})
		}
		view["pocs"] = pocViews
		evidence, err := d.Store.ListEvidenceByFinding(ctx, f.ID)
		if err != nil {
			return Result{}, err
		}
		view["evidence_count"] = len(evidence)
		views = append(views, view)
	}
	return d.encodeEnvelope(map[string]any{"findings": views})
}

func minRoleInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (d *Default) readReport(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args reportReadArgs
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, err := d.resolveRoleEngagement(req.EngagementID, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if _, err := d.verifyRoleEngagement(ctx, engID); err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(req.RunID) != "" {
		if _, err := d.verifyRoleRun(ctx, engID, req.RunID); err != nil {
			return Result{}, err
		}
	}
	if reportRunID := strings.TrimSpace(args.ReportRunID); reportRunID != "" {
		row, err := d.Store.GetReportRun(ctx, reportRunID)
		if err != nil {
			return Result{}, err
		}
		if row.EngagementID != engID {
			return Result{}, fmt.Errorf("%w: report run does not belong to the engagement", ErrScopeDenied)
		}
		arts, err := d.artifactsStore()
		if err != nil {
			return Result{}, err
		}
		rs, err := report.NewService(report.ServiceDeps{
			Store: d.Store, Artifacts: arts, Redactor: d.redactor(),
			Verify:    &verify.Service{Store: d.Store, Now: d.Now},
			Approvals: &approval.Service{Store: d.Store, Now: d.Now},
			Now:       d.Now,
		})
		if err != nil {
			return Result{}, err
		}
		res, fresh, err := rs.GetProfileReport(ctx, row.ID)
		if err != nil {
			return Result{}, err
		}
		return d.encodeEnvelope(map[string]any{
			"report_run": reportRunRoleView(*row),
			"markdown":   res.Preview.Markdown,
			"summary":    res.Summary,
			"fresh":      fresh,
		})
	}
	limit := clampRoleLimit(args.Limit, 10, 20)
	runs, _, err := d.Store.ListReportRunsByScope(ctx, engID, strings.TrimSpace(req.RunID), "", "", limit, 0)
	if err != nil {
		return Result{}, err
	}
	views := make([]map[string]any, 0, len(runs))
	for i := range runs {
		views = append(views, reportRunRoleView(runs[i]))
	}
	return d.encodeEnvelope(map[string]any{"reports": views})
}

func (d *Default) readCase(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args caseReadArgs
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, err := d.resolveRoleEngagement(req.EngagementID, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if _, err := d.verifyRoleEngagement(ctx, engID); err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(req.RunID) != "" {
		if _, err := d.verifyRoleRun(ctx, engID, req.RunID); err != nil {
			return Result{}, err
		}
	}
	if caseID := strings.TrimSpace(args.CaseID); caseID != "" {
		item, err := d.Store.GetCaseItem(ctx, caseID)
		if err != nil {
			return Result{}, err
		}
		run, err := d.Store.GetRun(ctx, item.RunID)
		if err != nil || run == nil || run.EngagementID != engID {
			if err == nil || errors.Is(err, store.ErrNotFound) {
				return Result{}, fmt.Errorf("%w: case item does not belong to the engagement", ErrScopeDenied)
			}
			return Result{}, err
		}
		return d.encodeEnvelope(map[string]any{"case_item": caseItemRoleView(*item)})
	}
	var items []domain.CaseItem
	if strings.TrimSpace(req.RunID) != "" {
		items, err = d.Store.ListCaseItemsByRun(ctx, strings.TrimSpace(req.RunID))
	} else {
		items, err = d.Store.ListCaseItemsByEngagement(ctx, engID)
	}
	if err != nil {
		return Result{}, err
	}
	limit := clampRoleLimit(args.Limit, 20, MaxRoleToolResultItems)
	views := make([]map[string]any, 0, minRoleInt(len(items), limit))
	for i := range items {
		if len(views) >= limit {
			break
		}
		views = append(views, caseItemRoleView(items[i]))
	}
	return d.encodeEnvelope(map[string]any{"case_items": views})
}
