package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/agents"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/store"
)

// Campaign Concierge operator API (V3 Task 10).
//
// All routes are registered inside the authenticated operator group. Strict
// JSON decoding rejects unknown fields (including client-supplied actor /
// approved_by fields), identifiers are ownership-checked against the campaign
// engagement, responses are redacted with the operator redactor, and error
// messages never include secret material.

const campaignMaxBodyBytes = 2 << 20

func decodeCampaignJSON(w http.ResponseWriter, r *http.Request, dst any, optional bool) error {
	r.Body = http.MaxBytesReader(w, r.Body, campaignMaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if optional && errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func (s *Server) campaignRedact(v string) string {
	if s == nil {
		return v
	}
	return s.v4Redactor().RedactString(v)
}

func (s *Server) campaignRedactJSONValue(raw string) any {
	return redactJSONValueForResponse(raw, s.v4Redactor())
}

func (s *Server) campaignRedactJSONRaw(raw string) string {
	return redactJSONRaw(raw, s.v4Redactor())
}

func campaignErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	runes := []rune(msg)
	if len(runes) > 400 {
		msg = string(runes[:397]) + "..."
	}
	return msg
}

func (s *Server) writeCampaignErr(w http.ResponseWriter, err error) {
	var apiErr *httpStatusError
	if errors.As(err, &apiErr) {
		writeError(w, apiErr.status, apiErr.code, apiErr.message)
		return
	}
	msg := s.campaignRedact(campaignErrorMessage(err))
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "campaign not found")
	case errors.Is(err, store.ErrConflict), errors.Is(err, engine.ErrEngagementNotAuthorized):
		writeError(w, http.StatusConflict, "campaign_conflict", msg)
	case errors.Is(err, campaign.ErrPlanExecutorUnavailable):
		writeError(w, http.StatusServiceUnavailable, "unavailable", "campaign plan executor is not configured")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusRequestTimeout, "request_timeout", "request cancelled")
	default:
		writeError(w, http.StatusBadRequest, "bad_request", msg)
	}
}

func (s *Server) requireCampaignServices(w http.ResponseWriter) (*campaign.Service, *campaign.CoverageService, bool) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return nil, nil, false
	}
	if s.deps.Campaign == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "campaign service is not configured")
		return nil, nil, false
	}
	cov := s.deps.Coverage
	if cov == nil {
		cov = campaign.NewCoverageService(s.deps.Store, s.v4Redactor())
		if s.deps.Now != nil {
			cov.Now = s.deps.Now
		}
	}
	return s.deps.Campaign, cov, true
}

// rescanCampaign starts a new run for the campaign's engagement, reusing the
// most recent run's goal and model routing. Manual only (no schedule); it goes
// through the same StartRun path as the first scan, so scope/authorization
// checks stay enforced.
func (s *Server) rescanCampaign(w http.ResponseWriter, r *http.Request) {
	engagementID, _, _, ok := s.loadCampaignTarget(w, r)
	if !ok {
		return
	}
	if !s.requireEngine(w) {
		return
	}
	runs, err := s.deps.Store.ListRunsByEngagement(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	if len(runs) == 0 {
		writeError(w, http.StatusConflict, "rescan_no_prior_run", "no prior run to rescan")
		return
	}
	// ListRunsByEngagement orders by created_at ascending; the last is newest.
	last := runs[len(runs)-1]
	run, err := s.deps.Engine.StartRun(r.Context(), engagementID, last.Goal, domain.OriginAPI, last.ModelRoutingJSON)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"run_id": run.ID})
}

func (s *Server) loadCampaignTarget(w http.ResponseWriter, r *http.Request) (string, *domain.Engagement, *domain.CampaignState, bool) {
	engagementID, eng, ok := s.loadCampaignEngagement(w, r)
	if !ok {
		return "", nil, nil, false
	}
	state, err := s.ensureCampaignState(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return "", nil, nil, false
	}
	return engagementID, eng, state, true
}

// loadCampaignEngagement confirms the campaign's engagement exists without
// creating campaign state, for reads that do not need it.
func (s *Server) loadCampaignEngagement(w http.ResponseWriter, r *http.Request) (string, *domain.Engagement, bool) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return "", nil, false
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if engagementID == "" || len(engagementID) > 128 {
		writeError(w, http.StatusNotFound, "not_found", "campaign not found")
		return "", nil, false
	}
	eng, err := s.deps.Store.GetEngagement(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return "", nil, false
	}
	return engagementID, eng, true
}

// ensureCampaignState returns the campaign state for an existing engagement,
// creating an empty draft on demand when none exists yet. Engagements and
// campaigns are a single concept to the operator (they share one id, 1:1), so
// any valid engagement is treated as having an implicit draft campaign rather
// than returning a misleading "campaign not found". The caller must have
// already confirmed the engagement exists. A concurrent create loses the insert
// race with ErrConflict; that is benign and we simply re-read the winner's row.
func (s *Server) ensureCampaignState(ctx context.Context, engagementID string) (*domain.CampaignState, error) {
	state, err := s.deps.Store.GetCampaignState(ctx, engagementID)
	if err == nil {
		return state, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	draft := s.draftCampaignState(engagementID)
	if createErr := s.deps.Store.CreateCampaignState(ctx, draft); createErr != nil {
		if !errors.Is(createErr, store.ErrConflict) {
			return nil, createErr
		}
	}
	return s.deps.Store.GetCampaignState(ctx, engagementID)
}

func (s *Server) draftCampaignState(engagementID string) domain.CampaignState {
	return domain.CampaignState{
		EngagementID:    engagementID,
		State:           domain.CampaignDraft,
		ConvergenceJSON: "{}",
		WaiverJSON:      "{}",
		UpdatedAt:       s.deps.Now().UTC(),
	}
}

// --- DTO builders (always redacted) ---

func (s *Server) campaignBriefView(b domain.CampaignBrief) map[string]any {
	return map[string]any{
		"id":                   b.ID,
		"engagement_id":        b.EngagementID,
		"version":              b.Version,
		"status":               string(b.Status),
		"brief":                s.campaignRedactJSONValue(b.BriefJSON),
		"brief_json":           s.campaignRedactJSONRaw(b.BriefJSON),
		"scope":                s.campaignRedactJSONValue(b.ScopeJSON),
		"scope_json":           s.campaignRedactJSONRaw(b.ScopeJSON),
		"impact_goals":         parseJSONStringList(b.ImpactGoalsJSON, s.v4Redactor()),
		"impact_goals_json":    s.campaignRedactJSONRaw(b.ImpactGoalsJSON),
		"target_snapshot_hash": b.TargetSnapshotHash,
		"confirmation_text":    s.campaignRedact(b.ConfirmationText),
		"content_hash":         b.ContentHash,
		"created_by":           s.campaignRedact(b.CreatedBy),
		"approved_by":          s.campaignRedact(b.ApprovedBy),
		"approved_at":          b.ApprovedAt,
		"created_at":           b.CreatedAt,
	}
}

func (s *Server) campaignPlanView(p domain.CampaignPlan) map[string]any {
	return map[string]any{
		"id":            p.ID,
		"engagement_id": p.EngagementID,
		"brief_id":      p.BriefID,
		"iteration":     p.Iteration,
		"run_id":        p.RunID,
		"kind":          string(p.Kind),
		"status":        string(p.Status),
		"plan":          s.campaignRedactJSONValue(p.PlanJSON),
		"plan_json":     s.campaignRedactJSONRaw(p.PlanJSON),
		"reason":        s.campaignRedactJSONValue(p.ReasonJSON),
		"reason_json":   s.campaignRedactJSONRaw(p.ReasonJSON),
		"content_hash":  p.ContentHash,
		"approved_by":   s.campaignRedact(p.ApprovedBy),
		"approved_at":   p.ApprovedAt,
		"created_at":    p.CreatedAt,
	}
}

func (s *Server) campaignScopeProposalView(p domain.CampaignScopeProposal) map[string]any {
	return map[string]any{
		"id":               p.ID,
		"engagement_id":    p.EngagementID,
		"status":           string(p.Status),
		"delta":            s.campaignRedactJSONValue(p.DeltaJSON),
		"delta_json":       s.campaignRedactJSONRaw(p.DeltaJSON),
		"attestation_text": s.campaignRedact(p.AttestationText),
		"created_at":       p.CreatedAt,
		"approved_at":      p.ApprovedAt,
		"approved_by":      s.campaignRedact(p.ApprovedBy),
	}
}

func (s *Server) campaignCoverageView(item domain.CampaignCoverageItem) map[string]any {
	red := s.v4Redactor()
	return map[string]any{
		"id":                 item.ID,
		"engagement_id":      item.EngagementID,
		"run_id":             item.RunID,
		"node_id":            item.NodeID,
		"kind":               string(item.Kind),
		"dedupe_key":         s.campaignRedact(item.DedupeKey),
		"title":              s.campaignRedact(item.Title),
		"status":             string(item.Status),
		"source":             s.campaignRedact(item.Source),
		"reason":             s.campaignRedact(item.Reason),
		"evidence_refs":      parseJSONStringList(item.EvidenceRefsJSON, red),
		"finding_ids":        parseJSONStringList(item.FindingIDsJSON, red),
		"evidence_refs_json": s.campaignRedactJSONRaw(item.EvidenceRefsJSON),
		"finding_ids_json":   s.campaignRedactJSONRaw(item.FindingIDsJSON),
		"metadata":           s.campaignRedactJSONValue(item.MetadataJSON),
		"metadata_json":      s.campaignRedactJSONRaw(item.MetadataJSON),
		"created_at":         item.CreatedAt,
		"updated_at":         item.UpdatedAt,
	}
}

func (s *Server) campaignLabView(lab domain.CampaignLab) map[string]any {
	red := s.v4Redactor()
	credRefs := parseJSONStringList(lab.CredentialsRefsJSON, red)
	masked := make([]string, len(credRefs))
	for i := range credRefs {
		masked[i] = "[MASKED:lab_seed]"
	}
	specView, specJSONView := campaignLabResponseSpec(lab.SpecJSON, red)
	return map[string]any{
		"id":                      lab.ID,
		"engagement_id":           lab.EngagementID,
		"plan_id":                 lab.PlanID,
		"source_artifact_id":      lab.SourceArtifactID,
		"status":                  string(lab.Status),
		"spec":                    specView,
		"spec_json":               specJSONView,
		"credentials_refs_masked": masked,
		"runtime_refs":            s.campaignRedactJSONValue(lab.RuntimeRefsJSON),
		"evidence_refs":           s.campaignRedactJSONValue(lab.EvidenceRefsJSON),
		"created_at":              lab.CreatedAt,
		"updated_at":              lab.UpdatedAt,
	}
}

func (s *Server) campaignTriggerView(trig domain.CampaignTrigger) map[string]any {
	return map[string]any{
		"id":                    trig.ID,
		"engagement_id":         trig.EngagementID,
		"phase":                 string(trig.Phase),
		"kind":                  string(trig.Kind),
		"run_id":                trig.RunID,
		"node_id":               trig.NodeID,
		"lab_id":                trig.LabID,
		"dedupe_key":            s.campaignRedact(trig.DedupeKey),
		"payload":               s.campaignRedactJSONValue(trig.PayloadRedactedJSON),
		"payload_redacted_json": s.campaignRedactJSONRaw(trig.PayloadRedactedJSON),
		"created_at":            trig.CreatedAt,
		"notified":              !trig.NotifiedAt.IsZero(),
		"notified_at":           trig.NotifiedAt,
		"notify_error":          s.campaignRedact(trig.NotifyError),
	}
}

func (s *Server) campaignCoverageSummary(r *http.Request, engagementID string) (map[string]any, []domain.CampaignCoverageItem, error) {
	items, err := s.deps.Store.ListCampaignCoverageItems(r.Context(), engagementID)
	if err != nil {
		return nil, nil, err
	}
	byStatus := map[string]int{}
	byKind := map[string]int{}
	for _, item := range items {
		byStatus[string(item.Status)]++
		byKind[string(item.Kind)]++
	}
	return map[string]any{
		"total":     len(items),
		"by_status": byStatus,
		"by_kind":   byKind,
	}, items, nil
}

func (s *Server) campaignListSummary(ctx context.Context, eng domain.Engagement, state domain.CampaignState) map[string]any {
	var latestBrief, approvedBrief any
	if b, err := s.deps.Store.GetLatestCampaignBrief(ctx, eng.ID); err == nil {
		latestBrief = s.campaignBriefView(*b)
	}
	if b, err := s.deps.Store.GetLatestApprovedCampaignBrief(ctx, eng.ID); err == nil {
		approvedBrief = s.campaignBriefView(*b)
	}
	var latestPlan, approvedPlan any
	if p, err := s.deps.Store.GetLatestCampaignPlan(ctx, eng.ID); err == nil {
		latestPlan = s.campaignPlanView(*p)
	}
	if p, err := s.deps.Store.GetLatestApprovedCampaignPlan(ctx, eng.ID); err == nil {
		approvedPlan = s.campaignPlanView(*p)
	}
	_, waiverOK := parseCampaignWaiverFlag(state.WaiverJSON)
	return map[string]any{
		"engagement_id":     eng.ID,
		"name":              s.campaignRedact(eng.Name),
		"engagement_status": string(eng.Status),
		"state":             string(state.State),
		"current_brief_id":  state.CurrentBriefID,
		"current_plan_id":   state.CurrentPlanID,
		"latest_brief":      latestBrief,
		"approved_brief":    approvedBrief,
		"latest_plan":       latestPlan,
		"approved_plan":     approvedPlan,
		"waiver_recorded":   waiverOK,
		"incomplete":        waiverOK,
		"updated_at":        state.UpdatedAt,
	}
}

// parseCampaignWaiverFlag validates the recorded waiver document shape enough
// to report waiver/incomplete flags without returning raw operator text.
func parseCampaignWaiverFlag(raw string) (map[string]any, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return map[string]any{}, false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var fields map[string]json.RawMessage
	if err := dec.Decode(&fields); err != nil || fields == nil {
		return map[string]any{}, false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return map[string]any{}, false
	}
	allowed := map[string]bool{
		"reason": true, "waived_at": true, "waived_by": true, "incomplete": true,
		"state": true, "convergence_audit_hash": true, "gaps": true,
	}
	for key := range fields {
		if !allowed[key] {
			return map[string]any{}, false
		}
	}
	var reason string
	if err := json.Unmarshal(fields["reason"], &reason); err != nil || utf8.RuneCountInString(strings.TrimSpace(reason)) < 10 {
		return map[string]any{}, false
	}
	var waivedBy string
	if err := json.Unmarshal(fields["waived_by"], &waivedBy); err != nil || waivedBy != "operator" {
		return map[string]any{}, false
	}
	var incomplete bool
	if err := json.Unmarshal(fields["incomplete"], &incomplete); err != nil || !incomplete {
		return map[string]any{}, false
	}
	var waivedAt string
	if err := json.Unmarshal(fields["waived_at"], &waivedAt); err != nil {
		return map[string]any{}, false
	}
	if _, err := time.Parse(time.RFC3339Nano, waivedAt); err != nil {
		return map[string]any{}, false
	}
	return map[string]any{"waived_by": waivedBy, "incomplete": true}, true
}

// --- Handlers ---

type createCampaignRequest struct {
	Name  string `json:"name"`
	Notes string `json:"notes"`
}

func (s *Server) createCampaign(w http.ResponseWriter, r *http.Request) {
	svc, _, ok := s.requireCampaignServices(w)
	if !ok {
		return
	}
	var req createCampaignRequest
	if err := decodeCampaignJSON(w, r, &req, true); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	eng, thread, err := svc.CreateDraft(r.Context(), req.Name, req.Notes)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"engagement_id": eng.ID,
		"thread_id":     thread.ID,
		"state":         string(domain.CampaignDraft),
	})
}

func (s *Server) listCampaigns(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagements, err := s.deps.Store.ListEngagements(r.Context())
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	out := make([]map[string]any, 0)
	for _, eng := range engagements {
		state, err := s.deps.Store.GetCampaignState(r.Context(), eng.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			s.writeCampaignErr(w, err)
			return
		}
		out = append(out, s.campaignListSummary(r.Context(), eng, *state))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getCampaign(w http.ResponseWriter, r *http.Request) {
	engagementID, eng, ok := s.loadCampaignEngagement(w, r)
	if !ok {
		return
	}
	state, err := s.deps.Store.GetCampaignState(r.Context(), engagementID)
	if errors.Is(err, store.ErrNotFound) {
		draft := s.draftCampaignState(engagementID) // not persisted: reads stay side-effect free
		state, err = &draft, nil
	}
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	summary := s.campaignListSummary(r.Context(), *eng, *state)
	briefs, err := s.deps.Store.ListCampaignBriefs(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	plans, err := s.deps.Store.ListCampaignPlansByEngagement(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	proposals, err := s.deps.Store.ListCampaignScopeProposalsByEngagement(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	coverageSummary, _, err := s.campaignCoverageSummary(r, engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	labs, err := s.deps.Store.ListCampaignLabsByEngagement(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	triggers, err := s.deps.Store.ListCampaignTriggersByEngagement(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	sort.SliceStable(triggers, func(i, j int) bool {
		if !triggers[i].CreatedAt.Equal(triggers[j].CreatedAt) {
			return triggers[i].CreatedAt.After(triggers[j].CreatedAt)
		}
		return triggers[i].ID > triggers[j].ID
	})
	if len(triggers) > 20 {
		triggers = triggers[:20]
	}
	labViews := make([]map[string]any, 0, len(labs))
	for _, lab := range labs {
		labViews = append(labViews, s.campaignLabView(lab))
	}
	triggerViews := make([]map[string]any, 0, len(triggers))
	for _, trig := range triggers {
		triggerViews = append(triggerViews, s.campaignTriggerView(trig))
	}
	scopeViews := make([]map[string]any, 0, len(proposals))
	for _, proposal := range proposals {
		scopeViews = append(scopeViews, s.campaignScopeProposalView(proposal))
	}
	rules, err := s.deps.Store.ListScopeRules(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	ruleViews := make([]map[string]any, 0, len(rules))
	red := s.v4Redactor()
	for _, rule := range rules {
		ruleViews = append(ruleViews, map[string]any{
			"id": rule.ID, "type": string(rule.Type), "value": red.RedactString(rule.Value),
			"ports": red.RedactString(rule.Ports), "note": red.RedactString(rule.Note),
		})
	}
	_, waiverOK := parseCampaignWaiverFlag(state.WaiverJSON)
	detail := map[string]any{}
	for k, v := range summary {
		detail[k] = v
	}
	detail["authorized_by"] = s.campaignRedact(eng.AuthorizedBy)
	detail["contract_ref"] = s.campaignRedact(eng.ContractRef)
	detail["notes"] = s.campaignRedact(eng.Notes)
	detail["briefs_count"] = len(briefs)
	detail["plans_count"] = len(plans)
	detail["scope_proposals"] = scopeViews
	detail["scope_rules"] = ruleViews
	detail["coverage_summary"] = coverageSummary
	detail["coverage"] = coverageSummary
	detail["convergence"] = s.campaignRedactJSONValue(state.ConvergenceJSON)
	detail["waiver"] = map[string]any{"recorded": waiverOK, "incomplete": waiverOK}
	detail["labs"] = labViews
	detail["recent_triggers"] = triggerViews
	detail["triggers"] = triggerViews
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) listCampaignBriefs(w http.ResponseWriter, r *http.Request) {
	engagementID, _, ok := s.loadCampaignEngagement(w, r)
	if !ok {
		return
	}
	briefs, err := s.deps.Store.ListCampaignBriefs(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(briefs))
	for _, brief := range briefs {
		out = append(out, s.campaignBriefView(brief))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) listCampaignPlans(w http.ResponseWriter, r *http.Request) {
	engagementID, _, ok := s.loadCampaignEngagement(w, r)
	if !ok {
		return
	}
	plans, err := s.deps.Store.ListCampaignPlansByEngagement(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(plans))
	for _, plan := range plans {
		out = append(out, s.campaignPlanView(plan))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

type confirmCampaignBriefRequest struct {
	ConfirmationText   string   `json:"confirmation_text"`
	TargetSnapshotHash string   `json:"target_snapshot_hash"`
	ScopeProposalIDs   []string `json:"scope_proposal_ids,omitempty"`
}

func (s *Server) confirmCampaignBrief(w http.ResponseWriter, r *http.Request) {
	svc, _, ok := s.requireCampaignServices(w)
	if !ok {
		return
	}
	engagementID, _, _, ok := s.loadCampaignTarget(w, r)
	if !ok {
		return
	}
	rawVersion := strings.TrimSpace(chi.URLParam(r, "version"))
	version, err := strconv.Atoi(rawVersion)
	if err != nil || version < 1 {
		writeError(w, http.StatusBadRequest, "bad_request", "brief version must be a positive integer")
		return
	}
	var req confirmCampaignBriefRequest
	if err := decodeCampaignJSON(w, r, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.TrimSpace(req.ConfirmationText) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "confirmation_text is required")
		return
	}
	if strings.TrimSpace(req.TargetSnapshotHash) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "target_snapshot_hash is required")
		return
	}
	brief, err := svc.ConfirmBrief(r.Context(), engagementID, version, req.ConfirmationText, req.TargetSnapshotHash, req.ScopeProposalIDs)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	state, err := s.deps.Store.GetCampaignState(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engagement_id":        engagementID,
		"brief_id":             brief.ID,
		"version":              brief.Version,
		"status":               string(brief.Status),
		"state":                string(state.State),
		"target_snapshot_hash": brief.TargetSnapshotHash,
		"content_hash":         brief.ContentHash,
		"approved_by":          s.campaignRedact(brief.ApprovedBy),
		"approved_at":          brief.ApprovedAt,
	})
}

type confirmCampaignPlanRequest struct {
	ContentHash string `json:"content_hash"`
}

func (s *Server) confirmCampaignPlan(w http.ResponseWriter, r *http.Request) {
	svc, _, ok := s.requireCampaignServices(w)
	if !ok {
		return
	}
	engagementID, _, _, ok := s.loadCampaignTarget(w, r)
	if !ok {
		return
	}
	planID := strings.TrimSpace(chi.URLParam(r, "plan_id"))
	if planID == "" || len(planID) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "plan_id is required")
		return
	}
	var req confirmCampaignPlanRequest
	if err := decodeCampaignJSON(w, r, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.TrimSpace(req.ContentHash) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "content_hash is required")
		return
	}
	runID, err := svc.ConfirmPlan(r.Context(), engagementID, planID, req.ContentHash)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	state, err := s.deps.Store.GetCampaignState(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	plan, err := s.deps.Store.GetCampaignPlan(r.Context(), planID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engagement_id": engagementID,
		"plan_id":       plan.ID,
		"kind":          string(plan.Kind),
		"iteration":     plan.Iteration,
		"status":        string(plan.Status),
		"run_id":        runID,
		"state":         string(state.State),
		"content_hash":  plan.ContentHash,
		"approved_by":   s.campaignRedact(plan.ApprovedBy),
		"approved_at":   plan.ApprovedAt,
	})
}

type confirmCampaignScopeProposalRequest struct {
	Attestation string `json:"attestation,omitempty"`
}

func (s *Server) confirmCampaignScopeProposal(w http.ResponseWriter, r *http.Request) {
	svc, _, ok := s.requireCampaignServices(w)
	if !ok {
		return
	}
	engagementID, _, _, ok := s.loadCampaignTarget(w, r)
	if !ok {
		return
	}
	proposalID := strings.TrimSpace(chi.URLParam(r, "proposal_id"))
	if proposalID == "" || len(proposalID) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "proposal_id is required")
		return
	}
	var req confirmCampaignScopeProposalRequest
	if err := decodeCampaignJSON(w, r, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	attestation := strings.TrimSpace(req.Attestation)
	if attestation == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "attestation is required")
		return
	}
	proposal, err := s.deps.Store.GetCampaignScopeProposal(r.Context(), proposalID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	if proposal.EngagementID != engagementID {
		writeError(w, http.StatusConflict, "campaign_conflict", "scope proposal does not belong to this campaign")
		return
	}
	if strings.TrimSpace(proposal.AttestationText) == "" {
		writeError(w, http.StatusConflict, "campaign_conflict", "scope proposal has no stored attestation")
		return
	}
	if s.campaignRedact(attestation) != s.campaignRedact(strings.TrimSpace(proposal.AttestationText)) {
		writeError(w, http.StatusBadRequest, "bad_request", "attestation does not match the proposed scope attestation")
		return
	}
	if err := svc.ConfirmScopeProposal(r.Context(), engagementID, proposalID, attestation); err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	updated, err := s.deps.Store.GetCampaignScopeProposal(r.Context(), proposalID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engagement_id": engagementID,
		"proposal_id":   updated.ID,
		"status":        string(updated.Status),
		"approved_by":   s.campaignRedact(updated.ApprovedBy),
		"approved_at":   updated.ApprovedAt,
	})
}

type campaignReportWaiverRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) waiveCampaignReport(w http.ResponseWriter, r *http.Request) {
	svc, _, ok := s.requireCampaignServices(w)
	if !ok {
		return
	}
	engagementID, _, _, ok := s.loadCampaignTarget(w, r)
	if !ok {
		return
	}
	var req campaignReportWaiverRequest
	if err := decodeCampaignJSON(w, r, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(reason) < 10 {
		writeError(w, http.StatusBadRequest, "bad_request", "reason must be at least 10 characters")
		return
	}
	if len(reason) > 8192 {
		writeError(w, http.StatusBadRequest, "bad_request", "reason exceeds 8192 bytes")
		return
	}
	if err := svc.WaiveReport(r.Context(), engagementID, reason); err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	state, err := s.deps.Store.GetCampaignState(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engagement_id":   engagementID,
		"waived":          true,
		"waiver_recorded": true,
		"incomplete":      true,
		"state":           string(state.State),
	})
}

func (s *Server) listCampaignCoverage(w http.ResponseWriter, r *http.Request) {
	engagementID, _, ok := s.loadCampaignEngagement(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	kindFilter := strings.TrimSpace(q.Get("kind"))
	statusFilter := strings.TrimSpace(q.Get("status"))
	runFilter := strings.TrimSpace(q.Get("run_id"))
	if kindFilter != "" && !domain.CoverageKind(kindFilter).Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "unknown coverage kind filter")
		return
	}
	if statusFilter != "" && !domain.CoverageStatus(statusFilter).Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "unknown coverage status filter")
		return
	}
	if len(runFilter) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "run_id filter is too long")
		return
	}
	items, err := s.deps.Store.ListCampaignCoverageItems(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	byStatus := map[string]int{}
	byKind := map[string]int{}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		byStatus[string(item.Status)]++
		byKind[string(item.Kind)]++
		if kindFilter != "" && string(item.Kind) != kindFilter {
			continue
		}
		if statusFilter != "" && string(item.Status) != statusFilter {
			continue
		}
		if runFilter != "" && item.RunID != runFilter {
			continue
		}
		out = append(out, s.campaignCoverageView(item))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": out,
		"summary": map[string]any{
			"total":     len(items),
			"by_status": byStatus,
			"by_kind":   byKind,
		},
		"filters": map[string]any{"kind": kindFilter, "status": statusFilter, "run_id": runFilter},
	})
}

func (s *Server) listCampaignIterations(w http.ResponseWriter, r *http.Request) {
	engagementID, _, ok := s.loadCampaignEngagement(w, r)
	if !ok {
		return
	}
	plans, err := s.deps.Store.ListCampaignPlansByEngagement(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	runs, err := s.deps.Store.ListRunsByEngagement(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	runByID := make(map[string]domain.Run, len(runs))
	for _, run := range runs {
		runByID[run.ID] = run
	}
	out := make([]map[string]any, 0, len(plans))
	for _, plan := range plans {
		entry := map[string]any{
			"iteration":    plan.Iteration,
			"plan_id":      plan.ID,
			"brief_id":     plan.BriefID,
			"kind":         string(plan.Kind),
			"status":       string(plan.Status),
			"plan_status":  string(plan.Status),
			"run_id":       plan.RunID,
			"content_hash": plan.ContentHash,
			"plan":         s.campaignRedactJSONValue(plan.PlanJSON),
			"reason":       s.campaignRedactJSONValue(plan.ReasonJSON),
			"approved_by":  s.campaignRedact(plan.ApprovedBy),
			"approved_at":  plan.ApprovedAt,
			"created_at":   plan.CreatedAt,
		}
		if run, exists := runByID[plan.RunID]; exists {
			entry["run_status"] = string(run.Status)
			entry["goal"] = s.campaignRedact(run.Goal)
			entry["run_created_at"] = run.CreatedAt
			entry["run_ended_at"] = run.EndedAt
		} else {
			entry["run_status"] = ""
		}
		out = append(out, entry)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) listCampaignTriggers(w http.ResponseWriter, r *http.Request) {
	engagementID, _, ok := s.loadCampaignEngagement(w, r)
	if !ok {
		return
	}
	triggers, err := s.deps.Store.ListCampaignTriggersByEngagement(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	sort.SliceStable(triggers, func(i, j int) bool {
		if !triggers[i].CreatedAt.Equal(triggers[j].CreatedAt) {
			return triggers[i].CreatedAt.After(triggers[j].CreatedAt)
		}
		return triggers[i].ID > triggers[j].ID
	})
	out := make([]map[string]any, 0, len(triggers))
	for _, trig := range triggers {
		out = append(out, s.campaignTriggerView(trig))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

// campaignEvents streams hash-chained events whose payload references this
// campaign engagement_id, using the shared SSE poller/cursor semantics.
func (s *Server) campaignEvents(w http.ResponseWriter, r *http.Request) {
	afterSeq, err := parseAfterSeq(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	engagementID, _, ok := s.loadCampaignEngagement(w, r)
	if !ok {
		return
	}
	s.streamEvents(w, r, func(ev domain.Event) bool {
		return campaignEventEngagementID(ev) == engagementID
	}, func(ctx context.Context, after int64, limit int) ([]domain.Event, error) {
		events, err := s.deps.Store.ListEvents(ctx, nil, after, limit)
		if err != nil {
			return nil, err
		}
		red := s.v4Redactor()
		for i := range events {
			events[i].PayloadJSON = redactJSONRaw(events[i].PayloadJSON, red)
		}
		return events, nil
	}, afterSeq)
}

func campaignEventEngagementID(ev domain.Event) string {
	var payload struct {
		EngagementID string `json:"engagement_id"`
	}
	if err := json.Unmarshal([]byte(ev.PayloadJSON), &payload); err != nil {
		return ""
	}
	return strings.TrimSpace(payload.EngagementID)
}

type agentSkillView struct {
	Name     string `json:"name"`
	Role     string `json:"role"`
	Version  string `json:"version"`
	Hash     string `json:"hash"`
	Content  string `json:"content"`
	ReadOnly bool   `json:"read_only"`
}

func (s *Server) listAgentSkills(w http.ResponseWriter, r *http.Request) {
	skills := agents.EmbeddedSkills()
	keys := make([]string, 0, len(skills))
	for key := range skills {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]agentSkillView, 0, len(keys))
	for _, key := range keys {
		skill := skills[key]
		out = append(out, agentSkillView{
			Name: key, Role: skill.Role, Version: skill.Version,
			Hash: skill.Hash, Content: s.campaignRedact(skill.Content), ReadOnly: true,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"read_only":             true,
		"prompt_schema_version": agents.PromptSchemaVersion,
		"data":                  out,
	})
}
