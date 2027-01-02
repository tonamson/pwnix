package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"pwnix/internal/chaingraph"
	"pwnix/internal/domain"
	"pwnix/internal/l3policy"
	"pwnix/internal/labonboard"
	"pwnix/internal/labrunner"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
	"pwnix/internal/store"
)

type engagementRequest struct {
	Name             string                   `json:"name"`
	Client           string                   `json:"client"`
	ContractRef      string                   `json:"contract_ref"`
	AuthorizedBy     string                   `json:"authorized_by"`
	ValidFrom        string                   `json:"valid_from"`
	ValidTo          string                   `json:"valid_to"`
	Notes            string                   `json:"notes"`
	Profile          domain.EngagementProfile `json:"profile"`
	Environment      domain.Environment       `json:"environment"`
	TraceCaptureMode domain.TraceCaptureMode  `json:"trace_capture_mode"`
	TestType         domain.TestType          `json:"test_type"`
	SourceRef        string                   `json:"source_ref"`
}

type engagementResponse struct {
	ID               string                   `json:"id"`
	Name             string                   `json:"name"`
	Client           string                   `json:"client"`
	ContractRef      string                   `json:"contract_ref"`
	AuthorizedBy     string                   `json:"authorized_by"`
	ValidFrom        time.Time                `json:"valid_from"`
	ValidTo          time.Time                `json:"valid_to"`
	Status           domain.EngagementStatus  `json:"status"`
	Notes            string                   `json:"notes"`
	Profile          domain.EngagementProfile `json:"profile"`
	Environment      domain.Environment       `json:"environment"`
	TraceCaptureMode domain.TraceCaptureMode  `json:"trace_capture_mode"`
	TestType         domain.TestType          `json:"test_type"`
	SourceRef        string                   `json:"source_ref"`
	CreatedAt        time.Time                `json:"created_at"`
	UpdatedAt        time.Time                `json:"updated_at"`
	// ActiveSeverity is filled by the list endpoint only; nil (omitted) means
	// "not computed", which must not read as "no active findings".
	ActiveSeverity *activeSeverity `json:"active_severity,omitempty"`
	// Target is filled by the paged list only: source_ref, else the first
	// non-exclude scope rule value.
	Target string `json:"target,omitempty"`
}

func engagementResponseFrom(e domain.Engagement) engagementResponse {
	return engagementResponse{
		ID: e.ID, Name: e.Name, Client: e.Client, ContractRef: e.ContractRef,
		AuthorizedBy: e.AuthorizedBy, ValidFrom: e.ValidFrom, ValidTo: e.ValidTo,
		Status: e.Status, Notes: e.Notes,
		Profile: e.Profile.Effective(), Environment: e.Environment.Effective(),
		TraceCaptureMode: e.TraceCaptureMode.Effective(),
		TestType:         e.TestType.Effective(), SourceRef: e.SourceRef,
		CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt,
	}
}

func validateEngagementProfileEnvironment(profile domain.EngagementProfile, env domain.Environment) (domain.EngagementProfile, domain.Environment, error) {
	p := profile.Effective()
	if !p.Valid() {
		return "", "", errors.New("profile must be web, apt_internal, cloud, or research")
	}
	e := env.Effective()
	if !e.Valid() {
		return "", "", errors.New("environment must be lab or production")
	}
	return p, e, nil
}

const engagementTraceCaptureAuditChanged = "engagement_trace_capture_changed"

func validateTraceCaptureMode(raw domain.TraceCaptureMode) (domain.TraceCaptureMode, error) {
	mode := raw.Effective()
	if !mode.Valid() {
		return "", errors.New("trace_capture_mode must be off, metadata, or full")
	}
	return mode, nil
}

// parseOptionalRFC3339 parses an optional RFC3339 timestamp; an empty string
// yields the zero time (unbounded).
func parseOptionalRFC3339(field, raw string) (time.Time, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, errors.New(field + " must be RFC3339")
	}
	return t.UTC(), nil
}

// validateEngagementRequest checks required fields and date syntax, returning
// the parsed validity bounds.
func validateEngagementRequest(req engagementRequest) (time.Time, time.Time, error) {
	if strings.TrimSpace(req.Name) == "" {
		return time.Time{}, time.Time{}, errors.New("name is required")
	}
	from, err := parseOptionalRFC3339("valid_from", req.ValidFrom)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	to, err := parseOptionalRFC3339("valid_to", req.ValidTo)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return from, to, nil
}

const (
	engagementListDefault = 50
	engagementListMax     = 200
)

func (s *Server) listEngagements(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	query := r.URL.Query()
	// Pagination is opt-in: without limit/offset/q, callers get every engagement
	// and no rollup, as before.
	paged := query.Has("limit") || query.Has("offset") || query.Has("q")
	limit, err := parseCuratorPositiveIntParam(query.Get("limit"), "limit", 1, engagementListMax)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if limit == 0 {
		limit = engagementListDefault
	}
	offset, err := parseCuratorPositiveIntParam(query.Get("offset"), "offset", 0, 1_000_000)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	es, err := s.deps.Store.ListEngagements(ctx)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if q := strings.ToLower(strings.TrimSpace(query.Get("q"))); q != "" {
		matched := es[:0]
		for _, e := range es {
			ok, err := s.engagementMatches(ctx, e, q)
			if err != nil {
				writeStoreErr(w, err, "engagement not found")
				return
			}
			if ok {
				matched = append(matched, e)
			}
		}
		es = matched
	}
	total := len(es)
	page := es
	if paged {
		page = es[min(offset, total):min(offset+limit, total)]
	}
	out := make([]engagementResponse, 0, len(page))
	for _, e := range page {
		resp := engagementResponseFrom(e)
		if paged {
			target, err := s.engagementTarget(ctx, e)
			if err != nil {
				// Like the rollup: one bad row must not take down the list.
				slog.WarnContext(ctx, "engagement list target lookup failed", "engagement_id", e.ID, "error", err)
			}
			resp.Target = target
		}
		// ponytail: per-page rollup; cache if list grows hot.
		if paged && s.deps.Evidence != nil {
			view, err := chaingraph.BuildImpactGraph(ctx, chaingraph.GraphDeps{
				Store: s.deps.Store, Evidence: s.deps.Evidence, Now: s.deps.Now,
			}, e.ID)
			if err != nil {
				// One bad graph must not take down the list; the field stays absent.
				slog.WarnContext(ctx, "engagement list severity rollup failed", "engagement_id", e.ID, "error", err)
			} else {
				sev := activeSeverityOf(view)
				resp.ActiveSeverity = &sev
			}
		}
		out = append(out, resp)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out, "total": total})
}

// engagementTarget is the whitebox source ref or, for blackbox, the oldest
// non-exclude scope rule value; "" when neither exists.
func (s *Server) engagementTarget(ctx context.Context, e domain.Engagement) (string, error) {
	if e.SourceRef != "" {
		return e.SourceRef, nil
	}
	rules, err := s.deps.Store.ListScopeRules(ctx, e.ID)
	if err != nil {
		return "", err
	}
	for _, rule := range rules {
		if rule.Type != domain.ScopeExclude {
			return rule.Value, nil
		}
	}
	return "", nil
}

// engagementMatches reports whether the lowercased q is a substring of the
// engagement name or its target: the whitebox source ref or, for blackbox, any
// non-exclude scope rule value.
func (s *Server) engagementMatches(ctx context.Context, e domain.Engagement, q string) (bool, error) {
	if strings.Contains(strings.ToLower(e.Name), q) || strings.Contains(strings.ToLower(e.SourceRef), q) {
		return true, nil
	}
	// ponytail: one query per non-name-matching engagement; push into SQL if the
	// list grows large.
	rules, err := s.deps.Store.ListScopeRules(ctx, e.ID)
	if err != nil {
		return false, err
	}
	for _, rule := range rules {
		if rule.Type != domain.ScopeExclude && strings.Contains(strings.ToLower(rule.Value), q) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) createEngagement(w http.ResponseWriter, r *http.Request) {
	var req engagementRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	e, err := s.createEngagementRecord(r.Context(), req)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusCreated, engagementResponseFrom(*e))
}

// createEngagementRecord validates and persists a new draft engagement. It is
// shared by the UI route and the assistant action executor so both paths run
// the exact same validation and trace-capture audit.
func (s *Server) createEngagementRecord(ctx context.Context, req engagementRequest, actionID ...string) (*domain.Engagement, error) {
	from, to, err := validateEngagementRequest(req)
	if err != nil {
		return nil, badRequestErr(err.Error())
	}
	requested := req.TraceCaptureMode
	if requested == "" {
		// No explicit mode: apply the global default_trace_capture_mode.
		if requested, err = s.deps.Store.TraceCaptureModeSetting(ctx, domain.DefaultTraceCaptureModeSetting); err != nil {
			return nil, err
		}
	}
	mode, err := validateTraceCaptureMode(requested)
	if err != nil {
		return nil, badRequestErr(err.Error())
	}
	// Create requires an explicit lab/production declaration; it decides whether
	// tool runs egress through Tor. Never silently default (unlike the read path,
	// where Effective() still normalizes legacy empty rows to production).
	if strings.TrimSpace(string(req.Environment)) == "" {
		return nil, badRequestErr(`environment required: declare "lab" or "production"`)
	}
	profile, env, err := validateEngagementProfileEnvironment(req.Profile, req.Environment)
	if err != nil {
		return nil, badRequestErr(err.Error())
	}
	testType := req.TestType.Effective()
	if !testType.Valid() {
		return nil, badRequestErr(fmt.Sprintf("unknown engagement test type %q", req.TestType))
	}
	now := s.deps.Now().UTC()
	e := domain.Engagement{
		ID:               uuid.NewString(),
		Name:             strings.TrimSpace(req.Name),
		Client:           strings.TrimSpace(req.Client),
		ContractRef:      strings.TrimSpace(req.ContractRef),
		AuthorizedBy:     strings.TrimSpace(req.AuthorizedBy),
		Notes:            strings.TrimSpace(req.Notes),
		ValidFrom:        from,
		ValidTo:          to,
		Status:           domain.EngagementDraft,
		Profile:          profile,
		Environment:      env,
		TraceCaptureMode: mode,
		TestType:         testType,
		SourceRef:        strings.TrimSpace(req.SourceRef),
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := s.deps.Store.CreateEngagement(ctx, e); err != nil {
		return nil, err
	}
	// Seed a draft campaign state so the supervisor's campaign tools
	// (update_campaign_brief, propose_campaign_plan, review_campaign_progress)
	// can run. Without this, engagements created through this REST path leave
	// the supervisor failing every campaign tool call with campaign_state_required.
	// The chat-first path (campaign.Service.CreateDraft) already seeds one; this
	// brings the two creation paths into step.
	campaignState := domain.CampaignState{
		EngagementID:    e.ID,
		State:           domain.CampaignDraft,
		ConvergenceJSON: "{}",
		WaiverJSON:      "{}",
		UpdatedAt:       now,
	}
	if err := s.deps.Store.CreateCampaignState(ctx, campaignState); err != nil {
		// Never fail engagement creation: the state can be added later, but
		// operators would see a half-created project with no UI path to fix it.
		slog.WarnContext(ctx, "seed campaign state for new engagement failed", "engagement", e.ID, "err", err)
	}
	if mode != domain.TraceCaptureOff {
		s.appendTraceCaptureAuditContext(ctx, e.ID, domain.TraceCaptureOff, mode, now, actionID...)
	}
	return &e, nil
}

func (s *Server) getEngagement(w http.ResponseWriter, r *http.Request) {
	e, err := s.deps.Store.GetEngagement(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, engagementResponseFrom(*e))
}

func (s *Server) updateEngagement(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	// Preserve the existing precedence: unknown engagement is 404 before the
	// request body is decoded.
	if _, err := s.deps.Store.GetEngagement(r.Context(), id); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	var req engagementRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	e, err := s.updateEngagementRecord(r.Context(), id, req)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, engagementResponseFrom(*e))
}

// updateEngagementRecord applies a full engagement update after re-validating
// the merged request exactly like the UI route.
func (s *Server) updateEngagementRecord(ctx context.Context, id string, req engagementRequest, actionID ...string) (*domain.Engagement, error) {
	existing, err := s.deps.Store.GetEngagement(ctx, id)
	if err != nil {
		return nil, err
	}
	return s.updateEngagementRecordFromCurrent(ctx, existing, req, actionID...)
}

// engagementUpdatePatch carries only the fields an assistant update action
// explicitly provided. The current row is fetched inside
// updateEngagementRecordPartial so omitted fields are never restored from a
// proposal-time snapshot.
type engagementUpdatePatch struct {
	Name             *string
	Client           *string
	ContractRef      *string
	AuthorizedBy     *string
	ValidFrom        *string
	ValidTo          *string
	Notes            *string
	Profile          *domain.EngagementProfile
	Environment      *domain.Environment
	TraceCaptureMode *domain.TraceCaptureMode
}

func (s *Server) updateEngagementRecordPartial(ctx context.Context, id string, patch engagementUpdatePatch, actionID ...string) (*domain.Engagement, error) {
	existing, err := s.deps.Store.GetEngagement(ctx, id)
	if err != nil {
		return nil, err
	}
	req := engagementRequestFromDomain(*existing)
	if patch.Name != nil {
		req.Name = *patch.Name
	}
	if patch.Client != nil {
		req.Client = *patch.Client
	}
	if patch.ContractRef != nil {
		req.ContractRef = *patch.ContractRef
	}
	if patch.AuthorizedBy != nil {
		req.AuthorizedBy = *patch.AuthorizedBy
	}
	if patch.ValidFrom != nil {
		req.ValidFrom = *patch.ValidFrom
	}
	if patch.ValidTo != nil {
		req.ValidTo = *patch.ValidTo
	}
	if patch.Notes != nil {
		req.Notes = *patch.Notes
	}
	if patch.Profile != nil {
		req.Profile = *patch.Profile
	}
	if patch.Environment != nil {
		req.Environment = *patch.Environment
	}
	if patch.TraceCaptureMode != nil {
		req.TraceCaptureMode = *patch.TraceCaptureMode
	}
	return s.updateEngagementRecordFromCurrent(ctx, existing, req, actionID...)
}

func engagementRequestFromDomain(e domain.Engagement) engagementRequest {
	return engagementRequest{
		Name:             e.Name,
		Client:           e.Client,
		ContractRef:      e.ContractRef,
		AuthorizedBy:     e.AuthorizedBy,
		ValidFrom:        formatEngagementRecordTime(e.ValidFrom),
		ValidTo:          formatEngagementRecordTime(e.ValidTo),
		Notes:            e.Notes,
		Profile:          e.Profile.Effective(),
		Environment:      e.Environment.Effective(),
		TraceCaptureMode: e.TraceCaptureMode.Effective(),
		TestType:         e.TestType.Effective(),
		SourceRef:        e.SourceRef,
	}
}

func formatEngagementRecordTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func (s *Server) updateEngagementRecordFromCurrent(ctx context.Context, existing *domain.Engagement, req engagementRequest, actionID ...string) (*domain.Engagement, error) {
	from, to, err := validateEngagementRequest(req)
	if err != nil {
		return nil, badRequestErr(err.Error())
	}
	mode, err := validateTraceCaptureMode(req.TraceCaptureMode)
	if err != nil {
		return nil, badRequestErr(err.Error())
	}
	profile, env, err := validateEngagementProfileEnvironment(req.Profile, req.Environment)
	if err != nil {
		return nil, badRequestErr(err.Error())
	}
	testType := req.TestType.Effective()
	if !testType.Valid() {
		return nil, badRequestErr(fmt.Sprintf("unknown engagement test type %q", req.TestType))
	}
	oldMode := existing.TraceCaptureMode.Effective()
	existing.Name = strings.TrimSpace(req.Name)
	existing.Client = strings.TrimSpace(req.Client)
	existing.ContractRef = strings.TrimSpace(req.ContractRef)
	existing.AuthorizedBy = strings.TrimSpace(req.AuthorizedBy)
	existing.Notes = strings.TrimSpace(req.Notes)
	existing.ValidFrom = from
	existing.ValidTo = to
	existing.Profile = profile
	existing.Environment = env
	existing.TraceCaptureMode = mode
	existing.TestType = testType
	existing.SourceRef = strings.TrimSpace(req.SourceRef)
	existing.UpdatedAt = s.deps.Now().UTC()
	if err := s.deps.Store.UpdateEngagement(ctx, *existing); err != nil {
		return nil, err
	}
	if oldMode != mode {
		s.appendTraceCaptureAuditContext(ctx, existing.ID, oldMode, mode, existing.UpdatedAt, actionID...)
	}
	return existing, nil
}

func (s *Server) appendTraceCaptureAudit(r *http.Request, engagementID string, oldMode, newMode domain.TraceCaptureMode, ts time.Time) {
	s.appendTraceCaptureAuditContext(r.Context(), engagementID, oldMode, newMode, ts)
}

func (s *Server) appendTraceCaptureAuditContext(ctx context.Context, engagementID string, oldMode, newMode domain.TraceCaptureMode, ts time.Time, actionID ...string) {
	payload := map[string]any{
		"engagement_id": engagementID,
		"old_mode":      string(oldMode.Effective()),
		"new_mode":      string(newMode.Effective()),
	}
	if len(actionID) > 0 && strings.TrimSpace(actionID[0]) != "" {
		payload["action_id"] = strings.TrimSpace(actionID[0])
	}
	s.recordOperatorAuditEventContext(ctx, engagementTraceCaptureAuditChanged, payload, ts)
}

func (s *Server) deleteEngagement(w http.ResponseWriter, r *http.Request) {
	err := s.deps.Store.DeleteEngagement(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) activateEngagement(w http.ResponseWriter, r *http.Request) {
	e, err := s.activateEngagementRecord(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, engagementResponseFrom(*e))
}

func (s *Server) activateEngagementRecord(ctx context.Context, id string) (*domain.Engagement, error) {
	e, err := s.deps.Store.GetEngagement(ctx, id)
	if err != nil {
		return nil, err
	}
	if !e.Status.Valid() {
		return nil, internalStatusErr("engagement has invalid status")
	}
	if !e.ValidFrom.IsZero() && !e.ValidTo.IsZero() && !e.ValidTo.After(e.ValidFrom) {
		return nil, badRequestErr("valid_to must be after valid_from")
	}
	e.Status = domain.EngagementActive
	e.UpdatedAt = s.deps.Now().UTC()
	if err := s.deps.Store.UpdateEngagement(ctx, *e); err != nil {
		return nil, err
	}
	s.ensureLabTargetsVerified(ctx, *e)
	return e, nil
}

// ensureLabTargetsVerified auto-verifies a declared-lab engagement's in-scope
// targets as topology assets so the engine's target-verification gate passes
// without any manual operator step. It never fails activation: a resolver or
// store error is logged and swallowed.
func (s *Server) ensureLabTargetsVerified(ctx context.Context, eng domain.Engagement) {
	if s.deps.Store == nil {
		return
	}
	deps := labonboard.Deps{
		LookupIP: labonboard.NewResolverLookup(net.DefaultResolver),
		NewID:    uuid.NewString,
		Now:      s.deps.Now,
	}
	if err := labonboard.EnsureLabTargetsVerified(ctx, s.deps.Store, deps, eng); err != nil {
		slog.WarnContext(ctx, "lab target auto-verify failed", "engagement", eng.ID, "err", err)
	}
}

// verifyLabTargets re-runs lab target onboarding for a declared-lab engagement.
// It is the "Verify lab target" one-click resolve surfaced by the blocked-run
// view. Idempotent: existing verified assets are left alone.
func (s *Server) verifyLabTargets(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	eng, err := s.deps.Store.GetEngagement(ctx, chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if eng.Environment != domain.EnvironmentLab {
		writeError(w, http.StatusBadRequest, "bad_request", "verify-lab-targets is only available for lab engagements")
		return
	}
	deps := labonboard.Deps{
		LookupIP: labonboard.NewResolverLookup(net.DefaultResolver),
		NewID:    uuid.NewString,
		Now:      s.deps.Now,
	}
	if err := labonboard.EnsureLabTargetsVerified(ctx, s.deps.Store, deps, *eng); err != nil {
		slog.WarnContext(ctx, "verify-lab-targets failed", "engagement", eng.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "lab target onboarding failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) archiveEngagement(w http.ResponseWriter, r *http.Request) {
	e, err := s.archiveEngagementRecord(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, engagementResponseFrom(*e))
}

func (s *Server) archiveEngagementRecord(ctx context.Context, id string) (*domain.Engagement, error) {
	e, err := s.deps.Store.GetEngagement(ctx, id)
	if err != nil {
		return nil, err
	}
	if !e.Status.Valid() {
		return nil, internalStatusErr("engagement has invalid status")
	}
	e.Status = domain.EngagementArchived
	e.UpdatedAt = s.deps.Now().UTC()
	if err := s.deps.Store.UpdateEngagement(ctx, *e); err != nil {
		return nil, err
	}
	return e, nil
}

type scopeRuleRequest struct {
	Type  domain.ScopeRuleType `json:"type"`
	Value string               `json:"value"`
	Ports string               `json:"ports"`
	Note  string               `json:"note"`
}

type scopeRuleResponse struct {
	ID           string               `json:"id"`
	EngagementID string               `json:"engagement_id"`
	Type         domain.ScopeRuleType `json:"type"`
	Value        string               `json:"value"`
	Ports        string               `json:"ports"`
	Note         string               `json:"note"`
	CreatedAt    time.Time            `json:"created_at"`
}

func scopeRuleResponseFrom(r domain.ScopeRule) scopeRuleResponse {
	return scopeRuleResponse{
		ID: r.ID, EngagementID: r.EngagementID, Type: r.Type, Value: r.Value,
		Ports: r.Ports, Note: r.Note, CreatedAt: r.CreatedAt,
	}
}

func (s *Server) listScopeRules(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), id); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	rules, err := s.deps.Store.ListScopeRules(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	out := make([]scopeRuleResponse, 0, len(rules))
	for _, rule := range rules {
		out = append(out, scopeRuleResponseFrom(rule))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) createScopeRule(w http.ResponseWriter, r *http.Request) {
	engagementID := chi.URLParam(r, "id")
	// Preserve the existing precedence: unknown engagement is 404 before the
	// request body is decoded.
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	var req scopeRuleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rule, err := s.addScopeRuleRecord(r.Context(), engagementID, req)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusCreated, scopeRuleResponseFrom(*rule))
}

// addScopeRuleRecord re-validates the engagement and rule before inserting.
func (s *Server) addScopeRuleRecord(ctx context.Context, engagementID string, req scopeRuleRequest) (*domain.ScopeRule, error) {
	if _, err := s.deps.Store.GetEngagement(ctx, engagementID); err != nil {
		return nil, err
	}
	if !req.Type.Valid() {
		return nil, badRequestErr("type must be domain, wildcard, url, ip, cidr, port, or exclude")
	}
	value := strings.TrimSpace(req.Value)
	if value == "" {
		return nil, badRequestErr("value is required")
	}
	rule := domain.ScopeRule{
		ID:           uuid.NewString(),
		EngagementID: engagementID,
		Type:         req.Type,
		Value:        value,
		Ports:        strings.TrimSpace(req.Ports),
		Note:         strings.TrimSpace(req.Note),
		CreatedAt:    s.deps.Now().UTC(),
	}
	// Reject a rule that does not compile, at creation. scope.Compile fails the
	// whole matcher closed on any bad rule, so a silently-persisted malformed
	// rule (e.g. a url value with no scheme) disables all scope later with an
	// opaque "empty scope" error the operator cannot act on.
	if _, err := scope.Compile([]domain.ScopeRule{rule}); err != nil {
		return nil, badRequestErr("scope rule invalid: " + err.Error())
	}
	if err := s.deps.Store.AddScopeRule(ctx, rule); err != nil {
		return nil, err
	}
	return &rule, nil
}

func (s *Server) deleteScopeRule(w http.ResponseWriter, r *http.Request) {
	engagementID := chi.URLParam(r, "id")
	ruleID := chi.URLParam(r, "ruleID")
	if err := s.deleteScopeRuleRecord(r.Context(), engagementID, ruleID); err != nil {
		writeStoreErr(w, err, "scope rule not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteScopeRuleRecord(ctx context.Context, engagementID, ruleID string) error {
	rules, err := s.deps.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return err
	}
	found := false
	for _, rule := range rules {
		if rule.ID == ruleID {
			found = true
			break
		}
	}
	if !found {
		return &httpStatusError{status: http.StatusNotFound, code: "not_found", message: "scope rule not found"}
	}
	return s.deps.Store.DeleteScopeRule(ctx, ruleID)
}

type policyRequest struct {
	ApprovalMode              domain.ApprovalMode `json:"approval_mode"`
	PassiveSourcesEnabled     []string            `json:"passive_sources_enabled"`
	AllowedPacksTools         []string            `json:"allowed_packs_tools"`
	MaxRatePerMin             int                 `json:"max_rate_per_min"`
	AutoWebResearch           bool                `json:"auto_web_research"`
	AutoApproveLowRisk        bool                `json:"auto_approve_low_risk"`
	AutoApproveHTTPFetch      bool                `json:"auto_approve_http_fetch"`
	CVEWatchEnabled           bool                `json:"cve_watch_enabled"`
	DefaultBudgetTokens       int                 `json:"default_budget_tokens"`
	L3GatewayEnabled          bool                `json:"l3_gateway_enabled"`
	L3MaxPacketsPerSecond     int                 `json:"l3_max_packets_per_second"`
	L3MaxPacketBurst          int                 `json:"l3_max_packet_burst"`
	L3MaxConnectionsPerMinute int                 `json:"l3_max_connections_per_minute"`
	L3MaxConnectionBurst      int                 `json:"l3_max_connection_burst"`
	L3MaxConcurrent           int                 `json:"l3_max_concurrent"`
	L3DNSQueriesPerMinute     int                 `json:"l3_dns_queries_per_minute"`
	L3DNSBurst                int                 `json:"l3_dns_burst"`
	CloudEnabled              bool                `json:"cloud_enabled"`
	Phase3Enabled             bool                `json:"phase3_enabled"`
	LabProfiles               []string            `json:"lab_profiles"`
	// PerRoleBudgetTokens is optional on input: omitted (nil) preserves the
	// stored value so legacy callers cannot reset it. Zero disables the guard.
	PerRoleBudgetTokens *int `json:"per_role_budget_tokens,omitempty"`
	// V2 campaign/step-up/caps fields are optional on input: omitted fields
	// preserve the stored value so legacy callers cannot reset V2 policy.
	CampaignRulesJSON       *string `json:"campaign_rules_json"`
	CapsJSON                *string `json:"caps_json"`
	StepUpClassesJSON       *string `json:"step_up_classes_json"`
	AllowedCapabilitiesJSON *string `json:"allowed_capabilities_json"`
}

type policyResponse struct {
	EngagementID              string              `json:"engagement_id"`
	ApprovalMode              domain.ApprovalMode `json:"approval_mode"`
	PassiveSourcesEnabled     []string            `json:"passive_sources_enabled"`
	AllowedPacksTools         []string            `json:"allowed_packs_tools"`
	MaxRatePerMin             int                 `json:"max_rate_per_min"`
	AutoWebResearch           bool                `json:"auto_web_research"`
	AutoApproveLowRisk        bool                `json:"auto_approve_low_risk"`
	AutoApproveHTTPFetch      bool                `json:"auto_approve_http_fetch"`
	CVEWatchEnabled           bool                `json:"cve_watch_enabled"`
	DefaultBudgetTokens       int                 `json:"default_budget_tokens"`
	L3GatewayEnabled          bool                `json:"l3_gateway_enabled"`
	L3MaxPacketsPerSecond     int                 `json:"l3_max_packets_per_second"`
	L3MaxPacketBurst          int                 `json:"l3_max_packet_burst"`
	L3MaxConnectionsPerMinute int                 `json:"l3_max_connections_per_minute"`
	L3MaxConnectionBurst      int                 `json:"l3_max_connection_burst"`
	L3MaxConcurrent           int                 `json:"l3_max_concurrent"`
	L3DNSQueriesPerMinute     int                 `json:"l3_dns_queries_per_minute"`
	L3DNSBurst                int                 `json:"l3_dns_burst"`
	CloudEnabled              bool                `json:"cloud_enabled"`
	Phase3Enabled             bool                `json:"phase3_enabled"`
	LabProfiles               []string            `json:"lab_profiles"`
	PerRoleBudgetTokens       int                 `json:"per_role_budget_tokens"`
	CampaignRulesJSON         string              `json:"campaign_rules_json"`
	CapsJSON                  string              `json:"caps_json"`
	StepUpClassesJSON         string              `json:"step_up_classes_json"`
	AllowedCapabilitiesJSON   string              `json:"allowed_capabilities_json"`
	UpdatedAt                 time.Time           `json:"updated_at"`
}

const (
	engagementPolicyAuditUpdated   = "engagement_policy_updated"
	defaultCampaignRulesJSON       = "[]"
	defaultCapsJSON                = "{}"
	defaultStepUpClassesJSON       = `["c2_listener","credential_dump","persistence","destructive","cloud_write","l2_poisoning","pivot_tunnel"]`
	defaultAllowedCapabilitiesJSON = "[]"
	maxPolicyV2JSONBytes           = 64 * 1024
)

func policyV2FieldOrDefault(raw, fallback string) string {
	if strings.TrimSpace(raw) == "" {
		return fallback
	}
	return raw
}

func validateAllowedCapabilitiesPolicyJSON(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(raw) > maxPolicyV2JSONBytes {
		return fmt.Errorf("allowed_capabilities_json exceeds %d bytes", maxPolicyV2JSONBytes)
	}
	if !strings.HasPrefix(trimmed, "[") {
		return errors.New("allowed_capabilities_json must be a JSON array")
	}
	var caps []string
	if err := json.Unmarshal([]byte(trimmed), &caps); err != nil {
		return fmt.Errorf("allowed_capabilities_json: %w", err)
	}
	if caps == nil {
		return errors.New("allowed_capabilities_json must be a JSON array")
	}
	if err := labrunner.ValidateCapabilities(caps); err != nil {
		return fmt.Errorf("allowed_capabilities_json: %w", err)
	}
	return nil
}

func validatePolicyV2Request(req policyRequest) error {
	if req.CampaignRulesJSON != nil {
		if len(*req.CampaignRulesJSON) > maxPolicyV2JSONBytes {
			return fmt.Errorf("campaign_rules_json exceeds %d bytes", maxPolicyV2JSONBytes)
		}
		if err := policy.ValidateCampaignRulesJSON(*req.CampaignRulesJSON); err != nil {
			return fmt.Errorf("campaign_rules_json: %w", err)
		}
	}
	if req.CapsJSON != nil {
		if len(*req.CapsJSON) > maxPolicyV2JSONBytes {
			return fmt.Errorf("caps_json exceeds %d bytes", maxPolicyV2JSONBytes)
		}
		if _, err := policy.EffectiveCaps(domain.EngagementPolicy{CapsJSON: *req.CapsJSON}); err != nil {
			return err
		}
	}
	if req.StepUpClassesJSON != nil {
		if len(*req.StepUpClassesJSON) > maxPolicyV2JSONBytes {
			return fmt.Errorf("step_up_classes_json exceeds %d bytes", maxPolicyV2JSONBytes)
		}
		if err := policy.ValidateStepUpClassesJSON(*req.StepUpClassesJSON); err != nil {
			return fmt.Errorf("step_up_classes_json: %w", err)
		}
	}
	if req.AllowedCapabilitiesJSON != nil {
		if err := validateAllowedCapabilitiesPolicyJSON(*req.AllowedCapabilitiesJSON); err != nil {
			return err
		}
	}
	return nil
}

func normalizeStringList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func policyResponseFrom(p domain.EngagementPolicy) policyResponse {
	return policyResponse{
		EngagementID:              p.EngagementID,
		ApprovalMode:              p.ApprovalMode,
		PassiveSourcesEnabled:     normalizeStringList(p.PassiveSourcesEnabled),
		AllowedPacksTools:         normalizeStringList(p.AllowedPacksTools),
		MaxRatePerMin:             p.MaxRatePerMin,
		AutoWebResearch:           p.AutoWebResearch,
		AutoApproveLowRisk:        p.AutoApproveLowRisk,
		AutoApproveHTTPFetch:      p.AutoApproveHTTPFetch,
		CVEWatchEnabled:           p.CVEWatchEnabled,
		DefaultBudgetTokens:       p.DefaultBudgetTokens,
		L3GatewayEnabled:          p.L3GatewayEnabled,
		L3MaxPacketsPerSecond:     p.L3MaxPacketsPerSecond,
		L3MaxPacketBurst:          p.L3MaxPacketBurst,
		L3MaxConnectionsPerMinute: p.L3MaxConnectionsPerMinute,
		L3MaxConnectionBurst:      p.L3MaxConnectionBurst,
		L3MaxConcurrent:           p.L3MaxConcurrent,
		L3DNSQueriesPerMinute:     p.L3DNSQueriesPerMinute,
		L3DNSBurst:                p.L3DNSBurst,
		CloudEnabled:              p.CloudEnabled,
		Phase3Enabled:             p.Phase3Enabled,
		LabProfiles:               normalizeStringList(p.LabProfiles),
		PerRoleBudgetTokens:       p.PerRoleBudgetTokens,
		CampaignRulesJSON:         policyV2FieldOrDefault(p.CampaignRulesJSON, defaultCampaignRulesJSON),
		CapsJSON:                  policyV2FieldOrDefault(p.CapsJSON, defaultCapsJSON),
		StepUpClassesJSON:         policyV2FieldOrDefault(p.StepUpClassesJSON, defaultStepUpClassesJSON),
		AllowedCapabilitiesJSON:   policyV2FieldOrDefault(p.AllowedCapabilitiesJSON, defaultAllowedCapabilitiesJSON),
		UpdatedAt:                 p.UpdatedAt,
	}
}

func defaultPolicy(engagementID string) domain.EngagementPolicy {
	return domain.EngagementPolicy{
		EngagementID:            engagementID,
		ApprovalMode:            domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled:   []string{},
		AllowedPacksTools:       []string{},
		LabProfiles:             []string{},
		CampaignRulesJSON:       defaultCampaignRulesJSON,
		CapsJSON:                defaultCapsJSON,
		StepUpClassesJSON:       defaultStepUpClassesJSON,
		AllowedCapabilitiesJSON: defaultAllowedCapabilitiesJSON,
	}
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), id); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	p, err := s.deps.Store.GetEngagementPolicy(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusOK, policyResponseFrom(defaultPolicy(id)))
		return
	}
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, policyResponseFrom(*p))
}

func (s *Server) updatePolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	// Preserve the existing precedence: unknown engagement is 404 before the
	// request body is decoded.
	if _, err := s.deps.Store.GetEngagement(r.Context(), id); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	var req policyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	p, err := s.applyPolicyUpdate(r.Context(), id, req)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, policyResponseFrom(*p))
}

// applyPolicyUpdate validates and upserts a full policy request, merging
// omitted V2 JSON fields over the stored policy exactly like the UI route.
func (s *Server) applyPolicyUpdate(ctx context.Context, id string, req policyRequest) (*domain.EngagementPolicy, error) {
	if _, err := s.deps.Store.GetEngagement(ctx, id); err != nil {
		return nil, err
	}
	existingPolicy, err := s.deps.Store.GetEngagementPolicy(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		def := defaultPolicy(id)
		existingPolicy = &def
	} else if err != nil {
		return nil, err
	}
	return s.applyPolicyUpdateFromCurrent(ctx, id, req, existingPolicy)
}

// applyPolicyUpdateFromCurrent applies a full request over the policy row that
// was fetched by the caller, so partial action merges cannot overwrite fields
// with a stale snapshot.
func (s *Server) applyPolicyUpdateFromCurrent(ctx context.Context, id string, req policyRequest, existingPolicy *domain.EngagementPolicy) (*domain.EngagementPolicy, error) {
	if !req.ApprovalMode.Valid() {
		return nil, badRequestErr("approval_mode must be risk_based or strict")
	}
	if req.MaxRatePerMin < 0 {
		return nil, badRequestErr("max_rate_per_min must not be negative")
	}
	if req.DefaultBudgetTokens < 0 {
		return nil, badRequestErr("default_budget_tokens must not be negative")
	}
	if req.PerRoleBudgetTokens != nil && *req.PerRoleBudgetTokens < 0 {
		return nil, badRequestErr("per_role_budget_tokens must not be negative")
	}
	labProfiles := normalizeStringList(req.LabProfiles)
	if err := domain.ValidateLabProfiles(req.LabProfiles); err != nil {
		return nil, badRequestErr(err.Error())
	}
	if err := domain.ValidateLabProfiles(labProfiles); err != nil {
		return nil, badRequestErr(err.Error())
	}
	if err := validatePolicyV2Request(req); err != nil {
		return nil, badRequestErr(err.Error())
	}
	settings, err := s.deps.Store.GetRateLimitSettings(ctx)
	if errors.Is(err, store.ErrNotFound) {
		def := defaultRateLimitSettings()
		settings = &def
	} else if err != nil {
		return nil, err
	}
	override := l3policy.RateCaps{
		PacketsPerSecond:     req.L3MaxPacketsPerSecond,
		PacketBurst:          req.L3MaxPacketBurst,
		ConnectionsPerMinute: req.L3MaxConnectionsPerMinute,
		ConnectionBurst:      req.L3MaxConnectionBurst,
		MaxConcurrent:        req.L3MaxConcurrent,
		DNSQueriesPerMinute:  req.L3DNSQueriesPerMinute,
		DNSBurst:             req.L3DNSBurst,
	}
	if err := validateL3Overrides(override, l3CapsFromSettings(*settings)); err != nil {
		return nil, badRequestErr(err.Error())
	}
	campaignRulesJSON := existingPolicy.CampaignRulesJSON
	if req.CampaignRulesJSON != nil {
		campaignRulesJSON = *req.CampaignRulesJSON
	}
	capsJSON := existingPolicy.CapsJSON
	if req.CapsJSON != nil {
		capsJSON = *req.CapsJSON
	}
	stepUpClassesJSON := existingPolicy.StepUpClassesJSON
	if req.StepUpClassesJSON != nil {
		stepUpClassesJSON = *req.StepUpClassesJSON
	}
	allowedCapabilitiesJSON := existingPolicy.AllowedCapabilitiesJSON
	if req.AllowedCapabilitiesJSON != nil {
		allowedCapabilitiesJSON = *req.AllowedCapabilitiesJSON
	}
	perRoleBudgetTokens := existingPolicy.PerRoleBudgetTokens
	if req.PerRoleBudgetTokens != nil {
		perRoleBudgetTokens = *req.PerRoleBudgetTokens
	}
	now := s.deps.Now().UTC()
	p := domain.EngagementPolicy{
		EngagementID:              id,
		ApprovalMode:              req.ApprovalMode,
		PassiveSourcesEnabled:     normalizeStringList(req.PassiveSourcesEnabled),
		AllowedPacksTools:         normalizeStringList(req.AllowedPacksTools),
		MaxRatePerMin:             req.MaxRatePerMin,
		AutoWebResearch:           req.AutoWebResearch,
		AutoApproveLowRisk:        req.AutoApproveLowRisk,
		AutoApproveHTTPFetch:      req.AutoApproveHTTPFetch,
		CVEWatchEnabled:           req.CVEWatchEnabled,
		DefaultBudgetTokens:       req.DefaultBudgetTokens,
		L3GatewayEnabled:          req.L3GatewayEnabled,
		L3MaxPacketsPerSecond:     req.L3MaxPacketsPerSecond,
		L3MaxPacketBurst:          req.L3MaxPacketBurst,
		L3MaxConnectionsPerMinute: req.L3MaxConnectionsPerMinute,
		L3MaxConnectionBurst:      req.L3MaxConnectionBurst,
		L3MaxConcurrent:           req.L3MaxConcurrent,
		L3DNSQueriesPerMinute:     req.L3DNSQueriesPerMinute,
		L3DNSBurst:                req.L3DNSBurst,
		CloudEnabled:              req.CloudEnabled,
		Phase3Enabled:             req.Phase3Enabled,
		LabProfiles:               labProfiles,
		PerRoleBudgetTokens:       perRoleBudgetTokens,
		CampaignRulesJSON:         campaignRulesJSON,
		CapsJSON:                  capsJSON,
		StepUpClassesJSON:         stepUpClassesJSON,
		AllowedCapabilitiesJSON:   allowedCapabilitiesJSON,
		UpdatedAt:                 now,
	}
	if err := s.deps.Store.UpsertEngagementPolicy(ctx, p); err != nil {
		return nil, err
	}
	s.recordOperatorAuditEventContext(ctx, engagementPolicyAuditUpdated, map[string]any{
		"engagement_id":                 p.EngagementID,
		"approval_mode":                 string(p.ApprovalMode),
		"max_rate_per_min":              p.MaxRatePerMin,
		"auto_web_research":             p.AutoWebResearch,
		"cve_watch_enabled":             p.CVEWatchEnabled,
		"default_budget_tokens":         p.DefaultBudgetTokens,
		"passive_sources_count":         len(p.PassiveSourcesEnabled),
		"allowed_packs_tools_count":     len(p.AllowedPacksTools),
		"l3_gateway_enabled":            p.L3GatewayEnabled,
		"l3_max_packets_per_second":     p.L3MaxPacketsPerSecond,
		"l3_max_packet_burst":           p.L3MaxPacketBurst,
		"l3_max_connections_per_minute": p.L3MaxConnectionsPerMinute,
		"l3_max_connection_burst":       p.L3MaxConnectionBurst,
		"l3_max_concurrent":             p.L3MaxConcurrent,
		"l3_dns_queries_per_minute":     p.L3DNSQueriesPerMinute,
		"l3_dns_burst":                  p.L3DNSBurst,
		"cloud_enabled":                 p.CloudEnabled,
		"phase3_enabled":                p.Phase3Enabled,
		"lab_profiles_count":            len(p.LabProfiles),
	}, now)
	return &p, nil
}
