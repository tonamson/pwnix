package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"rtresearch/internal/curator"
	"rtresearch/internal/domain"
	"rtresearch/internal/engine"
	"rtresearch/internal/store"
)

const (
	curatorAuditSettingsUpdated = "curator_settings_updated"
	curatorAuditRunRequested    = "curator_run_requested"
	curatorAuditPaused          = "curator_paused"
	curatorAuditResumed         = "curator_resumed"
	curatorAuditStopped         = "curator_stopped"

	curatorIntervalMinMinutes = 1
	curatorIntervalMaxMinutes = 1440
	curatorDaysMin            = 1
	curatorDaysMax            = 365
	curatorMaxItemsMin        = 1
	curatorMaxItemsMax        = 500
	curatorBudgetMax          = 1_000_000_000
	curatorMaxRoutingEntries  = 32
	curatorMaxSourceEntries   = 32
	curatorMaxRunsLimit       = 200
	curatorPendingListLimit   = 20
	curatorRunListDefault     = 20
)

var (
	curatorRoleRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

func defaultCuratorSettings() domain.CuratorSettings {
	return domain.CuratorSettings{
		Enabled:             false,
		IntervalMinutes:     360,
		InitialBackfillDays: 30,
		PendingRecheckDays:  30,
		MaxItemsPerRun:      100,
		TokenBudgetPerRun:   200000,
		ModelRoutingJSON:    "{}",
		EnabledSourcesJSON:  "[]",
	}
}

func (s *Server) loadCuratorSettings(ctx context.Context) (*domain.CuratorSettings, error) {
	st, err := s.deps.Store.GetCuratorSettings(ctx)
	if errors.Is(err, store.ErrNotFound) {
		def := defaultCuratorSettings()
		return &def, nil
	}
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (s *Server) recordCuratorAuditEvent(r *http.Request, kind string, payload map[string]any, ts time.Time) {
	if s.deps.Store == nil {
		return
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = s.deps.Store.AppendEvent(r.Context(), domain.Event{
		Ts:          ts,
		Kind:        kind,
		ActorType:   domain.EventActorOperator,
		PayloadJSON: string(b),
	})
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

type curatorSettingsUpdateRequest struct {
	Enabled             *bool           `json:"enabled"`
	IntervalMinutes     *int            `json:"interval_minutes"`
	InitialBackfillDays *int            `json:"initial_backfill_days"`
	PendingRecheckDays  *int            `json:"pending_recheck_days"`
	MaxItemsPerRun      *int            `json:"max_items_per_run"`
	TokenBudgetPerRun   *int            `json:"token_budget_per_run"`
	ModelRoutingJSON    json.RawMessage `json:"model_routing_json"`
	ModelRouting        json.RawMessage `json:"model_routing"`
	EnabledSourcesJSON  json.RawMessage `json:"enabled_sources_json"`
	EnabledSources      json.RawMessage `json:"enabled_sources"`
	Paused              *bool           `json:"paused"`
}

type curatorSettingsResponse struct {
	Enabled             bool           `json:"enabled"`
	IntervalMinutes     int            `json:"interval_minutes"`
	InitialBackfillDays int            `json:"initial_backfill_days"`
	PendingRecheckDays  int            `json:"pending_recheck_days"`
	MaxItemsPerRun      int            `json:"max_items_per_run"`
	TokenBudgetPerRun   int            `json:"token_budget_per_run"`
	ModelRouting        map[string]any `json:"model_routing"`
	ModelRoutingJSON    map[string]any `json:"model_routing_json"`
	EnabledSources      []string       `json:"enabled_sources"`
	EnabledSourcesJSON  []string       `json:"enabled_sources_json"`
	Paused              bool           `json:"paused"`
	LastRunAt           *time.Time     `json:"last_run_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
	UpdatedBy           string         `json:"updated_by"`
}

var curatorSourceAliases = map[string]string{
	"nvd":                      "nvd",
	"nvd_published":            "nvd_published",
	"nvd-published":            "nvd_published",
	"nvd_pub":                  "nvd_published",
	"nvd_modified":             "nvd_modified",
	"nvd-modified":             "nvd_modified",
	"nvd_lastmod":              "nvd_modified",
	"nvd_mod":                  "nvd_modified",
	"cve_list":                 "cve_list",
	"cve-list":                 "cve_list",
	"cvelist":                  "cve_list",
	"cvelistv5":                "cve_list",
	"cve":                      "cve_list",
	"cve.org":                  "cve_list",
	"cveorg":                   "cve_list",
	"osv":                      "osv",
	"ghsa":                     "ghsa",
	"github":                   "ghsa",
	"github_advisory":          "ghsa",
	"github-advisory":          "ghsa",
	"github_advisory_database": "ghsa",
	"github-advisories":        "ghsa",
	"kev":                      "kev",
	"cisa_kev":                 "kev",
	"cisa-kev":                 "kev",
}

func normalizeCuratorSources(in []string) ([]string, error) {
	if len(in) > curatorMaxSourceEntries {
		return nil, fmt.Errorf("enabled_sources may contain at most %d entries", curatorMaxSourceEntries)
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		key := strings.ToLower(strings.TrimSpace(raw))
		canon, ok := curatorSourceAliases[key]
		if !ok {
			return nil, fmt.Errorf("unknown curator source %q", raw)
		}
		if seen[canon] {
			continue
		}
		seen[canon] = true
		out = append(out, canon)
	}
	return out, nil
}

func parseCuratorSourcesResponse(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" || trimmed == "[]" {
		return []string{}
	}
	var list []string
	if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
		return []string{}
	}
	out, err := normalizeCuratorSources(list)
	if err != nil {
		return []string{}
	}
	return out
}

// decodeCuratorSourcesField accepts a JSON array directly, a JSON string
// containing an array, or null/empty to clear.
func decodeCuratorSourcesField(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []string{}, nil
	}
	data := trimmed
	if trimmed[0] == '"' {
		var inner string
		if err := json.Unmarshal(trimmed, &inner); err != nil {
			return nil, errors.New("enabled_sources must be a JSON array")
		}
		data = []byte(strings.TrimSpace(inner))
		if len(data) == 0 || string(data) == "null" {
			return []string{}, nil
		}
	}
	var list []string
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&list); err != nil {
		return nil, errors.New("enabled_sources must be an array of source names")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("enabled_sources must contain a single JSON array")
	}
	if list == nil {
		list = []string{}
	}
	return normalizeCuratorSources(list)
}

type curatorRouteConfig struct {
	ProviderProfileID string `json:"provider_profile_id,omitempty"`
	ProfileID         string `json:"profile_id,omitempty"`
	Model             string `json:"model,omitempty"`
}

func validateCuratorRoutingValue(field, value string) (string, error) {
	v := strings.TrimSpace(value)
	if len(v) > 200 {
		return "", fmt.Errorf("%s must be at most 200 characters", field)
	}
	if strings.ContainsAny(v, "\r\n\t\x00") {
		return "", fmt.Errorf("%s contains unsupported control characters", field)
	}
	return v, nil
}

// decodeCuratorModelRoutingField accepts a JSON object directly, a JSON
// string containing an object, or null/empty to clear. Only provider profile
// ID and model references are allowed; unknown fields (including secrets such
// as api_key) are rejected.
func decodeCuratorModelRoutingField(raw json.RawMessage) (string, []string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "{}", []string{}, nil
	}
	data := trimmed
	if trimmed[0] == '"' {
		var inner string
		if err := json.Unmarshal(trimmed, &inner); err != nil {
			return "", nil, errors.New("model_routing must be a JSON object")
		}
		data = []byte(strings.TrimSpace(inner))
		if len(data) == 0 || string(data) == "null" {
			return "{}", []string{}, nil
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var obj map[string]json.RawMessage
	if err := dec.Decode(&obj); err != nil {
		return "", nil, errors.New("model_routing must be a JSON object")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return "", nil, errors.New("model_routing must contain a single JSON object")
	}
	if obj == nil {
		return "{}", []string{}, nil
	}
	if len(obj) > curatorMaxRoutingEntries {
		return "", nil, fmt.Errorf("model_routing may contain at most %d entries", curatorMaxRoutingEntries)
	}
	roles := make([]string, 0, len(obj))
	for role := range obj {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	out := make(map[string]curatorRouteConfig, len(obj))
	seen := map[string]bool{}
	for _, rawRole := range roles {
		role := strings.TrimSpace(rawRole)
		if role == "" || len(role) > 64 || !curatorRoleRe.MatchString(role) {
			return "", nil, errors.New("model_routing contains an invalid role name")
		}
		if seen[role] {
			return "", nil, errors.New("model_routing contains duplicate role names")
		}
		seen[role] = true
		var entry curatorRouteConfig
		edec := json.NewDecoder(bytes.NewReader(obj[rawRole]))
		edec.DisallowUnknownFields()
		if err := edec.Decode(&entry); err != nil {
			return "", nil, fmt.Errorf("model_routing entry for role %q is invalid: only provider_profile_id and model are allowed", role)
		}
		var etrailing any
		if err := edec.Decode(&etrailing); err != io.EOF {
			return "", nil, fmt.Errorf("model_routing entry for role %q is invalid", role)
		}
		pid, err := validateCuratorRoutingValue("provider_profile_id", entry.ProviderProfileID)
		if err != nil {
			return "", nil, fmt.Errorf("model_routing role %q: %v", role, err)
		}
		alias, err := validateCuratorRoutingValue("profile_id", entry.ProfileID)
		if err != nil {
			return "", nil, fmt.Errorf("model_routing role %q: %v", role, err)
		}
		model, err := validateCuratorRoutingValue("model", entry.Model)
		if err != nil {
			return "", nil, fmt.Errorf("model_routing role %q: %v", role, err)
		}
		if pid != "" && alias != "" && pid != alias {
			return "", nil, fmt.Errorf("model_routing role %q specifies conflicting provider_profile_id and profile_id", role)
		}
		entry.ProviderProfileID = pid
		entry.ProfileID = alias
		entry.Model = model
		if entry.ProviderProfileID == "" && entry.ProfileID == "" && entry.Model == "" {
			return "", nil, fmt.Errorf("model_routing role %q must specify provider_profile_id or model", role)
		}
		out[role] = entry
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return "", nil, errors.New("model_routing could not be encoded")
	}
	return string(encoded), roles, nil
}

func parseCuratorModelRoutingResponse(raw string) map[string]any {
	out := map[string]any{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return out
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return out
	}
	return obj
}

func validateCuratorSettingsRanges(st domain.CuratorSettings) error {
	if st.IntervalMinutes < curatorIntervalMinMinutes || st.IntervalMinutes > curatorIntervalMaxMinutes {
		return fmt.Errorf("interval_minutes must be between %d and %d", curatorIntervalMinMinutes, curatorIntervalMaxMinutes)
	}
	if st.InitialBackfillDays < curatorDaysMin || st.InitialBackfillDays > curatorDaysMax {
		return fmt.Errorf("initial_backfill_days must be between %d and %d", curatorDaysMin, curatorDaysMax)
	}
	if st.PendingRecheckDays < curatorDaysMin || st.PendingRecheckDays > curatorDaysMax {
		return fmt.Errorf("pending_recheck_days must be between %d and %d", curatorDaysMin, curatorDaysMax)
	}
	if st.MaxItemsPerRun < curatorMaxItemsMin || st.MaxItemsPerRun > curatorMaxItemsMax {
		return fmt.Errorf("max_items_per_run must be between %d and %d", curatorMaxItemsMin, curatorMaxItemsMax)
	}
	if st.TokenBudgetPerRun < 0 || st.TokenBudgetPerRun > curatorBudgetMax {
		return fmt.Errorf("token_budget_per_run must be between 0 and %d", curatorBudgetMax)
	}
	return nil
}

func curatorSettingsResponseFrom(st domain.CuratorSettings) curatorSettingsResponse {
	routing := parseCuratorModelRoutingResponse(st.ModelRoutingJSON)
	sources := parseCuratorSourcesResponse(st.EnabledSourcesJSON)
	var last *time.Time
	if !st.LastRunAt.IsZero() {
		t := st.LastRunAt.UTC()
		last = &t
	}
	return curatorSettingsResponse{
		Enabled:             st.Enabled,
		IntervalMinutes:     st.IntervalMinutes,
		InitialBackfillDays: st.InitialBackfillDays,
		PendingRecheckDays:  st.PendingRecheckDays,
		MaxItemsPerRun:      st.MaxItemsPerRun,
		TokenBudgetPerRun:   st.TokenBudgetPerRun,
		ModelRouting:        routing,
		ModelRoutingJSON:    routing,
		EnabledSources:      sources,
		EnabledSourcesJSON:  sources,
		Paused:              st.Paused,
		LastRunAt:           last,
		UpdatedAt:           st.UpdatedAt,
		UpdatedBy:           st.UpdatedBy,
	}
}

func (s *Server) getCuratorSettings(w http.ResponseWriter, r *http.Request) {
	st, err := s.loadCuratorSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, curatorSettingsResponseFrom(*st))
}

func (s *Server) updateCuratorSettings(w http.ResponseWriter, r *http.Request) {
	var req curatorSettingsUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Paused != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "paused cannot be changed via settings; use /api/v1/curator/pause or /api/v1/curator/resume")
		return
	}
	st, err := s.loadCuratorSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if req.Enabled != nil {
		st.Enabled = *req.Enabled
	}
	if req.IntervalMinutes != nil {
		st.IntervalMinutes = *req.IntervalMinutes
	}
	if req.InitialBackfillDays != nil {
		st.InitialBackfillDays = *req.InitialBackfillDays
	}
	if req.PendingRecheckDays != nil {
		st.PendingRecheckDays = *req.PendingRecheckDays
	}
	if req.MaxItemsPerRun != nil {
		st.MaxItemsPerRun = *req.MaxItemsPerRun
	}
	if req.TokenBudgetPerRun != nil {
		st.TokenBudgetPerRun = *req.TokenBudgetPerRun
	}
	var routingRoles []string
	if len(req.ModelRoutingJSON) > 0 && len(req.ModelRouting) > 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "provide either model_routing_json or model_routing, not both")
		return
	}
	if len(req.ModelRoutingJSON) > 0 || len(req.ModelRouting) > 0 {
		raw := req.ModelRoutingJSON
		if len(req.ModelRouting) > 0 {
			raw = req.ModelRouting
		}
		encoded, roles, rerr := decodeCuratorModelRoutingField(raw)
		if rerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", rerr.Error())
			return
		}
		st.ModelRoutingJSON = encoded
		routingRoles = roles
	} else {
		_, roles, _ := decodeCuratorModelRoutingField(json.RawMessage(st.ModelRoutingJSON))
		routingRoles = roles
	}
	if len(req.EnabledSourcesJSON) > 0 && len(req.EnabledSources) > 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "provide either enabled_sources_json or enabled_sources, not both")
		return
	}
	if len(req.EnabledSourcesJSON) > 0 || len(req.EnabledSources) > 0 {
		raw := req.EnabledSourcesJSON
		if len(req.EnabledSources) > 0 {
			raw = req.EnabledSources
		}
		sources, serr := decodeCuratorSourcesField(raw)
		if serr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", serr.Error())
			return
		}
		b, merr := json.Marshal(sources)
		if merr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		st.EnabledSourcesJSON = string(b)
	}
	if err := validateCuratorSettingsRanges(*st); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	now := s.deps.Now().UTC()
	st.UpdatedAt = now
	st.UpdatedBy = "operator"
	if err := s.deps.Store.UpdateCuratorSettingsEditable(r.Context(), *st); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if latest, lerr := s.deps.Store.GetCuratorSettings(r.Context()); lerr == nil {
		*st = *latest
	}
	s.recordCuratorAuditEvent(r, curatorAuditSettingsUpdated, map[string]any{
		"enabled":               st.Enabled,
		"interval_minutes":      st.IntervalMinutes,
		"initial_backfill_days": st.InitialBackfillDays,
		"pending_recheck_days":  st.PendingRecheckDays,
		"max_items_per_run":     st.MaxItemsPerRun,
		"token_budget_per_run":  st.TokenBudgetPerRun,
		"model_routing_roles":   routingRoles,
		"model_routing_count":   len(routingRoles),
		"enabled_sources":       parseCuratorSourcesResponse(st.EnabledSourcesJSON),
		"paused":                st.Paused,
	}, now)
	writeJSON(w, http.StatusOK, curatorSettingsResponseFrom(*st))
}

// ---------------------------------------------------------------------------
// Curator runs/status/control
// ---------------------------------------------------------------------------

type curatorRunResponse struct {
	ID        string                   `json:"id"`
	Trigger   string                   `json:"trigger"`
	Status    string                   `json:"status"`
	Counters  curator.RunCounters      `json:"counters"`
	Usage     curator.RunUsage         `json:"usage"`
	Cursor    curator.RunCursorSummary `json:"cursor"`
	Error     string                   `json:"error"`
	StartedAt time.Time                `json:"started_at"`
	EndedAt   time.Time                `json:"ended_at"`
}

func curatorRunResponseFrom(run domain.KBCurationRun) curatorRunResponse {
	resp := curatorRunResponse{
		ID:        run.ID,
		Trigger:   string(run.Trigger),
		Status:    string(run.Status),
		Cursor:    curator.RunCursorSummary{},
		Error:     sanitizeIntelText(run.Error),
		StartedAt: run.StartedAt,
		EndedAt:   run.EndedAt,
	}
	if trimmed := strings.TrimSpace(run.CountersJSON); trimmed != "" && trimmed != "null" {
		_ = json.Unmarshal([]byte(trimmed), &resp.Counters)
	}
	if trimmed := strings.TrimSpace(run.CursorJSON); trimmed != "" && trimmed != "null" {
		_ = json.Unmarshal([]byte(trimmed), &resp.Cursor)
	}
	if resp.Cursor == nil {
		resp.Cursor = curator.RunCursorSummary{}
	}
	if trimmed := strings.TrimSpace(run.UsageJSON); trimmed != "" && trimmed != "null" {
		_ = json.Unmarshal([]byte(trimmed), &resp.Usage)
	}
	for i := range resp.Usage.ItemAttempts {
		resp.Usage.ItemAttempts[i].Error = sanitizeIntelText(resp.Usage.ItemAttempts[i].Error)
	}
	if resp.Usage.UsageRecordIDs == nil {
		resp.Usage.UsageRecordIDs = []int64{}
	}
	return resp
}

type curatorActiveJobResponse struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Status   string `json:"status"`
	Trigger  string `json:"trigger"`
	RunID    string `json:"run_id,omitempty"`
	MaxItems int    `json:"max_items,omitempty"`
}

func curatorActiveJobFrom(job store.ActiveJob) curatorActiveJobResponse {
	out := curatorActiveJobResponse{ID: job.ID, Kind: job.Kind, Status: job.Status}
	var payload engine.CVECurateJobPayload
	if err := json.Unmarshal(job.Payload, &payload); err == nil {
		out.Trigger = payload.Trigger
		out.RunID = payload.RunID
		out.MaxItems = payload.MaxItems
	}
	return out
}

func (s *Server) firstActiveCurateJob(ctx context.Context) (*store.ActiveJob, error) {
	jobs, err := s.deps.Store.ListActiveJobsByKind(ctx, engine.JobKindCVECurate)
	if err != nil {
		return nil, err
	}
	if len(jobs) == 0 {
		return nil, nil
	}
	return &jobs[0], nil
}

type pendingNoPOCItem struct {
	CVEID         string     `json:"cve_id"`
	Title         string     `json:"title"`
	Severity      string     `json:"severity"`
	CVSSScore     float64    `json:"cvss_score"`
	LastCheckedAt time.Time  `json:"last_checked_at"`
	RecheckAfter  *time.Time `json:"recheck_after,omitempty"`
	RecheckDue    bool       `json:"recheck_due"`
}

type curatorUsageResponse struct {
	TokensTotal   int64 `json:"tokens_total"`
	LastRunTokens int64 `json:"last_run_tokens"`
}

type curatorStatusResponse struct {
	Enabled           bool                      `json:"enabled"`
	Paused            bool                      `json:"paused"`
	Settings          curatorSettingsResponse   `json:"settings"`
	LastRun           *curatorRunResponse       `json:"last_run"`
	ActiveRun         *curatorRunResponse       `json:"active_run"`
	PausedRun         *curatorRunResponse       `json:"paused_run"`
	ActiveJob         *curatorActiveJobResponse `json:"active_job"`
	Counts            kbStatsResponse           `json:"counts"`
	PendingNoPOC      []pendingNoPOCItem        `json:"pending_no_poc"`
	PendingNoPOCCount int                       `json:"pending_no_poc_count"`
	TokensTotal       int64                     `json:"tokens_total"`
	Usage             curatorUsageResponse      `json:"usage"`
}

func (s *Server) curatorStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.deps.Now().UTC()
	st, err := s.loadCuratorSettings(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	stats, err := s.deps.Store.GetKBStats(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	resp := curatorStatusResponse{
		Enabled:           st.Enabled,
		Paused:            st.Paused,
		Settings:          curatorSettingsResponseFrom(*st),
		Counts:            kbStatsResponseFrom(stats),
		PendingNoPOC:      []pendingNoPOCItem{},
		PendingNoPOCCount: stats.PendingNoPOC,
	}
	if runs, lerr := s.deps.Store.ListKBCurationRuns(ctx, store.KBCurationRunFilter{Limit: 1}); lerr != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	} else if len(runs) > 0 {
		rr := curatorRunResponseFrom(runs[0])
		resp.LastRun = &rr
		resp.Usage.LastRunTokens = rr.Usage.Tokens
	}
	if run, rerr := s.deps.Store.LatestKBCurationRunByStatuses(ctx, domain.KBCurationStatusRunning); rerr == nil {
		rr := curatorRunResponseFrom(*run)
		resp.ActiveRun = &rr
	} else if !errors.Is(rerr, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if run, perr := s.deps.Store.LatestKBCurationRunByStatuses(ctx, domain.KBCurationStatusPaused); perr == nil {
		rr := curatorRunResponseFrom(*run)
		resp.PausedRun = &rr
	} else if !errors.Is(perr, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if job, jerr := s.firstActiveCurateJob(ctx); jerr != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	} else if job != nil {
		aj := curatorActiveJobFrom(*job)
		resp.ActiveJob = &aj
	}
	tokens, terr := s.deps.Store.SumUsageTokensByAgentRole(ctx, "curator")
	if terr != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	resp.TokensTotal = tokens
	resp.Usage.TokensTotal = tokens

	days := st.PendingRecheckDays
	if days <= 0 {
		days = 30
	}
	pending, serr := s.deps.Store.SearchKB(ctx, store.SearchQuery{
		Status: domain.KBStatusPending,
		Limit:  curatorPendingListLimit,
		Offset: 0,
		Now:    now,
	})
	if serr != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	for _, hit := range pending.Items {
		if hit.CVE.HasPOC {
			continue
		}
		if len(resp.PendingNoPOC) >= curatorPendingListLimit {
			break
		}
		item := pendingNoPOCItem{
			CVEID:         hit.CVE.CVEID,
			Title:         sanitizeIntelText(hit.CVE.Title),
			Severity:      sanitizeIntelText(hit.CVE.Severity),
			CVSSScore:     hit.CVE.CVSSScore,
			LastCheckedAt: hit.CVE.LastCheckedAt,
		}
		if !hit.CVE.LastCheckedAt.IsZero() {
			after := hit.CVE.LastCheckedAt.Add(time.Duration(days) * 24 * time.Hour).UTC()
			item.RecheckAfter = &after
			item.RecheckDue = !now.Before(after)
		} else {
			item.RecheckDue = true
		}
		resp.PendingNoPOC = append(resp.PendingNoPOC, item)
	}
	writeJSON(w, http.StatusOK, resp)
}

func parseCuratorPositiveIntParam(raw, name string, min, max int) (int, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	if n < min || (max > 0 && n > max) {
		if max > 0 {
			return 0, fmt.Errorf("%s must be between %d and %d", name, min, max)
		}
		return 0, fmt.Errorf("%s must be at least %d", name, min)
	}
	return n, nil
}

func (s *Server) listCuratorRuns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := parseCuratorPositiveIntParam(q.Get("limit"), "limit", 1, curatorMaxRunsLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if limit == 0 {
		limit = curatorRunListDefault
	}
	offset, err := parseCuratorPositiveIntParam(q.Get("offset"), "offset", 0, 1_000_000)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var status domain.KBCurationStatus
	if raw := strings.ToLower(strings.TrimSpace(q.Get("status"))); raw != "" {
		status = domain.KBCurationStatus(raw)
		if !status.Valid() {
			writeError(w, http.StatusBadRequest, "bad_request", "status is not a valid curator run status")
			return
		}
	}
	runs, err := s.deps.Store.ListKBCurationRuns(r.Context(), store.KBCurationRunFilter{Status: status, Limit: limit, Offset: offset})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	total, err := s.deps.Store.CountKBCurationRuns(r.Context(), status)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	out := make([]curatorRunResponse, 0, len(runs))
	for _, run := range runs {
		out = append(out, curatorRunResponseFrom(run))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": out, "total": total, "limit": limit, "offset": offset,
	})
}

func (s *Server) getCuratorRun(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "run id is required")
		return
	}
	run, err := s.deps.Store.GetKBCurationRun(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "curator run not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, curatorRunResponseFrom(*run))
}

type curatorEnqueuer interface {
	EnqueueCVECurate(ctx context.Context, payload engine.CVECurateJobPayload) (string, error)
}

type curatorRunRequest struct {
	Trigger  *string `json:"trigger"`
	MaxItems *int    `json:"max_items"`
}

func (s *Server) runCurator(w http.ResponseWriter, r *http.Request) {
	var req curatorRunRequest
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	trigger := "manual"
	if req.Trigger != nil {
		v := strings.ToLower(strings.TrimSpace(*req.Trigger))
		if v != "" {
			trigger = v
		}
	}
	switch trigger {
	case "manual", "scheduled", "recheck":
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "trigger must be manual, scheduled, or recheck")
		return
	}
	maxItems := 0
	if req.MaxItems != nil {
		maxItems = *req.MaxItems
		if maxItems < curatorMaxItemsMin || maxItems > curatorMaxItemsMax {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("max_items must be between %d and %d", curatorMaxItemsMin, curatorMaxItemsMax))
			return
		}
	}
	ctx := r.Context()
	st, err := s.loadCuratorSettings(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if !st.Enabled {
		writeError(w, http.StatusConflict, "curator_disabled", "curator is disabled")
		return
	}
	if st.Paused {
		writeError(w, http.StatusConflict, "curator_paused", "curator is paused; resume it before requesting a run")
		return
	}
	if job, jerr := s.firstActiveCurateJob(ctx); jerr != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	} else if job != nil {
		writeError(w, http.StatusConflict, "conflict", "a curator job is already queued or running")
		return
	}
	if _, rerr := s.deps.Store.LatestKBCurationRunByStatuses(ctx, domain.KBCurationStatusRunning); rerr == nil {
		writeError(w, http.StatusConflict, "conflict", "a curator run is already running")
		return
	} else if !errors.Is(rerr, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if run, perr := s.deps.Store.LatestKBCurationRunByStatuses(ctx, domain.KBCurationStatusPaused); perr == nil {
		writeError(w, http.StatusConflict, "conflict", fmt.Sprintf("curator run %s is paused; resume it instead", run.ID))
		return
	} else if !errors.Is(perr, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if s.deps.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "curator engine is not configured")
		return
	}
	enq, ok := s.deps.Engine.(curatorEnqueuer)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "curator engine is not configured")
		return
	}
	jobID, err := enq.EnqueueCVECurate(ctx, engine.CVECurateJobPayload{Trigger: trigger, MaxItems: maxItems})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	now := s.deps.Now().UTC()
	audit := map[string]any{
		"job_id":  jobID,
		"trigger": trigger,
	}
	if maxItems > 0 {
		audit["max_items"] = maxItems
	}
	s.recordCuratorAuditEvent(r, curatorAuditRunRequested, audit, now)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"job_id":  jobID,
		"status":  "queued",
		"trigger": trigger,
	})
}

func (s *Server) pauseCurator(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.deps.Now().UTC()
	if err := s.deps.Store.SetCuratorSettingsPaused(ctx, true, now, "operator"); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	var pausedRun *domain.KBCurationRun
	if run, rerr := s.deps.Store.LatestKBCurationRunByStatuses(ctx, domain.KBCurationStatusRunning); rerr == nil {
		affected, perr := s.deps.Store.PauseKBCurationRunIfRunning(ctx, run.ID, "paused by operator")
		if perr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if affected {
			cp := *run
			cp.Status = domain.KBCurationStatusPaused
			cp.Error = "paused by operator"
			cp.EndedAt = time.Time{}
			pausedRun = &cp
		}
	} else if !errors.Is(rerr, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if pausedRun == nil {
		if run, perr := s.deps.Store.LatestKBCurationRunByStatuses(ctx, domain.KBCurationStatusPaused); perr == nil {
			pausedRun = run
		} else if !errors.Is(perr, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
	}
	canceled, cerr := s.deps.Store.CancelQueuedJobsByKind(ctx, engine.JobKindCVECurate, "paused by operator", now)
	if cerr != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	runID := ""
	var runResp *curatorRunResponse
	if pausedRun != nil {
		runID = pausedRun.ID
		rr := curatorRunResponseFrom(*pausedRun)
		runResp = &rr
	}
	s.recordCuratorAuditEvent(r, curatorAuditPaused, map[string]any{
		"paused":        true,
		"run_id":        runID,
		"canceled_jobs": canceled,
	}, now)
	writeJSON(w, http.StatusOK, map[string]any{
		"paused":        true,
		"status":        "paused",
		"run_id":        runID,
		"canceled_jobs": canceled,
		"run":           runResp,
	})
}

func (s *Server) resumeCurator(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.deps.Now().UTC()
	var pausedRun *domain.KBCurationRun
	if run, perr := s.deps.Store.LatestKBCurationRunByStatuses(ctx, domain.KBCurationStatusPaused); perr == nil {
		pausedRun = run
	} else if !errors.Is(perr, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if pausedRun == nil {
		if err := s.deps.Store.SetCuratorSettingsPaused(ctx, false, now, "operator"); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		s.recordCuratorAuditEvent(r, curatorAuditResumed, map[string]any{
			"paused": false, "run_id": "", "job_id": "",
		}, now)
		writeJSON(w, http.StatusOK, map[string]any{
			"paused": false, "status": "resumed", "run_id": "", "job_id": "",
		})
		return
	}
	if job, jerr := s.firstActiveCurateJob(ctx); jerr != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	} else if job != nil {
		var payload engine.CVECurateJobPayload
		_ = json.Unmarshal(job.Payload, &payload)
		if strings.TrimSpace(payload.RunID) != pausedRun.ID {
			writeError(w, http.StatusConflict, "conflict", "another curator job is already active")
			return
		}
		// Resume already queued: clear paused and return the existing job.
		if err := s.deps.Store.SetCuratorSettingsPaused(ctx, false, now, "operator"); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		s.recordCuratorAuditEvent(r, curatorAuditResumed, map[string]any{
			"paused": false, "run_id": pausedRun.ID, "job_id": job.ID, "existing": true,
		}, now)
		writeJSON(w, http.StatusAccepted, map[string]any{
			"paused": false, "status": "queued", "run_id": pausedRun.ID, "job_id": job.ID, "existing": true,
		})
		return
	}
	if s.deps.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "curator engine is not configured")
		return
	}
	enq, ok := s.deps.Engine.(curatorEnqueuer)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "curator engine is not configured")
		return
	}
	// Clear paused BEFORE enqueueing so a worker that claims the resume job
	// immediately observes paused=false instead of self-pausing and completing
	// the run while settings still report paused. If the settings write fails,
	// no job is enqueued; if enqueueing fails, restore paused=true best-effort
	// so the operator can retry and the run stays resumable.
	if err := s.deps.Store.SetCuratorSettingsPaused(ctx, false, now, "operator"); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	jobID, err := enq.EnqueueCVECurate(ctx, engine.CVECurateJobPayload{
		RunID: pausedRun.ID, Trigger: string(domain.KBCurationTriggerManual),
	})
	if err != nil {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = s.deps.Store.SetCuratorSettingsPaused(rctx, true, now, "operator")
		cancel()
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.recordCuratorAuditEvent(r, curatorAuditResumed, map[string]any{
		"paused": false, "run_id": pausedRun.ID, "job_id": jobID,
	}, now)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"paused": false, "status": "queued", "run_id": pausedRun.ID, "job_id": jobID,
	})
}

func (s *Server) stopCurator(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.deps.Now().UTC()
	runID := ""
	stopped := false
	if run, rerr := s.deps.Store.LatestKBCurationRunByStatuses(ctx, domain.KBCurationStatusRunning, domain.KBCurationStatusPaused); rerr == nil {
		affected, serr := s.deps.Store.StopKBCurationRunIfActive(ctx, run.ID, "stopped by operator", now)
		if serr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if affected {
			runID = run.ID
			stopped = true
			if lerr := s.deps.Store.UpdateCuratorSettingsLastRun(ctx, now); lerr != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
		}
	} else if !errors.Is(rerr, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	canceled, cerr := s.deps.Store.CancelQueuedJobsByKind(ctx, engine.JobKindCVECurate, "stopped by operator", now)
	if cerr != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	// Stop returns the curator to an idle, unpaused state; clear settings
	// paused so a subsequent scheduled or manual run is not blocked.
	if err := s.deps.Store.SetCuratorSettingsPaused(ctx, false, now, "operator"); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.recordCuratorAuditEvent(r, curatorAuditStopped, map[string]any{
		"run_id":        runID,
		"stopped":       stopped,
		"canceled_jobs": canceled,
	}, now)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "stopped",
		"run_id":        runID,
		"stopped":       stopped,
		"canceled_jobs": canceled,
	})
}
