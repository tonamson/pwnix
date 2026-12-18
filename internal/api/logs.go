package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

const (
	defaultLogEventsLimit   = 100
	maxLogEventsLimit       = 500
	defaultAuditExportLimit = 10000
	maxAuditExportLimit     = 10000
)

type logVerifyResponse struct {
	Ok    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type logEventsResponse struct {
	Data   []domain.Event    `json:"data"`
	Verify logVerifyResponse `json:"verify"`
}

// logQueryFilter holds the parsed query parameters shared by the audit events
// listing and audit JSONL export endpoints.
type logQueryFilter struct {
	RunID     *string
	Kind      string
	ActorType string
	ActorID   string
	Since     *time.Time
	Until     *time.Time
	AfterSeq  int64
	Limit     int
}

func (f logQueryFilter) storeFilter() store.EventFilter {
	sf := store.EventFilter{
		Kind:      f.Kind,
		ActorType: f.ActorType,
		ActorID:   f.ActorID,
		Since:     f.Since,
		Until:     f.Until,
		AfterSeq:  f.AfterSeq,
		Limit:     f.Limit,
	}
	if f.RunID != nil {
		sf.RunID = *f.RunID
	}
	return sf
}

// parseLogFilterQuery parses the shared audit log query parameters: run_id,
// kind, actor_type, actor_id, since/until (RFC3339), after_seq and limit.
func parseLogFilterQuery(r *http.Request, defaultLimit, maxLimit int) (logQueryFilter, error) {
	query := r.URL.Query()
	f := logQueryFilter{Limit: defaultLimit}

	if value := strings.TrimSpace(query.Get("run_id")); value != "" {
		id := value
		f.RunID = &id
	}
	f.Kind = strings.TrimSpace(query.Get("kind"))
	f.ActorType = strings.TrimSpace(query.Get("actor_type"))
	f.ActorID = strings.TrimSpace(query.Get("actor_id"))

	if raw := strings.TrimSpace(query.Get("since")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return logQueryFilter{}, errors.New("since must be an RFC3339 timestamp")
		}
		parsed = parsed.UTC()
		f.Since = &parsed
	}
	if raw := strings.TrimSpace(query.Get("until")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return logQueryFilter{}, errors.New("until must be an RFC3339 timestamp")
		}
		parsed = parsed.UTC()
		f.Until = &parsed
	}
	if f.Since != nil && f.Until != nil && f.Since.After(*f.Until) {
		return logQueryFilter{}, errors.New("since must not be after until")
	}

	if raw := strings.TrimSpace(query.Get("after_seq")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			return logQueryFilter{}, errors.New("after_seq must be a non-negative integer")
		}
		f.AfterSeq = parsed
	}

	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 1 || parsed > int64(maxLimit) {
			return logQueryFilter{}, fmt.Errorf("limit must be an integer between 1 and %d", maxLimit)
		}
		f.Limit = int(parsed)
	}

	return f, nil
}

// parseLogEventsQuery parses the optional filters for GET /api/v1/logs/events
// with the historical defaults (limit 100, max 500). It retains the original
// return shape for existing callers/tests.
func parseLogEventsQuery(r *http.Request) (*string, int64, int, error) {
	f, err := parseLogFilterQuery(r, defaultLogEventsLimit, maxLogEventsLimit)
	if err != nil {
		return nil, 0, 0, err
	}
	return f.RunID, f.AfterSeq, f.Limit, nil
}

// listLogEvents serves GET /api/v1/logs/events, returning a page of the
// append-only event log together with the result of verifying the full hash
// chain. A verification failure is reported as verify.ok=false without failing
// the request so operators can still inspect the stored events.
func (s *Server) listLogEvents(w http.ResponseWriter, r *http.Request) {
	f, err := parseLogFilterQuery(r, defaultLogEventsLimit, maxLogEventsLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	events, err := s.deps.Store.ListEventsFiltered(r.Context(), f.storeFilter())
	if err != nil {
		if errors.Is(err, store.ErrInvalidEventQuery) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		writeStoreErr(w, err, "events not found")
		return
	}
	if events == nil {
		events = []domain.Event{}
	}

	verify := logVerifyResponse{Ok: true}
	if err := s.deps.Store.VerifyEventChain(r.Context()); err != nil {
		verify.Ok = false
		verify.Error = "event chain verification failed"
	}

	writeJSON(w, http.StatusOK, logEventsResponse{Data: events, Verify: verify})
}

// recordAuditLogExport appends a sanitized audit_log_exported event on a
// detached bounded context so the audit record survives client cancellation.
// Only filter values and counts are recorded, never event payloads or secrets.
func (s *Server) recordAuditLogExport(r *http.Request, f logQueryFilter, count int, truncated, verifyOK bool) {
	if s.deps.Store == nil {
		return
	}
	filters := map[string]any{
		"after_seq": f.AfterSeq,
		"limit":     f.Limit,
	}
	if f.RunID != nil {
		filters["run_id"] = *f.RunID
	}
	if f.Kind != "" {
		filters["kind"] = f.Kind
	}
	if f.ActorType != "" {
		filters["actor_type"] = f.ActorType
	}
	if f.ActorID != "" {
		filters["actor_id"] = f.ActorID
	}
	if f.Since != nil {
		filters["since"] = f.Since.UTC().Format(time.RFC3339Nano)
	}
	if f.Until != nil {
		filters["until"] = f.Until.UTC().Format(time.RFC3339Nano)
	}
	payload, err := json.Marshal(map[string]any{
		"filters":   filters,
		"count":     count,
		"truncated": truncated,
		"verify_ok": verifyOK,
	})
	if err != nil {
		return
	}
	nowFn := s.deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	ctx, cancel := exportAuditContext(r.Context())
	defer cancel()
	_, _ = s.deps.Store.AppendEvent(ctx, domain.Event{
		Ts:          nowFn().UTC(),
		Kind:        "audit_log_exported",
		ActorType:   domain.EventActorOperator,
		PayloadJSON: string(payload),
	})
}

// exportAuditLog serves GET /api/v1/logs/audit/export, streaming matching
// audit events as JSONL (one event object per line, ascending seq) with
// verification/truncation headers.
func (s *Server) exportAuditLog(w http.ResponseWriter, r *http.Request) {
	f, err := parseLogFilterQuery(r, defaultAuditExportLimit, maxAuditExportLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	events, err := s.deps.Store.ListEventsFiltered(r.Context(), f.storeFilter())
	if err != nil {
		if errors.Is(err, store.ErrInvalidEventQuery) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		writeStoreErr(w, err, "events not found")
		return
	}
	if events == nil {
		events = []domain.Event{}
	}

	truncated := false
	if len(events) > 0 && len(events) == f.Limit {
		probe := f.storeFilter()
		probe.AfterSeq = events[len(events)-1].Seq
		probe.Limit = 1
		more, err := s.deps.Store.ListEventsFiltered(r.Context(), probe)
		if err != nil {
			writeStoreErr(w, err, "events not found")
			return
		}
		truncated = len(more) > 0
	}

	verify := logVerifyResponse{Ok: true}
	if err := s.deps.Store.VerifyEventChain(r.Context()); err != nil {
		verify.Ok = false
		verify.Error = "event chain verification failed"
	}

	s.recordAuditLogExport(r, f, len(events), truncated, verify.Ok)

	h := w.Header()
	h.Set("Content-Type", "application/x-ndjson")
	h.Set("Content-Disposition", `attachment; filename="audit-events.jsonl"`)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Audit-Verify-Ok", strconv.FormatBool(verify.Ok))
	h.Set("X-Audit-Truncated", strconv.FormatBool(truncated))
	h.Set("X-Audit-Exported", strconv.Itoa(len(events)))
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	for _, ev := range events {
		if err := enc.Encode(ev); err != nil {
			return
		}
	}
}
