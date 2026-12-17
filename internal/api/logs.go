package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"rtresearch/internal/domain"
)

const (
	defaultLogEventsLimit = 100
	maxLogEventsLimit     = 500
)

type logVerifyResponse struct {
	Ok    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type logEventsResponse struct {
	Data   []domain.Event    `json:"data"`
	Verify logVerifyResponse `json:"verify"`
}

// parseLogEventsQuery parses the optional run_id, after_seq and limit query
// parameters for GET /api/v1/logs/events. after_seq defaults to 0 and must be
// a non-negative integer; limit defaults to 100 and must be between 1 and 500.
func parseLogEventsQuery(r *http.Request) (*string, int64, int, error) {
	query := r.URL.Query()

	var runID *string
	if value := strings.TrimSpace(query.Get("run_id")); value != "" {
		id := value
		runID = &id
	}

	var afterSeq int64
	if raw := strings.TrimSpace(query.Get("after_seq")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			return nil, 0, 0, errors.New("after_seq must be a non-negative integer")
		}
		afterSeq = parsed
	}

	limit := defaultLogEventsLimit
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 1 || parsed > maxLogEventsLimit {
			return nil, 0, 0, errors.New("limit must be an integer between 1 and 500")
		}
		limit = int(parsed)
	}

	return runID, afterSeq, limit, nil
}

// listLogEvents serves GET /api/v1/logs/events, returning a page of the
// append-only event log together with the result of verifying the full hash
// chain. A verification failure is reported as verify.ok=false without failing
// the request so operators can still inspect the stored events.
func (s *Server) listLogEvents(w http.ResponseWriter, r *http.Request) {
	runID, afterSeq, limit, err := parseLogEventsQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	events, err := s.deps.Store.ListEvents(r.Context(), runID, afterSeq, limit)
	if err != nil {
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
