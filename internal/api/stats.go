package api

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/store"
)

const (
	usageStatsDefaultLimit = 100
	usageStatsMaxLimit     = 500
)

// canonicalUsageRoles fixes the order of the overview role breakdown and
// ensures every built-in agent role is represented even before it has usage.
var canonicalUsageRoles = []string{
	"supervisor", "planner", "recon", "analyst", "exploit", "verifier",
	"lab_replay", "rea_analyst", "code_analyst", "vuln_researcher",
	"exploit_dev", "poc_verifier", "reporter", "curator",
}

type usageBreakdownResponse struct {
	GroupBy string              `json:"group_by"`
	Data    []store.UsageBucket `json:"data"`
	Totals  store.UsageTotals   `json:"totals"`
	Limit   int                 `json:"limit"`
	Offset  int                 `json:"offset"`
}

type statsOverviewUsage struct {
	Totals store.UsageTotals   `json:"totals"`
	ByRole []store.UsageBucket `json:"by_role"`
}

type statsOverviewRuns struct {
	Total    int64            `json:"total"`
	ByStatus map[string]int64 `json:"by_status"`
}

type statsOverviewResponse struct {
	GeneratedAt time.Time          `json:"generated_at"`
	Usage       statsOverviewUsage `json:"usage"`
	KB          kbStatsResponse    `json:"kb"`
	Runs        statsOverviewRuns  `json:"runs"`
}

func parseUsageFilter(r *http.Request) (store.UsageFilter, error) {
	q := r.URL.Query()
	f := store.UsageFilter{
		Model:             q.Get("model"),
		AgentRole:         q.Get("agent_role"),
		ProviderProfileID: q.Get("provider_profile_id"),
	}
	if runID := strings.TrimSpace(q.Get("run_id")); runID != "" {
		if err := validateUsageRunID(runID); err != nil {
			return f, err
		}
		f.RunID = runID
	}
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return f, errors.New("since must be RFC3339")
		}
		t = t.UTC()
		f.Since = &t
	}
	if v := q.Get("until"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return f, errors.New("until must be RFC3339")
		}
		t = t.UTC()
		f.Until = &t
	}
	if f.Since != nil && f.Until != nil && f.Since.After(*f.Until) {
		return f, errors.New("since must be before or equal to until")
	}
	return f, nil
}

func validateUsageRunID(runID string) error {
	if len(runID) > 128 {
		return errors.New("run_id is invalid")
	}
	for _, r := range runID {
		if r < 0x21 || r > 0x7e {
			return errors.New("run_id is invalid")
		}
	}
	return nil
}

func parseUsagePagination(r *http.Request) (int, int, error) {
	q := r.URL.Query()
	limit := usageStatsDefaultLimit
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			return 0, 0, errors.New("limit must be a non-negative integer")
		}
		if v > usageStatsMaxLimit {
			v = usageStatsMaxLimit
		}
		if v > 0 {
			limit = v
		}
	}
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			return 0, 0, errors.New("offset must be a non-negative integer")
		}
		offset = v
	}
	return limit, offset, nil
}

func writeUsageStoreErr(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrInvalidUsageQuery) {
		msg := strings.TrimPrefix(err.Error(), store.ErrInvalidUsageQuery.Error()+": ")
		if msg == "" || msg == store.ErrInvalidUsageQuery.Error() {
			msg = "invalid usage query"
		}
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
}

func (s *Server) usageStats(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter, err := parseUsageFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	limit, offset, err := parseUsagePagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	groupBy := strings.TrimSpace(q.Get("group_by"))
	if groupBy == "" {
		// Legacy response shape: exactly {"data": []domain.UsageAggregate}
		// grouped by model/provider_profile_id/agent_role.
		rows, err := s.deps.Store.AggregateUsage(r.Context(), filter)
		if err != nil {
			writeUsageStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": rows})
		return
	}
	buckets, err := s.deps.Store.UsageBreakdown(r.Context(), store.UsageQuery{
		GroupBy: groupBy,
		Filter:  filter,
		Limit:   limit,
		Offset:  offset,
	})
	if err != nil {
		writeUsageStoreErr(w, err)
		return
	}
	totals, err := s.deps.Store.UsageTotal(r.Context(), filter)
	if err != nil {
		writeUsageStoreErr(w, err)
		return
	}
	if buckets == nil {
		buckets = []store.UsageBucket{}
	}
	writeJSON(w, http.StatusOK, usageBreakdownResponse{
		GroupBy: groupBy,
		Data:    buckets,
		Totals:  totals,
		Limit:   limit,
		Offset:  offset,
	})
}

// buildRoleBreakdown orders the observed role buckets in the canonical role
// order, filling missing built-in roles with zero metrics, then appends any
// non-built-in roles in sorted order.
func buildRoleBreakdown(raw []store.UsageBucket) []store.UsageBucket {
	seen := make(map[string]store.UsageBucket, len(raw))
	for _, b := range raw {
		seen[b.AgentRole] = b
	}
	canonical := make(map[string]bool, len(canonicalUsageRoles))
	out := make([]store.UsageBucket, 0, len(canonicalUsageRoles)+len(raw))
	for _, role := range canonicalUsageRoles {
		canonical[role] = true
		b, ok := seen[role]
		if !ok {
			b = store.UsageBucket{AgentRole: role}
		}
		out = append(out, b)
	}
	extra := make([]string, 0, len(raw))
	for role := range seen {
		if !canonical[role] {
			extra = append(extra, role)
		}
	}
	sort.Strings(extra)
	for _, role := range extra {
		out = append(out, seen[role])
	}
	return out
}

func (s *Server) statsOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	totals, err := s.deps.Store.UsageTotal(ctx, store.UsageFilter{})
	if err != nil {
		writeUsageStoreErr(w, err)
		return
	}
	byRoleRaw, err := s.deps.Store.UsageBreakdown(ctx, store.UsageQuery{
		GroupBy: store.UsageGroupByAgentRole,
		Filter:  store.UsageFilter{},
		Limit:   usageStatsMaxLimit,
	})
	if err != nil {
		writeUsageStoreErr(w, err)
		return
	}
	kbStats, err := s.deps.Store.GetKBStats(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	runCounts, err := s.deps.Store.CountRunsByStatus(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if runCounts == nil {
		runCounts = map[string]int64{}
	}
	var runTotal int64
	for _, count := range runCounts {
		runTotal += count
	}
	writeJSON(w, http.StatusOK, statsOverviewResponse{
		GeneratedAt: s.deps.Now().UTC(),
		Usage: statsOverviewUsage{
			Totals: totals,
			ByRole: buildRoleBreakdown(byRoleRaw),
		},
		KB: kbStatsResponseFrom(kbStats),
		Runs: statsOverviewRuns{
			Total:    runTotal,
			ByStatus: runCounts,
		},
	})
}
