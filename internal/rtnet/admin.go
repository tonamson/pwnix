package rtnet

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxPolicyBodyBytes = 1 << 20

// AdminOptions configures optional admin handler dependencies.
type AdminOptions struct {
	Stats      StatsReader
	Now        func() time.Time
	AuditLimit int
	// Audit optionally connects the handler to a shared audit ring (for
	// example the ring used by DNSServer). When nil the handler creates one.
	Audit *AuditRing
}

type adminHandler struct {
	token   string
	current func() PolicySnapshot
	apply   func(PolicySnapshot) error
	stats   StatsReader
	now     func() time.Time
	ring    *AuditRing

	policyMu            sync.Mutex
	lastAcceptedVersion int64

	countersMu sync.Mutex
	prev       map[string]CounterStat
}

// NewAdminHandler returns the bearer-authenticated admin API:
//
//	GET  /admin/health
//	POST /admin/policy
//	GET  /admin/audit?since=<seq>
//	GET  /health (unauthenticated liveness alias)
func NewAdminHandler(token string, current func() PolicySnapshot, apply func(PolicySnapshot) error, opts AdminOptions) http.Handler {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	ring := opts.Audit
	if ring == nil {
		ring = NewAuditRing(opts.AuditLimit)
	}
	ring.SetClock(now)
	return &adminHandler{
		token:   token,
		current: current,
		apply:   apply,
		stats:   opts.Stats,
		now:     now,
		ring:    ring,
		prev:    make(map[string]CounterStat),
	}
}

func (h *adminHandler) authorized(r *http.Request) bool {
	if h.token == "" {
		return false
	}
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	return secureEqual(strings.TrimSpace(token), h.token)
}

func secureEqual(got, want string) bool {
	gotHash := sha256.Sum256([]byte(got))
	wantHash := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) == 1
}

func (h *adminHandler) currentVersion() int64 {
	if h.current == nil {
		return 0
	}
	snapshot := h.current()
	if snapshot.Version < 0 {
		return 0
	}
	return snapshot.Version
}

func (h *adminHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/health" {
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	if !h.authorized(r) {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	switch r.URL.Path {
	case "/admin/health":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		version := h.currentVersion()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"version": version,
		})
	case "/admin/policy":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handlePolicy(w, r)
	case "/admin/audit":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleAudit(w, r)
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (h *adminHandler) handlePolicy(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPolicyBodyBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid policy snapshot")
		return
	}
	if len(body) > maxPolicyBodyBytes {
		writeJSONError(w, http.StatusBadRequest, "invalid policy snapshot: too large")
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var snapshot PolicySnapshot
	if err := decoder.Decode(&snapshot); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid policy snapshot")
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "invalid policy snapshot: trailing data")
		return
	}
	if err := ValidateSnapshot(snapshot); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid policy snapshot: "+err.Error())
		return
	}
	if _, err := GenerateNftables(snapshot); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid policy snapshot: "+err.Error())
		return
	}

	h.policyMu.Lock()
	defer h.policyMu.Unlock()
	currentVersion := h.currentVersion()
	if snapshot.Version <= currentVersion || snapshot.Version <= h.lastAcceptedVersion {
		writeJSONError(w, http.StatusConflict, "policy version conflict")
		return
	}
	if h.apply == nil {
		writeJSONError(w, http.StatusInternalServerError, "policy apply failed")
		return
	}
	if err := h.apply(snapshot); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "policy apply failed")
		return
	}
	h.lastAcceptedVersion = snapshot.Version
	writeJSON(w, http.StatusOK, map[string]int64{"version": snapshot.Version})
}

func (h *adminHandler) handleAudit(w http.ResponseWriter, r *http.Request) {
	since := int64(0)
	if raw := r.URL.Query().Get("since"); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid since")
			return
		}
		since = parsed
	}
	if h.stats != nil {
		stats, err := h.stats.ReadCounters(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "counter read failed")
			return
		}
		if err := h.recordCounterDeltas(stats); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "counter delta failed")
			return
		}
	}
	entries, next := h.ring.Since(since)
	if entries == nil {
		entries = []AuditEntry{}
	}
	writeJSON(w, http.StatusOK, struct {
		Entries []AuditEntry `json:"entries"`
		NextSeq int64        `json:"next_seq"`
	}{Entries: entries, NextSeq: next})
}

func (h *adminHandler) recordCounterDeltas(stats []CounterStat) error {
	snapshot := PolicySnapshot{}
	if h.current != nil {
		snapshot = h.current()
	}
	catalog, err := BuildCounterCatalog(snapshot)
	if err != nil {
		return err
	}
	sort.Slice(stats, func(i, j int) bool { return stats[i].Name < stats[j].Name })
	h.countersMu.Lock()
	defer h.countersMu.Unlock()
	for _, stat := range stats {
		prev, seen := h.prev[stat.Name]
		h.prev[stat.Name] = stat
		packetsDelta := stat.Packets
		bytesDelta := stat.Bytes
		if seen {
			packetsDelta = stat.Packets - prev.Packets
			bytesDelta = stat.Bytes - prev.Bytes
			if packetsDelta < 0 {
				packetsDelta = stat.Packets
			}
			if bytesDelta < 0 {
				bytesDelta = stat.Bytes
			}
		}
		if packetsDelta <= 0 {
			continue
		}
		if bytesDelta < 0 {
			bytesDelta = 0
		}
		meta, ok := catalog[stat.Name]
		if !ok {
			continue
		}
		h.ring.Append(AuditEntry{
			EngagementID: meta.EngagementID,
			Segment:      meta.Segment,
			DstIP:        meta.DstIP,
			DstPort:      meta.DstPort,
			Protocol:     meta.Protocol,
			Action:       meta.Action,
			Reason:       meta.Reason,
			Rule:         meta.Rule,
			Packets:      packetsDelta,
			Bytes:        bytesDelta,
		})
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
