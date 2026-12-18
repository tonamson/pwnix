package rtnet

import (
	"sync"
	"time"
)

// AuditEntry records one policy/DNS/counter decision in the bounded audit ring.
type AuditEntry struct {
	Seq          int64  `json:"seq"`
	TsUTC        string `json:"ts_utc"`
	EngagementID string `json:"engagement_id"`
	Segment      string `json:"segment,omitempty"`
	SrcIP        string `json:"src_ip,omitempty"`
	DstIP        string `json:"dst_ip,omitempty"`
	DstPort      string `json:"dst_port,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
	Action       string `json:"action"`
	Reason       string `json:"reason"`
	Rule         string `json:"rule,omitempty"`
	Packets      int64  `json:"packets,omitempty"`
	Bytes        int64  `json:"bytes,omitempty"`
}

// AuditRing is a concurrency-safe bounded ring buffer with monotonic sequence
// numbers shared by the admin API and DNS server.
type AuditRing struct {
	mu    sync.Mutex
	buf   []AuditEntry
	start int
	count int
	limit int
	seq   int64
	now   func() time.Time
}

// NewAuditRing creates a bounded audit ring. A non-positive limit selects the
// default limit.
func NewAuditRing(limit int) *AuditRing {
	if limit <= 0 {
		limit = defaultAuditLimit
	}
	return &AuditRing{
		buf:   make([]AuditEntry, limit),
		limit: limit,
		now:   time.Now,
	}
}

// SetClock overrides the timestamp source (used by tests and shared wiring).
func (r *AuditRing) SetClock(now func() time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now != nil {
		r.now = now
	}
}

// Append assigns a monotonic sequence number and timestamp if absent and stores
// the entry.
func (r *AuditRing) Append(entry AuditEntry) AuditEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	entry.Seq = r.seq
	if entry.TsUTC == "" {
		entry.TsUTC = r.now().UTC().Format(auditTimestampLayout)
	}
	if r.count < r.limit {
		r.buf[(r.start+r.count)%r.limit] = entry
		r.count++
	} else {
		r.buf[r.start] = entry
		r.start = (r.start + 1) % r.limit
	}
	return entry
}

// Since returns entries with Seq > since in sequence order together with the
// next sequence cursor.
func (r *AuditRing) Since(since int64) ([]AuditEntry, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entries := make([]AuditEntry, 0, r.count)
	next := since
	if r.seq < next {
		next = r.seq
	}
	for i := 0; i < r.count; i++ {
		entry := r.buf[(r.start+i)%r.limit]
		if entry.Seq > since {
			entries = append(entries, entry)
			if entry.Seq > next {
				next = entry.Seq
			}
		}
	}
	return entries, next
}

// LastSeq returns the most recently assigned sequence number.
func (r *AuditRing) LastSeq() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seq
}
