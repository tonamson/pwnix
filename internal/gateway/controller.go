// Package gateway implements the persistent multi-segment rtnet policy
// coordinator: per-(engagement, segment) policies stored in SQLite, merged
// into one complete validated rtnet.PolicySnapshot for every push, with
// rollback of uncommitted state on push failure and persistent audit cursors.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/l3policy"
	"pwnix/internal/rtnet"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type SegmentPolicy struct {
	EngagementID string            `json:"engagement_id"`
	SegmentID    string            `json:"segment_id"`
	SegmentName  string            `json:"segment_name"`
	SegmentCIDR  string            `json:"segment_cidr"`
	Allow        []rtnet.AllowRule `json:"allow"`
	Exclude      []string          `json:"exclude"`
	DNSAllow     []string          `json:"dns_allow"`
	Rate         rtnet.RatePolicy  `json:"rate"`
}

type Controller struct {
	Store    *store.Store
	Admin    *rtnet.AdminClient
	Redactor *vault.Redactor
	Now      func() time.Time
	Mu       sync.Mutex
}

var safeIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// gatewayVersionMu serializes snapshot version allocation/persistence across
// Controller instances in this process; rtnet rejects non-increasing versions,
// so concurrent restarted/parallel controllers must not reuse a version.
var gatewayVersionMu sync.Mutex

func (c *Controller) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func policyKey(engagementID, segmentID string) string {
	return engagementID + ":" + segmentID
}

func (c *Controller) requireDeps() error {
	if c == nil || c.Store == nil {
		return errors.New("gateway: store is not configured")
	}
	if c.Admin == nil {
		return errors.New("gateway: rtnet admin client is not configured")
	}
	return nil
}

func validateSegmentPolicyInput(p SegmentPolicy) error {
	if !safeIDRe.MatchString(p.EngagementID) {
		return fmt.Errorf("gateway: invalid engagement id %q", p.EngagementID)
	}
	if !safeIDRe.MatchString(p.SegmentID) {
		return fmt.Errorf("gateway: invalid segment id %q", p.SegmentID)
	}
	if strings.TrimSpace(p.SegmentName) == "" || strings.TrimSpace(p.SegmentCIDR) == "" {
		return errors.New("gateway: segment name and cidr are required")
	}
	for i := range p.Allow {
		rule := &p.Allow[i]
		if strings.TrimSpace(rule.Protocol) == "any" || strings.TrimSpace(rule.Port) == "" {
			return fmt.Errorf("gateway: allow rule %d requires explicit port and protocol", i)
		}
	}
	rtnetPolicy := toRTNetSegmentPolicy(p)
	if err := rtnet.ValidateSegmentPolicy(rtnetPolicy); err != nil {
		return fmt.Errorf("gateway: invalid segment policy: %w", err)
	}
	return nil
}

func toRTNetSegmentPolicy(p SegmentPolicy) rtnet.SegmentPolicy {
	return rtnet.SegmentPolicy{
		SegmentID:   p.SegmentID,
		SegmentName: p.SegmentName,
		SegmentCIDR: p.SegmentCIDR,
		Allow:       append([]rtnet.AllowRule(nil), p.Allow...),
		Exclude:     append([]string(nil), p.Exclude...),
		DNSAllow:    append([]string(nil), p.DNSAllow...),
		Rate:        p.Rate,
	}
}

func (c *Controller) loadAllPolicies(ctx context.Context) (map[string]SegmentPolicy, int64, error) {
	rows, err := c.Store.ListRTNetSegmentPolicies(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("gateway: list segment policies: %w", err)
	}
	out := make(map[string]SegmentPolicy, len(rows))
	var maxVersion int64
	for _, row := range rows {
		var p SegmentPolicy
		if err := json.Unmarshal([]byte(row.PolicyJSON), &p); err != nil {
			return nil, 0, fmt.Errorf("gateway: decode stored policy %s: %w", row.PolicyKey, err)
		}
		out[row.PolicyKey] = p
		if row.Version > maxVersion {
			maxVersion = row.Version
		}
	}
	// Include the persisted global high-water mark so version continuity
	// survives deleting the final segment policy row and process restarts.
	globalVersion, err := c.Store.GetRTNetSnapshotVersion(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("gateway: load snapshot version: %w", err)
	}
	if globalVersion > maxVersion {
		maxVersion = globalVersion
	}
	return out, maxVersion, nil
}

func buildSnapshot(policies map[string]SegmentPolicy, version int64) (rtnet.PolicySnapshot, error) {
	if len(policies) == 0 {
		return rtnet.PolicySnapshot{}, errors.New("gateway: snapshot has no segment policies")
	}
	byEngagement := map[string][]SegmentPolicy{}
	for _, p := range policies {
		byEngagement[p.EngagementID] = append(byEngagement[p.EngagementID], p)
	}
	snap := rtnet.PolicySnapshot{Version: version, Engagements: map[string]rtnet.EngagementNetPolicy{}}
	engIDs := make([]string, 0, len(byEngagement))
	for id := range byEngagement {
		engIDs = append(engIDs, id)
	}
	sort.Strings(engIDs)
	for _, engID := range engIDs {
		segs := byEngagement[engID]
		sort.Slice(segs, func(i, j int) bool { return segs[i].SegmentID < segs[j].SegmentID })
		first := segs[0]
		netPolicy := rtnet.EngagementNetPolicy{
			SegmentID:   first.SegmentID,
			SegmentName: first.SegmentName,
			SegmentCIDR: first.SegmentCIDR,
			Allow:       append([]rtnet.AllowRule(nil), first.Allow...),
			Exclude:     append([]string(nil), first.Exclude...),
			DNSAllow:    append([]string(nil), first.DNSAllow...),
			Rate:        first.Rate,
			Segments:    map[string]rtnet.SegmentPolicy{},
		}
		for _, seg := range segs {
			netPolicy.Segments[seg.SegmentID] = toRTNetSegmentPolicy(seg)
		}
		// Ensure legacy top-level fields mirror the deterministic first segment.
		mirror := netPolicy.Segments[first.SegmentID]
		netPolicy.Allow = append([]rtnet.AllowRule(nil), mirror.Allow...)
		netPolicy.Exclude = append([]string(nil), mirror.Exclude...)
		netPolicy.DNSAllow = append([]string(nil), mirror.DNSAllow...)
		netPolicy.Rate = mirror.Rate
		snap.Engagements[engID] = netPolicy
	}
	if err := rtnet.ValidateSnapshot(snap); err != nil {
		return rtnet.PolicySnapshot{}, fmt.Errorf("gateway: invalid merged snapshot: %w", err)
	}
	return snap, nil
}

// PushSegment stores/replaces one engagement segment policy and pushes the
// complete merged snapshot. On push failure no new row/version is persisted
// so the last-good snapshot remains authoritative. The HTTP push precedes the
// local SQLite commit; if the DB write fails after a successful push the
// controller returns an error and fails closed (the next push recomputes
// version from the persisted high-water mark, which requires operator
// reconciliation against the rtnet instance rather than silently regressing).
func (c *Controller) PushSegment(ctx context.Context, p SegmentPolicy) (int64, error) {
	if err := c.requireDeps(); err != nil {
		return 0, err
	}
	c.Mu.Lock()
	defer c.Mu.Unlock()
	gatewayVersionMu.Lock()
	defer gatewayVersionMu.Unlock()
	if p.Rate == (rtnet.RatePolicy{}) {
		d := l3policy.Defaults()
		p.Rate = rtnet.RatePolicy{
			PacketsPerSecond: d.PacketsPerSecond, PacketBurst: d.PacketBurst,
			ConnectionsPerMinute: d.ConnectionsPerMinute, ConnectionBurst: d.ConnectionBurst,
			MaxConcurrent: d.MaxConcurrent, DNSQueriesPerMinute: d.DNSQueriesPerMinute, DNSBurst: d.DNSBurst,
		}
	}
	if err := validateSegmentPolicyInput(p); err != nil {
		return 0, err
	}
	policies, maxVersion, err := c.loadAllPolicies(ctx)
	if err != nil {
		return 0, err
	}
	key := policyKey(p.EngagementID, p.SegmentID)
	// Copy slices for immutability.
	p.Allow = append([]rtnet.AllowRule(nil), p.Allow...)
	p.Exclude = append([]string(nil), p.Exclude...)
	p.DNSAllow = append([]string(nil), p.DNSAllow...)
	policies[key] = p
	nextVersion := maxVersion + 1
	snapshot, err := buildSnapshot(policies, nextVersion)
	if err != nil {
		return 0, err
	}
	version, err := c.Admin.PushPolicy(ctx, snapshot)
	if err != nil {
		return 0, fmt.Errorf("gateway: push policy snapshot: %w", err)
	}
	if version <= 0 {
		return 0, errors.New("gateway: invalid pushed policy version")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return 0, fmt.Errorf("gateway: encode segment policy: %w", err)
	}
	if err := c.Store.UpsertRTNetSegmentPolicy(ctx, domain.RTNetSegmentPolicy{
		EngagementID: p.EngagementID, SegmentID: p.SegmentID, PolicyKey: key,
		PolicyJSON: string(raw), Version: version, UpdatedAt: c.now(),
	}); err != nil {
		return 0, fmt.Errorf("gateway: persist segment policy: %w", err)
	}
	if err := c.Store.AdvanceRTNetSegmentPolicyVersions(ctx, version, c.now()); err != nil {
		return 0, fmt.Errorf("gateway: record pushed policy version: %w", err)
	}
	if err := c.Store.AdvanceRTNetSnapshotVersion(ctx, version, c.now()); err != nil {
		return 0, fmt.Errorf("gateway: record snapshot version: %w", err)
	}
	return version, nil
}

// RemoveSegment removes one segment policy and pushes a merged snapshot with
// its allow rules cleared/removed. When it is the final policy, the segment is
// pushed with empty allow/exclude/DNS allow so no stale allow rule can remain
// live before the stored row is deleted.
func (c *Controller) RemoveSegment(ctx context.Context, engagementID, segmentID string) (int64, error) {
	if err := c.requireDeps(); err != nil {
		return 0, err
	}
	if !safeIDRe.MatchString(engagementID) || !safeIDRe.MatchString(segmentID) {
		return 0, errors.New("gateway: invalid engagement or segment id")
	}
	c.Mu.Lock()
	defer c.Mu.Unlock()
	gatewayVersionMu.Lock()
	defer gatewayVersionMu.Unlock()
	policies, maxVersion, err := c.loadAllPolicies(ctx)
	if err != nil {
		return 0, err
	}
	key := policyKey(engagementID, segmentID)
	existing, ok := policies[key]
	if !ok {
		return 0, store.ErrNotFound
	}
	delete(policies, key)
	nextVersion := maxVersion + 1
	var snapshot rtnet.PolicySnapshot
	if len(policies) == 0 {
		cleared := existing
		cleared.Allow = []rtnet.AllowRule{}
		cleared.Exclude = []string{}
		cleared.DNSAllow = []string{}
		single := map[string]SegmentPolicy{key: cleared}
		snapshot, err = buildSnapshot(single, nextVersion)
	} else {
		snapshot, err = buildSnapshot(policies, nextVersion)
	}
	if err != nil {
		return 0, err
	}
	version, err := c.Admin.PushPolicy(ctx, snapshot)
	if err != nil {
		return 0, fmt.Errorf("gateway: push policy snapshot: %w", err)
	}
	if version <= 0 {
		return 0, errors.New("gateway: invalid pushed policy version")
	}
	if err := c.Store.DeleteRTNetSegmentPolicy(ctx, engagementID, segmentID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return 0, fmt.Errorf("gateway: delete segment policy: %w", err)
	}
	if err := c.Store.AdvanceRTNetSegmentPolicyVersions(ctx, version, c.now()); err != nil {
		return 0, fmt.Errorf("gateway: record pushed policy version: %w", err)
	}
	if err := c.Store.AdvanceRTNetSnapshotVersion(ctx, version, c.now()); err != nil {
		return 0, fmt.Errorf("gateway: record snapshot version: %w", err)
	}
	return version, nil
}

// DrainAudit reads rtnet audit entries since the persisted per-engagement
// cursor, appends them as redacted hash-chained network_flow events and
// advances the cursor transactionally with the appended events.
func (c *Controller) DrainAudit(ctx context.Context, engagementID string) (int, error) {
	if err := c.requireDeps(); err != nil {
		return 0, err
	}
	if !safeIDRe.MatchString(engagementID) {
		return 0, errors.New("gateway: invalid engagement id")
	}
	// Serialize drains with other controller mutations so concurrent callers
	// for the same engagement cannot duplicate events or interleave cursor
	// reads. The store CAS below also protects multiple Controller instances
	// sharing the same SQLite store.
	c.Mu.Lock()
	defer c.Mu.Unlock()
	redactor := vault.NewRedactor()
	if c.Redactor != nil {
		redactor = c.Redactor.Clone()
	}
	for attempt := 0; attempt < 8; attempt++ {
		cursor, err := c.Store.GetRTNetAuditCursor(ctx, engagementID)
		if err != nil {
			return 0, err
		}
		entries, nextSeq, err := c.Admin.AuditSince(ctx, cursor)
		if err != nil {
			_, _ = c.Store.AppendEvent(ctx, domain.Event{
				Ts: c.now(), Kind: "l3_audit_read_failed", ActorType: domain.EventActorSystem,
				ActorID: engagementID, PayloadJSON: fmt.Sprintf(`{"engagement_id":%q,"error":"audit_read_failed"}`, engagementID),
			})
			return 0, fmt.Errorf("gateway: read rtnet audit: %w", err)
		}
		events := make([]domain.Event, 0, len(entries))
		seenSeq := map[int64]bool{}
		for _, entry := range entries {
			if entry.EngagementID != "" && entry.EngagementID != engagementID {
				continue
			}
			if entry.Seq <= cursor || seenSeq[entry.Seq] {
				continue
			}
			seenSeq[entry.Seq] = true
			payload := map[string]any{
				"engagement_id": entry.EngagementID,
				"segment":       entry.Segment,
				"src_ip":        entry.SrcIP,
				"dst_ip":        entry.DstIP,
				"dst_port":      entry.DstPort,
				"protocol":      entry.Protocol,
				"action":        entry.Action,
				"reason":        entry.Reason,
				"rule":          entry.Rule,
				"seq":           entry.Seq,
			}
			raw, _ := json.Marshal(payload)
			events = append(events, domain.Event{
				Ts:          c.now(),
				Kind:        "network_flow",
				ActorType:   domain.EventActorSystem,
				ActorID:     "rtnet",
				PayloadJSON: redactor.RedactString(string(raw)),
			})
		}
		if len(events) == 0 && nextSeq == cursor {
			return 0, nil
		}
		if nextSeq < cursor {
			nextSeq = cursor
		}
		if err := c.Store.AppendEventsAndAdvanceRTNetCursorCAS(ctx, engagementID, cursor, events, nextSeq); err != nil {
			if errors.Is(err, store.ErrConflict) {
				continue
			}
			return 0, fmt.Errorf("gateway: append audit events: %w", err)
		}
		return len(events), nil
	}
	return 0, errors.New("gateway: drain audit cursor contention")
}
