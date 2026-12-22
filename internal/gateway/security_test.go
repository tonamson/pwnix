package gateway

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/rtnet"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func u3GatewayPolicy(eng, seg, name, cidr string, allow ...rtnet.AllowRule) SegmentPolicy {
	return SegmentPolicy{
		EngagementID: eng, SegmentID: seg, SegmentName: name, SegmentCIDR: cidr,
		Allow: allow,
	}
}

func assertU3StrictAllowRules(t *testing.T, snap rtnet.PolicySnapshot) {
	t.Helper()
	require.NoError(t, rtnet.ValidateSnapshot(snap), "merged snapshot must stay valid")
	for engID, eng := range snap.Engagements {
		for segID, seg := range eng.Segments {
			for _, rule := range seg.Allow {
				require.NotEqual(t, "any", rule.Protocol, "%s/%s must not accept protocol any", engID, segID)
				require.NotEqual(t, "any", rule.Port, "%s/%s must not accept port any", engID, segID)
				require.NotEmpty(t, rule.Port, "%s/%s must declare an explicit port", engID, segID)
				require.NotEqual(t, "0.0.0.0/0", rule.CIDR, "%s/%s must not widen to a default route", engID, segID)
				require.NotEqual(t, "::/0", rule.CIDR, "%s/%s must not widen to a default route", engID, segID)
			}
		}
	}
}

func TestSecurityU3MultiSegmentPreservesOtherEngagementsAndAuditCursor(t *testing.T) {
	ctx := context.Background()
	st, fake, _, c := newGatewayWS2Fixture(t)

	_, err := c.PushSegment(ctx, u3GatewayPolicy("eng-a", "seg-a1", "rt-u3-a1", "10.10.0.0/24",
		rtnet.AllowRule{CIDR: "10.10.0.0/24", Port: "445", Protocol: "tcp"}))
	require.NoError(t, err)
	_, err = c.PushSegment(ctx, u3GatewayPolicy("eng-a", "seg-a2", "rt-u3-a2", "10.20.0.0/24",
		rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "443", Protocol: "tcp"}))
	require.NoError(t, err)
	_, err = c.PushSegment(ctx, u3GatewayPolicy("eng-b", "seg-b1", "rt-u3-b1", "10.30.0.0/24",
		rtnet.AllowRule{CIDR: "10.30.0.0/24", Port: "80", Protocol: "tcp"}))
	require.NoError(t, err)

	// Updating one segment must merge a complete snapshot that preserves the
	// sibling segment and the unrelated engagement untouched.
	_, err = c.PushSegment(ctx, u3GatewayPolicy("eng-a", "seg-a2", "rt-u3-a2", "10.20.0.0/24",
		rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "8443", Protocol: "tcp"}))
	require.NoError(t, err)
	require.Len(t, fake.snapshots, 4)
	merged := fake.snapshots[len(fake.snapshots)-1]
	assertU3StrictAllowRules(t, merged)
	require.Contains(t, merged.Engagements["eng-a"].Segments, "seg-a1")
	require.Contains(t, merged.Engagements["eng-a"].Segments, "seg-a2")
	require.Contains(t, merged.Engagements["eng-b"].Segments, "seg-b1")
	require.Equal(t, []rtnet.AllowRule{{CIDR: "10.10.0.0/24", Port: "445", Protocol: "tcp"}},
		merged.Engagements["eng-a"].Segments["seg-a1"].Allow)
	require.Equal(t, []rtnet.AllowRule{{CIDR: "10.20.0.0/24", Port: "8443", Protocol: "tcp"}},
		merged.Engagements["eng-a"].Segments["seg-a2"].Allow)
	require.Equal(t, []rtnet.AllowRule{{CIDR: "10.30.0.0/24", Port: "80", Protocol: "tcp"}},
		merged.Engagements["eng-b"].Segments["seg-b1"].Allow)

	// Removing one segment only clears that segment; other engagements and
	// segments remain present in the next snapshot.
	_, err = c.RemoveSegment(ctx, "eng-a", "seg-a2")
	require.NoError(t, err)
	afterRemove := fake.snapshots[len(fake.snapshots)-1]
	assertU3StrictAllowRules(t, afterRemove)
	require.Contains(t, afterRemove.Engagements["eng-a"].Segments, "seg-a1")
	require.NotContains(t, afterRemove.Engagements["eng-a"].Segments, "seg-a2")
	require.Contains(t, afterRemove.Engagements["eng-b"].Segments, "seg-b1")

	// Remove the final policies: the last push must clear stale allow rules,
	// never leave an orphaned allow rule active at rtnet.
	_, err = c.RemoveSegment(ctx, "eng-a", "seg-a1")
	require.NoError(t, err)
	_, err = c.RemoveSegment(ctx, "eng-b", "seg-b1")
	require.NoError(t, err)
	final := fake.snapshots[len(fake.snapshots)-1]
	for _, eng := range final.Engagements {
		for _, seg := range eng.Segments {
			require.Empty(t, seg.Allow, "final removal must push cleared allow rules")
		}
	}
	rows, err := st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Empty(t, rows)

	// Audit cursor persistence, cross-engagement filtering and redaction.
	redactor := vault.NewRedactor()
	redactor.AddSecret("audit-secret-value")
	c.Redactor = redactor
	fake.audit = []rtnet.AuditEntry{
		{Seq: 1, EngagementID: "eng-a", Segment: "seg-a1", SrcIP: "10.10.0.5", DstIP: "10.10.0.6", DstPort: "445", Protocol: "tcp", Action: "allow", Reason: "allow token=audit-secret-value", Rule: "rt-u3-a1"},
		{Seq: 2, EngagementID: "eng-b", Segment: "seg-b1", DstIP: "10.30.0.5", DstPort: "80", Protocol: "tcp", Action: "allow", Reason: "other engagement"},
	}
	fake.nextSeq = 2
	n, err := c.DrainAudit(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, 1, n, "only this engagement's audit entry is emitted")
	cursor, err := st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(2), cursor)

	evs, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "network_flow", Limit: 20})
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.Contains(t, evs[0].PayloadJSON, `"engagement_id":"eng-a"`)
	require.NotContains(t, evs[0].PayloadJSON, "audit-secret-value")
	require.Contains(t, evs[0].PayloadJSON, "[REDACTED]")

	// Restart resumes from the persisted cursor without duplicate events.
	restarted := &Controller{Store: st, Admin: c.Admin, Redactor: redactor, Now: func() time.Time {
		return time.Date(2026, 12, 21, 13, 0, 0, 0, time.UTC)
	}}
	fake.audit = nil
	fake.nextSeq = 2
	n, err = restarted.DrainAudit(ctx, "eng-a")
	require.NoError(t, err)
	require.Zero(t, n)
	cursor, err = st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(2), cursor)
	evs, err = st.ListEventsFiltered(ctx, store.EventFilter{Kind: "network_flow", Limit: 20})
	require.NoError(t, err)
	require.Len(t, evs, 1, "cursor must prevent duplicate network_flow events")
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestSecurityU3GatewayRejectsScopeBypassRulesAndRollsBack(t *testing.T) {
	ctx := context.Background()
	st, fake, _, c := newGatewayWS2Fixture(t)
	base := u3GatewayPolicy("eng-a", "seg-a1", "rt-u3-a1", "10.10.0.0/24",
		rtnet.AllowRule{CIDR: "10.10.0.0/24", Port: "445", Protocol: "tcp"})
	v1, err := c.PushSegment(ctx, base)
	require.NoError(t, err)
	require.Equal(t, int64(1), v1)
	beforeSnapshots := len(fake.snapshots)

	invalid := []struct {
		name string
		p    SegmentPolicy
	}{
		{"default route allow", u3GatewayPolicy("eng-a", "seg-a2", "rt-u3-a2", "10.20.0.0/24",
			rtnet.AllowRule{CIDR: "0.0.0.0/0", Port: "445", Protocol: "tcp"})},
		{"port any", u3GatewayPolicy("eng-a", "seg-a2", "rt-u3-a2", "10.20.0.0/24",
			rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "any", Protocol: "tcp"})},
		{"missing port", u3GatewayPolicy("eng-a", "seg-a2", "rt-u3-a2", "10.20.0.0/24",
			rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "", Protocol: "tcp"})},
		{"protocol any", u3GatewayPolicy("eng-a", "seg-a2", "rt-u3-a2", "10.20.0.0/24",
			rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "445", Protocol: "any"})},
		{"protocol icmp", u3GatewayPolicy("eng-a", "seg-a2", "rt-u3-a2", "10.20.0.0/24",
			rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "445", Protocol: "icmp"})},
		{"allow without address", u3GatewayPolicy("eng-a", "seg-a2", "rt-u3-a2", "10.20.0.0/24",
			rtnet.AllowRule{Port: "445", Protocol: "tcp"})},
		{"wide segment cidr", u3GatewayPolicy("eng-a", "seg-a2", "rt-u3-a2", "0.0.0.0/0")},
		{"duplicate segment name across engagements", u3GatewayPolicy("eng-b", "seg-b1", "rt-u3-a1", "10.30.0.0/24")},
		{"overlapping cidr in merged snapshot", u3GatewayPolicy("eng-b", "seg-b1", "rt-u3-b1", "10.10.0.0/25")},
		{"invalid engagement id", u3GatewayPolicy("eng/a", "seg-a2", "rt-u3-a2", "10.20.0.0/24")},
		{"invalid segment id", u3GatewayPolicy("eng-a", "seg a2", "rt-u3-a2", "10.20.0.0/24")},
		{"missing segment name", u3GatewayPolicy("eng-a", "seg-a2", "", "10.20.0.0/24")},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.PushSegment(ctx, tc.p)
			require.Error(t, err)
			require.Len(t, fake.snapshots, beforeSnapshots, "rejected policy must not push")
		})
	}
	rows, err := st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	version, err := st.GetRTNetSnapshotVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, v1, version)

	// Push failure fails closed: no new policy row/version is written and the
	// last-good snapshot stays authoritative.
	fake.failNext = true
	_, err = c.PushSegment(ctx, u3GatewayPolicy("eng-a", "seg-a2", "rt-u3-a2", "10.20.0.0/24",
		rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "443", Protocol: "tcp"}))
	require.Error(t, err)
	require.Contains(t, err.Error(), "push policy snapshot")
	rows, err = st.ListRTNetSegmentPolicies(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	version, err = st.GetRTNetSnapshotVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, v1, version)

	_, err = c.PushSegment(ctx, u3GatewayPolicy("eng-a", "seg-a2", "rt-u3-a2", "10.20.0.0/24",
		rtnet.AllowRule{CIDR: "10.20.0.0/24", Port: "443", Protocol: "tcp"}))
	require.NoError(t, err)
	last := fake.snapshots[len(fake.snapshots)-1]
	assertU3StrictAllowRules(t, last)
	require.Contains(t, last.Engagements["eng-a"].Segments, "seg-a1")
	require.Contains(t, last.Engagements["eng-a"].Segments, "seg-a2")

	// Missing dependencies and invalid IDs fail closed before any push.
	_, err = (&Controller{}).PushSegment(ctx, base)
	require.Error(t, err)
	_, err = (&Controller{Store: st}).PushSegment(ctx, base)
	require.Error(t, err)
	_, err = c.RemoveSegment(ctx, "eng/a", "seg-a1")
	require.Error(t, err)
	_, err = c.DrainAudit(ctx, "bad/id")
	require.Error(t, err)

	// Store audit failure leaves the cursor at last-good and records only the
	// sanitized failure event (never secret material).
	fake.audit = []rtnet.AuditEntry{{Seq: 3, EngagementID: "eng-a", Segment: "seg-a1", Reason: "password=super-secret"}}
	fake.nextSeq = 3
	fake.failAudit = true
	_, err = c.DrainAudit(ctx, "eng-a")
	require.Error(t, err)
	cursor, err := st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Zero(t, cursor)
	failed, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "l3_audit_read_failed", Limit: 5})
	require.NoError(t, err)
	require.Len(t, failed, 1)
	require.False(t, strings.Contains(failed[0].PayloadJSON, "super-secret"))
}

// Compile-time guard: these tests exercise the real store/gateway contract.
var _ = domain.RTNetSegmentPolicy{}
