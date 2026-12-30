package engine

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

// TestToolCallTargetFallsBackToScopeWhenNoSegments guards the topology
// bootstrap fix: a scope-authorized host that is not yet in the topology is
// allowed (so recon can run) only when the engagement defines no segments, and
// without writing anything to the assets table.
func TestToolCallTargetFallsBackToScopeWhenNoSegments(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	now := *h.now
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-lab", EngagementID: testEngagementID, Type: domain.ScopeURL,
		Value: "http://127.0.0.1:3000/", CreatedAt: now,
	}))

	// In-scope host with no topology asset: allowed, no segment bound.
	target, segment, err := h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"target":"http://127.0.0.1:3000/api/products"}`)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", target)
	require.Empty(t, segment)

	// Out-of-scope host still fails closed.
	_, _, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"target":"http://10.0.0.9/"}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not verified")

	// The fallback must not pollute the topology (keeps the redaction model
	// intact: the raw target stays only in scope_rules, never in assets).
	assets, err := h.st.ListAssetsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Empty(t, assets)
}

// TestToolCallTargetScopeFallbackDisabledWithSegments confirms that once an
// engagement defines segments, an unmapped scope host stays fail-closed.
func TestToolCallTargetScopeFallbackDisabledWithSegments(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	now := *h.now
	require.NoError(t, h.st.CreateSegment(h.ctx, domain.Segment{
		ID: "seg-1", EngagementID: testEngagementID, Name: "seg-1",
		Zone: domain.ZoneInternal, CIDR: "10.0.0.0/24", Profile: domain.SegmentProfileL3,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-lab", EngagementID: testEngagementID, Type: domain.ScopeURL,
		Value: "http://127.0.0.1:3000/", CreatedAt: now,
	}))

	_, _, err := h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"target":"http://127.0.0.1:3000/"}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not verified")
}
