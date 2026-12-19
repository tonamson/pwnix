package engine

import (
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func seedToolCallTopology(t *testing.T, h *harness) {
	t.Helper()
	h.seedEngagement()
	now := *h.now
	for _, seg := range []domain.Segment{
		{ID: "seg-a", EngagementID: testEngagementID, Name: "segment-a", Zone: domain.ZoneInternal, CIDR: "10.10.0.0/24", Profile: domain.SegmentProfileL3, CreatedAt: now, UpdatedAt: now},
		{ID: "seg-b", EngagementID: testEngagementID, Name: "segment-b", Zone: domain.ZoneInternal, CIDR: "10.20.0.0/24", Profile: domain.SegmentProfileL3, CreatedAt: now, UpdatedAt: now},
	} {
		require.NoError(t, h.st.CreateSegment(h.ctx, seg))
	}
	for _, asset := range []domain.Asset{
		{ID: "asset-a1", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "host-a1", IP: "10.10.0.5", Hostname: "a1.corp.example", SegmentID: "seg-a", CreatedAt: now, UpdatedAt: now},
		{ID: "asset-a2", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "host-a2", IP: "10.10.0.6", Hostname: "a2.corp.example", SegmentID: "seg-a", CreatedAt: now, UpdatedAt: now},
		{ID: "asset-b1", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "host-b1", IP: "10.20.0.5", Hostname: "b1.corp.example", SegmentID: "seg-b", CreatedAt: now, UpdatedAt: now},
		{ID: "asset-noseg", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "host-noseg", IP: "10.30.0.5", Hostname: "noseg.corp.example", CreatedAt: now, UpdatedAt: now},
	} {
		require.NoError(t, h.st.CreateAsset(h.ctx, asset))
	}
}

func TestToolCallTargetAndSegmentIgnoresSpoofedSegmentID(t *testing.T) {
	h := newHarness(t)
	seedToolCallTopology(t, h)

	target, segment, err := h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"target":"10.10.0.5","segment_id":"seg-b"}`)
	require.NoError(t, err)
	require.Equal(t, "10.10.0.5", target)
	require.Equal(t, "seg-a", segment, "SegmentID must come from the verified asset, not model args")

	// A spoofed segment on an unverified target yields no trusted segment.
	_, segment, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"target":"10.99.0.5","segment_id":"seg-a"}`)
	require.NoError(t, err)
	require.Empty(t, segment)
}

func TestToolCallTargetAndSegmentMultiTargetRequiresVerifiedSameSegment(t *testing.T) {
	h := newHarness(t)
	seedToolCallTopology(t, h)

	target, segment, err := h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"targets":["10.10.0.5","10.10.0.6"]}`)
	require.NoError(t, err)
	require.Equal(t, "10.10.0.5", target)
	require.Equal(t, "seg-a", segment)

	_, _, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"targets":["10.10.0.5","10.20.0.5"]}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "multiple segments")

	_, _, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"targets":["10.10.0.5","10.99.0.5"]}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not verified")

	_, _, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"targets":["10.10.0.5","10.30.0.5"]}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not verified")

	// Duplicate targets collapse to the single-target path.
	_, segment, err = h.eng.toolCallTargetAndSegment(h.ctx, testEngagementID,
		`{"targets":["10.10.0.5","10.10.0.5"]}`)
	require.NoError(t, err)
	require.Equal(t, "seg-a", segment)
}
