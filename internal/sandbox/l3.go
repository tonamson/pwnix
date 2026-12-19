package sandbox

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"rtresearch/internal/store"
)

// EnsureL3Network loads the engagement segment from the store and provisions
// (or reuses) its internal L3 network on the shared M6 rtnet container. The
// stored segment supplies the name and CIDR, so callers cannot widen the
// approved segment by passing a different CIDR. Validation is fail-closed:
// missing store/segment rows, cross-engagement segments, invalid or
// overlapping CIDRs, and a missing rtnet container all return errors before
// any host port is published.
func (m *Manager) EnsureL3Network(ctx context.Context, st *store.Store, engagementID, segmentID string) (L3NetworkInfo, error) {
	if st == nil {
		return L3NetworkInfo{}, errors.New("sandbox: store is required for L3 network provisioning")
	}
	if strings.TrimSpace(engagementID) == "" {
		return L3NetworkInfo{}, errors.New("sandbox: engagement id is required for L3 network provisioning")
	}
	if strings.TrimSpace(segmentID) == "" {
		return L3NetworkInfo{}, errors.New("sandbox: segment id is required for L3 network provisioning")
	}
	segment, err := st.GetSegment(ctx, segmentID)
	if err != nil {
		return L3NetworkInfo{}, fmt.Errorf("sandbox: load segment %q for L3 network: %w", segmentID, err)
	}
	if segment.EngagementID != engagementID {
		return L3NetworkInfo{}, fmt.Errorf("sandbox: segment %q belongs to engagement %q, not %q", segmentID, segment.EngagementID, engagementID)
	}
	if strings.TrimSpace(segment.CIDR) == "" {
		return L3NetworkInfo{}, fmt.Errorf("sandbox: segment %q has no CIDR", segmentID)
	}
	provisioned, err := m.EnsureL3Segment(ctx, st, engagementID, segmentID, segment.Name, segment.CIDR)
	if err != nil {
		return L3NetworkInfo{}, err
	}
	gatewayIP, dnsIP, err := gatewayIPsForCIDR(provisioned.SegmentCIDR)
	if err != nil {
		return L3NetworkInfo{}, fmt.Errorf("sandbox: L3 segment %q: %w", segmentID, err)
	}
	return L3NetworkInfo{
		EngagementID: engagementID,
		Name:         l3SegmentNetworkName(engagementID, segmentID),
		SegmentName:  segment.Name,
		SegmentID:    segmentID,
		SegmentCIDR:  provisioned.SegmentCIDR,
		GatewayIP:    gatewayIP,
		DNSIP:        dnsIP,
	}, nil
}
