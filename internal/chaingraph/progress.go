package chaingraph

import "fmt"

// VerifiedProgressHash returns the canonical rt-impact-state-v1 hash for a
// derived impact GraphView. It is an additive M12 hook for autonomous campaign
// progress/no-progress detection: only verified nodes/edges enter the hash and
// the result is stable across rebuilds/restarts.
func VerifiedProgressHash(view GraphView) (string, error) {
	if view.EngagementID == "" {
		return "", fmt.Errorf("%w: engagement_id is required", ErrInvalidImpactGraph)
	}
	return CanonicalStateHash(StateHashInput{
		EngagementID:       view.EngagementID,
		Nodes:              view.Nodes,
		Edges:              view.Edges,
		VerifiedImpactRefs: []string{},
	})
}
