package chaingraph

import (
	"sort"
	"time"

	"pwnix/internal/domain"
)

// Lifecycle is the derived display/analytic state of a finding on the pentest
// map. It is a projection over the canonical FindingStatus plus the durable
// retest/recon substrates — it never mutates FindingStatus.
type Lifecycle string

const (
	LifecycleUnverified Lifecycle = "unverified"
	LifecycleVerified   Lifecycle = "verified"
	LifecycleFixed      Lifecycle = "fixed"
	LifecycleStale      Lifecycle = "stale"
	LifecycleAbsent     Lifecycle = "absent"
	LifecycleRejected   Lifecycle = "rejected"
)

const (
	// fixedFailThreshold: consecutive non-unreachable retest fails to call a
	// verified finding fixed (reversible — a later pass flips it back).
	fixedFailThreshold = 2
	// absentMissThreshold: covered runs across which every affected asset must
	// be missed before a finding is called absent.
	absentMissThreshold = 3
	// staleWindow: age of newest evidence past which a finding flags retest_due.
	staleWindow = 7 * 24 * time.Hour
)

// DeriveFindingLifecycle is a pure, store-free, side-effect-free projection of a
// finding's lifecycle state and whether it counts as active.
//
// Inputs are passed in by the caller (no store/clock access beyond `now`):
//   - f: the canonical finding (Status, AffectedAssetIDsJSON, UpdatedAt).
//   - outcomes: retest outcomes (any set; only rows with FindingID==f.ID count).
//   - sightings: asset sightings (any set; filtered by AssetID+RunID).
//   - coverage: recon coverage rows (filtered by Scope==asset.SegmentID+RunID).
//   - assetSegments: asset ID -> SegmentID for f's affected assets. An empty
//     SegmentID is fail-open: that asset never contributes to `absent`.
//   - now: the reference clock.
//
// Precedence: rejected > fixed > absent > stale > canonical.
// active=false only for fixed/absent/rejected.
func DeriveFindingLifecycle(
	f domain.Finding,
	outcomes []domain.FindingRetestOutcome,
	sightings []domain.AssetSighting,
	coverage []domain.ReconCoverage,
	assetSegments map[string]string,
	now time.Time,
) (state Lifecycle, active bool) {
	if f.Status == domain.FindingStatusRejected {
		return LifecycleRejected, false
	}

	own := ownOutcomes(outcomes, f.ID) // chronological, this finding only

	if f.Status == domain.FindingStatusVerified && isFixed(own) {
		return LifecycleFixed, false
	}

	if isAbsent(f, sightings, coverage, assetSegments) {
		return LifecycleAbsent, false
	}

	if isStale(f, own, now) {
		return LifecycleStale, true
	}

	return canonical(f.Status), true
}

// ownOutcomes returns this finding's outcomes sorted ascending by At.
func ownOutcomes(outcomes []domain.FindingRetestOutcome, findingID string) []domain.FindingRetestOutcome {
	own := make([]domain.FindingRetestOutcome, 0, len(outcomes))
	for _, o := range outcomes {
		if o.FindingID == findingID {
			own = append(own, o)
		}
	}
	sort.Slice(own, func(i, j int) bool { return own[i].At.Before(own[j].At) })
	return own
}

// isFixed: the last fixedFailThreshold non-unreachable outcomes are all fail.
// unreachable rows are neutral (neither advance nor reset). No latch — a later
// pass in the tail naturally pushes a fail out of the window.
func isFixed(own []domain.FindingRetestOutcome) bool {
	tail := make([]domain.RetestOutcome, 0, len(own))
	for _, o := range own {
		if o.Outcome == domain.RetestOutcomeUnreachable {
			continue
		}
		tail = append(tail, o.Outcome)
	}
	if len(tail) < fixedFailThreshold {
		return false
	}
	for _, o := range tail[len(tail)-fixedFailThreshold:] {
		if o != domain.RetestOutcomeFail {
			return false
		}
	}
	return true
}

// isAbsent: every affected asset was missed across the last absentMissThreshold
// runs that actually covered its segment. Fail-open: an asset with empty
// SegmentID, or with fewer than M covered runs, cannot contribute — so its
// presence keeps the whole finding not-absent. Requires at least one asset.
func isAbsent(
	f domain.Finding,
	sightings []domain.AssetSighting,
	coverage []domain.ReconCoverage,
	assetSegments map[string]string,
) bool {
	assetIDs, err := parseIDArray(f.AffectedAssetIDsJSON, "affected_asset_ids_json")
	if err != nil || len(assetIDs) == 0 {
		return false
	}
	for _, assetID := range assetIDs {
		seg := assetSegments[assetID]
		if seg == "" {
			return false // fail-open: unsegmented asset never marks absent
		}
		if !assetMissed(assetID, seg, sightings, coverage) {
			return false
		}
	}
	return true
}

// assetMissed reports whether assetID was not sighted in each of the last
// absentMissThreshold runs that covered seg. Fewer than M covered runs => not
// missed (fail-open: still possibly present).
func assetMissed(assetID, seg string, sightings []domain.AssetSighting, coverage []domain.ReconCoverage) bool {
	coveredRuns := coveredRunsForSegment(seg, coverage)
	if len(coveredRuns) < absentMissThreshold {
		return false
	}
	for _, runID := range coveredRuns[:absentMissThreshold] {
		if sighted(assetID, runID, sightings) {
			return false
		}
	}
	return true
}

// coveredRunsForSegment returns distinct run ids whose coverage Scope==seg,
// most recent first (by coverage At).
func coveredRunsForSegment(seg string, coverage []domain.ReconCoverage) []string {
	rows := make([]domain.ReconCoverage, 0, len(coverage))
	for _, c := range coverage {
		if c.Scope == seg {
			rows = append(rows, c)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].At.After(rows[j].At) })
	seen := map[string]bool{}
	runs := make([]string, 0, len(rows))
	for _, r := range rows {
		if seen[r.RunID] {
			continue
		}
		seen[r.RunID] = true
		runs = append(runs, r.RunID)
	}
	return runs
}

func sighted(assetID, runID string, sightings []domain.AssetSighting) bool {
	for _, s := range sightings {
		if s.AssetID == assetID && s.RunID == runID {
			return true
		}
	}
	return false
}

// isStale: newest evidence older than staleWindow from now. Newest evidence is
// the newest retest outcome At for the finding, else the finding's UpdatedAt.
func isStale(f domain.Finding, own []domain.FindingRetestOutcome, now time.Time) bool {
	newest := f.UpdatedAt
	if len(own) > 0 {
		if last := own[len(own)-1].At; last.After(newest) {
			newest = last
		}
	}
	return now.Sub(newest) > staleWindow
}

// reachableSet returns every node reachable from any seed over the forward
// adjacency adj, cycle-safe. excluded nodes are skipped as both seeds and
// destinations — passing the fixed/rejected finding nodes there yields the live
// subgraph (those nodes and every incident edge drop out).
func reachableSet(seeds []string, adj map[string][]string, excluded map[string]bool) map[string]bool {
	reached := make(map[string]bool, len(adj))
	queue := make([]string, 0, len(seeds))
	for _, s := range seeds {
		if excluded[s] || reached[s] {
			continue
		}
		reached[s] = true
		queue = append(queue, s)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, to := range adj[cur] {
			if excluded[to] || reached[to] {
				continue
			}
			reached[to] = true
			queue = append(queue, to)
		}
	}
	return reached
}

func canonical(status domain.FindingStatus) Lifecycle {
	if status == domain.FindingStatusVerified {
		return LifecycleVerified
	}
	return LifecycleUnverified // candidate + unverified
}
