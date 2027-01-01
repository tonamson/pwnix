package chaingraph

import (
	"testing"
	"time"

	"pwnix/internal/domain"

	"github.com/stretchr/testify/require"
)

func lcFinding(status domain.FindingStatus, assets string, updated time.Time) domain.Finding {
	return domain.Finding{
		ID:                   "fnd-1",
		EngagementID:         "eng-1",
		Severity:             domain.SeverityHigh,
		Status:               status,
		AffectedAssetIDsJSON: assets,
		UpdatedAt:            updated,
	}
}

func outcome(o domain.RetestOutcome, at time.Time) domain.FindingRetestOutcome {
	return domain.FindingRetestOutcome{ID: "o", FindingID: "fnd-1", RunID: "r", EngagementID: "eng-1", Outcome: o, At: at}
}

func TestDeriveRejected(t *testing.T) {
	now := time.Now()
	f := lcFinding(domain.FindingStatusRejected, `[]`, now)
	state, active := DeriveFindingLifecycle(f, nil, nil, nil, nil, now)
	require.Equal(t, LifecycleRejected, state)
	require.False(t, active)
}

func TestDeriveCanonicalPassthrough(t *testing.T) {
	now := time.Now()
	for status, want := range map[domain.FindingStatus]Lifecycle{
		domain.FindingStatusCandidate:  LifecycleUnverified,
		domain.FindingStatusUnverified: LifecycleUnverified,
		domain.FindingStatusVerified:   LifecycleVerified,
	} {
		f := lcFinding(status, `[]`, now)
		state, active := DeriveFindingLifecycle(f, nil, nil, nil, nil, now)
		require.Equalf(t, want, state, "status %s", status)
		require.Truef(t, active, "status %s", status)
	}
}

func TestDeriveFixedTwoFails(t *testing.T) {
	now := time.Now()
	f := lcFinding(domain.FindingStatusVerified, `[]`, now)
	outs := []domain.FindingRetestOutcome{
		outcome(domain.RetestOutcomeFail, now.Add(-2*time.Hour)),
		outcome(domain.RetestOutcomeFail, now.Add(-1*time.Hour)),
	}
	state, active := DeriveFindingLifecycle(f, outs, nil, nil, nil, now)
	require.Equal(t, LifecycleFixed, state)
	require.False(t, active)
}

func TestDeriveFixedUnreachableNeutral(t *testing.T) {
	now := time.Now()
	f := lcFinding(domain.FindingStatusVerified, `[]`, now)
	// fail, unreachable, fail => two fails ignoring unreachable => fixed
	outs := []domain.FindingRetestOutcome{
		outcome(domain.RetestOutcomeFail, now.Add(-3*time.Hour)),
		outcome(domain.RetestOutcomeUnreachable, now.Add(-2*time.Hour)),
		outcome(domain.RetestOutcomeFail, now.Add(-1*time.Hour)),
	}
	state, active := DeriveFindingLifecycle(f, outs, nil, nil, nil, now)
	require.Equal(t, LifecycleFixed, state)
	require.False(t, active)
}

func TestDeriveFixedReversibleByPass(t *testing.T) {
	now := time.Now()
	f := lcFinding(domain.FindingStatusVerified, `[]`, now)
	// fail, fail, pass => last two non-unreachable are fail,pass => NOT fixed
	outs := []domain.FindingRetestOutcome{
		outcome(domain.RetestOutcomeFail, now.Add(-3*time.Hour)),
		outcome(domain.RetestOutcomeFail, now.Add(-2*time.Hour)),
		outcome(domain.RetestOutcomePass, now.Add(-1*time.Hour)),
	}
	state, active := DeriveFindingLifecycle(f, outs, nil, nil, nil, now)
	require.Equal(t, LifecycleVerified, state)
	require.True(t, active)
}

func TestDeriveFixedOnlyWhenVerified(t *testing.T) {
	now := time.Now()
	f := lcFinding(domain.FindingStatusUnverified, `[]`, now)
	outs := []domain.FindingRetestOutcome{
		outcome(domain.RetestOutcomeFail, now.Add(-2*time.Hour)),
		outcome(domain.RetestOutcomeFail, now.Add(-1*time.Hour)),
	}
	state, _ := DeriveFindingLifecycle(f, outs, nil, nil, nil, now)
	require.NotEqual(t, LifecycleFixed, state)
}

// absent helpers
func cov(runID, scope string, at time.Time) domain.ReconCoverage {
	return domain.ReconCoverage{ID: "c", EngagementID: "eng-1", RunID: runID, Scope: scope, At: at}
}
func sight(assetID, runID string, at time.Time) domain.AssetSighting {
	return domain.AssetSighting{ID: "s", EngagementID: "eng-1", AssetID: assetID, RunID: runID, At: at}
}

func TestDeriveAbsentAllMissedOverCoveredRuns(t *testing.T) {
	now := time.Now()
	f := lcFinding(domain.FindingStatusVerified, `["a1"]`, now)
	segs := map[string]string{"a1": "seg-1"}
	cover := []domain.ReconCoverage{
		cov("run1", "seg-1", now.Add(-3*time.Hour)),
		cov("run2", "seg-1", now.Add(-2*time.Hour)),
		cov("run3", "seg-1", now.Add(-1*time.Hour)),
	}
	// no sightings => asset missed across 3 covered runs
	state, active := DeriveFindingLifecycle(f, nil, nil, cover, segs, now)
	require.Equal(t, LifecycleAbsent, state)
	require.False(t, active)
}

func TestDeriveNotAbsentWhenSightedInACoveredRun(t *testing.T) {
	now := time.Now()
	f := lcFinding(domain.FindingStatusVerified, `["a1"]`, now)
	segs := map[string]string{"a1": "seg-1"}
	cover := []domain.ReconCoverage{
		cov("run1", "seg-1", now.Add(-3*time.Hour)),
		cov("run2", "seg-1", now.Add(-2*time.Hour)),
		cov("run3", "seg-1", now.Add(-1*time.Hour)),
	}
	sights := []domain.AssetSighting{sight("a1", "run2", now.Add(-2*time.Hour))}
	state, active := DeriveFindingLifecycle(f, nil, sights, cover, segs, now)
	require.NotEqual(t, LifecycleAbsent, state)
	require.True(t, active)
}

func TestDeriveNotAbsentFewerThanMCoveredRuns(t *testing.T) {
	now := time.Now()
	f := lcFinding(domain.FindingStatusVerified, `["a1"]`, now)
	segs := map[string]string{"a1": "seg-1"}
	cover := []domain.ReconCoverage{
		cov("run1", "seg-1", now.Add(-2*time.Hour)),
		cov("run2", "seg-1", now.Add(-1*time.Hour)),
	}
	state, active := DeriveFindingLifecycle(f, nil, nil, cover, segs, now)
	require.NotEqual(t, LifecycleAbsent, state)
	require.True(t, active)
}

func TestDeriveNotAbsentEmptySegmentFailOpen(t *testing.T) {
	now := time.Now()
	f := lcFinding(domain.FindingStatusVerified, `["a1"]`, now)
	segs := map[string]string{"a1": ""} // recon-discovered, unsegmented => never absent
	cover := []domain.ReconCoverage{
		cov("run1", "", now.Add(-3*time.Hour)),
		cov("run2", "", now.Add(-2*time.Hour)),
		cov("run3", "", now.Add(-1*time.Hour)),
	}
	state, active := DeriveFindingLifecycle(f, nil, nil, cover, segs, now)
	require.NotEqual(t, LifecycleAbsent, state)
	require.True(t, active)
}

func TestDeriveNotAbsentWhenOneAssetStillPresent(t *testing.T) {
	now := time.Now()
	f := lcFinding(domain.FindingStatusVerified, `["a1","a2"]`, now)
	segs := map[string]string{"a1": "seg-1", "a2": "seg-2"}
	cover := []domain.ReconCoverage{
		cov("run1", "seg-1", now.Add(-3*time.Hour)), cov("run1", "seg-2", now.Add(-3*time.Hour)),
		cov("run2", "seg-1", now.Add(-2*time.Hour)), cov("run2", "seg-2", now.Add(-2*time.Hour)),
		cov("run3", "seg-1", now.Add(-1*time.Hour)), cov("run3", "seg-2", now.Add(-1*time.Hour)),
	}
	// a2 sighted once => finding not absent
	sights := []domain.AssetSighting{sight("a2", "run3", now.Add(-1*time.Hour))}
	state, active := DeriveFindingLifecycle(f, nil, sights, cover, segs, now)
	require.NotEqual(t, LifecycleAbsent, state)
	require.True(t, active)
}

func TestDeriveStaleBoundary(t *testing.T) {
	now := time.Now()
	// exactly at window => NOT stale
	f := lcFinding(domain.FindingStatusVerified, `[]`, now.Add(-staleWindow))
	state, active := DeriveFindingLifecycle(f, nil, nil, nil, nil, now)
	require.Equal(t, LifecycleVerified, state)
	require.True(t, active)

	// just past window => stale, still active
	f2 := lcFinding(domain.FindingStatusVerified, `[]`, now.Add(-staleWindow-time.Second))
	state2, active2 := DeriveFindingLifecycle(f2, nil, nil, nil, nil, now)
	require.Equal(t, LifecycleStale, state2)
	require.True(t, active2)
}

func TestDeriveStaleUsesNewestOutcome(t *testing.T) {
	now := time.Now()
	// finding UpdatedAt old, but a recent retest outcome keeps it fresh
	f := lcFinding(domain.FindingStatusVerified, `[]`, now.Add(-30*24*time.Hour))
	outs := []domain.FindingRetestOutcome{outcome(domain.RetestOutcomePass, now.Add(-1*time.Hour))}
	state, active := DeriveFindingLifecycle(f, outs, nil, nil, nil, now)
	require.Equal(t, LifecycleVerified, state)
	require.True(t, active)
}

func TestDeriveRejectedBeatsEverything(t *testing.T) {
	now := time.Now()
	f := lcFinding(domain.FindingStatusRejected, `["a1"]`, now.Add(-30*24*time.Hour))
	segs := map[string]string{"a1": "seg-1"}
	cover := []domain.ReconCoverage{
		cov("run1", "seg-1", now), cov("run2", "seg-1", now), cov("run3", "seg-1", now),
	}
	state, active := DeriveFindingLifecycle(f, nil, nil, cover, segs, now)
	require.Equal(t, LifecycleRejected, state)
	require.False(t, active)
}
