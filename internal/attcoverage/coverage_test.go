package attcoverage_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
)

func coverageFixture(t *testing.T) attcoverage.AttackSnapshot {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "coverage_fixture.json"))
	require.NoError(t, err)
	var snap attcoverage.AttackSnapshot
	require.NoError(t, json.Unmarshal(raw, &snap))
	return snap
}

func fixtureInput(t *testing.T) attcoverage.CoverageInput {
	t.Helper()
	return attcoverage.CoverageInput{
		Matrix:        attcoverage.PlatformEnterprise,
		AttackVersion: "v20",
		GeneratedAt:   time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
		Snapshot:      coverageFixture(t),
		Techniques: []attcoverage.PlatformTechnique{
			{ID: "T1078", Name: "Valid Accounts", TacticID: "TA0001", TacticName: "Initial Access", Platform: attcoverage.PlatformEnterprise, Workstream: "test", Status: attcoverage.TechniqueMapped, Mechanism: "mapped registry"},
			{ID: "T1078.004", Name: "Cloud Accounts", TacticID: "TA0001", TacticName: "Initial Access", Platform: attcoverage.PlatformEnterprise, Workstream: "test", Status: attcoverage.TechniqueExecutable, Mechanism: "executable registry"},
			{ID: "T1566.002", Name: "Spearphishing Link", TacticID: "TA0001", TacticName: "Initial Access", Platform: attcoverage.PlatformEnterprise, Workstream: "test", Status: attcoverage.TechniqueSkipped, Mechanism: "no phishing"},
			{ID: "T1059", Name: "Command and Scripting Interpreter", TacticID: "TA0002", TacticName: "Execution", Platform: attcoverage.PlatformEnterprise, Workstream: "test", Status: attcoverage.TechniqueExecutable, Mechanism: "unverified ref"},
			{ID: "T1098.001", Name: "Additional Cloud Credentials", TacticID: "TA0003", TacticName: "Persistence", Platform: attcoverage.PlatformEnterprise, Workstream: "test", Status: attcoverage.TechniqueExecutable, Mechanism: "no ref"},
			{ID: "T1068", Name: "Exploitation for Privilege Escalation", TacticID: "TA0004", TacticName: "Privilege Escalation", Platform: attcoverage.PlatformEnterprise, Workstream: "test", Status: attcoverage.TechniqueExcluded, Mechanism: "excluded"},
			{ID: "T1612", Name: "Build Image on Host", TacticID: "TA0005", TacticName: "Stealth", Platform: attcoverage.PlatformEnterprise, Workstream: "test", Status: attcoverage.TechniqueSkipped, Mechanism: "skipped registry"},
			{ID: "T1082", Name: "System Information Discovery", TacticID: "TA0007", TacticName: "Discovery", Platform: attcoverage.PlatformEnterprise, Workstream: "test", Status: attcoverage.TechniqueExecutable, Mechanism: "verified executable"},
		},
		Refs: []attcoverage.CoverageRef{
			{TechniqueID: "T1078.004", SourceKind: "tool", SourceName: "identity_action", Executable: true, Verified: true},
			{TechniqueID: "T1059", SourceKind: "tool", SourceName: "unverified_tool", Executable: true, Verified: false},
			{TechniqueID: "T1082", SourceKind: "tool", SourceName: "linux_enum", Executable: true, Verified: true},
		},
		Skips: []attcoverage.PlatformSkip{
			{Name: "fixture_skip", Kind: "test", Reason: "skip record only", Platform: attcoverage.PlatformEnterprise, TechniqueID: "T1110", PlanOrigin: "fixture"},
		},
	}
}

func findTech(t *testing.T, rep attcoverage.CoverageReport, id, tactic string) attcoverage.TechniqueCoverage {
	t.Helper()
	for _, tc := range rep.Techniques {
		if tc.TechniqueID == id && tc.TacticID == tactic {
			return tc
		}
	}
	t.Fatalf("technique %s/%s missing", id, tactic)
	return attcoverage.TechniqueCoverage{}
}

func TestCoverageBuildHonestStatuses(t *testing.T) {
	rep, err := attcoverage.BuildCoverage(fixtureInput(t))
	require.NoError(t, err)
	require.Equal(t, attcoverage.CoverageExecutable, findTech(t, rep, "T1078.004", "TA0001").Status)
	require.Equal(t, attcoverage.CoverageMapped, findTech(t, rep, "T1078", "TA0001").Status)
	require.Equal(t, attcoverage.CoverageMapped, findTech(t, rep, "T1059", "TA0002").Status, "executable but unverified stays mapped")
	require.Equal(t, attcoverage.CoverageMapped, findTech(t, rep, "T1098.001", "TA0003").Status, "registry executable without ref stays mapped")
	require.Equal(t, attcoverage.CoverageSkipped, findTech(t, rep, "T1566.002", "TA0001").Status)
	require.Equal(t, attcoverage.CoverageSkipped, findTech(t, rep, "T1612", "TA0005").Status)
	require.Equal(t, attcoverage.CoverageExcluded, findTech(t, rep, "T1068", "TA0004").Status)
	require.Equal(t, attcoverage.CoverageUnmapped, findTech(t, rep, "T1057", "TA0007").Status)
	require.Equal(t, attcoverage.CoverageExecutable, findTech(t, rep, "T1082", "TA0007").Status)

	// Deterministic ordering: tactic order from Tactics, technique IDs sorted.
	require.Len(t, rep.Tactics, 15)
	tacticIndex := map[string]int{}
	for i, tac := range attcoverage.Tactics(attcoverage.PlatformEnterprise) {
		tacticIndex[tac.ID] = i
	}
	lastIdx := -1
	for _, tc := range rep.Techniques {
		idx := tacticIndex[tc.TacticID]
		require.GreaterOrEqual(t, idx, lastIdx, "tactic ordering follows Tactics()")
		lastIdx = idx
	}
	for i := 1; i < len(rep.Techniques); i++ {
		prev, cur := rep.Techniques[i-1], rep.Techniques[i]
		if prev.TacticID == cur.TacticID {
			require.Less(t, prev.TechniqueID, cur.TechniqueID)
		}
	}
}

func TestCoverageSkipsFeed(t *testing.T) {
	in := fixtureInput(t)
	rep, err := attcoverage.BuildCoverage(in)
	require.NoError(t, err)
	require.Len(t, rep.Skips, 1)
	require.Equal(t, "fixture_skip", rep.Skips[0].Name)
	tc := findTech(t, rep, "T1110", "TA0006")
	require.Equal(t, attcoverage.CoverageSkipped, tc.Status)
	require.Empty(t, tc.Refs, "skip record with no registry row/ref is skipped, never executable")

	// A skip record on an executable technique must never become executable.
	in2 := fixtureInput(t)
	in2.Skips = append(in2.Skips, attcoverage.PlatformSkip{
		Name: "force_skip", Kind: "test", Reason: "skip wins", Platform: attcoverage.PlatformEnterprise, TechniqueID: "T1082",
	})
	rep2, err := attcoverage.BuildCoverage(in2)
	require.NoError(t, err)
	require.Equal(t, attcoverage.CoverageSkipped, findTech(t, rep2, "T1082", "TA0007").Status)
}

func TestCoverageSnapshotTotals(t *testing.T) {
	rep, err := attcoverage.BuildCoverage(fixtureInput(t))
	require.NoError(t, err)
	totals := map[string]int{}
	statusCounts := map[string]int{}
	for _, tc := range rep.Techniques {
		totals[tc.TacticID]++
		statusCounts[tc.TacticID+"|"+string(tc.Status)]++
	}
	for _, tac := range rep.Tactics {
		require.Equal(t, totals[tac.TacticID], tac.TotalTechniques, tac.TacticID)
		require.Equal(t, tac.TotalTechniques, tac.Executable+tac.Mapped+tac.Skipped+tac.Excluded+tac.Unmapped, tac.TacticID)
	}
	// Initial Access has 3 snapshot rows incl. sub-technique T1078.004.
	var ia attcoverage.TacticCoverage
	for _, tac := range rep.Tactics {
		if tac.TacticID == "TA0001" {
			ia = tac
		}
	}
	require.Equal(t, 3, ia.TotalTechniques)
	require.Equal(t, 1, ia.Executable)
	require.Equal(t, 1, ia.Mapped)
	require.Equal(t, 1, ia.Skipped)
}

func TestCoveragePercentages(t *testing.T) {
	rep, err := attcoverage.BuildCoverage(fixtureInput(t))
	require.NoError(t, err)
	for _, tac := range rep.Tactics {
		require.GreaterOrEqual(t, tac.ExecutablePct, 0.0)
		require.LessOrEqual(t, tac.ExecutablePct, 100.0)
		require.GreaterOrEqual(t, tac.MappedPct, 0.0)
		require.LessOrEqual(t, tac.MappedPct, 100.0)
		require.GreaterOrEqual(t, tac.SkippedPct, 0.0)
		require.LessOrEqual(t, tac.SkippedPct, 100.0)
		if tac.TacticID == "TA0001" {
			require.Equal(t, 33.33, tac.ExecutablePct)
			require.Equal(t, 33.33, tac.MappedPct)
			require.Equal(t, 33.33, tac.SkippedPct)
		}
		if tac.TacticID == "TA0007" {
			require.Equal(t, 50.0, tac.ExecutablePct)
		}
	}
}

func TestCoverageUnknownTechnique(t *testing.T) {
	in := fixtureInput(t)
	in.Techniques = append(in.Techniques, attcoverage.PlatformTechnique{
		ID: "T9999", Name: "Bogus", TacticID: "TA0007", TacticName: "Discovery",
		Platform: attcoverage.PlatformEnterprise, Workstream: "test", Status: attcoverage.TechniqueMapped, Mechanism: "x",
	})
	_, err := attcoverage.BuildCoverage(in)
	require.True(t, errors.Is(err, attcoverage.ErrUnknownTechnique), err)

	in = fixtureInput(t)
	in.Refs = append(in.Refs, attcoverage.CoverageRef{TechniqueID: "T1078.999", SourceKind: "tool", SourceName: "x"})
	_, err = attcoverage.BuildCoverage(in)
	require.True(t, errors.Is(err, attcoverage.ErrUnknownTechnique), err)

	// Missing matrix / tactic returns ErrAttackSnapshotMissing.
	in = fixtureInput(t)
	in.Matrix = attcoverage.PlatformMobile
	_, err = attcoverage.BuildCoverage(in)
	require.True(t, errors.Is(err, attcoverage.ErrAttackSnapshotMissing), err)

	in = fixtureInput(t)
	delete(in.Snapshot.Matrices, "enterprise")
	_, err = attcoverage.BuildCoverage(in)
	require.True(t, errors.Is(err, attcoverage.ErrAttackSnapshotMissing), err)

	in = fixtureInput(t)
	snap := in.Snapshot.Matrices["enterprise"]
	snap.Tactics = snap.Tactics[1:]
	in.Snapshot.Matrices["enterprise"] = snap
	_, err = attcoverage.BuildCoverage(in)
	require.True(t, errors.Is(err, attcoverage.ErrAttackSnapshotMissing), err)
}
