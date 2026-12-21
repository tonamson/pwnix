package report

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestNavigatorLayerGroundedAndDeterministic(t *testing.T) {
	f := seedProfileFixture(t)
	doc, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileAPTAttack})
	require.NoError(t, err)
	b1, err := BuildAttackNavigatorLayer(doc)
	require.NoError(t, err)
	b2, err := BuildAttackNavigatorLayer(doc)
	require.NoError(t, err)
	require.Equal(t, b1, b2)
	var layer map[string]any
	require.NoError(t, json.Unmarshal(b1, &layer))
	require.Equal(t, "4.5", layer["version"])
	require.Equal(t, "enterprise-attack", layer["domain"])
	techniques, ok := layer["techniques"].([]any)
	require.True(t, ok)
	// T1059.001 step + T1190 finding technique included, sorted unique.
	ids := []string{}
	for _, tv := range techniques {
		m := tv.(map[string]any)
		ids = append(ids, m["techniqueID"].(string))
		score := m["score"].(float64)
		require.GreaterOrEqual(t, score, float64(1))
		require.NotEmpty(t, m["color"])
		require.LessOrEqual(t, len(m["comment"].(string)), 200)
		meta := m["metadata"].([]any)
		require.NotEmpty(t, meta)
	}
	require.Equal(t, []string{"T1059.001", "T1190"}, ids)
	// Invalid technique id fails closed.
	doc.AttackSteps = append(doc.AttackSteps, AttackStep{ID: "bad-step", TechniqueID: "NOTATEQ", Tactic: "execution", Outcome: "success"})
	_, err = BuildAttackNavigatorLayer(doc)
	require.Error(t, err)
}
