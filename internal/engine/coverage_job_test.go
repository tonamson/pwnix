package engine

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestM9CoverageJob(t *testing.T) {
	e := &Engine{}
	_, err := e.EnqueueCoverageValidate(context.Background(), CoverageValidatePayload{})
	require.Error(t, err, "nil queue must fail closed")
	_, err = e.ExecuteCoverageValidate(context.Background(), CoverageValidatePayload{
		EngagementID: "eng-1", RunID: "run-1", TargetID: "tgt-1",
		TechniqueIDs: []string{"T1059.001"}, Sources: []string{"syslog"},
	})
	require.ErrorContains(t, err, "coverage validation runner is not configured")
	_, err = decodeCoverageValidateJobPayload([]byte(`{"engagement_id":"e","run_id":"r","target_id":"t","technique_ids":[],"sources":["syslog"]}`))
	require.Error(t, err)
	_, err = decodeCoverageValidateJobPayload([]byte(`{"engagement_id":"e","run_id":"r","target_id":"t","technique_ids":["T1"],"sources":["syslog"],"unknown":1}`))
	require.Error(t, err)
}
