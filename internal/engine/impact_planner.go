package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"pwnix/internal/domain"
	"pwnix/internal/impactplanner"
)

// ImpactPlannerCleanupRunner adapts the existing CleanupOrchestrator to the
// A4 planner CleanupRunner interface. It is idempotent and returns the
// orchestrator's cleanup attestation hash as a durable ref; any pending,
// running or failed action keeps Complete=false so the planner refuses
// completion.
type ImpactPlannerCleanupRunner struct {
	Orchestrator *CleanupOrchestrator
}

var _ impactplanner.CleanupRunner = ImpactPlannerCleanupRunner{}

func impactPlannerCleanupAttestation(report CleanupReport, err error) impactplanner.CleanupAttestation {
	out := impactplanner.CleanupAttestation{Complete: err == nil, Pending: 0}
	for _, action := range report.Actions {
		switch action.Status {
		case domain.CleanupStatusDone, domain.CleanupStatusSkipped:
		default:
			out.Pending++
			out.Complete = false
		}
	}
	if report.AttestationJSON != "" {
		sum := sha256.Sum256([]byte(report.AttestationJSON))
		out.AttestationRef = "cleanup_attestation:sha256:" + hex.EncodeToString(sum[:])
	} else {
		out.Complete = false
	}
	if err != nil {
		out.Complete = false
	}
	return out
}

func (r ImpactPlannerCleanupRunner) RunCleanup(ctx context.Context, _ string, runID string) (impactplanner.CleanupAttestation, error) {
	if r.Orchestrator == nil {
		return impactplanner.CleanupAttestation{}, errors.New("engine: cleanup orchestrator is not configured")
	}
	report, err := r.Orchestrator.RunForRun(ctx, runID)
	return impactPlannerCleanupAttestation(report, err), err
}
