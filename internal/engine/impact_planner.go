package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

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

// ImpactPlannerActionExecutor is the conservative rtd-side adapter for the A4
// planner ActionExecutor contract. rtd does not own sandbox/runtime tool
// execution, so this adapter fails closed with a typed error instead of
// fabricating a successful result or performing side effects. The planner still
// records the bounded failed iteration, applies anti-loop/budget guards and
// invokes cleanup; real tool execution remains behind the existing engine
// worker protocol and registry gates.
type ImpactPlannerActionExecutor struct{}

var _ impactplanner.ActionExecutor = ImpactPlannerActionExecutor{}

func (ImpactPlannerActionExecutor) Execute(ctx context.Context, req impactplanner.ActionRequest) (impactplanner.ActionResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return impactplanner.ActionResult{Status: "failed"}, err
		}
	}
	return impactplanner.ActionResult{Status: "failed"}, fmt.Errorf("engine: impact planner action executor is not wired for %q", req.ActionID)
}
