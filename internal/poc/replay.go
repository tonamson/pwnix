package poc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func truncateRedactedBytes(data []byte, limit int) []byte {
	if len(data) <= limit {
		return data
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(data[cut]) {
		cut--
	}
	return data[:cut]
}

func (s *Service) appendReplayEvent(ctx context.Context, runID, kind string, payload map[string]any) {
	if s == nil || s.Store == nil {
		return
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	var rid *string
	if strings.TrimSpace(runID) != "" {
		id := runID
		rid = &id
	}
	_, _ = s.Store.AppendEvent(ctx, domain.Event{
		RunID: rid, Ts: s.nowUTC(), Kind: kind, ActorType: domain.EventActorSystem,
		PayloadJSON: string(b),
	})
}

func replayFailureCode(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, ErrApprovalRequired):
		return "approval_required"
	case errors.Is(err, ErrApprovalHashMismatch):
		return "approval_hash_mismatch"
	case errors.Is(err, ErrApprovalExpired):
		return "approval_expired"
	case errors.Is(err, ErrApprovalConsumed):
		return "approval_consumed"
	case errors.Is(err, ErrApprovalInvalid):
		return "approval_invalid"
	case errors.Is(err, ErrScopeDenied):
		return "scope_denied"
	case errors.Is(err, ErrEngagementUnauthorized):
		return "engagement_unauthorized"
	case errors.Is(err, ErrScopeUnavailable):
		return "scope_unavailable"
	case errors.Is(err, ErrInterpreterUnavailable):
		return "interpreter_unavailable"
	case errors.Is(err, ErrUnsupportedTargetMode):
		return "unsupported_target_mode"
	case errors.Is(err, ErrPackageNotFound):
		return "package_not_found"
	case errors.Is(err, ErrInvalidPackage):
		return "invalid_package"
	case errors.Is(err, ErrExecutorUnavailable):
		return "executor_unavailable"
	case errors.Is(err, ErrInvalidMode):
		return "invalid_mode"
	default:
		if errors.Is(err, context.DeadlineExceeded) {
			return "timeout"
		}
		return "executor_error"
	}
}

// isAmbiguousReplayStatus reports whether a live HTTP response status means the
// probe was blocked or never reached the app (WAF/auth wall/rate-limit/gateway/
// no response). Such a result must never count as a genuine "vuln gone".
func isAmbiguousReplayStatus(status int) bool {
	switch {
	case status == 0: // no response / transport error
		return true
	case status == 401, status == 403, status == 407, status == 429: // auth wall / WAF / rate limit
		return true
	case status >= 500: // server error / gateway / target down
		return true
	default:
		return false
	}
}

// classifyRetestOutcome maps a finished replay to a fail-closed retest outcome.
// Fail-closed invariant: anything ambiguous (exec/safety error, or a blocked/
// unreachable live HTTP response) is "unreachable", NEVER "fail" — a target must
// not be able to suppress a finding by blocking the probe. Only a genuine
// content/behaviour mismatch on a reachable target is "fail"; a still-vulnerable
// match is "pass". Offline lab_replica has no HTTP status, so status is ignored
// there and runResult is authoritative.
func classifyRetestOutcome(mode domain.POCRunMode, runResult domain.POCRunResult, responseStatus int) domain.RetestOutcome {
	switch runResult {
	case domain.POCRunResultPass:
		return domain.RetestOutcomePass
	case domain.POCRunResultFail:
		if mode == domain.POCRunModeInScopeTarget && isAmbiguousReplayStatus(responseStatus) {
			return domain.RetestOutcomeUnreachable
		}
		return domain.RetestOutcomeFail
	default: // error / unknown -> ambiguous
		return domain.RetestOutcomeUnreachable
	}
}

// recordRetestOutcome appends one durable retest-outcome row, but ONLY for a
// retest replay. A normal initial verification (Retest=false) records nothing,
// so a first-run verification failure can never self-downgrade the finding.
func (s *Service) recordRetestOutcome(ctx context.Context, plan ReplayPlan, req ReplayRequest, outcome domain.RetestOutcome) {
	if s == nil || s.Store == nil || !req.Retest {
		return
	}
	_ = s.Store.CreateFindingRetestOutcome(ctx, domain.FindingRetestOutcome{
		ID: uuid.NewString(), FindingID: plan.Finding.ID, RunID: req.RunID,
		EngagementID: plan.Finding.EngagementID, Outcome: outcome, At: s.nowUTC(),
	})
}

func (s *Service) recordFailedReplay(ctx context.Context, plan ReplayPlan, req ReplayRequest, reason string) {
	now := s.nowUTC()
	_, _ = s.Verify.RecordPOCRun(ctx, domain.POCRun{
		POCID: plan.POC.ID, FindingID: plan.Finding.ID, RunID: req.RunID,
		InvocationID: req.ReplayRequestID, Mode: req.Mode, Result: domain.POCRunResultError,
		StartedAt: now, EndedAt: now,
	})
	if plan.Package.ID != "" {
		_ = s.Store.UpdatePOCPackageStatus(ctx, plan.Package.ID, domain.POCPackageStatusInvalid)
	}
	s.appendReplayEvent(ctx, req.RunID, "poc_replay_failed", map[string]any{
		"finding_id": plan.Finding.ID, "poc_id": plan.POC.ID, "mode": string(req.Mode),
		"approval_id": req.ApprovalID, "package_id": plan.Package.ID, "reason": reason,
	})
}

func (s *Service) Replay(ctx context.Context, req ReplayRequest) (domain.POCRun, error) {
	if strings.TrimSpace(req.ReplayRequestID) == "" {
		return domain.POCRun{}, ErrReplayRequestRequired
	}
	plan, err := s.PrepareReplay(ctx, req)
	if err != nil {
		s.appendReplayEvent(ctx, req.RunID, "poc_replay_failed", map[string]any{
			"finding_id": req.FindingID, "poc_id": req.POCID, "mode": string(req.Mode),
			"approval_id": req.ApprovalID, "reason": replayFailureCode(err),
		})
		return domain.POCRun{}, err
	}
	// Duplicate replay_request_id after a recorded run fails closed.
	if runs, lerr := s.Store.ListPOCRunByPOC(ctx, plan.POC.ID); lerr == nil {
		for _, r := range runs {
			if r.InvocationID == req.ReplayRequestID {
				return domain.POCRun{}, ErrApprovalConsumed
			}
		}
	}
	if plan.Approval.ConsumedAt.IsZero() && strings.TrimSpace(plan.Approval.ConsumedRef) == "" {
		consumed, cerr := s.ConsumeReplayApproval(ctx, plan, req.ReplayRequestID)
		if cerr != nil {
			s.appendReplayEvent(ctx, req.RunID, "poc_replay_failed", map[string]any{
				"finding_id": plan.Finding.ID, "poc_id": plan.POC.ID, "mode": string(req.Mode),
				"approval_id": plan.Approval.ID, "package_id": plan.Package.ID, "reason": replayFailureCode(cerr),
			})
			return domain.POCRun{}, cerr
		}
		plan.Approval = consumed
	} else {
		if plan.Approval.ConsumedRef != "poc_replay:"+req.ReplayRequestID || plan.Approval.InvocationHash != plan.ApprovalHash {
			return domain.POCRun{}, ErrApprovalConsumed
		}
	}
	if s.Executor == nil {
		s.recordFailedReplay(ctx, plan, req, "executor_unavailable")
		return domain.POCRun{}, ErrExecutorUnavailable
	}
	networkMode := "offline"
	if req.Mode == domain.POCRunModeInScopeTarget {
		networkMode = "in_scope_target"
	}
	sandboxReq := SandboxRequest{
		EngagementID: plan.Finding.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		FindingID: plan.Finding.ID, POCID: plan.POC.ID,
		PackageArtifactID: plan.Package.PackageArtifactID, ManifestSHA256: plan.Package.ManifestSHA256,
		Entrypoint: plan.Package.Entrypoint, Interpreter: plan.Payload.Interpreter,
		Args: append([]string{}, plan.Request.Args...), NetworkMode: networkMode,
		Env: map[string]string{
			"PWNIX_POC_MODE":   string(req.Mode),
			"PWNIX_POC_TARGET": plan.Payload.TargetRef,
		},
		Timeout:   time.Duration(plan.Payload.TimeoutSeconds) * time.Second,
		TargetRef: plan.Payload.TargetRef, Files: plan.PackageFiles,
	}
	startedAt := s.nowUTC()
	sbRes, execErr := s.Executor.RunPOC(ctx, sandboxReq)
	endedAt := s.nowUTC()
	if execErr != nil {
		s.recordFailedReplay(ctx, plan, req, "executor_error")
		// Transport/exec error against the target is ambiguous -> unreachable.
		s.recordRetestOutcome(ctx, plan, req, classifyRetestOutcome(req.Mode, domain.POCRunResultError, 0))
		if errors.Is(execErr, ErrInterpreterUnavailable) {
			return domain.POCRun{}, ErrInterpreterUnavailable
		}
		if errors.Is(execErr, ErrUnsupportedTargetMode) {
			return domain.POCRun{}, ErrUnsupportedTargetMode
		}
		return domain.POCRun{}, execErr
	}
	// Lab engagements keep the full exploited data (credentials, tokens,
	// records the PoC pulled from the target) as training material; only the
	// operator's own configured vault secrets are stripped, via RedactBytes.
	// Real/production targets keep the full redaction floor: the credential,
	// token and PII scrubbers in Sanitize. The signal is the engagement
	// environment, the same lab/production marker used across the engine.
	lab := false
	if eng, egErr := s.Store.GetEngagement(ctx, plan.Finding.EngagementID); egErr == nil && eng != nil && eng.Environment == domain.EnvironmentLab {
		lab = true
	}
	var stdoutRed, stderrRed []byte
	if lab {
		stdoutRed = truncateRedactedBytes(s.Redactor.RedactBytes(sbRes.Stdout), int(DefaultMaxOutputBytes))
		stderrRed = truncateRedactedBytes(s.Redactor.RedactBytes(sbRes.Stderr), int(DefaultMaxOutputBytes))
	} else {
		sanOut, sanErr := Sanitize(sbRes.Stdout, s.Redactor, SanitizeOptions{RedactPII: true})
		if sanErr != nil {
			return domain.POCRun{}, sanErr
		}
		sanErrOut, sanErr2 := Sanitize(sbRes.Stderr, s.Redactor, SanitizeOptions{RedactPII: true})
		if sanErr2 != nil {
			return domain.POCRun{}, sanErr2
		}
		stdoutRed = truncateRedactedBytes(sanOut.Data, int(DefaultMaxOutputBytes))
		stderrRed = truncateRedactedBytes(sanErrOut.Data, int(DefaultMaxOutputBytes))
	}
	check, checkErr := SecurityCheck(ctx, SecurityCheckInput{
		ExpectedCheck: plan.ExpectedCheck, Stdout: stdoutRed, Stderr: stderrRed,
		ExitCode: sbRes.ExitCode, HTTPStatus: sbRes.ResponseStatus,
		ContainerCleaned: sbRes.ContainerCleaned, CleanStateVerified: sbRes.CleanStateVerified,
		ScopeVerified: plan.ScopeVerified, MaxOutputBytes: DefaultMaxOutputBytes,
	})
	reasons := append([]string{}, check.Reasons...)
	if checkErr != nil {
		if errors.Is(checkErr, ErrOutputTooLarge) {
			reasons = append(reasons, "output_too_large")
		} else if len(reasons) == 0 {
			reasons = append(reasons, "invalid_input")
		}
	}
	safetyOK := sbRes.ContainerCleaned && sbRes.CleanStateVerified && plan.ScopeVerified
	runResult := domain.POCRunResultError
	if safetyOK && checkErr == nil {
		if check.ExpectedMatched {
			runResult = domain.POCRunResultPass
		} else {
			runResult = domain.POCRunResultFail
		}
	}
	stdoutArt, err := s.Artifacts.Put(ctx, req.RunID, "poc_stdout:"+plan.POC.ID, domain.ArtifactUntrusted, "text/plain", stdoutRed)
	if err != nil {
		return domain.POCRun{}, fmt.Errorf("poc: store stdout artifact: %w", err)
	}
	stderrArt, err := s.Artifacts.Put(ctx, req.RunID, "poc_stderr:"+plan.POC.ID, domain.ArtifactUntrusted, "text/plain", stderrRed)
	if err != nil {
		return domain.POCRun{}, fmt.Errorf("poc: store stderr artifact: %w", err)
	}
	transcript := map[string]any{
		"stdout": string(stdoutRed), "stderr": string(stderrRed),
		"stdout_artifact_id": stdoutArt.ID, "stderr_artifact_id": stderrArt.ID,
		"exit_code": sbRes.ExitCode, "response_status": sbRes.ResponseStatus,
		"container_cleaned": sbRes.ContainerCleaned, "clean_state_verified": sbRes.CleanStateVerified,
		"snapshot_reset": sbRes.SnapshotReset, "duration_ms": sbRes.DurationMS,
		"mode": string(req.Mode), "expected_check_kind": plan.ExpectedCheck.Kind,
		"result": string(runResult), "reasons": reasons,
		"package_id": plan.Package.ID, "package_artifact_id": plan.Package.PackageArtifactID,
		"manifest_sha256": plan.Package.ManifestSHA256, "approval_id": plan.Approval.ID,
		"approval_hash": plan.ApprovalHash, "replay_request_id": req.ReplayRequestID,
	}
	transcriptBytes, err := json.Marshal(transcript)
	if err != nil {
		return domain.POCRun{}, fmt.Errorf("poc: encode transcript: %w", err)
	}
	transcriptBytes = s.Redactor.RedactBytes(transcriptBytes)
	transcriptArt, err := s.Artifacts.Put(ctx, req.RunID, "poc_transcript:"+plan.POC.ID, domain.ArtifactGenerated, "application/json", transcriptBytes)
	if err != nil {
		return domain.POCRun{}, fmt.Errorf("poc: store transcript artifact: %w", err)
	}
	now := s.nowUTC()
	provJSON, _ := json.Marshal(map[string]any{
		"package_id": plan.Package.ID, "package_artifact_id": plan.Package.PackageArtifactID,
		"manifest_sha256": plan.Package.ManifestSHA256, "approval_id": plan.Approval.ID,
		"approval_hash": plan.ApprovalHash, "replay_request_id": req.ReplayRequestID,
		"mode": string(req.Mode), "interpreter": plan.Payload.Interpreter,
		"expected_check_kind": plan.ExpectedCheck.Kind, "result": string(runResult),
	})
	evID := uuid.NewString()
	ev := domain.Evidence{
		ID: evID, EngagementID: plan.Finding.EngagementID, RunID: req.RunID,
		FindingID: plan.Finding.ID, Kind: domain.EvidenceKindPOCRun,
		Title: "PoC replay result", ArtifactID: transcriptArt.ID, SHA256: transcriptArt.SHA256,
		ProvenanceJSON: string(provJSON), Trust: domain.EvidenceTrustDerived, CreatedAt: now,
	}
	if err := s.Store.CreateEvidence(ctx, ev); err != nil {
		return domain.POCRun{}, fmt.Errorf("poc: store replay evidence: %w", err)
	}
	recorded, err := s.Verify.RecordPOCRun(ctx, domain.POCRun{
		POCID: plan.POC.ID, FindingID: plan.Finding.ID, RunID: req.RunID,
		InvocationID: req.ReplayRequestID, Mode: req.Mode, Result: runResult,
		EvidenceID: ev.ID, StartedAt: startedAt, EndedAt: endedAt,
	})
	if err != nil {
		return domain.POCRun{}, fmt.Errorf("poc: record poc run: %w", err)
	}
	pkgStatus := domain.POCPackageStatusInvalid
	if runResult == domain.POCRunResultPass {
		pkgStatus = domain.POCPackageStatusVerified
	}
	if plan.Package.ID != "" {
		_ = s.Store.UpdatePOCPackageStatus(ctx, plan.Package.ID, pkgStatus)
	}
	s.appendReplayEvent(ctx, req.RunID, "poc_replayed", map[string]any{
		"finding_id": plan.Finding.ID, "poc_id": plan.POC.ID, "poc_run_id": recorded.ID,
		"result": string(runResult), "mode": string(req.Mode), "approval_id": plan.Approval.ID,
		"package_id": plan.Package.ID, "expected_check_kind": plan.ExpectedCheck.Kind,
	})
	s.recordRetestOutcome(ctx, plan, req, classifyRetestOutcome(req.Mode, runResult, sbRes.ResponseStatus))
	return recorded, nil
}

var _ = store.ErrNotFound
