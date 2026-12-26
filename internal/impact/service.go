package impact

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// Sentinels re-exported from assignedtarget for target failures.
var (
	ErrTargetNotFound           = assignedtarget.ErrTargetNotFound
	ErrTargetOutOfScope         = assignedtarget.ErrTargetOutOfScope
	ErrTargetIdentityMismatch   = assignedtarget.ErrTargetIdentityMismatch
	ErrTargetServiceUnavailable = assignedtarget.ErrTargetServiceUnavailable
)

// ApprovalConsumer is the atomic single-use approval consumer contract,
// injectable by tests to exercise partial two-key consumption.
type ApprovalConsumer interface {
	Consume(ctx context.Context, id, approvalHash, actorKind, ref string) (*domain.Approval, error)
}

// StepUpRequiredError reports that impact simulation requires approved
// approval(s); pending approvals have been created server-side.
type StepUpRequiredError struct {
	ApprovalID             string
	ApprovalHash           string
	ConfirmationApprovalID string
	ConfirmationHash       string
	Approvals              []*domain.Approval
}

func (e *StepUpRequiredError) Error() string {
	if e == nil {
		return "impact: approval required"
	}
	return fmt.Sprintf("impact: approval required (tool=%s confirmation=%s)", e.ApprovalID, e.ConfirmationApprovalID)
}

// Service implements assigned-target impact simulation.
type Service struct {
	Store            *store.Store
	Sessions         SessionExec
	Targets          *assignedtarget.Resolver
	Approvals        *approval.Service
	ApprovalConsumer ApprovalConsumer
	Attack           *attack.Recorder
	Caps             *policy.CapTracker
	Now              func() time.Time
}

// Request is one impact simulation request.
type Request struct {
	EngagementID string
	RunID        string
	NodeID       string
	TargetID     string
	EndpointRef  string
	SessionID    string
	Action       string
	Destructive  bool
	TargetPath   string
	// ConfirmationApprovalID/ConfirmationHash are the V5-owned
	// impact_confirmation approval (destructive mode only).
	ConfirmationApprovalID string
	ConfirmationHash       string
	// ApprovalID/ApprovalHash are the per-invocation tool_invocation approval.
	ApprovalID   string
	ApprovalHash string
	Timeout      time.Duration
}

// Result is the bounded outcome of one impact simulation.
type Result struct {
	Action          string
	Status          string
	BackupSHA256    string
	Restored        bool
	Verified        bool
	CleanupActionID string
	AttackStepID    string
	ConfirmationRef string
	AttestationJSON string
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) consumer() (ApprovalConsumer, error) {
	if s != nil && s.ApprovalConsumer != nil {
		return s.ApprovalConsumer, nil
	}
	if s == nil || s.Approvals == nil {
		return nil, errors.New("impact: approval service is not configured")
	}
	return s.Approvals, nil
}

// PlanHash computes the canonical plan hash binding the fixed action command
// templates and validated target path. It is shared with the Supervisor
// request_impact_confirmation tool so approval hashes align.
func PlanHash(action Action, platform, targetPath string) (string, error) {
	cmd := action.CommandForPlatform(platform)
	if len(cmd) == 0 {
		return "", fmt.Errorf("%w: no command for platform %q", ErrImpactCommandInvalid, platform)
	}
	rendered, err := RenderCommand(cmd, targetPath)
	if err != nil {
		return "", err
	}
	var restore []string
	if len(action.RestoreCommand) > 0 {
		restore, err = RenderCommand(action.RestoreCommand, targetPath)
		if err != nil {
			return "", err
		}
	}
	raw, err := json.Marshal(map[string]any{
		"platform": platform,
		"action":   action.Name,
		"command":  rendered,
		"restore":  restore,
		"path":     targetPath,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ApprovalPayload returns the canonical approval payload shared by the
// impact service and the Supervisor confirmation-request tool.
func ApprovalPayload(engagementID, targetID, endpointRef, action string, destructive bool, targetPath, planHash string) map[string]any {
	return map[string]any{
		"approval_class": policy.ApprovalClassImpact,
		"engagement_id":  engagementID,
		"target_id":      targetID,
		"endpoint_ref":   endpointRef,
		"action":         action,
		"destructive":    destructive,
		"target_path":    targetPath,
		"plan_hash":      planHash,
	}
}

// ApprovalHash computes the canonical U1 approval hash for kind over payload.
func ApprovalHash(kind domain.ApprovalKind, payload map[string]any) (string, error) {
	return policy.CanonicalApprovalHash(string(kind), payload)
}

func validateReqID(field, value string) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return fmt.Errorf("impact: %s must be a bounded non-empty id", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return fmt.Errorf("impact: %s contains an invalid character", field)
		}
	}
	return nil
}

func (s *Service) appendEvent(ctx context.Context, req Request, kind string, payload map[string]any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ev := domain.Event{
		Ts: s.now(), Kind: kind, ActorType: domain.EventActorTool, ActorID: "impact_simulate",
		NodeID: req.NodeID, PayloadJSON: string(body),
	}
	if strings.TrimSpace(req.RunID) != "" {
		id := req.RunID
		ev.RunID = &id
	}
	_, err = s.Store.AppendEvent(ctx, ev)
	return err
}

func (s *Service) validateApproval(ctx context.Context, kind domain.ApprovalKind, id, computedHash, suppliedHash, engagementID, runID string) (*domain.Approval, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("%w: %s approval is missing", ErrImpactApprovalRequired, kind)
	}
	if supplied := strings.TrimSpace(suppliedHash); supplied != "" && supplied != computedHash {
		return nil, fmt.Errorf("%w: approval hash mismatch", approval.ErrApprovalHashMismatch)
	}
	apr, err := s.Store.GetApproval(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("%w: approval %q not found", approval.ErrApprovalInvalid, id)
	}
	if apr.ApprovalKind != kind {
		return nil, fmt.Errorf("%w: approval %q has kind %q, want %q", approval.ErrApprovalInvalid, id, apr.ApprovalKind, kind)
	}
	if apr.EngagementID != "" && apr.EngagementID != engagementID {
		return nil, fmt.Errorf("%w: approval %q belongs to another engagement", approval.ErrApprovalInvalid, id)
	}
	if apr.RunID != "" && apr.RunID != runID {
		return nil, fmt.Errorf("%w: approval %q belongs to another run", approval.ErrApprovalInvalid, id)
	}
	if apr.InvocationHash != computedHash {
		return nil, fmt.Errorf("%w: approval %q does not match the canonical impact hash", approval.ErrApprovalHashMismatch, id)
	}
	if apr.Status != domain.ApprovalApproved {
		return nil, fmt.Errorf("%w: approval %q is %s", approval.ErrApprovalInvalid, id, apr.Status)
	}
	now := s.now()
	if !now.Before(apr.ExpiresAt) {
		return nil, fmt.Errorf("%w: approval %q expired", approval.ErrApprovalExpired, id)
	}
	return apr, nil
}

func (s *Service) createPendingApproval(ctx context.Context, req Request, kind domain.ApprovalKind, hash string, payloadJSON []byte, blast, cleanup []byte) (*domain.Approval, error) {
	description := "impact_simulate: run allowlisted assigned-target impact action"
	if kind == domain.ApprovalKindImpactConfirmation {
		description = "impact_simulate: owner impact_confirmation for destructive action"
	}
	return s.Approvals.Request(ctx, approval.RequestInput{
		EngagementID:       req.EngagementID,
		ApprovalKind:       kind,
		RunID:              req.RunID,
		NodeID:             req.NodeID,
		SessionID:          req.SessionID,
		Description:        description,
		Risk:               "critical",
		ProposedActionJSON: string(payloadJSON),
		BlastRadiusJSON:    string(blast),
		CleanupPlanJSON:    string(cleanup),
		InvocationHash:     hash,
	})
}

// Execute runs one assigned-target impact simulation with strict target
// pinning, campaign-rule gating, preconditions, approval/two-key consumption,
// caps, backup, fixed command, restore verification and attestation.
func (s *Service) Execute(ctx context.Context, req Request) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Targets == nil || s.Attack == nil {
		return Result{}, errors.New("impact: service is not configured")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.TargetID = strings.TrimSpace(req.TargetID)
	req.EndpointRef = strings.TrimSpace(req.EndpointRef)
	req.SessionID = strings.TrimSpace(req.SessionID)
	req.Action = strings.TrimSpace(req.Action)
	for field, value := range map[string]string{
		"engagement_id": req.EngagementID, "run_id": req.RunID,
		"target_id": req.TargetID, "endpoint_ref": req.EndpointRef, "session_id": req.SessionID,
	} {
		if err := validateReqID(field, value); err != nil {
			return Result{}, err
		}
	}
	if req.NodeID != "" {
		if err := validateReqID("node_id", req.NodeID); err != nil {
			return Result{}, err
		}
	}
	timeout := req.Timeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	if timeout < time.Second || timeout > 120*time.Second {
		return Result{}, errors.New("impact: timeout must be between 1s and 120s")
	}

	// Resolve and pin the assigned target endpoint before any side effect.
	resolved, err := s.Targets.Resolve(ctx, req.EngagementID, req.TargetID)
	if err != nil {
		return Result{}, err
	}
	if _, err := s.Targets.Endpoint(ctx, resolved, req.EndpointRef); err != nil {
		return Result{}, err
	}

	action, ok := LookupAction(req.Action)
	if !ok {
		return Result{}, fmt.Errorf("%w: %q", ErrImpactActionDenied, req.Action)
	}
	if req.Destructive && !action.Destructive {
		return Result{}, fmt.Errorf("%w: action %q is not in the destructive allowlist", ErrImpactDestructiveDenied, action.Name)
	}
	if action.Destructive && !req.Destructive {
		return Result{}, fmt.Errorf("%w: destructive action %q requires destructive=true with two-key confirmation", ErrImpactDestructiveDenied, action.Name)
	}
	if req.Destructive {
		if resolved.Target.Kind != domain.AssignedTargetSandbox && resolved.Target.Kind != domain.AssignedTargetHoneypot {
			return Result{}, fmt.Errorf("%w: destructive mode is limited to sandbox or honeypot targets", ErrImpactDestructiveDenied)
		}
	}

	platform := platformForPath(req.TargetPath)
	if platform == "" {
		return Result{}, fmt.Errorf("%w: target_path must be an absolute allowlisted path", ErrImpactPathInvalid)
	}
	targetPath, err := ValidateTargetPath(platform, req.TargetPath)
	if err != nil {
		return Result{}, err
	}
	planHash, err := PlanHash(action, platform, targetPath)
	if err != nil {
		return Result{}, err
	}

	// Campaign-rule gating is mandatory for both modes.
	pol, err := s.Store.GetEngagementPolicy(ctx, req.EngagementID)
	if err != nil {
		return Result{}, fmt.Errorf("%w: load engagement policy: %v", ErrImpactPolicyRule, err)
	}
	rules := []byte(pol.CampaignRulesJSON)
	if err := RequireCampaignRule(rules, policy.CampaignActionClassImpact); err != nil {
		return Result{}, err
	}
	if req.Destructive {
		if err := RequireCampaignRule(rules, policy.CampaignActionClassImpactDestructive); err != nil {
			return Result{}, err
		}
	}

	// Preconditions must all pass before approval consumption/backup/command.
	pre, err := CheckPreconditions(ctx, s.Store, req)
	if err != nil {
		return Result{}, err
	}
	_ = s.appendEvent(ctx, req, "impact_preconditions_checked", map[string]any{
		"action": action.Name, "destructive": req.Destructive,
		"collection_complete": pre.CollectionComplete, "artifacts_verified": pre.ArtifactsVerified,
		"decryption_verified": pre.DecryptionVerified, "no_pending_approvals": pre.NoPendingApprovals,
		"target_findings_verified": pre.TargetFindingsVerified, "no_pending_replays": pre.NoPendingReplays,
	})
	if !pre.AllTrue() {
		return Result{}, fmt.Errorf("%w: collection=%t artifacts=%t decryption=%t no_pending=%t findings=%t no_replays=%t",
			ErrImpactPreconditions, pre.CollectionComplete, pre.ArtifactsVerified, pre.DecryptionVerified,
			pre.NoPendingApprovals, pre.TargetFindingsVerified, pre.NoPendingReplays)
	}

	payload := ApprovalPayload(req.EngagementID, req.TargetID, req.EndpointRef, action.Name, req.Destructive, targetPath, planHash)
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return Result{}, err
	}
	toolHash, err := ApprovalHash(domain.ApprovalKindToolInvocation, payload)
	if err != nil {
		return Result{}, err
	}
	confirmationHash, err := ApprovalHash(domain.ApprovalKindImpactConfirmation, payload)
	if err != nil {
		return Result{}, err
	}
	blast, err := json.Marshal(map[string]any{
		"action": action.Name, "destructive": req.Destructive, "target_id": req.TargetID,
		"endpoint_ref": req.EndpointRef, "target_path": targetPath, "plan_hash": planHash,
	})
	if err != nil {
		return Result{}, err
	}
	cleanupPlan, err := json.Marshal(map[string]any{
		"strategy": "backup_restore_verify", "target_path": targetPath, "plan_hash": planHash,
	})
	if err != nil {
		return Result{}, err
	}

	consumer, err := s.consumer()
	if err != nil {
		return Result{}, err
	}

	var confirmationID, approvalID string
	if req.Destructive {
		confirmationID = strings.TrimSpace(req.ConfirmationApprovalID)
		approvalID = strings.TrimSpace(req.ApprovalID)
		if confirmationID == "" || approvalID == "" {
			step := &StepUpRequiredError{}
			if confirmationID == "" {
				created, err := s.createPendingApproval(ctx, req, domain.ApprovalKindImpactConfirmation, confirmationHash, payloadJSON, blast, cleanupPlan)
				if err != nil {
					return Result{}, fmt.Errorf("impact: create confirmation approval: %w", err)
				}
				confirmationID = created.ID
				step.Approvals = append(step.Approvals, created)
			}
			if approvalID == "" {
				created, err := s.createPendingApproval(ctx, req, domain.ApprovalKindToolInvocation, toolHash, payloadJSON, blast, cleanupPlan)
				if err != nil {
					return Result{}, fmt.Errorf("impact: create invocation approval: %w", err)
				}
				approvalID = created.ID
				step.Approvals = append(step.Approvals, created)
			}
			step.ConfirmationApprovalID = confirmationID
			step.ConfirmationHash = confirmationHash
			step.ApprovalID = approvalID
			step.ApprovalHash = toolHash
			return Result{}, step
		}
	} else {
		approvalID = strings.TrimSpace(req.ApprovalID)
		if approvalID == "" {
			created, err := s.createPendingApproval(ctx, req, domain.ApprovalKindToolInvocation, toolHash, payloadJSON, blast, cleanupPlan)
			if err != nil {
				return Result{}, fmt.Errorf("impact: create invocation approval: %w", err)
			}
			return Result{}, &StepUpRequiredError{
				ApprovalID: created.ID, ApprovalHash: toolHash, Approvals: []*domain.Approval{created},
			}
		}
	}

	// Pre-validate every required approval read-only before consuming any.
	var confirmationApr *domain.Approval
	if req.Destructive {
		confirmationApr, err = s.validateApproval(ctx, domain.ApprovalKindImpactConfirmation, confirmationID, confirmationHash, req.ConfirmationHash, req.EngagementID, req.RunID)
		if err != nil {
			return Result{}, err
		}
	}
	toolApr, err := s.validateApproval(ctx, domain.ApprovalKindToolInvocation, approvalID, toolHash, req.ApprovalHash, req.EngagementID, req.RunID)
	if err != nil {
		return Result{}, err
	}

	confirmationRef := ""
	if req.Destructive {
		consumedConf, err := consumer.Consume(ctx, confirmationApr.ID, confirmationHash, "tool", "impact_simulate:confirmation:"+req.RunID+":"+action.Name)
		if err != nil {
			return Result{}, fmt.Errorf("impact: consume confirmation approval: %w", err)
		}
		confirmationRef = consumedConf.ID
	}
	if _, err := consumer.Consume(ctx, toolApr.ID, toolHash, "tool", "impact_simulate:"+req.RunID+":"+action.Name); err != nil {
		if req.Destructive {
			_ = s.appendEvent(ctx, req, "impact_two_key_partial", map[string]any{
				"action": action.Name, "confirmation_approval_id": confirmationRef,
				"status": "failed_closed", "side_effect": "none",
			})
			return Result{}, fmt.Errorf("%w: second key consume failed: %v", ErrImpactApprovalPartial, err)
		}
		return Result{}, fmt.Errorf("impact: consume approval: %w", err)
	}

	if s.Caps != nil {
		if err := s.Caps.IncrementAndCheck(ctx, req.EngagementID, req.RunID, domain.CapMetricActions, 1); err != nil {
			return Result{}, fmt.Errorf("impact: caps: %w", err)
		}
		if err := s.Caps.IncrementAndCheck(ctx, req.EngagementID, req.RunID, domain.CapMetricHosts, 1); err != nil {
			return Result{}, fmt.Errorf("impact: caps: %w", err)
		}
	}
	if s.Sessions == nil {
		return Result{}, errors.New("impact: session executor is not configured")
	}
	bound := SessionExecFunc(func(ctx context.Context, creq SessionExecRequest) (SessionExecResult, error) {
		creq.EngagementID = req.EngagementID
		creq.RunID = req.RunID
		creq.NodeID = req.NodeID
		creq.SessionID = req.SessionID
		creq.Action = action.Name
		return s.Sessions.ExecImpact(ctx, creq)
	})

	// Backup first, then register cleanup/restore before executing the action.
	backup, err := CreateBackup(ctx, bound, targetPath)
	if err != nil {
		return Result{}, err
	}
	cleanupID := uuid.NewString()
	cleanupCmdJSON, err := json.Marshal(map[string]any{
		"action": action.Name, "destructive": req.Destructive,
		"backup_path": backup.BackupPath, "target_path": targetPath,
		"restore": "backup_copy_verify_sha256", "plan_hash": planHash,
	})
	if err != nil {
		return Result{}, err
	}
	now := s.now()
	if err := s.Store.CreateCleanupAction(ctx, domain.CleanupAction{
		ID: cleanupID, EngagementID: req.EngagementID, RunID: req.RunID,
		Kind: domain.CleanupKindFile, TargetRef: req.TargetID + "/" + req.EndpointRef,
		CommandJSON: string(cleanupCmdJSON), Status: domain.CleanupStatusPending,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		return Result{}, fmt.Errorf("impact: register cleanup action: %w", err)
	}
	if err := s.Store.UpdateCleanupAction(ctx, cleanupID, domain.CleanupStatusRunning, "", "{}"); err != nil {
		return Result{}, fmt.Errorf("impact: start cleanup action: %w", err)
	}

	actionOK := false
	actionArgv, err := RenderCommand(action.CommandForPlatform(platform), targetPath)
	if err == nil {
		res, execErr := bound.ExecImpact(ctx, SessionExecRequest{Purpose: "action", Argv: actionArgv, Command: strings.Join(actionArgv, " ")})
		actionOK = execErr == nil && res.ExitCode == 0
	}

	cleanupOK := false
	cleanupAttempts := 0
	for cleanupAttempts < 2 && !cleanupOK {
		cleanupAttempts++
		attemptOK := true
		if len(action.RestoreCommand) > 0 {
			restoreArgv, rerr := RenderCommand(action.RestoreCommand, targetPath)
			if rerr != nil {
				attemptOK = false
			} else if res, rerr := bound.ExecImpact(ctx, SessionExecRequest{Purpose: "restore", Argv: restoreArgv, Command: strings.Join(restoreArgv, " ")}); rerr != nil || res.ExitCode != 0 {
				attemptOK = false
			}
		}
		if attemptOK {
			if err := RestoreBackup(ctx, bound, backup); err != nil {
				attemptOK = false
			}
		}
		if attemptOK {
			if err := VerifyRestore(ctx, bound, targetPath, backup.SHA256); err != nil {
				attemptOK = false
			}
		}
		cleanupOK = attemptOK
	}

	attestationMap := map[string]any{
		"action": action.Name, "destructive": req.Destructive,
		"target_id": req.TargetID, "endpoint_ref": req.EndpointRef,
		"target_path": targetPath, "backup_sha256": backup.SHA256,
		"backup_size": backup.Size, "action_ok": actionOK,
		"restored": cleanupOK, "verified": cleanupOK,
		"cleanup_attempts": cleanupAttempts, "plan_hash": planHash,
	}
	if confirmationRef != "" {
		attestationMap["confirmation_ref"] = confirmationRef
	}
	attestationRaw, err := json.Marshal(attestationMap)
	if err != nil {
		return Result{}, err
	}
	attestation := string(attestationRaw)

	status := "success"
	cleanupStatus := domain.CleanupStatusDone
	if !cleanupOK {
		status = "cleanup_failed"
		cleanupStatus = domain.CleanupStatusFailed
	} else if !actionOK {
		status = "failed"
	}
	if err := s.Store.UpdateCleanupAction(ctx, cleanupID, cleanupStatus, "", attestation); err != nil {
		return Result{}, fmt.Errorf("impact: finalize cleanup action: %w", err)
	}

	outcome := attack.OutcomeSuccess
	if !actionOK {
		outcome = attack.OutcomeFailure
	} else if !cleanupOK {
		outcome = attack.OutcomePartial
	}
	attackStepID := ""
	for _, techID := range action.TechniqueIDs {
		step := domain.AttackStep{
			ID: uuid.NewString(), EngagementID: req.EngagementID, RunID: req.RunID,
			NodeID: req.NodeID, TechniqueID: techID, Platform: platform,
			Target: req.TargetID + "/" + req.EndpointRef, Outcome: outcome,
		}
		if err := s.Attack.RecordStep(ctx, step); err != nil {
			return Result{}, fmt.Errorf("impact: record attack step: %w", err)
		}
		if attackStepID == "" {
			attackStepID = step.ID
		}
	}

	result := Result{
		Action: action.Name, Status: status, BackupSHA256: backup.SHA256,
		Restored: cleanupOK, Verified: cleanupOK, CleanupActionID: cleanupID,
		AttackStepID: attackStepID, ConfirmationRef: confirmationRef, AttestationJSON: attestation,
	}
	_ = s.appendEvent(ctx, req, "impact_simulated", map[string]any{
		"action": action.Name, "destructive": req.Destructive, "status": status,
		"backup_sha256": backup.SHA256, "restored": cleanupOK, "verified": cleanupOK,
		"cleanup_action_id": cleanupID, "confirmation_ref": confirmationRef,
	})
	if !cleanupOK {
		_ = s.appendEvent(ctx, req, "cleanup_failed", map[string]any{
			"action": action.Name, "target_id": req.TargetID, "endpoint_ref": req.EndpointRef,
			"cleanup_action_id": cleanupID, "attempts": cleanupAttempts,
			"escalation": "operator_review_required",
		})
		return result, fmt.Errorf("%w: action %s restore not verified after %d attempts", ErrImpactCleanupFailed, action.Name, cleanupAttempts)
	}
	return result, nil
}
