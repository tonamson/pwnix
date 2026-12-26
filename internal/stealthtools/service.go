package stealthtools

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
	"pwnix/internal/emulation"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// Sentinels for defense-impairment denial/execution failures.
var (
	ErrTargetNotFound           = assignedtarget.ErrTargetNotFound
	ErrTargetOutOfScope         = assignedtarget.ErrTargetOutOfScope
	ErrTargetIdentityMismatch   = assignedtarget.ErrTargetIdentityMismatch
	ErrTargetServiceUnavailable = assignedtarget.ErrTargetServiceUnavailable
	ErrActionNotAllowed         = errors.New("stealthtools: action is not allowlisted")
	ErrAtomicUnavailable        = errors.New("stealthtools: pinned atomic unavailable")
	ErrApprovalRequired         = errors.New("stealthtools: defense_impairment approval required")
	ErrCleanupFailed            = errors.New("stealthtools: restore/cleanup failed")
)

const (
	maxAtomicCommandBytes = 8192
	cleanupMaxAttempts    = 2
)

var forbiddenAtomicPatterns = []string{
	"download", "http://", "https://", "ftp://", "invoke-webrequest",
	"invoke-restmethod", "downloadstring", "downloadfile", "bitsadmin",
	"certutil -urlcache", "start-bitstransfer", "curl ", "wget ",
	"aria2c ", "scp ", "sftp ", "tftp ",
}

// StepUpRequiredError reports that defense_impairment requires an approved
// tool_invocation approval; the pending approval has been created server-side.
type StepUpRequiredError struct {
	ApprovalID   string
	ApprovalHash string
	Approval     *domain.Approval
}

func (e *StepUpRequiredError) Error() string {
	if e == nil {
		return "stealthtools: approval required"
	}
	return fmt.Sprintf("stealthtools: approval required: %s", e.ApprovalID)
}

// SessionService is the U1 session adapter boundary (wiring owned by M9
// engine integration); the stealth service uses its WinRM executor for fixed
// atomic commands.
type SessionService interface {
	GetSession(ctx context.Context, id string) (*domain.Session, error)
}

// CommandRequest is one fixed allowlisted command sent to the assigned
// target's Windows/WinRM executor. No free-form command is accepted.
type CommandRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	TargetID     string
	EndpointRef  string
	Action       string
	TechniqueID  string
	Purpose      string // atomic | cleanup | verify
	Argv         []string
	Command      string
}

// CommandResult is the bounded outcome of one fixed command.
type CommandResult struct {
	ExitCode int
	Output   string
}

// WinRMExecutor runs fixed commands through the assigned target's Windows
// endpoint. Concrete wiring reuses the assigned-target WinRM transport with
// M9's own allowlist/validation (never the lab-gated emulation.Runner).
type WinRMExecutor interface {
	ExecFixed(ctx context.Context, req CommandRequest) (CommandResult, error)
}

// WinRMExecutorFunc adapts a function to WinRMExecutor.
type WinRMExecutorFunc func(ctx context.Context, req CommandRequest) (CommandResult, error)

// ExecFixed implements WinRMExecutor.
func (f WinRMExecutorFunc) ExecFixed(ctx context.Context, req CommandRequest) (CommandResult, error) {
	return f(ctx, req)
}

// Service implements assigned-target defense impairment.
type Service struct {
	Store     *store.Store
	Approvals *approval.Service
	Catalog   *emulation.Catalog
	Sessions  SessionService
	Targets   *assignedtarget.Resolver
	WinRM     WinRMExecutor
	Attack    *attack.Recorder
	Caps      *policy.CapTracker
	Now       func() time.Time
}

// Request is one defense-impairment action request.
type Request struct {
	EngagementID string
	RunID        string
	NodeID       string
	TargetID     string
	EndpointRef  string
	Action       string
	ApprovalID   string
	ApprovalHash string
}

// Result is the bounded outcome of one defense-impairment execution.
type Result struct {
	Action          string
	Status          string
	AttackStepID    string
	CleanupActionID string
	AttestationJSON string
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func validateID(field, value string) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return fmt.Errorf("stealthtools: %s must be a bounded non-empty id", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return fmt.Errorf("stealthtools: %s contains an invalid character", field)
		}
	}
	return nil
}

type atomicCommand struct {
	technique emulation.AtomicTechnique
	test      emulation.AtomicTest
	argv      []string
	cleanup   []string
	guid      string
}

func renderTemplate(template string, test emulation.AtomicTest) (string, error) {
	out := template
	for key, arg := range test.InputArguments {
		if arg.HasDefault {
			out = strings.ReplaceAll(out, "#{"+key+"}", arg.Default)
		}
	}
	if strings.Contains(out, "#{") {
		return "", fmt.Errorf("%w: unresolved or undeclared atomic input placeholder", ErrAtomicUnavailable)
	}
	if strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("%w: atomic command is empty", ErrAtomicUnavailable)
	}
	if len(out) > maxAtomicCommandBytes {
		return "", fmt.Errorf("%w: atomic command exceeds %d bytes", ErrAtomicUnavailable, maxAtomicCommandBytes)
	}
	lower := strings.ToLower(out)
	for _, forbidden := range forbiddenAtomicPatterns {
		if strings.Contains(lower, forbidden) {
			return "", fmt.Errorf("%w: atomic command contains forbidden download/URL reference %q", ErrAtomicUnavailable, forbidden)
		}
	}
	for _, r := range out {
		if r == 0 {
			return "", fmt.Errorf("%w: atomic command contains NUL", ErrAtomicUnavailable)
		}
	}
	return out, nil
}

func executorArgv(name, command string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "powershell":
		return []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", command}, nil
	case "command_prompt":
		return []string{"cmd.exe", "/C", command}, nil
	case "sh":
		return []string{"/bin/sh", "-c", command}, nil
	case "bash":
		return []string{"/bin/bash", "-c", command}, nil
	default:
		return nil, fmt.Errorf("%w: atomic executor %q is not allowlisted", ErrAtomicUnavailable, name)
	}
}

func resolveAtomic(cat *emulation.Catalog, action Action) (atomicCommand, error) {
	if cat == nil {
		return atomicCommand{}, fmt.Errorf("%w: atomic catalog is not configured", ErrAtomicUnavailable)
	}
	tech, ok := cat.Lookup(action.AtomicTechniqueID)
	if !ok {
		return atomicCommand{}, fmt.Errorf("%w: technique %s is not in the pinned catalog", ErrAtomicUnavailable, action.AtomicTechniqueID)
	}
	var chosen *emulation.AtomicTest
	for i := range tech.AtomicTests {
		t := tech.AtomicTests[i]
		if strings.TrimSpace(t.Executor.Command) == "" {
			continue
		}
		if !atomicSupportsWindows(t, tech) {
			continue
		}
		if strings.TrimSpace(t.Executor.CleanupCommand) == "" {
			continue
		}
		chosen = &t
		break
	}
	if chosen == nil {
		return atomicCommand{}, fmt.Errorf("%w: no curated Windows atomic with cleanup_command for %s", ErrAtomicUnavailable, action.AtomicTechniqueID)
	}
	command, err := renderTemplate(chosen.Executor.Command, *chosen)
	if err != nil {
		return atomicCommand{}, err
	}
	cleanup, err := renderTemplate(chosen.Executor.CleanupCommand, *chosen)
	if err != nil {
		return atomicCommand{}, err
	}
	argv, err := executorArgv(chosen.Executor.Name, command)
	if err != nil {
		return atomicCommand{}, err
	}
	cleanupArgv, err := executorArgv(chosen.Executor.Name, cleanup)
	if err != nil {
		return atomicCommand{}, err
	}
	return atomicCommand{technique: tech, test: *chosen, argv: argv, cleanup: cleanupArgv, guid: chosen.GUID}, nil
}

func atomicSupportsWindows(test emulation.AtomicTest, tech emulation.AtomicTechnique) bool {
	platforms := test.SupportedPlatforms
	if len(platforms) == 0 {
		platforms = tech.SupportedPlatforms
	}
	for _, p := range platforms {
		if strings.EqualFold(strings.TrimSpace(p), "windows") {
			return true
		}
	}
	return false
}

type approvalPayload struct {
	ApprovalClass     string `json:"approval_class"`
	EngagementID      string `json:"engagement_id"`
	TargetID          string `json:"target_id"`
	EndpointRef       string `json:"endpoint_ref"`
	Action            string `json:"action"`
	AtomicTechniqueID string `json:"atomic_technique_id"`
	AtomicGUID        string `json:"atomic_guid"`
	CommandSHA256     string `json:"command_sha256"`
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *Service) appendEvent(ctx context.Context, runID, nodeID, kind string, payload map[string]any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ev := domain.Event{
		Ts: s.now(), Kind: kind, ActorType: domain.EventActorTool, ActorID: "defense_impairment",
		NodeID: nodeID, PayloadJSON: string(body),
	}
	if strings.TrimSpace(runID) != "" {
		id := runID
		ev.RunID = &id
	}
	_, err = s.Store.AppendEvent(ctx, ev)
	return err
}

func attestationBody(action Action, cmd atomicCommand, atomicOK bool, restored, verified bool, attempts int, atomicExit, cleanupExit int) string {
	payload := map[string]any{
		"action":            action.Name,
		"technique_ids":     action.TechniqueIDs,
		"restored":          restored,
		"verified":          verified,
		"cleanup_attempts":  attempts,
		"atomic_exit_code":  atomicExit,
		"cleanup_exit_code": cleanupExit,
		"atomic_test": map[string]any{
			"technique_id": cmd.technique.TechniqueID,
			"guid":         cmd.guid,
			"name":         cmd.test.Name,
			"executor":     cmd.test.Executor.Name,
			"atomic_ok":    atomicOK,
		},
	}
	raw, _ := json.Marshal(payload)
	return string(raw)
}

// Execute resolves and pins the assigned Windows endpoint, enforces the fixed
// action allowlist and pinned atomic, consumes step-up approval and caps,
// registers cleanup before execution, runs the fixed atomic command, restores
// and verifies cleanup (retrying once), records ATT&CK steps and writes an
// attestation.
func (s *Service) Execute(ctx context.Context, req Request) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Approvals == nil || s.Targets == nil || s.Attack == nil {
		return Result{}, errors.New("stealthtools: service is not configured")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.TargetID = strings.TrimSpace(req.TargetID)
	req.EndpointRef = strings.TrimSpace(req.EndpointRef)
	req.Action = strings.TrimSpace(req.Action)
	for field, value := range map[string]string{
		"engagement_id": req.EngagementID, "target_id": req.TargetID, "endpoint_ref": req.EndpointRef,
	} {
		if err := validateID(field, value); err != nil {
			return Result{}, err
		}
	}
	if req.RunID != "" {
		if err := validateID("run_id", req.RunID); err != nil {
			return Result{}, err
		}
	}
	if req.NodeID != "" {
		if err := validateID("node_id", req.NodeID); err != nil {
			return Result{}, err
		}
	}

	// Resolve and pin the assigned target endpoint before any side effect.
	resolved, err := s.Targets.Resolve(ctx, req.EngagementID, req.TargetID)
	if err != nil {
		return Result{}, err
	}
	ep, err := s.Targets.Endpoint(ctx, resolved, req.EndpointRef)
	if err != nil {
		return Result{}, err
	}

	action, ok := LookupAction(req.Action)
	if !ok {
		return Result{}, fmt.Errorf("%w: %q", ErrActionNotAllowed, req.Action)
	}
	if action.RequiresWindowsEndpoint && ep.Protocol != "winrm" {
		return Result{}, fmt.Errorf("%w: failed action %q requires a Windows/WinRM endpoint", ErrTargetServiceUnavailable, action.Name)
	}
	if s.WinRM == nil {
		return Result{}, fmt.Errorf("%w: WinRM executor is not configured", ErrTargetServiceUnavailable)
	}
	cmd, err := resolveAtomic(s.Catalog, action)
	if err != nil {
		return Result{}, err
	}

	payload := approvalPayload{
		ApprovalClass:     policy.ApprovalClassDefenseImpairment,
		EngagementID:      req.EngagementID,
		TargetID:          req.TargetID,
		EndpointRef:       req.EndpointRef,
		Action:            action.Name,
		AtomicTechniqueID: action.AtomicTechniqueID,
		AtomicGUID:        cmd.guid,
		CommandSHA256:     sha256Hex([]byte(strings.Join(cmd.argv, "\x00"))),
	}
	approvalHash, err := policy.CanonicalApprovalHash(string(domain.ApprovalKindToolInvocation), payload)
	if err != nil {
		return Result{}, fmt.Errorf("stealthtools: compute approval hash: %w", err)
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	if approvalID == "" {
		proposed, err := json.Marshal(payload)
		if err != nil {
			return Result{}, err
		}
		created, err := s.Approvals.Request(ctx, approval.RequestInput{
			EngagementID:       req.EngagementID,
			ApprovalKind:       domain.ApprovalKindToolInvocation,
			RunID:              req.RunID,
			NodeID:             req.NodeID,
			Description:        "defense_impairment: run allowlisted pinned atomic on assigned target",
			Risk:               "critical",
			ProposedActionJSON: string(proposed),
			InvocationHash:     approvalHash,
		})
		if err != nil {
			return Result{}, fmt.Errorf("stealthtools: create approval: %w", err)
		}
		return Result{}, &StepUpRequiredError{ApprovalID: created.ID, ApprovalHash: approvalHash, Approval: created}
	}
	if supplied := strings.TrimSpace(req.ApprovalHash); supplied != "" && supplied != approvalHash {
		return Result{}, fmt.Errorf("%w: approval hash does not match the action request", approval.ErrApprovalHashMismatch)
	}
	apr, err := s.Store.GetApproval(ctx, approvalID)
	if err != nil {
		return Result{}, fmt.Errorf("%w: approval %q not found", approval.ErrApprovalInvalid, approvalID)
	}
	if apr.ApprovalKind != domain.ApprovalKindToolInvocation {
		return Result{}, fmt.Errorf("%w: approval %q has kind %q", approval.ErrApprovalInvalid, approvalID, apr.ApprovalKind)
	}
	if apr.EngagementID != "" && apr.EngagementID != req.EngagementID {
		return Result{}, fmt.Errorf("%w: approval %q belongs to another engagement", approval.ErrApprovalInvalid, approvalID)
	}
	if apr.RunID != "" && apr.RunID != req.RunID {
		return Result{}, fmt.Errorf("%w: approval %q belongs to another run", approval.ErrApprovalInvalid, approvalID)
	}
	if apr.InvocationHash != approvalHash {
		return Result{}, fmt.Errorf("%w: approval %q does not match the action hash", approval.ErrApprovalHashMismatch, approvalID)
	}
	if apr.Status != domain.ApprovalApproved {
		return Result{}, fmt.Errorf("%w: approval %q is %s", approval.ErrApprovalInvalid, approvalID, apr.Status)
	}
	now := s.now()
	if !now.Before(apr.ExpiresAt) {
		return Result{}, fmt.Errorf("%w: approval %q expired", approval.ErrApprovalExpired, approvalID)
	}
	consumed, err := s.Approvals.Consume(ctx, apr.ID, approvalHash, "tool", "defense_impairment:"+req.RunID+":"+action.Name)
	if err != nil {
		return Result{}, fmt.Errorf("stealthtools: consume approval: %w", err)
	}
	if s.Caps != nil {
		if err := s.Caps.IncrementAndCheck(ctx, req.EngagementID, req.RunID, domain.CapMetricActions, 1); err != nil {
			return Result{}, fmt.Errorf("stealthtools: caps: %w", err)
		}
		if err := s.Caps.IncrementAndCheck(ctx, req.EngagementID, req.RunID, domain.CapMetricHosts, 1); err != nil {
			return Result{}, fmt.Errorf("stealthtools: caps: %w", err)
		}
	}

	// Register cleanup BEFORE executing the atomic.
	cleanupID := uuid.NewString()
	cleanupCommandJSON, err := json.Marshal(map[string]any{
		"action":              action.Name,
		"atomic_technique_id": action.AtomicTechniqueID,
		"atomic_guid":         cmd.guid,
		"cleanup_argv":        cmd.cleanup,
		"verify":              "cleanup_command_rerun",
	})
	if err != nil {
		return Result{}, err
	}
	cleanup := domain.CleanupAction{
		ID:           cleanupID,
		EngagementID: req.EngagementID,
		RunID:        req.RunID,
		Kind:         domain.CleanupKind(action.CleanupKind),
		TargetRef:    req.TargetID + "/" + req.EndpointRef,
		CommandJSON:  string(cleanupCommandJSON),
		Status:       domain.CleanupStatusPending,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.Store.CreateCleanupAction(ctx, cleanup); err != nil {
		return Result{}, fmt.Errorf("stealthtools: register cleanup action: %w", err)
	}
	if err := s.Store.UpdateCleanupAction(ctx, cleanupID, domain.CleanupStatusRunning, "", "{}"); err != nil {
		return Result{}, fmt.Errorf("stealthtools: start cleanup action: %w", err)
	}

	atomicReq := CommandRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TargetID: req.TargetID, EndpointRef: req.EndpointRef, Action: action.Name,
		TechniqueID: action.AtomicTechniqueID, Purpose: "atomic",
		Argv: append([]string(nil), cmd.argv...), Command: strings.Join(cmd.argv, " "),
	}
	atomicRes, atomicErr := s.WinRM.ExecFixed(ctx, atomicReq)
	atomicOK := atomicErr == nil && atomicRes.ExitCode == 0

	// Restore + verification: cleanup command then an idempotent verification
	// re-run; retry once on failure, never claim cleaned on failure.
	cleanupOK := false
	attempts := 0
	cleanupExit := 1
	cleanupReq := CommandRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TargetID: req.TargetID, EndpointRef: req.EndpointRef, Action: action.Name,
		TechniqueID: action.AtomicTechniqueID, Purpose: "cleanup",
		Argv: append([]string(nil), cmd.cleanup...), Command: strings.Join(cmd.cleanup, " "),
	}
	verifyReq := cleanupReq
	verifyReq.Purpose = "verify"
	for attempts < cleanupMaxAttempts && !cleanupOK {
		attempts++
		res, err := s.WinRM.ExecFixed(ctx, cleanupReq)
		cleanupExit = res.ExitCode
		if err != nil || res.ExitCode != 0 {
			continue
		}
		verifyRes, verr := s.WinRM.ExecFixed(ctx, verifyReq)
		if verr != nil || verifyRes.ExitCode != 0 {
			cleanupExit = verifyRes.ExitCode
			continue
		}
		cleanupExit = 0
		cleanupOK = true
	}

	attestation := attestationBody(action, cmd, atomicOK, cleanupOK, cleanupOK, attempts, atomicRes.ExitCode, cleanupExit)
	status := "success"
	cleanupStatus := domain.CleanupStatusDone
	if !cleanupOK {
		status = "cleanup_failed"
		cleanupStatus = domain.CleanupStatusFailed
	} else if !atomicOK {
		status = "failed"
	}
	if err := s.Store.UpdateCleanupAction(ctx, cleanupID, cleanupStatus, "", attestation); err != nil {
		return Result{}, fmt.Errorf("stealthtools: finalize cleanup action: %w", err)
	}

	outcome := attack.OutcomeSuccess
	if !atomicOK {
		outcome = attack.OutcomeFailure
	} else if !cleanupOK {
		outcome = attack.OutcomePartial
	}
	attackStepID := ""
	for _, techID := range action.TechniqueIDs {
		step := domain.AttackStep{
			ID:           uuid.NewString(),
			EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
			TechniqueID: techID, Platform: "windows",
			Target: req.TargetID + "/" + req.EndpointRef, Outcome: outcome,
		}
		if err := s.Attack.RecordStep(ctx, step); err != nil {
			return Result{}, fmt.Errorf("stealthtools: record attack step: %w", err)
		}
		if attackStepID == "" {
			attackStepID = step.ID
		}
	}

	eventPayload := map[string]any{
		"action":            action.Name,
		"technique_ids":     action.TechniqueIDs,
		"target_id":         req.TargetID,
		"endpoint_ref":      req.EndpointRef,
		"status":            status,
		"restored":          cleanupOK,
		"verified":          cleanupOK,
		"cleanup_attempts":  attempts,
		"cleanup_action_id": cleanupID,
		"approval_id":       consumed.ID,
	}
	if err := s.appendEvent(ctx, req.RunID, req.NodeID, "defense_impairment_completed", eventPayload); err != nil {
		return Result{}, err
	}
	if !cleanupOK {
		escalation := map[string]any{
			"action": action.Name, "target_id": req.TargetID, "endpoint_ref": req.EndpointRef,
			"cleanup_action_id": cleanupID, "attempts": attempts, "escalation": "operator_review_required",
		}
		_ = s.appendEvent(ctx, req.RunID, req.NodeID, "cleanup_failed", escalation)
		return Result{
			Action: action.Name, Status: status, AttackStepID: attackStepID,
			CleanupActionID: cleanupID, AttestationJSON: attestation,
		}, fmt.Errorf("%w: action %s restore not verified after %d attempts", ErrCleanupFailed, action.Name, attempts)
	}
	return Result{
		Action: action.Name, Status: status, AttackStepID: attackStepID,
		CleanupActionID: cleanupID, AttestationJSON: attestation,
	}, nil
}
