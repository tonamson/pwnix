package stealth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/inteltools"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

var (
	ErrUnsupportedAction = errors.New("stealth: unsupported action")
	ErrActionDenied      = errors.New("stealth: action denied by campaign profile")
	ErrApprovalRequired  = errors.New("stealth: step-up approval required")
	ErrActionFailed      = errors.New("stealth: action execution failed")
	ErrRestoreFailed     = errors.New("stealth: restore/cleanup failed")
	ErrInvalidRequest    = errors.New("stealth: invalid request")
)

var validStealthIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type Profile struct {
	EngagementID   string   `json:"engagement_id"`
	ActionClasses  []string `json:"action_classes"`
	AllowedActions []Action `json:"allowed_actions"`
	AutoApproval   bool     `json:"auto_approval"`
	RequireRestore bool     `json:"require_restore"`
}

func (p Profile) Validate() error {
	if !validStealthIDRE.MatchString(p.EngagementID) {
		return fmt.Errorf("%w: engagement_id invalid", ErrInvalidRequest)
	}
	hasStealthClass := false
	for _, class := range p.ActionClasses {
		if class == domain.APTActionClassStealthEvasion {
			hasStealthClass = true
		}
	}
	if !hasStealthClass {
		return fmt.Errorf("%w: autonomous profile action_classes must include %s", ErrActionDenied, domain.APTActionClassStealthEvasion)
	}
	if len(p.AllowedActions) == 0 || len(p.AllowedActions) > len(catalog) {
		return fmt.Errorf("%w: profile allowed_actions invalid", ErrActionDenied)
	}
	seen := map[Action]bool{}
	for _, action := range p.AllowedActions {
		if _, ok := LookupAction(action); !ok {
			return fmt.Errorf("%w: unknown action %q", ErrUnsupportedAction, action)
		}
		if seen[action] {
			return fmt.Errorf("%w: duplicate action %q", ErrInvalidRequest, action)
		}
		seen[action] = true
	}
	return nil
}

func (p Profile) Allows(action Action) bool {
	if err := p.Validate(); err != nil {
		return false
	}
	for _, allowed := range p.AllowedActions {
		if allowed == action {
			return true
		}
	}
	return false
}

type Request struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	TargetID     string `json:"target_id"`
	SessionID    string `json:"session_id"`
	ImplantID    string `json:"implant_id,omitempty"`
	Platform     string `json:"platform"`
	Action       Action `json:"action"`
	Restore      bool   `json:"restore,omitempty"`
	ApprovalID   string `json:"approval_id,omitempty"`
}

func validateStealthRequest(req Request) (ActionSpec, string, error) {
	for _, id := range []string{req.EngagementID, req.RunID, req.TargetID, req.SessionID} {
		if !validStealthIDRE.MatchString(id) {
			return ActionSpec{}, "", fmt.Errorf("%w: required id is invalid", ErrInvalidRequest)
		}
	}
	if req.ImplantID != "" && !validStealthIDRE.MatchString(req.ImplantID) {
		return ActionSpec{}, "", fmt.Errorf("%w: implant_id invalid", ErrInvalidRequest)
	}
	platform := strings.ToLower(strings.TrimSpace(req.Platform))
	switch platform {
	case "windows", "linux", "darwin":
	default:
		return ActionSpec{}, "", fmt.Errorf("%w: platform %q", ErrUnsupportedPlatform, req.Platform)
	}
	spec, ok := LookupAction(req.Action)
	if !ok {
		return ActionSpec{}, "", fmt.Errorf("%w: %q", ErrUnsupportedAction, req.Action)
	}
	if !specSupportsPlatform(spec, platform) {
		return ActionSpec{}, "", fmt.Errorf("%w: action %s on %s", ErrUnsupportedPlatform, spec.Action, platform)
	}
	if req.ApprovalID != "" && (len(req.ApprovalID) > 128 || strings.ContainsAny(req.ApprovalID, " \t\r\n\x00")) {
		return ActionSpec{}, "", fmt.Errorf("%w: approval_id invalid", ErrInvalidRequest)
	}
	return spec, platform, nil
}

type ApprovalRequest struct {
	EngagementID    string `json:"engagement_id"`
	RunID           string `json:"run_id"`
	TargetID        string `json:"target_id"`
	SessionID       string `json:"session_id"`
	Action          Action `json:"action"`
	TechniqueID     string `json:"technique_id"`
	Platform        string `json:"platform"`
	RestoreRequired bool   `json:"restore_required"`
}

type ApprovalFunc func(ctx context.Context, req ApprovalRequest) error

type CommandRequest struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	TargetID     string `json:"target_id"`
	SessionID    string `json:"session_id"`
	ImplantID    string `json:"implant_id,omitempty"`
	Platform     string `json:"platform"`
	Action       Action `json:"action"`
	TechniqueID  string `json:"technique_id"`
	Phase        string `json:"phase"` // apply|restore
	RestoreMode  string `json:"restore_mode,omitempty"`
	ApprovalID   string `json:"approval_id,omitempty"`
	ApprovalMode string `json:"approval_mode"`
	Elevation    bool   `json:"elevation_required"`
}

type CommandResult struct {
	ExitCode        int    `json:"exit_code"`
	Output          string `json:"output,omitempty"`
	EvidenceRef     string `json:"evidence_ref,omitempty"`
	AttestationJSON string `json:"attestation_json,omitempty"`
}

// Executor maps one fixed allowlisted action/restore phase to the assigned
// target WinRM/session/implant. No arbitrary command/argv is accepted.
type Executor interface {
	ExecuteStealth(ctx context.Context, req CommandRequest) (CommandResult, error)
}

type Metrics struct {
	Action           Action `json:"action"`
	TechniqueID      string `json:"technique_id"`
	Platform         string `json:"platform"`
	Status           string `json:"status"`
	ExitCode         int    `json:"exit_code"`
	RestoreAttempted bool   `json:"restore_attempted"`
	RestoreExitCode  int    `json:"restore_exit_code"`
	ApprovalMode     string `json:"approval_mode"`
	ArtifactID       string `json:"artifact_id,omitempty"`
	RecordID         string `json:"record_id,omitempty"`
}

func (m Metrics) Validate() error {
	spec, ok := LookupAction(m.Action)
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnsupportedAction, m.Action)
	}
	if m.TechniqueID != spec.TechniqueID {
		return fmt.Errorf("%w: technique mismatch", ErrInvalidRequest)
	}
	platform := strings.ToLower(strings.TrimSpace(m.Platform))
	if !specSupportsPlatform(spec, platform) {
		return fmt.Errorf("%w: metrics platform invalid", ErrUnsupportedPlatform)
	}
	switch m.Status {
	case "applied", "reverted", "failed":
	default:
		return fmt.Errorf("%w: metrics status invalid", ErrInvalidRequest)
	}
	if m.ExitCode < 0 || m.ExitCode > 255 || m.RestoreExitCode < 0 || m.RestoreExitCode > 255 {
		return fmt.Errorf("%w: metrics exit code invalid", ErrInvalidRequest)
	}
	if m.ApprovalMode != "auto" && m.ApprovalMode != "step_up" {
		return fmt.Errorf("%w: metrics approval mode invalid", ErrInvalidRequest)
	}
	if m.RestoreAttempted && !spec.RequiresRestore {
		return fmt.Errorf("%w: restore attempted for non-restorable action", ErrInvalidRequest)
	}
	for _, id := range []string{m.ArtifactID, m.RecordID} {
		if id != "" && !validStealthIDRE.MatchString(id) {
			return fmt.Errorf("%w: metrics id invalid", ErrInvalidRequest)
		}
	}
	return nil
}

type Result struct {
	Metrics               Metrics
	Output                string
	AttestationJSON       string
	AttestationArtifactID string
	RecordID              string
	ApprovalID            string
}

type Service struct {
	Executor  Executor
	Store     *store.Store
	Recorder  *attack.Recorder
	Artifacts *artifacts.Store
	Redactor  *vault.Redactor
	Now       func() time.Time
}

func NewService(exec Executor, st *store.Store, now func() time.Time) (*Service, error) {
	if exec == nil {
		return nil, errors.New("stealth: executor is required")
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Service{Executor: exec, Store: st, Now: now}, nil
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) sanitize(text string, max int) string {
	red := vault.NewRedactor()
	if s != nil && s.Redactor != nil {
		red = s.Redactor.Clone()
	}
	out := red.RedactString(text)
	out = inteltools.RedactText(out)
	out = strings.ReplaceAll(out, "\x00", "")
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out
}

func newStealthRecordID() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "stealth_" + hex.EncodeToString(buf), nil
}

func (s *Service) runWithContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (s *Service) recordRow(ctx context.Context, req Request, status, approvalID, artifactID string) (string, error) {
	if s == nil || s.Store == nil {
		return "", nil
	}
	existing, err := s.Store.ListAPTPersistenceRecordsByEngagement(ctx, req.EngagementID)
	_ = existing
	if err != nil {
		// Only persistence list helper is irrelevant; ignore lookup and create row.
	}
	id, err := newStealthRecordID()
	if err != nil {
		return "", err
	}
	now := s.now()
	row := domain.APTStealthAction{
		ID: id, EngagementID: req.EngagementID, ImplantID: req.ImplantID,
		Class: domain.APTActionClassStealthEvasion, Action: string(req.Action),
		Status: status, ApprovalID: approvalID, ArtifactID: artifactID,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.CreateAPTStealthAction(ctx, row); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Service) appendEvent(ctx context.Context, req Request, metrics Metrics, recordID string) {
	if s == nil || s.Store == nil {
		return
	}
	payload := map[string]any{
		"action": string(metrics.Action), "technique_id": metrics.TechniqueID,
		"platform": metrics.Platform, "status": metrics.Status,
		"exit_code": metrics.ExitCode, "restore_attempted": metrics.RestoreAttempted,
		"restore_exit_code": metrics.RestoreExitCode, "approval_mode": metrics.ApprovalMode,
		"record_id": recordID, "artifact_id": metrics.ArtifactID,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	var runID *string
	if req.RunID != "" {
		rid := req.RunID
		runID = &rid
	}
	_, _ = s.Store.AppendEvent(ctx, domain.Event{
		RunID: runID, Ts: s.now(), Kind: "m12_stealth_action", ActorType: "operator",
		ActorID: "m12-stealth", NodeID: req.TargetID, PayloadJSON: string(raw),
	})
}

// Run executes one fixed allowlisted stealth action after profile/approval
// enforcement, performs optional/required restore, persists attestation/evidence
// and emits metadata-only audit events.
func (s *Service) Run(ctx context.Context, req Request, profile Profile, approve ApprovalFunc) (Result, error) {
	ctx = s.runWithContext(ctx)
	if s == nil || s.Executor == nil {
		return Result{}, errors.New("stealth: service executor is not configured")
	}
	spec, platform, err := validateStealthRequest(req)
	if err != nil {
		return Result{}, err
	}
	if err := profile.Validate(); err != nil {
		return Result{}, err
	}
	if profile.EngagementID != req.EngagementID {
		return Result{}, fmt.Errorf("%w: profile engagement mismatch", ErrActionDenied)
	}
	if !profile.Allows(spec.Action) {
		return Result{}, fmt.Errorf("%w: action %s not allowed", ErrActionDenied, spec.Action)
	}
	approvalMode := "step_up"
	approvalID := strings.TrimSpace(req.ApprovalID)
	if profile.AutoApproval {
		approvalMode = "auto"
		if approvalID == "" {
			approvalID = "auto"
		}
	} else {
		if approve == nil {
			return Result{}, ErrApprovalRequired
		}
		if err := approve(ctx, ApprovalRequest{
			EngagementID: req.EngagementID, RunID: req.RunID, TargetID: req.TargetID,
			SessionID: req.SessionID, Action: spec.Action, TechniqueID: spec.TechniqueID,
			Platform: platform, RestoreRequired: profile.RequireRestore || req.Restore,
		}); err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrApprovalRequired, err)
		}
		if approvalID == "" {
			approvalID = "step_up"
		}
	}
	metrics := Metrics{
		Action: spec.Action, TechniqueID: spec.TechniqueID, Platform: platform,
		Status: "failed", ApprovalMode: approvalMode,
	}
	applyReq := CommandRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, TargetID: req.TargetID,
		SessionID: req.SessionID, ImplantID: req.ImplantID, Platform: platform,
		Action: spec.Action, TechniqueID: spec.TechniqueID, Phase: "apply",
		ApprovalID: approvalID, ApprovalMode: approvalMode, Elevation: spec.RequiresElevation,
	}
	appres, applyErr := s.Executor.ExecuteStealth(ctx, applyReq)
	output := s.sanitize(appres.Output, 4096)
	if applyErr != nil || appres.ExitCode != 0 {
		metrics.ExitCode = appres.ExitCode
		if applyErr != nil {
			metrics.ExitCode = 1
		}
		rowID, rerr := s.recordRow(ctx, req, "failed", approvalID, "")
		if rerr != nil {
			return Result{Metrics: metrics, Output: output}, rerr
		}
		metrics.RecordID = rowID
		s.appendEvent(ctx, req, metrics, rowID)
		if applyErr != nil {
			return Result{Metrics: metrics, Output: output, RecordID: rowID, ApprovalID: approvalID}, fmt.Errorf("%w: %v", ErrActionFailed, applyErr)
		}
		return Result{Metrics: metrics, Output: output, RecordID: rowID, ApprovalID: approvalID}, ErrActionFailed
	}
	metrics.ExitCode = 0
	status := "applied"
	restoreAttempted := false
	restoreExit := 0
	restoreRequired := profile.RequireRestore || req.Restore
	if restoreRequired {
		plan, planErr := RestorePlanFor(spec.Action, platform)
		if planErr != nil {
			rowID, _ := s.recordRow(ctx, req, "failed", approvalID, "")
			metrics.RecordID = rowID
			return Result{Metrics: metrics, Output: output, RecordID: rowID, ApprovalID: approvalID}, planErr
		}
		restoreAttempted = true
		restoreOutput := ""
		for _, step := range plan.Steps {
			restoreReq := CommandRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, TargetID: req.TargetID,
				SessionID: req.SessionID, ImplantID: req.ImplantID, Platform: platform,
				Action: step.Action, TechniqueID: step.TechniqueID, Phase: "restore",
				RestoreMode: step.RestoreMode, ApprovalID: approvalID, ApprovalMode: approvalMode,
				Elevation: step.RequiresElevation,
			}
			rres, rerr := s.Executor.ExecuteStealth(ctx, restoreReq)
			restoreOutput += s.sanitize(rres.Output, 2048)
			restoreExit = rres.ExitCode
			if rerr != nil || rres.ExitCode != 0 {
				metrics.RestoreAttempted = true
				metrics.RestoreExitCode = restoreExit
				if rerr != nil {
					metrics.RestoreExitCode = 1
				}
				output = s.sanitize(output+" "+restoreOutput, 4096)
				rowID, _ := s.recordRow(ctx, req, "failed", approvalID, "")
				metrics.RecordID = rowID
				s.appendEvent(ctx, req, metrics, rowID)
				if rerr != nil {
					return Result{Metrics: metrics, Output: output, RecordID: rowID, ApprovalID: approvalID}, fmt.Errorf("%w: %v", ErrRestoreFailed, rerr)
				}
				return Result{Metrics: metrics, Output: output, RecordID: rowID, ApprovalID: approvalID}, ErrRestoreFailed
			}
		}
		status = "reverted"
		output = s.sanitize(output+" "+restoreOutput, 4096)
	}
	metrics.Status = status
	metrics.RestoreAttempted = restoreAttempted
	metrics.RestoreExitCode = restoreExit
	attestation := map[string]any{
		"action": string(spec.Action), "technique_id": spec.TechniqueID, "platform": platform,
		"status": status, "exit_code": metrics.ExitCode,
		"restore_attempted": restoreAttempted, "restore_exit_code": restoreExit,
		"approval_mode": approvalMode, "output": output,
	}
	attBytes, err := json.Marshal(attestation)
	if err != nil {
		return Result{Metrics: metrics, Output: output, ApprovalID: approvalID}, err
	}
	attSan := s.sanitize(string(attBytes), 16<<10)
	attArtifactID := ""
	if s.Artifacts != nil {
		art, aerr := s.Artifacts.Put(ctx, req.RunID, "m12_stealth_attestation:"+string(spec.Action), domain.ArtifactGenerated, "application/json", []byte(attSan))
		if aerr != nil {
			return Result{Metrics: metrics, Output: output, ApprovalID: approvalID}, aerr
		}
		attArtifactID = art.ID
		metrics.ArtifactID = attArtifactID
	}
	rowID, err := s.recordRow(ctx, req, status, approvalID, attArtifactID)
	if err != nil {
		return Result{Metrics: metrics, Output: output, ApprovalID: approvalID}, err
	}
	metrics.RecordID = rowID
	s.appendEvent(ctx, req, metrics, rowID)
	return Result{
		Metrics: metrics, Output: output, AttestationJSON: attSan,
		AttestationArtifactID: attArtifactID, RecordID: rowID, ApprovalID: approvalID,
	}, nil
}
