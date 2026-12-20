package campaign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/notify"
	"pwnix/internal/platform"
	"pwnix/internal/platformapp"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// V4 platform lab chain handler (Task 13).
//
// Platform labs reuse the V3 campaign_labs table, lab replay job and trigger
// notifier. A PlatformLabSpec is persisted in campaign_labs.spec_json;
// chain state, evidence IDs, impact proof IDs and cleanup/live-promotion
// attestation are persisted in campaign_labs.runtime_refs_json with stable
// IDs/codes/counts only. Raw target proof is captured encrypted through the
// Task 5 evidence store and never enters events, triggers or Telegram.
const (
	PlatformLabKindMobile  = "mobile"
	PlatformLabKindDesktop = "desktop"
	PlatformLabKindIAP     = "iap"
	PlatformLabKindXenForo = "xenforo"

	PlatformChainStatusPlanned  = "planned"
	PlatformChainStatusRunning  = "running"
	PlatformChainStatusVerified = "verified"
	PlatformChainStatusFailed   = "failed"
	PlatformChainStatusSkipped  = "skipped"
	PlatformChainStatusStopped  = "stopped"

	PlatformStepRoleExploit  = "exploit"
	PlatformStepRoleVerifier = "verifier"

	PlatformApprovalLivePromotion = "live_promotion"

	platformLabMaxSteps       = 32
	platformLabMaxGoals       = 16
	platformLabMaxOpsecBytes  = 4096
	platformLabMaxExpectBytes = 512
	platformLabCleanupTimeout = 5 * time.Second
)

var (
	platformSafeIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	platformSafeTokenPattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	platformSafeProfilePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	platformSafeIdentifierPat  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

// PlatformLabSpec is the declarative chain definition for a V4 platform lab.
// It is persisted canonically in campaign_labs.spec_json.
type PlatformLabSpec struct {
	Kind          string    `json:"kind"`
	TargetID      string    `json:"target_id,omitempty"`
	AppArtifactID string    `json:"app_artifact_id,omitempty"`
	Profile       string    `json:"profile,omitempty"`
	IAPFixtureID  string    `json:"iap_fixture_id,omitempty"`
	Steps         []LabStep `json:"steps,omitempty"`
	RequiredGoals []string  `json:"required_goals,omitempty"`
}

// LabStep is one deterministic role step in a platform lab chain. Roles are
// limited to exploit and verifier; the verifier role is always sequenced after
// the exploit role and independently checks server-side proof.
type LabStep struct {
	Role         string `json:"role"`
	Tool         string `json:"tool,omitempty"`
	Action       string `json:"action,omitempty"`
	ScriptID     string `json:"script_id,omitempty"`
	FlowID       string `json:"flow_id,omitempty"`
	EvidenceKind string `json:"evidence_kind,omitempty"`
	Expect       string `json:"expect,omitempty"`
}

// PlatformChain is the persisted V4 platform lab chain view.
type PlatformChain struct {
	LabID        string          `json:"lab_id"`
	EngagementID string          `json:"engagement_id"`
	Spec         PlatformLabSpec `json:"spec"`
	Status       string          `json:"status"`
}

// ChainResult is the deterministic replay outcome. EvidenceIDs reference
// encrypted target-evidence rows; ImpactProofIDs reference verified
// impact_proofs rows. FailureCode is a canonical platform code (or empty).
type ChainResult struct {
	Status         string   `json:"status"`
	EvidenceIDs    []string `json:"evidence_ids"`
	ImpactProofIDs []string `json:"impact_proof_ids"`
	FailureCode    string   `json:"failure_code,omitempty"`
}

// PlatformEvidenceOutput is a server-side raw proof value returned by a
// platform step runner for encrypted target-evidence capture.
type PlatformEvidenceOutput struct {
	Kind          domain.EvidenceKind
	Raw           []byte
	Encoding      string
	CaptureSource string
	ArtifactID    string
	ScopeRef      string
	ApprovalID    string
	FindingID     string
	RunID         string
	NodeID        string
}

// PlatformProofOutput is the server-side before/after proof emitted by an
// exploit/verifier step. EvidenceIDs may be omitted to bind the evidence
// captured by the same step; raw values are never placed in events.
type PlatformProofOutput struct {
	Goal        domain.ImpactGoalV4
	Kind        string
	TargetRef   string
	BeforeJSON  string
	AfterJSON   string
	ProofSHA256 string
	Query       string
	EvidenceIDs []string
}

// PlatformStepResult is the outcome of one deterministic lab step. Summary is
// a safe operator-facing summary and is redacted before persistence.
type PlatformStepResult struct {
	Passed      bool
	FailureCode string
	Summary     string
	Evidence    []PlatformEvidenceOutput
	Proofs      []PlatformProofOutput
	EvidenceIDs []string
}

// PlatformStepRequest describes one step handed to the configured runner.
type PlatformStepRequest struct {
	Chain     PlatformChain
	Lab       domain.CampaignLab
	StepIndex int
	Step      LabStep
}

// PlatformStepRunner executes one deterministic lab step. Production wiring
// uses the existing isolated lab adapters; tests inject a fake runner. A
// runner must return real server-side proof values for verified outcomes.
type PlatformStepRunner interface {
	RunPlatformStep(ctx context.Context, req PlatformStepRequest) (PlatformStepResult, error)
}

// PlatformStepRunnerFunc adapts a function to PlatformStepRunner.
type PlatformStepRunnerFunc func(ctx context.Context, req PlatformStepRequest) (PlatformStepResult, error)

func (f PlatformStepRunnerFunc) RunPlatformStep(ctx context.Context, req PlatformStepRequest) (PlatformStepResult, error) {
	return f(ctx, req)
}

// PlatformLabCleaner removes lab containers/fixtures and destroys session CA
// state. Cleanup errors are never silent: they are recorded in the cleanup
// attestation and returned to the caller.
type PlatformLabCleaner interface {
	CleanupPlatformLab(ctx context.Context, chain PlatformChain) error
}

// PlatformChainHandler owns V4 platform lab chain start/replay/live promotion
// on top of the V3 campaign lab store and trigger notifier.
type PlatformChainHandler struct {
	Store         *store.Store
	Evidence      *evidence.Store
	EvidenceStore *evidence.Store
	Notifier      Notifier
	Redactor      *vault.Redactor
	Runner        PlatformStepRunner
	Cleaner       PlatformLabCleaner
	Coverage      *CoverageService
	Now           func() time.Time
	NewID         func() string

	// EngagementID optionally binds the handler to one engagement. When empty
	// Start resolves the engagement from the spec's target/artifact/fixture.
	EngagementID string
	// ScopeRef/ApprovalID/ArtifactID are optional defaults for server-side
	// target evidence capture; step outputs may override them.
	ScopeRef         string
	ApprovalID       string
	ArtifactID       string
	CapabilitySource platform.CapabilitySource
}

type platformChainState struct {
	ChainStatus      string                     `json:"chain_status"`
	EvidenceIDs      []string                   `json:"evidence_ids,omitempty"`
	ImpactProofIDs   []string                   `json:"impact_proof_ids,omitempty"`
	FailureCode      string                     `json:"failure_code,omitempty"`
	SpecHash         string                     `json:"spec_hash,omitempty"`
	CleanupStatus    string                     `json:"cleanup_status,omitempty"`
	CleanupErrorCode string                     `json:"cleanup_error_code,omitempty"`
	LivePromotion    *platformLivePromotionInfo `json:"live_promotion,omitempty"`
}

type platformLivePromotionInfo struct {
	GrantedAt       string `json:"granted_at,omitempty"`
	OperatorID      string `json:"operator_id,omitempty"`
	ApprovalID      string `json:"approval_id,omitempty"`
	OpsecPlanSHA256 string `json:"opsec_plan_sha256,omitempty"`
}

// ValidPlatformLabKind reports whether kind is a V4 platform lab kind.
func ValidPlatformLabKind(kind string) bool {
	switch strings.TrimSpace(kind) {
	case PlatformLabKindMobile, PlatformLabKindDesktop, PlatformLabKindIAP, PlatformLabKindXenForo:
		return true
	}
	return false
}

// ValidatePlatformLabSpec validates a platform lab chain spec fail-closed.
func ValidatePlatformLabSpec(spec PlatformLabSpec) error {
	if !ValidPlatformLabKind(spec.Kind) {
		return fmt.Errorf("platform lab kind must be one of %s, %s, %s, or %s",
			PlatformLabKindMobile, PlatformLabKindDesktop, PlatformLabKindIAP, PlatformLabKindXenForo)
	}
	if spec.Kind != strings.TrimSpace(spec.Kind) {
		return errors.New("platform lab kind must not have surrounding whitespace")
	}
	if err := validatePlatformOptionalID("target_id", spec.TargetID); err != nil {
		return err
	}
	if err := validatePlatformOptionalID("app_artifact_id", spec.AppArtifactID); err != nil {
		return err
	}
	if err := validatePlatformOptionalID("iap_fixture_id", spec.IAPFixtureID); err != nil {
		return err
	}
	if spec.Profile != "" {
		if !platformSafeProfilePattern.MatchString(spec.Profile) {
			return fmt.Errorf("platform lab profile %q is invalid", spec.Profile)
		}
		if _, ok := (&platformapp.ProfileRegistry{}).Get(spec.Profile); !ok {
			return fmt.Errorf("platform lab profile %q is not a known lazy lab profile", spec.Profile)
		}
	}
	if len(spec.Steps) > platformLabMaxSteps {
		return fmt.Errorf("platform lab steps exceed %d entries", platformLabMaxSteps)
	}
	for i, step := range spec.Steps {
		if err := validatePlatformLabStep(i, step); err != nil {
			return err
		}
	}
	if len(spec.RequiredGoals) > platformLabMaxGoals {
		return fmt.Errorf("platform lab required_goals exceed %d entries", platformLabMaxGoals)
	}
	seenGoals := map[string]struct{}{}
	for i, raw := range spec.RequiredGoals {
		goal := domain.ImpactGoalV4(strings.TrimSpace(raw))
		if !goal.Valid() || raw != strings.TrimSpace(raw) {
			return fmt.Errorf("platform lab required_goals[%d] is not a valid V4 impact goal", i)
		}
		if _, dup := seenGoals[string(goal)]; dup {
			return fmt.Errorf("platform lab required_goals contains duplicate goal %q", goal)
		}
		seenGoals[string(goal)] = struct{}{}
	}
	return nil
}

func validatePlatformOptionalID(field, value string) error {
	if value == "" {
		return nil
	}
	if !platformSafeIDPattern.MatchString(value) {
		return fmt.Errorf("platform lab %s is invalid", field)
	}
	return nil
}

func validatePlatformLabStep(index int, step LabStep) error {
	role := strings.TrimSpace(strings.ToLower(step.Role))
	if step.Role != role {
		return fmt.Errorf("platform lab steps[%d].role must be lowercase", index)
	}
	switch role {
	case PlatformStepRoleExploit, PlatformStepRoleVerifier:
	default:
		return fmt.Errorf("platform lab steps[%d].role must be %s or %s", index, PlatformStepRoleExploit, PlatformStepRoleVerifier)
	}
	if step.Tool != "" {
		if !platformSafeTokenPattern.MatchString(step.Tool) {
			return fmt.Errorf("platform lab steps[%d].tool is invalid", index)
		}
		if strings.Contains(step.Tool, "live") || strings.Contains(step.Tool, "shell") {
			return fmt.Errorf("platform lab steps[%d].tool targets a live/shell action", index)
		}
	}
	for field, value := range map[string]string{
		"action":    step.Action,
		"script_id": step.ScriptID,
		"flow_id":   step.FlowID,
		"expect":    step.Expect,
	} {
		if err := validatePlatformText(value, platformLabMaxExpectBytes); err != nil {
			return fmt.Errorf("platform lab steps[%d].%s: %w", index, field, err)
		}
	}
	for field, value := range map[string]string{"script_id": step.ScriptID, "flow_id": step.FlowID, "action": step.Action} {
		if value != "" && !platformSafeIdentifierPat.MatchString(value) {
			return fmt.Errorf("platform lab steps[%d].%s is invalid", index, field)
		}
	}
	if step.EvidenceKind != "" && !domain.EvidenceKind(step.EvidenceKind).ValidTargetEvidenceKind() {
		return fmt.Errorf("platform lab steps[%d].evidence_kind %q is not an authorized target evidence kind", index, step.EvidenceKind)
	}
	return nil
}

func validatePlatformText(value string, max int) error {
	if value == "" {
		return nil
	}
	if len(value) > max || !utf8.ValidString(value) {
		return fmt.Errorf("value is invalid or exceeds %d bytes", max)
	}
	for _, r := range value {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return errors.New("value contains a control character")
		}
	}
	return nil
}

// ParsePlatformLabSpec strictly decodes and validates a persisted platform
// lab spec JSON object. Unknown fields and trailing data fail closed.
func ParsePlatformLabSpec(raw string) (PlatformLabSpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return PlatformLabSpec{}, errors.New("platform lab spec is required")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var spec PlatformLabSpec
	if err := dec.Decode(&spec); err != nil {
		return PlatformLabSpec{}, fmt.Errorf("platform lab spec is invalid: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return PlatformLabSpec{}, errors.New("platform lab spec contains trailing JSON data")
		}
		return PlatformLabSpec{}, fmt.Errorf("platform lab spec contains trailing data: %w", err)
	}
	if err := ValidatePlatformLabSpec(spec); err != nil {
		return PlatformLabSpec{}, err
	}
	return spec, nil
}

// MarshalPlatformLabSpec encodes a validated platform lab spec canonically.
func MarshalPlatformLabSpec(spec PlatformLabSpec) (string, error) {
	if err := ValidatePlatformLabSpec(spec); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(spec); err != nil {
		return "", fmt.Errorf("platform lab spec encode: %w", err)
	}
	return strings.TrimSpace(buf.String()), nil
}

func (h *PlatformChainHandler) now() time.Time {
	if h != nil && h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func (h *PlatformChainHandler) newID() string {
	if h != nil && h.NewID != nil {
		if id := strings.TrimSpace(h.NewID()); id != "" {
			return id
		}
	}
	return uuid.NewString()
}

func (h *PlatformChainHandler) redactor() *vault.Redactor {
	if h != nil && h.Redactor != nil {
		return h.Redactor
	}
	return vault.NewRedactor()
}

func (h *PlatformChainHandler) evidenceStore() *evidence.Store {
	if h == nil {
		return nil
	}
	if h.Evidence != nil {
		return h.Evidence
	}
	return h.EvidenceStore
}

func (h *PlatformChainHandler) coverageService() *CoverageService {
	if h == nil || h.Store == nil {
		return nil
	}
	if h.Coverage != nil {
		cp := *h.Coverage
		if cp.Store == nil {
			cp.Store = h.Store
		}
		if cp.Now == nil {
			cp.Now = h.Now
		}
		if cp.Redactor == nil {
			cp.Redactor = h.redactor()
		}
		return &cp
	}
	return &CoverageService{Store: h.Store, Now: h.Now, Redactor: h.redactor()}
}

func platformPersistenceContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent != nil && parent.Err() == nil {
		return parent, func() {}
	}
	base := context.Background()
	if parent != nil {
		base = context.WithoutCancel(parent)
	}
	return context.WithTimeout(base, platformLabCleanupTimeout)
}

func platformSafeCode(err error) string {
	if err == nil {
		return ""
	}
	if code := platform.Code(err); code != "" {
		return code
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "context_canceled"
	}
	return platform.CodeLabReplayUnavailable
}

func platformSpecHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Start validates and persists a V4 platform lab chain in campaign_labs.
func (h *PlatformChainHandler) Start(ctx context.Context, spec PlatformLabSpec) (PlatformChain, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return PlatformChain{}, err
	}
	if h == nil || h.Store == nil {
		return PlatformChain{}, platform.NewError(platform.CodeLabReplayUnavailable, "platform lab store is not configured")
	}
	if err := ValidatePlatformLabSpec(spec); err != nil {
		return PlatformChain{}, platform.Wrap(platform.CodeLabReplayUnavailable, err, "invalid platform lab spec")
	}
	engagementID, err := h.resolveEngagementID(ctx, spec)
	if err != nil {
		return PlatformChain{}, err
	}
	if _, err := h.Store.GetEngagement(ctx, engagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return PlatformChain{}, platform.Errorf(platform.CodeLabReplayUnavailable, "engagement %q was not found", engagementID)
		}
		return PlatformChain{}, err
	}
	if err := h.validateSpecBindings(ctx, engagementID, spec); err != nil {
		return PlatformChain{}, err
	}
	rawSpec, err := MarshalPlatformLabSpec(spec)
	if err != nil {
		return PlatformChain{}, platform.Wrap(platform.CodeLabReplayUnavailable, err, "invalid platform lab spec")
	}
	now := h.now()
	labID := h.newID()
	state := platformChainState{
		ChainStatus: PlatformChainStatusPlanned,
		SpecHash:    platformSpecHash(rawSpec),
	}
	refsJSON, err := json.Marshal(state)
	if err != nil {
		return PlatformChain{}, fmt.Errorf("platform lab state encode: %w", err)
	}
	if len(spec.RequiredGoals) > 0 {
		goals := make([]domain.ImpactGoalV4, 0, len(spec.RequiredGoals))
		for _, goal := range spec.RequiredGoals {
			goals = append(goals, domain.ImpactGoalV4(goal))
		}
		if err := h.coverageService().AddPlatformGoals(ctx, engagementID, goals); err != nil {
			return PlatformChain{}, platform.Wrap(platform.CodeLabReplayUnavailable, err, "platform lab required goals could not be recorded")
		}
	}
	lab := domain.CampaignLab{
		ID:                  labID,
		EngagementID:        engagementID,
		PlanID:              "",
		SourceArtifactID:    spec.AppArtifactID,
		Status:              domain.LabPlanned,
		SpecJSON:            rawSpec,
		CredentialsRefsJSON: "[]",
		RuntimeRefsJSON:     string(refsJSON),
		EvidenceRefsJSON:    "[]",
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if err := h.Store.CreateCampaignLab(ctx, lab); err != nil {
		return PlatformChain{}, err
	}
	_ = h.appendPlatformAuditEvent(ctx, notify.EventPlatformLabCreated, lab, map[string]any{
		"lab_id":        lab.ID,
		"engagement_id": lab.EngagementID,
		"kind":          spec.Kind,
		"profile":       spec.Profile,
		"step_count":    len(spec.Steps),
		"goal_count":    len(spec.RequiredGoals),
		"status":        PlatformChainStatusPlanned,
	})
	return PlatformChain{LabID: lab.ID, EngagementID: engagementID, Spec: spec, Status: PlatformChainStatusPlanned}, nil
}

func (h *PlatformChainHandler) resolveEngagementID(ctx context.Context, spec PlatformLabSpec) (string, error) {
	if id := strings.TrimSpace(h.EngagementID); id != "" {
		return id, nil
	}
	if spec.TargetID != "" {
		target, err := h.Store.GetPlatformTarget(ctx, spec.TargetID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return "", platform.Errorf(platform.CodeLabReplayUnavailable, "platform target %q was not found", spec.TargetID)
			}
			return "", err
		}
		return target.EngagementID, nil
	}
	if spec.AppArtifactID != "" {
		app, err := h.Store.GetAppArtifact(ctx, spec.AppArtifactID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return "", platform.Errorf(platform.CodeLabReplayUnavailable, "app artifact %q was not found", spec.AppArtifactID)
			}
			return "", err
		}
		return app.EngagementID, nil
	}
	if spec.IAPFixtureID != "" {
		fixture, err := h.Store.GetIAPFixture(ctx, spec.IAPFixtureID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return "", platform.Errorf(platform.CodeIAPFixtureUnavailable, "iap fixture %q was not found", spec.IAPFixtureID)
			}
			return "", err
		}
		return fixture.EngagementID, nil
	}
	return "", platform.NewError(platform.CodeLabReplayUnavailable, "platform lab requires an engagement binding")
}

func (h *PlatformChainHandler) validateSpecBindings(ctx context.Context, engagementID string, spec PlatformLabSpec) error {
	if spec.TargetID != "" {
		target, err := h.Store.GetPlatformTarget(ctx, spec.TargetID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return platform.Errorf(platform.CodeScopeDenied, "platform target %q was not found", spec.TargetID)
			}
			return err
		}
		if target.EngagementID != engagementID {
			return platform.Errorf(platform.CodeScopeDenied, "platform target %q belongs to another engagement", spec.TargetID)
		}
	}
	if spec.AppArtifactID != "" {
		app, err := h.Store.GetAppArtifact(ctx, spec.AppArtifactID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q was not found", spec.AppArtifactID)
			}
			return err
		}
		if app.EngagementID != engagementID {
			return platform.Errorf(platform.CodeScopeDenied, "app artifact %q belongs to another engagement", spec.AppArtifactID)
		}
		if app.Status != domain.AppArtifactValidated {
			return platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q is not validated", spec.AppArtifactID)
		}
	}
	if spec.IAPFixtureID != "" {
		fixture, err := h.Store.GetIAPFixture(ctx, spec.IAPFixtureID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return platform.Errorf(platform.CodeIAPFixtureUnavailable, "iap fixture %q was not found", spec.IAPFixtureID)
			}
			return err
		}
		if fixture.EngagementID != engagementID {
			return platform.Errorf(platform.CodeScopeDenied, "iap fixture %q belongs to another engagement", spec.IAPFixtureID)
		}
	}
	return nil
}

func (h *PlatformChainHandler) requireLabEngagement(lab *domain.CampaignLab) error {
	if h == nil || lab == nil {
		return nil
	}
	if bound := strings.TrimSpace(h.EngagementID); bound != "" && lab.EngagementID != bound {
		return platform.Errorf(platform.CodeScopeDenied, "platform lab %q belongs to another engagement", lab.ID)
	}
	return nil
}

// GetPlatformChain loads the persisted chain view for labID.
func (h *PlatformChainHandler) GetPlatformChain(ctx context.Context, labID string) (PlatformChain, error) {
	if h == nil || h.Store == nil {
		return PlatformChain{}, platform.NewError(platform.CodeLabReplayUnavailable, "platform lab store is not configured")
	}
	labPtr, err := h.Store.GetCampaignLab(ctx, strings.TrimSpace(labID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return PlatformChain{}, platform.Errorf(platform.CodeLabReplayUnavailable, "platform lab %q was not found", labID)
		}
		return PlatformChain{}, err
	}
	if err := h.requireLabEngagement(labPtr); err != nil {
		return PlatformChain{}, err
	}
	spec, err := ParsePlatformLabSpec(labPtr.SpecJSON)
	if err != nil {
		return PlatformChain{}, platform.Wrap(platform.CodeLabReplayUnavailable, err, "invalid platform lab spec")
	}
	state := loadPlatformChainState(*labPtr)
	status := state.ChainStatus
	if status == "" {
		status = platformChainStatusFromLab(labPtr.Status)
	}
	return PlatformChain{LabID: labPtr.ID, EngagementID: labPtr.EngagementID, Spec: spec, Status: status}, nil
}

func platformChainStatusFromLab(status domain.LabStatus) string {
	switch status {
	case domain.LabVerified:
		return PlatformChainStatusVerified
	case domain.LabFailed:
		return PlatformChainStatusFailed
	case domain.LabStopped:
		return PlatformChainStatusStopped
	case domain.LabRunning, domain.LabReady, domain.LabBuilding:
		return PlatformChainStatusRunning
	default:
		return PlatformChainStatusPlanned
	}
}

func loadPlatformChainState(lab domain.CampaignLab) platformChainState {
	var state platformChainState
	trimmed := strings.TrimSpace(lab.RuntimeRefsJSON)
	if trimmed != "" {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		_ = dec.Decode(&state)
	}
	return state
}

func (h *PlatformChainHandler) persistChainState(ctx context.Context, lab *domain.CampaignLab, state platformChainState) error {
	if lab == nil {
		return errors.New("platform lab is nil")
	}
	state.EvidenceIDs = uniqueSortedStrings(state.EvidenceIDs)
	state.ImpactProofIDs = uniqueSortedStrings(state.ImpactProofIDs)
	raw, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("platform lab state encode: %w", err)
	}
	lab.RuntimeRefsJSON = string(raw)
	lab.EvidenceRefsJSON = encodePlatformStringArray(state.EvidenceIDs)
	lab.UpdatedAt = h.now()
	return h.Store.UpdateCampaignLab(ctx, *lab)
}

func encodePlatformStringArray(values []string) string {
	if values == nil {
		values = []string{}
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func uniqueSortedStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, value := range in {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, dup := seen[value]; dup {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

// Replay executes the platform lab chain: exploit steps first, then verifier
// steps. A chain is verified only when both roles pass, required impact goals
// have verified target evidence proof rows and cleanup attestation succeeds.
func (h *PlatformChainHandler) Replay(ctx context.Context, id string) (result ChainResult, retErr error) {
	result = ChainResult{Status: PlatformChainStatusFailed, EvidenceIDs: []string{}, ImpactProofIDs: []string{}}
	if ctx == nil {
		ctx = context.Background()
	}
	if h == nil || h.Store == nil {
		return result, platform.NewError(platform.CodeLabReplayUnavailable, "platform lab store is not configured")
	}
	if err := ctx.Err(); err != nil {
		result.FailureCode = "context_canceled"
		return result, err
	}
	labPtr, err := h.Store.GetCampaignLab(ctx, strings.TrimSpace(id))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return result, platform.Errorf(platform.CodeLabReplayUnavailable, "platform lab %q was not found", id)
		}
		return result, err
	}
	lab := *labPtr
	if err := h.requireLabEngagement(&lab); err != nil {
		return result, err
	}
	spec, err := ParsePlatformLabSpec(lab.SpecJSON)
	if err != nil {
		return result, platform.Wrap(platform.CodeLabReplayUnavailable, err, "invalid platform lab spec")
	}
	engagement, err := h.Store.GetEngagement(ctx, lab.EngagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return result, platform.Errorf(platform.CodeScopeDenied, "engagement %q was not found", lab.EngagementID)
		}
		return result, err
	}
	if !engagement.Authorized(h.now()) {
		result.FailureCode = platform.CodeScopeDenied
		return result, platform.Errorf(platform.CodeScopeDenied, "engagement %q is not active or authorization is invalid", lab.EngagementID)
	}
	state := loadPlatformChainState(lab)
	if state.ChainStatus == PlatformChainStatusVerified && len(state.EvidenceIDs) > 0 && len(state.ImpactProofIDs) > 0 {
		result.Status = PlatformChainStatusVerified
		result.EvidenceIDs = append([]string(nil), state.EvidenceIDs...)
		result.ImpactProofIDs = append([]string(nil), state.ImpactProofIDs...)
		if state.CleanupStatus == "succeeded" && state.CleanupErrorCode == "" {
			return result, nil
		}
		// A verified chain without a successful cleanup attestation is not
		// promotable. Retry cleanup before returning the cached result.
		if cleanupErr := h.runPlatformCleanup(ctx, &lab, spec, &result); cleanupErr != nil {
			return result, cleanupErr
		}
		return result, nil
	}

	chain := PlatformChain{LabID: lab.ID, EngagementID: lab.EngagementID, Spec: spec, Status: PlatformChainStatusRunning}
	state.ChainStatus = PlatformChainStatusRunning
	state.FailureCode = ""
	state.EvidenceIDs = []string{}
	state.ImpactProofIDs = []string{}
	state.CleanupStatus = ""
	state.CleanupErrorCode = ""
	lab.Status = domain.LabRunning
	if err := h.persistChainState(ctx, &lab, state); err != nil {
		return result, err
	}
	_ = h.appendPlatformAuditEvent(ctx, notify.EventPlatformLabStarted, lab, map[string]any{
		"lab_id":        lab.ID,
		"engagement_id": lab.EngagementID,
		"kind":          spec.Kind,
		"profile":       spec.Profile,
		"status":        PlatformChainStatusRunning,
	})
	_ = h.emitPlatformTrigger(ctx, lab, spec, domain.TriggerPlatformLabStarted, map[string]any{
		"milestone": notify.EventPlatformLabStarted,
		"status":    PlatformChainStatusRunning,
	})

	cleanupDone := false
	defer func() {
		if cleanupDone {
			return
		}
		cleanupDone = true
		cleanupErr := h.runPlatformCleanup(ctx, &lab, spec, &result)
		if cleanupErr != nil {
			// Cleanup failure is always surfaced; a fail-closed chain must
			// never report success when cleanup could not be attested.
			retErr = cleanupErr
		}
	}()

	// Capability probing is honest and fail-closed: unavailable device/MITM/
	// runtime tiers skip the chain without fabricating success, and cleanup
	// still runs through the deferred attestation.
	skip, skipErr := h.checkRequiredCapabilities(ctx, lab, spec)
	if skip == nil && skipErr != nil {
		code := platform.Code(skipErr)
		if code == "" {
			code = platform.CodeCapabilityProbeFailed
		}
		result = h.failPlatformReplay(ctx, &lab, spec, state, code)
		return result, skipErr
	}
	if skip != nil {
		result.Status = PlatformChainStatusSkipped
		result.FailureCode = platform.CodeCapabilitySkip
		state.ChainStatus = PlatformChainStatusSkipped
		state.FailureCode = platform.CodeCapabilitySkip
		lab.Status = domain.LabStopped
		_ = h.persistChainState(ctx, &lab, state)
		_ = h.appendPlatformAuditEvent(ctx, notify.EventCapabilitySkip, lab, map[string]any{
			"lab_id":                lab.ID,
			"engagement_id":         lab.EngagementID,
			"kind":                  spec.Kind,
			"capability":            string(skip.capability),
			"capability_status":     skip.status,
			"reason":                skip.reason,
			"capability_error_code": skip.errorCode,
			"failure_code":          platform.CodeCapabilitySkip,
		})
		_ = h.emitPlatformTrigger(ctx, lab, spec, domain.TriggerPlatformLabReplayFailed, map[string]any{
			"milestone":    notify.EventCapabilitySkip,
			"status":       PlatformChainStatusSkipped,
			"failure_code": platform.CodeCapabilitySkip,
			"capability":   string(skip.capability),
		})
		return result, skipErr
	}

	if h.Runner == nil {
		result = h.failPlatformReplay(ctx, &lab, spec, state, platform.CodeLabReplayUnavailable)
		return result, platform.NewError(platform.CodeLabReplayUnavailable, "platform lab step runner is not configured")
	}

	exploitIdx, verifierIdx := []int{}, []int{}
	for i, step := range spec.Steps {
		if strings.EqualFold(step.Role, PlatformStepRoleExploit) {
			exploitIdx = append(exploitIdx, i)
		} else if strings.EqualFold(step.Role, PlatformStepRoleVerifier) {
			verifierIdx = append(verifierIdx, i)
		}
	}
	if len(exploitIdx) == 0 {
		result = h.failPlatformReplay(ctx, &lab, spec, state, platform.CodeEvidenceProofRequired)
		return result, nil
	}

	var capturedIDs []string
	var proofCandidates []platformProofCandidate
	exploitPassed := false
	verifierPassed := false

	runStep := func(index int, step LabStep, role string) (ChainResult, bool, error) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			res := h.failPlatformReplay(ctx, &lab, spec, state, "context_canceled")
			return res, false, ctxErr
		}
		req := PlatformStepRequest{Chain: chain, Lab: lab, StepIndex: index, Step: step}
		if role == PlatformStepRoleExploit && spec.Kind == PlatformLabKindIAP && (step.Tool == "iap_server_replay" || step.Tool == "" || strings.Contains(step.Action, "receipt") || strings.Contains(step.Action, "purchase")) {
			_ = h.appendPlatformAuditEvent(ctx, notify.EventIAPReplayStarted, lab, map[string]any{
				"lab_id":        lab.ID,
				"engagement_id": lab.EngagementID,
				"step_index":    index,
				"role":          role,
				"tool":          step.Tool,
				"action":        step.Action,
			})
		}
		stepRes, err := h.Runner.RunPlatformStep(ctx, req)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				res := h.failPlatformReplay(ctx, &lab, spec, state, "context_canceled")
				return res, false, ctxErr
			}
			code := platformSafeCode(err)
			if code == "" || code == platform.CodeLabReplayUnavailable {
				code = platform.CodeLabReplayUnavailable
			}
			res := h.failPlatformReplay(ctx, &lab, spec, state, code)
			detail := h.redactor().RedactString(err.Error())
			if len(detail) > 1024 {
				detail = detail[:1024]
			}
			if code == "context_canceled" {
				return res, false, context.Canceled
			}
			return res, false, platform.Wrap(code, nil, detail)
		}
		if !stepRes.Passed {
			code := strings.TrimSpace(stepRes.FailureCode)
			if !platform.ValidErrorCode(code) {
				code = platform.CodeEvidenceProofRequired
			}
			res := h.failPlatformReplay(ctx, &lab, spec, state, code)
			return res, false, nil
		}
		stepCaptured := []string{}
		for _, evOut := range stepRes.Evidence {
			ev, capErr := h.capturePlatformEvidence(ctx, lab, spec, step, evOut)
			if capErr != nil {
				res := h.failPlatformReplay(ctx, &lab, spec, state, platformSafeCode(capErr))
				return res, false, capErr
			}
			capturedIDs = appendUniqueString(capturedIDs, ev.ID)
			stepCaptured = appendUniqueString(stepCaptured, ev.ID)
			_ = h.appendPlatformAuditEvent(ctx, notify.EventTargetEvidenceCaptured, lab, map[string]any{
				"lab_id":            lab.ID,
				"engagement_id":     lab.EngagementID,
				"evidence_id":       ev.ID,
				"kind":              string(ev.Kind),
				"secret_class":      string(ev.SecretClass),
				"size_bytes":        ev.SizeBytes,
				"plaintext_sha256":  ev.PlaintextSHA256,
				"ciphertext_sha256": ev.CiphertextSHA256,
				"custody_status":    string(ev.Custody),
				"role":              role,
			})
		}
		proofIDs := append([]string(nil), stepRes.EvidenceIDs...)
		for _, proofOut := range stepRes.Proofs {
			ids := append([]string(nil), proofOut.EvidenceIDs...)
			if len(ids) == 0 {
				ids = append(ids, stepCaptured...)
			}
			if len(ids) == 0 && len(proofIDs) > 0 {
				ids = append(ids, proofIDs...)
			}
			if len(ids) == 0 {
				ids = append(ids, capturedIDs...)
			}
			proofCandidates = append(proofCandidates, platformProofCandidate{
				Output:      proofOut,
				EvidenceIDs: uniqueSortedStrings(ids),
				Role:        role,
				StepIndex:   index,
			})
		}
		return ChainResult{}, true, nil
	}

	// Exploit role runs first.
	for _, idx := range exploitIdx {
		step := spec.Steps[idx]
		if res, ok, err := runStep(idx, step, PlatformStepRoleExploit); !ok {
			if err != nil {
				return res, err
			}
			return res, nil
		}
		exploitPassed = true
	}
	if !exploitPassed || len(capturedIDs) == 0 || len(verifierIdx) == 0 {
		result = h.failPlatformReplay(ctx, &lab, spec, state, platform.CodeEvidenceProofRequired)
		return result, nil
	}
	// Verifier role runs only after exploit passes.
	for _, idx := range verifierIdx {
		step := spec.Steps[idx]
		if res, ok, err := runStep(idx, step, PlatformStepRoleVerifier); !ok {
			if err != nil {
				return res, err
			}
			return res, nil
		}
		verifierPassed = true
	}
	if !exploitPassed || !verifierPassed {
		result = h.failPlatformReplay(ctx, &lab, spec, state, platform.CodeEvidenceProofRequired)
		return result, nil
	}
	if len(proofCandidates) == 0 {
		result = h.failPlatformReplay(ctx, &lab, spec, state, platform.CodeEvidenceProofRequired)
		return result, nil
	}

	// Only after the independent verifier role passes do we verify evidence
	// custody and record verified impact proof rows.
	capturedSet := map[string]bool{}
	for _, evID := range capturedIDs {
		capturedSet[evID] = true
	}
	proofIDs := []string{}
	verifiedGoals := map[string]bool{}
	for _, candidate := range proofCandidates {
		proof, evIDs, proofErr := h.recordVerifiedImpactProof(ctx, lab, spec, candidate, capturedSet)
		if proofErr != nil {
			code := platformSafeCode(proofErr)
			if code == "" {
				code = platform.CodeEvidenceProofRequired
			}
			result = h.failPlatformReplay(ctx, &lab, spec, state, code)
			if platform.Code(proofErr) != "" {
				return result, proofErr
			}
			return result, nil
		}
		proofIDs = appendUniqueString(proofIDs, proof.ID)
		for _, evID := range evIDs {
			capturedIDs = appendUniqueString(capturedIDs, evID)
		}
		verifiedGoals[string(proof.Goal)] = true
		if spec.Kind == PlatformLabKindIAP {
			_ = h.appendPlatformAuditEvent(ctx, notify.EventIAPProofRecorded, lab, map[string]any{
				"lab_id":         lab.ID,
				"engagement_id":  lab.EngagementID,
				"proof_id":       proof.ID,
				"goal":           string(proof.Goal),
				"proof_sha256":   proof.ProofSHA256,
				"evidence_count": len(evIDs),
			})
		}
	}
	if len(proofIDs) == 0 {
		result = h.failPlatformReplay(ctx, &lab, spec, state, platform.CodeEvidenceProofRequired)
		return result, nil
	}
	for _, goal := range spec.RequiredGoals {
		if !verifiedGoals[goal] {
			result = h.failPlatformReplay(ctx, &lab, spec, state, platform.CodeEvidenceProofRequired)
			return result, nil
		}
	}

	result.Status = PlatformChainStatusVerified
	result.EvidenceIDs = uniqueSortedStrings(capturedIDs)
	result.ImpactProofIDs = uniqueSortedStrings(proofIDs)
	// Cleanup must succeed before the chain is marked verified/promotable.
	cleanupDone = true
	if cleanupErr := h.runPlatformCleanup(ctx, &lab, spec, &result); cleanupErr != nil {
		state = loadPlatformChainState(lab)
		_ = h.failPlatformReplay(ctx, &lab, spec, state, platform.CodeLabReplayUnavailable)
		result.Status = PlatformChainStatusFailed
		result.FailureCode = platform.CodeLabReplayUnavailable
		return result, cleanupErr
	}
	state = loadPlatformChainState(lab)
	state.ChainStatus = PlatformChainStatusVerified
	state.EvidenceIDs = append([]string(nil), result.EvidenceIDs...)
	state.ImpactProofIDs = append([]string(nil), result.ImpactProofIDs...)
	state.FailureCode = ""
	state.CleanupStatus = "succeeded"
	state.CleanupErrorCode = ""
	lab.Status = domain.LabVerified
	if err := h.persistChainState(ctx, &lab, state); err != nil {
		result.Status = PlatformChainStatusFailed
		result.FailureCode = platform.CodeTargetEvidenceRedactionFailed
		return result, err
	}
	summaryPayload := map[string]any{
		"milestone":      notify.EventPlatformLabReplayPassed,
		"status":         PlatformChainStatusVerified,
		"evidence_count": len(result.EvidenceIDs),
		"proof_count":    len(result.ImpactProofIDs),
		"goal_count":     len(verifiedGoals),
	}
	if len(result.EvidenceIDs) > 0 {
		summaryPayload["evidence_id"] = result.EvidenceIDs[0]
	}
	if len(result.ImpactProofIDs) > 0 {
		if proof, perr := h.Store.GetImpactProof(ctx, result.ImpactProofIDs[0]); perr == nil && proof != nil {
			summaryPayload["proof_sha256"] = proof.ProofSHA256
			summaryPayload["goal"] = string(proof.Goal)
			evID := ""
			if len(proof.EvidenceIDs) > 0 {
				evID = proof.EvidenceIDs[0]
			}
			if evID != "" {
				summaryPayload["evidence_id"] = evID
			}
		}
	}
	_ = h.appendPlatformAuditEvent(ctx, notify.EventPlatformLabReplayPassed, lab, summaryPayload)
	_ = h.emitPlatformTrigger(ctx, lab, spec, domain.TriggerPlatformLabReplayPassed, summaryPayload)
	return result, nil
}

type platformCapabilitySkip struct {
	capability platform.CapabilityName
	status     string
	reason     string
	errorCode  string
}

func (h *PlatformChainHandler) requiredCapabilities(spec PlatformLabSpec) []platform.CapabilityName {
	set := map[platform.CapabilityName]struct{}{}
	add := func(c platform.CapabilityName) { set[c] = struct{}{} }
	if spec.Profile != "" {
		if profile, ok := (&platformapp.ProfileRegistry{}).Get(spec.Profile); ok {
			for _, c := range profile.Requires {
				add(c)
			}
		}
	} else {
		switch spec.Kind {
		case PlatformLabKindMobile:
			add(platform.CapAndroidDevice)
		case PlatformLabKindDesktop:
			add(platform.CapDesktopLab)
		case PlatformLabKindIAP:
			add(platform.CapIAPFixture)
		case PlatformLabKindXenForo:
			add(platform.CapLabReplay)
		}
	}
	for _, step := range spec.Steps {
		switch step.Tool {
		case "adb_action":
			add(platform.CapAndroidDevice)
		case "frida_action", "objection_action":
			add(platform.CapFridaInstrument)
		case "android_ui_action":
			add(platform.CapUIAutomation)
		case "mitm_capture":
			add(platform.CapMITMProxy)
		case "electron_asar_inspect", "electron_cdp_probe", "desktop_native_analyze":
			add(platform.CapDesktopLab)
		case "iap_server_replay":
			add(platform.CapIAPFixture)
		case "lab_xenforo_capture", "lab_xenforo_verify":
			add(platform.CapLabReplay)
		}
		if step.ScriptID != "" {
			add(platform.CapFridaInstrument)
		}
		if step.FlowID != "" {
			add(platform.CapUIAutomation)
		}
		if step.EvidenceKind == string(domain.EvidenceKindSessionToken) && spec.Profile == platformapp.LabProfileAndroidDevice {
			add(platform.CapMITMProxy)
		}
	}
	out := make([]platform.CapabilityName, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (h *PlatformChainHandler) checkRequiredCapabilities(ctx context.Context, lab domain.CampaignLab, spec PlatformLabSpec) (*platformCapabilitySkip, error) {
	required := h.requiredCapabilities(spec)
	if len(required) == 0 {
		return nil, nil
	}
	source := h.CapabilitySource
	if source == nil {
		source = h.Store
	}
	for _, name := range required {
		capability, ok, err := source.Capability(ctx, name)
		if err != nil {
			return nil, platform.Wrap(platform.CodeCapabilityProbeFailed, err, fmt.Sprintf("resolve capability %s", name))
		}
		if ok && capability.Status == platform.CapabilityAvailable {
			continue
		}
		status := string(platform.CapabilityUnavailable)
		reason := fmt.Sprintf("capability %s is not registered", name)
		if ok {
			status = string(capability.Status)
			if strings.TrimSpace(capability.Reason) != "" {
				reason = capability.Reason
			} else {
				reason = fmt.Sprintf("capability %s is %s", name, capability.Status)
			}
		}
		code := platform.CodeCapabilitySkip
		if ok {
			errObj := platform.CapabilityUnavailableError(name, capability.Status, reason)
			if c := platform.Code(errObj); c != "" {
				code = c
			}
		} else {
			code = platform.CapabilityErrorCode(name)
		}
		return &platformCapabilitySkip{
			capability: name,
			status:     status,
			reason:     h.redactor().RedactString(truncateUTF8(reason, 512)),
			errorCode:  code,
		}, platform.Errorf(platform.CodeCapabilitySkip, "platform lab capability %s unavailable: %s", name, h.redactor().RedactString(truncateUTF8(reason, 512)))
	}
	return nil, nil
}

func (h *PlatformChainHandler) failPlatformReplay(ctx context.Context, lab *domain.CampaignLab, spec PlatformLabSpec, state platformChainState, code string) ChainResult {
	res := ChainResult{Status: PlatformChainStatusFailed, EvidenceIDs: []string{}, ImpactProofIDs: []string{}, FailureCode: code}
	if code == "" {
		code = platform.CodeEvidenceProofRequired
		res.FailureCode = code
	}
	persistCtx, cancel := platformPersistenceContext(ctx)
	defer cancel()
	state.ChainStatus = PlatformChainStatusFailed
	state.FailureCode = code
	lab.Status = domain.LabFailed
	_ = h.persistChainState(persistCtx, lab, state)
	payload := map[string]any{
		"milestone":      notify.EventPlatformLabReplayFailed,
		"status":         PlatformChainStatusFailed,
		"failure_code":   code,
		"lab_id":         lab.ID,
		"evidence_count": len(state.EvidenceIDs),
		"proof_count":    len(state.ImpactProofIDs),
	}
	_ = h.appendPlatformAuditEvent(persistCtx, notify.EventPlatformLabReplayFailed, *lab, payload)
	_ = h.emitPlatformTrigger(persistCtx, *lab, spec, domain.TriggerPlatformLabReplayFailed, payload)
	return res
}

func (h *PlatformChainHandler) runPlatformCleanup(ctx context.Context, lab *domain.CampaignLab, spec PlatformLabSpec, result *ChainResult) error {
	persistCtx, cancel := platformPersistenceContext(ctx)
	defer cancel()
	var cleaner PlatformLabCleaner
	if h.Cleaner != nil {
		cleaner = h.Cleaner
	} else if c, ok := h.Runner.(PlatformLabCleaner); ok {
		cleaner = c
	}
	var cleanupErr error
	if cleaner == nil {
		cleanupErr = platform.NewError(platform.CodeLabReplayUnavailable, "platform lab cleaner is not configured")
	} else {
		chain := PlatformChain{LabID: lab.ID, EngagementID: lab.EngagementID, Spec: spec, Status: result.Status}
		cleanupErr = cleaner.CleanupPlatformLab(persistCtx, chain)
	}
	state := loadPlatformChainState(*lab)
	payload := map[string]any{
		"lab_id":         lab.ID,
		"engagement_id":  lab.EngagementID,
		"kind":           spec.Kind,
		"profile":        spec.Profile,
		"status":         result.Status,
		"evidence_count": len(result.EvidenceIDs),
		"proof_count":    len(result.ImpactProofIDs),
	}
	if cleanupErr != nil {
		state.CleanupStatus = "failed"
		state.CleanupErrorCode = "cleanup_failed"
		state.ChainStatus = PlatformChainStatusFailed
		state.FailureCode = platform.CodeLabReplayUnavailable
		lab.Status = domain.LabFailed
		result.Status = PlatformChainStatusFailed
		result.FailureCode = platform.CodeLabReplayUnavailable
		payload["cleanup_status"] = "failed"
		payload["error_code"] = "cleanup_failed"
		_ = h.persistChainState(persistCtx, lab, state)
		_ = h.appendPlatformAuditEvent(persistCtx, notify.EventPlatformLabCleanup, *lab, payload)
		return platform.Wrap(platform.CodeLabReplayUnavailable, cleanupErr, "platform lab cleanup failed")
	}
	state.CleanupStatus = "succeeded"
	state.CleanupErrorCode = ""
	payload["cleanup_status"] = "succeeded"
	_ = h.persistChainState(persistCtx, lab, state)
	return h.appendPlatformAuditEvent(persistCtx, notify.EventPlatformLabCleanup, *lab, payload)
}

type platformProofCandidate struct {
	Output      PlatformProofOutput
	EvidenceIDs []string
	Role        string
	StepIndex   int
}

func expectedPlatformApprovalClass(spec PlatformLabSpec, captureSource string) string {
	lower := strings.ToLower(strings.TrimSpace(captureSource))
	switch {
	case strings.HasPrefix(lower, "iap_fixture"):
		return "iap_replay"
	case lower == "lab-xenforo":
		return "mobile_dynamic"
	case strings.HasPrefix(lower, "mitm_capture"):
		return "mitm_capture"
	}
	if spec.Profile != "" {
		if profile, ok := (&platformapp.ProfileRegistry{}).Get(spec.Profile); ok && profile.Approval != "" {
			return profile.Approval
		}
	}
	switch spec.Kind {
	case PlatformLabKindIAP:
		return "iap_replay"
	case PlatformLabKindDesktop:
		return "desktop_dynamic"
	case PlatformLabKindXenForo:
		return "mobile_dynamic"
	default:
		return "mobile_dynamic"
	}
}

func defaultPlatformCaptureSource(spec PlatformLabSpec, step LabStep) string {
	switch spec.Kind {
	case PlatformLabKindIAP:
		return "iap_fixture:platform_chain"
	case PlatformLabKindXenForo:
		return "lab-xenforo"
	default:
		if step.Tool == "mitm_capture" {
			return "mitm_capture"
		}
		return "platform_evidence_capture"
	}
}

func (h *PlatformChainHandler) capturePlatformEvidence(ctx context.Context, lab domain.CampaignLab, spec PlatformLabSpec, step LabStep, out PlatformEvidenceOutput) (domain.TargetEvidence, error) {
	var zero domain.TargetEvidence
	evStore := h.evidenceStore()
	if evStore == nil {
		return zero, platform.NewError(platform.CodeTargetEvidenceRedactionFailed, "platform lab evidence store is not configured")
	}
	kind := out.Kind
	if kind == "" {
		kind = domain.EvidenceKind(step.EvidenceKind)
	}
	if !kind.ValidTargetEvidenceKind() {
		return zero, platform.Errorf(platform.CodeTargetEvidenceMissing, "platform lab target evidence kind %q is invalid", kind)
	}
	if len(out.Raw) == 0 {
		return zero, platform.NewError(platform.CodeTargetEvidenceMissing, "platform lab target evidence raw value is required")
	}
	encoding := strings.TrimSpace(out.Encoding)
	if encoding == "" {
		encoding = "raw"
	}
	captureSource := strings.TrimSpace(out.CaptureSource)
	if captureSource == "" {
		captureSource = defaultPlatformCaptureSource(spec, step)
	}
	if isNonProofCaptureSource(captureSource) {
		return zero, platform.NewError(platform.CodeEvidenceProofRequired, "client/screenshot capture source is not impact proof")
	}
	artifactID := firstNonEmptyString(out.ArtifactID, h.ArtifactID, spec.AppArtifactID, lab.SourceArtifactID)
	scopeRef := firstNonEmptyString(out.ScopeRef, h.ScopeRef)
	approvalID := firstNonEmptyString(out.ApprovalID, h.ApprovalID)
	if err := h.validatePlatformCaptureBinding(ctx, lab, spec, artifactID, scopeRef, approvalID, captureSource); err != nil {
		return zero, err
	}
	capture := evidence.Capture{
		EngagementID:  lab.EngagementID,
		RunID:         out.RunID,
		NodeID:        out.NodeID,
		FindingID:     out.FindingID,
		ArtifactID:    artifactID,
		CaptureSource: captureSource,
		ScopeRef:      scopeRef,
		ApprovalID:    approvalID,
		Class:         domain.SecretClassTargetEvidence,
		Kind:          kind,
		Encoding:      encoding,
		Raw:           out.Raw,
	}
	// For lab capture sources supported by the shared U1/evidence binder,
	// enforce the full binder policy as well as the handler checks above.
	lowerSource := strings.ToLower(captureSource)
	if strings.HasPrefix(lowerSource, "iap_fixture") || lowerSource == "lab-xenforo" || strings.HasPrefix(lowerSource, "mitm_capture") || strings.HasPrefix(lowerSource, "platform_evidence_capture") {
		binder := &evidence.ScopeCaptureBinder{Store: h.Store, Now: h.now}
		if err := binder.ValidateCaptureBinding(ctx, capture); err != nil {
			return zero, err
		}
	}
	return evStore.Capture(ctx, capture)
}

func (h *PlatformChainHandler) validatePlatformCaptureBinding(ctx context.Context, lab domain.CampaignLab, spec PlatformLabSpec, artifactID, scopeRef, approvalID, captureSource string) error {
	if artifactID == "" || scopeRef == "" || approvalID == "" {
		return platform.NewError(platform.CodeTargetEvidenceScopeDenied, "platform lab capture requires artifact_id, scope_ref and approval_id bindings")
	}
	app, err := h.Store.GetAppArtifact(ctx, artifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "app artifact %q is not bound to engagement %q", artifactID, lab.EngagementID)
		}
		return err
	}
	if app.EngagementID != lab.EngagementID || app.Status != domain.AppArtifactValidated {
		return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "app artifact %q is not a validated artifact in engagement %q", artifactID, lab.EngagementID)
	}
	scopeOK, err := h.scopeRefBelongsToEngagement(ctx, lab.EngagementID, scopeRef)
	if err != nil {
		return err
	}
	if !scopeOK {
		return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "scope_ref %q is not a scope rule or approved brief in engagement %q", scopeRef, lab.EngagementID)
	}
	apr, err := h.Store.GetApproval(ctx, approvalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeApprovalRequired, "approval %q is not registered", approvalID)
		}
		return err
	}
	if apr.EngagementID != lab.EngagementID {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q belongs to another engagement", approvalID)
	}
	if apr.Status != domain.ApprovalApproved {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q is %s (approved required)", approvalID, apr.Status)
	}
	if !apr.ExpiresAt.IsZero() && !h.now().Before(apr.ExpiresAt.UTC()) {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q is expired", approvalID)
	}
	class := expectedPlatformApprovalClass(spec, captureSource)
	if !platformProposalMatches(apr.ProposedActionJSON, class, []string{"platform_evidence_capture", "mitm_capture", "iap_server_replay", "iap_replay", "lab_xenforo_capture", "lab_xenforo_verify"}, artifactID, scopeRef) {
		return platform.Errorf(platform.CodeApprovalRequired, "approval %q is not a bound %s approval for platform capture", approvalID, class)
	}
	return nil
}

func (h *PlatformChainHandler) scopeRefBelongsToEngagement(ctx context.Context, engagementID, scopeRef string) (bool, error) {
	rules, err := h.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return false, err
	}
	for _, rule := range rules {
		if rule.ID == scopeRef {
			return true, nil
		}
	}
	brief, err := h.Store.GetCampaignBrief(ctx, scopeRef)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if brief.EngagementID != engagementID || brief.Status != domain.CampaignBriefApproved {
		return false, nil
	}
	return true, nil
}

func platformProposalMatches(raw, class string, allowedTools []string, artifactID, scopeRef string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return false
	}
	var proposed map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&proposed); err != nil || proposed == nil {
		return false
	}
	objects := []map[string]any{proposed}
	if args, ok := proposed["args"].(map[string]any); ok && args != nil {
		objects = append(objects, args)
	}
	classFields := []string{"approval_class", "approvalClass", "action_class", "actionClass"}
	if !platformObjectsFieldEquals(objects, classFields, class, true) {
		return false
	}
	toolFound := false
	for _, obj := range objects {
		if tool, ok := obj["tool"].(string); ok && strings.TrimSpace(tool) != "" {
			toolFound = true
			allowed := false
			for _, candidate := range allowedTools {
				if strings.EqualFold(strings.TrimSpace(tool), candidate) {
					allowed = true
					break
				}
			}
			if !allowed {
				return false
			}
		}
	}
	if !toolFound {
		return false
	}
	if !platformObjectsFieldEquals(objects, []string{"artifact_id", "artifactID", "app_artifact_id", "appArtifactID"}, artifactID, true) {
		return false
	}
	return platformObjectsFieldEquals(objects, []string{"scope_ref", "scopeRef"}, scopeRef, true)
}

func platformObjectsFieldEquals(objects []map[string]any, fields []string, want string, required bool) bool {
	found := false
	for _, obj := range objects {
		for _, field := range fields {
			raw, exists := obj[field]
			if !exists {
				continue
			}
			value, ok := raw.(string)
			if !ok || strings.TrimSpace(value) == "" {
				return false
			}
			found = true
			if value != want {
				return false
			}
		}
	}
	if required && !found {
		return false
	}
	return true
}

func (h *PlatformChainHandler) recordVerifiedImpactProof(ctx context.Context, lab domain.CampaignLab, spec PlatformLabSpec, candidate platformProofCandidate, capturedSet map[string]bool) (domain.ImpactProof, []string, error) {
	out := candidate.Output
	goal := domain.ImpactGoalV4(strings.TrimSpace(string(out.Goal)))
	if !goal.Valid() {
		return domain.ImpactProof{}, nil, platform.Errorf(platform.CodeEvidenceProofRequired, "platform proof goal %q is invalid", out.Goal)
	}
	evIDs := uniqueSortedStrings(candidate.EvidenceIDs)
	if len(evIDs) == 0 {
		return domain.ImpactProof{}, nil, platform.NewError(platform.CodeEvidenceProofRequired, "platform impact proof requires captured target evidence")
	}
	evStore := h.evidenceStore()
	if evStore == nil {
		return domain.ImpactProof{}, nil, platform.NewError(platform.CodeTargetEvidenceRedactionFailed, "platform lab evidence store is not configured")
	}
	requiredKinds := goal.RequiredEvidence()
	verifiedIDs := make([]string, 0, len(evIDs))
	for _, evID := range evIDs {
		if !capturedSet[evID] {
			return domain.ImpactProof{}, nil, platform.Errorf(platform.CodeEvidenceProofRequired, "impact proof evidence %q was not captured by this lab chain", evID)
		}
		evPtr, err := h.Store.GetTargetEvidence(ctx, evID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return domain.ImpactProof{}, nil, platform.Errorf(platform.CodeEvidenceProofRequired, "impact proof evidence %q was not found", evID)
			}
			return domain.ImpactProof{}, nil, err
		}
		ev := *evPtr
		if ev.EngagementID != lab.EngagementID || ev.SecretClass != domain.SecretClassTargetEvidence {
			return domain.ImpactProof{}, nil, platform.NewError(platform.CodeEvidenceProofRequired, "impact proof evidence is not authorized target evidence for this engagement")
		}
		if err := ev.Validate(); err != nil {
			return domain.ImpactProof{}, nil, platform.Wrap(platform.CodeEvidenceProofRequired, err, "impact proof evidence is invalid")
		}
		if isNonProofCaptureSource(ev.CaptureSource) {
			return domain.ImpactProof{}, nil, platform.NewError(platform.CodeEvidenceProofRequired, "client/screenshot evidence is not impact proof")
		}
		kindAllowed := false
		for _, kind := range requiredKinds {
			if ev.Kind == kind {
				kindAllowed = true
				break
			}
		}
		if !kindAllowed {
			return domain.ImpactProof{}, nil, platform.Errorf(platform.CodeEvidenceProofRequired, "evidence kind %s does not prove goal %s", ev.Kind, goal)
		}
		switch ev.Custody {
		case domain.CustodyVerified:
		case domain.CustodyCaptured:
			if err := evStore.TransitionCustody(ctx, evID, "verifier", domain.CustodyVerified); err != nil {
				return domain.ImpactProof{}, nil, err
			}
			reloaded, rerr := h.Store.GetTargetEvidence(ctx, evID)
			if rerr != nil {
				return domain.ImpactProof{}, nil, rerr
			}
			ev = *reloaded
		default:
			return domain.ImpactProof{}, nil, platform.Errorf(platform.CodeEvidenceProofRequired, "evidence %s custody %s cannot prove an impact goal", ev.ID, ev.Custody)
		}
		if ev.Custody != domain.CustodyVerified {
			return domain.ImpactProof{}, nil, platform.NewError(platform.CodeEvidenceProofRequired, "target evidence custody is not verified")
		}
		verifiedIDs = append(verifiedIDs, evID)
	}
	before := strings.TrimSpace(out.BeforeJSON)
	after := strings.TrimSpace(out.AfterJSON)
	if before == "" || after == "" {
		return domain.ImpactProof{}, nil, platform.NewError(platform.CodeEvidenceProofRequired, "impact proof requires server-side before_json and after_json")
	}
	proofSHA := strings.TrimSpace(out.ProofSHA256)
	if proofSHA == "" {
		sum := sha256.Sum256([]byte(strings.Join([]string{
			lab.ID, string(goal), out.TargetRef, out.Query, before, after, strings.Join(verifiedIDs, ","),
		}, "\x00")))
		proofSHA = "sha256:" + hex.EncodeToString(sum[:])
	}
	targetRef := strings.TrimSpace(out.TargetRef)
	if targetRef == "" {
		targetRef = "platform_lab:" + spec.Kind
	}
	kindName := strings.TrimSpace(out.Kind)
	if kindName == "" {
		kindName = "server_side_proof"
	}
	now := h.now()
	proof := domain.ImpactProof{
		ID:           "prf_" + uuid.NewString(),
		EngagementID: lab.EngagementID,
		Goal:         goal,
		Kind:         kindName,
		TargetRef:    targetRef,
		BeforeJSON:   before,
		AfterJSON:    after,
		ProofSHA256:  proofSHA,
		EvidenceIDs:  verifiedIDs,
		ExploitActor: PlatformStepRoleExploit,
		VerifiedBy:   "",
		Status:       domain.ImpactProofDraft,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := proof.Validate(); err != nil {
		return domain.ImpactProof{}, nil, platform.Wrap(platform.CodeEvidenceProofRequired, err, "platform impact proof is invalid")
	}
	if err := h.Store.CreateImpactProof(ctx, proof); err != nil {
		return domain.ImpactProof{}, nil, err
	}
	if err := h.Store.UpdateImpactProofStatus(ctx, proof.ID, domain.ImpactProofVerified, PlatformStepRoleVerifier); err != nil {
		return domain.ImpactProof{}, nil, platform.Wrap(platform.CodeEvidenceProofRequired, err, "platform impact proof could not be verified")
	}
	verified, err := h.Store.GetImpactProof(ctx, proof.ID)
	if err != nil {
		return domain.ImpactProof{}, nil, err
	}
	// Update the Task 12 proof-gated coverage ledger for this goal.
	cov := h.coverageService()
	if cov != nil {
		if addErr := cov.AddPlatformGoals(ctx, lab.EngagementID, []domain.ImpactGoalV4{goal}); addErr != nil {
			return domain.ImpactProof{}, nil, addErr
		}
		if item, ierr := h.Store.GetCampaignCoverageItemByDedupe(ctx, lab.EngagementID, domain.CoverageImpactGoal, string(goal)); ierr != nil {
			if !errors.Is(ierr, store.ErrNotFound) {
				return domain.ImpactProof{}, nil, ierr
			}
		} else if item != nil {
			if uerr := cov.UpdateStatus(ctx, lab.EngagementID, item.ID, domain.CoverageVerified, "", "", "verifier", verifiedIDs, nil); uerr != nil {
				return domain.ImpactProof{}, nil, uerr
			}
		}
	}
	_ = h.appendPlatformAuditEvent(ctx, notify.EventImpactGoalVerified, lab, map[string]any{
		"lab_id":         lab.ID,
		"engagement_id":  lab.EngagementID,
		"goal":           string(goal),
		"proof_id":       verified.ID,
		"proof_sha256":   verified.ProofSHA256,
		"evidence_count": len(verifiedIdsSafe(verified)),
	})
	return *verified, verifiedIDs, nil
}

func verifiedIdsSafe(proof *domain.ImpactProof) []string {
	if proof == nil {
		return nil
	}
	return proof.EvidenceIDs
}

func platformScopeAllowCount(rules []domain.ScopeRule) int {
	allow := 0
	for _, rule := range rules {
		switch rule.Type {
		case domain.ScopeDomain, domain.ScopeWildcard, domain.ScopeURL,
			domain.ScopeIP, domain.ScopeCIDR:
			allow++
		}
	}
	return allow
}

func platformEndpointAllowedByScope(matcher *scope.Matcher, endpoint string) bool {
	endpoint = strings.TrimSpace(endpoint)
	if matcher == nil || endpoint == "" {
		return false
	}
	if strings.Contains(endpoint, "://") {
		return matcher.CheckURL(endpoint).Allowed
	}
	host := endpoint
	if h, p, err := net.SplitHostPort(endpoint); err == nil {
		host = h
		if port, perr := strconv.Atoi(p); perr == nil && port > 0 && port <= 65535 {
			return matcher.CheckHost(host, port).Allowed
		}
		return false
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	return matcher.CheckHost(host, 443).Allowed || matcher.CheckHost(host, 80).Allowed
}

func platformScopeRulesFromBrief(brief *domain.CampaignBrief, engagementID string, now time.Time) ([]domain.ScopeRule, error) {
	if brief == nil {
		return nil, nil
	}
	var specs []ScopeRuleSpec
	if raw := strings.TrimSpace(brief.ScopeJSON); raw != "" {
		if err := json.Unmarshal([]byte(raw), &specs); err != nil {
			return nil, err
		}
	}
	rules := make([]domain.ScopeRule, 0, len(specs))
	for i, spec := range specs {
		typ := domain.ScopeRuleType(spec.Type)
		if !typ.Valid() {
			return nil, fmt.Errorf("approved brief scope rule %d has invalid type", i)
		}
		rules = append(rules, domain.ScopeRule{
			ID: fmt.Sprintf("brief-scope-%d", i), EngagementID: engagementID,
			Type: typ, Value: spec.Value, Ports: spec.Ports, Note: spec.Note, CreatedAt: now,
		})
	}
	return rules, nil
}

func (h *PlatformChainHandler) validateLivePromotionScope(ctx context.Context, lab domain.CampaignLab, spec PlatformLabSpec, app *domain.AppArtifact, target *domain.PlatformTarget, brief *domain.CampaignBrief) (string, error) {
	rules, err := h.Store.ListScopeRules(ctx, lab.EngagementID)
	if err != nil {
		return "live promotion scope could not be verified", nil
	}
	briefRules, berr := platformScopeRulesFromBrief(brief, lab.EngagementID, h.now())
	if berr != nil {
		return "approved brief scope is invalid", nil
	}
	allRules := append(append([]domain.ScopeRule(nil), rules...), briefRules...)
	if platformScopeAllowCount(allRules) == 0 {
		return "live promotion requires at least one non-exclude approved scope rule", nil
	}
	matcher, cerr := scope.Compile(allRules)
	if cerr != nil {
		return "approved scope rules are invalid", nil
	}
	scopeCorpusParts := []string{}
	for _, rule := range allRules {
		scopeCorpusParts = append(scopeCorpusParts, rule.Value, rule.Note)
	}
	if brief != nil {
		scopeCorpusParts = append(scopeCorpusParts, brief.ScopeJSON, brief.BriefJSON)
	}
	scopeCorpus := strings.ToLower(strings.Join(scopeCorpusParts, "\n"))
	if spec.Profile != "" {
		profile, ok := (&platformapp.ProfileRegistry{}).Get(spec.Profile)
		if !ok {
			return "live promotion profile is not a known lazy lab profile", nil
		}
		if app != nil && profile.TargetKind != string(app.TargetKind) {
			return "live promotion profile does not match app artifact target kind", nil
		}
		if target != nil && profile.TargetKind != string(target.TargetKind) {
			return "live promotion profile does not match platform target kind", nil
		}
	}
	if target != nil {
		if app != nil {
			if target.TargetKind != app.TargetKind {
				return "live promotion target kind does not match app artifact", nil
			}
			if target.ArtifactID != "" && target.ArtifactID != app.ID {
				return "live promotion target artifact does not match app artifact", nil
			}
			if target.PackageID != "" && app.PackageID != "" && target.PackageID != app.PackageID {
				return "live promotion target package does not match app artifact", nil
			}
			if target.PackageID != "" && app.PackageID == "" && app.BundleID != "" && target.PackageID != app.BundleID {
				return "live promotion target package does not match app artifact", nil
			}
		}
		if target.PackageID != "" {
			pkg := strings.ToLower(target.PackageID)
			matched := strings.Contains(scopeCorpus, pkg) ||
				(app != nil && (strings.EqualFold(app.PackageID, target.PackageID) || strings.EqualFold(app.BundleID, target.PackageID)))
			if !matched {
				return "live promotion target package is outside approved scope/brief bindings", nil
			}
		}
		if spec.Profile != "" {
			profileNeed := strings.ToLower(spec.Profile)
			matched := strings.Contains(scopeCorpus, profileNeed) ||
				(app != nil && app.TargetKind.Valid()) || target.TargetKind.Valid()
			if !matched {
				return "live promotion profile is outside approved scope/brief bindings", nil
			}
		}
		if target.DeviceID != "" {
			dev, derr := h.Store.GetMobileDevice(ctx, target.DeviceID)
			if derr != nil || dev == nil || dev.EngagementID != lab.EngagementID {
				return "live promotion target device is not authorized in this engagement", nil
			}
			switch dev.Status {
			case domain.MobileDeviceAuthorized, domain.MobileDeviceActive:
			default:
				return "live promotion target device is not authorized", nil
			}
			if spec.Profile != "" && dev.Profile != "" && dev.Profile != spec.Profile {
				return "live promotion target device profile does not match lab profile", nil
			}
		}
		if endpoint := strings.TrimSpace(target.Endpoint); endpoint != "" {
			if !platformEndpointAllowedByScope(matcher, endpoint) {
				return "live promotion target endpoint is outside approved scope", nil
			}
		}
	} else if app != nil && spec.Profile != "" {
		profile, _ := (&platformapp.ProfileRegistry{}).Get(spec.Profile)
		if profile.TargetKind != string(app.TargetKind) {
			return "live promotion profile does not match app artifact target kind", nil
		}
	}
	return "", nil
}

func platformApprovalOwnerMatches(objects []map[string]any, operatorID string) bool {
	ownerFound := false
	for _, obj := range objects {
		for _, field := range []string{"confirmed_by", "confirmedBy", "owner"} {
			raw, exists := obj[field]
			if !exists {
				continue
			}
			value, ok := raw.(string)
			if !ok || strings.TrimSpace(value) == "" {
				return false
			}
			ownerFound = true
			if !strings.EqualFold(strings.TrimSpace(value), operatorID) {
				return false
			}
		}
		for _, field := range []string{"operator_id", "operatorId"} {
			raw, exists := obj[field]
			if !exists {
				continue
			}
			value, ok := raw.(string)
			if !ok || strings.TrimSpace(value) == "" {
				return false
			}
			if !strings.EqualFold(strings.TrimSpace(value), operatorID) {
				return false
			}
		}
	}
	return ownerFound
}

func (h *PlatformChainHandler) consumeLivePromotionApproval(ctx context.Context, apr *domain.Approval, ref string) error {
	if apr == nil {
		return platform.NewError(platform.CodeApprovalRequired, "live promotion approval is missing")
	}
	if strings.TrimSpace(apr.InvocationHash) != "" {
		_, err := h.Store.ConsumeApproval(ctx, apr.ID, apr.InvocationHash, "campaign", ref, h.now())
		return err
	}
	_, err := h.Store.ConsumeApprovalForRef(ctx, apr.ID, ref, h.now())
	return err
}

// Promote is the live promotion gate. It requires a verified lab chain with
// verified target proof, explicit owner confirmation + approved live_promotion
// approval, a non-empty OPSEC plan, active authorized scope and caps, and
// denies otherwise with live_promotion_denied/approval_required.
func (h *PlatformChainHandler) Promote(ctx context.Context, id, operatorID, opsecPlan string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if h == nil || h.Store == nil {
		return platform.NewError(platform.CodeLivePromotionDenied, "platform lab store is not configured")
	}
	labPtr, err := h.Store.GetCampaignLab(ctx, strings.TrimSpace(id))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeLivePromotionDenied, "platform lab %q was not found", id)
		}
		return err
	}
	lab := *labPtr
	if err := h.requireLabEngagement(&lab); err != nil {
		return err
	}
	spec, err := ParsePlatformLabSpec(lab.SpecJSON)
	if err != nil {
		return platform.Wrap(platform.CodeLivePromotionDenied, err, "invalid platform lab spec")
	}
	deny := func(code, detail string) error {
		persistCtx, cancel := platformPersistenceContext(ctx)
		defer cancel()
		payload := map[string]any{
			"milestone":   notify.EventLivePromotionDenied,
			"lab_id":      lab.ID,
			"kind":        spec.Kind,
			"status":      PlatformChainStatusFailed,
			"denial_code": code,
		}
		_ = h.appendPlatformAuditEvent(persistCtx, notify.EventLivePromotionDenied, lab, payload)
		_ = h.emitPlatformTrigger(persistCtx, lab, spec, domain.TriggerLivePromotionDenied, payload)
		return platform.Errorf(code, "%s", detail)
	}

	state := loadPlatformChainState(lab)
	if state.ChainStatus != PlatformChainStatusVerified || lab.Status != domain.LabVerified {
		return deny(platform.CodeLivePromotionDenied, "live promotion requires a verified lab pass")
	}
	if state.CleanupStatus != "succeeded" || state.CleanupErrorCode != "" {
		return deny(platform.CodeLivePromotionDenied, "live promotion requires successful cleanup attestation")
	}
	if len(state.EvidenceIDs) == 0 || len(state.ImpactProofIDs) == 0 {
		return deny(platform.CodeLivePromotionDenied, "live promotion requires verified target proof")
	}
	proofsVerified := false
	for _, proofID := range state.ImpactProofIDs {
		proof, perr := h.Store.GetImpactProof(ctx, proofID)
		if perr != nil || proof == nil {
			return deny(platform.CodeLivePromotionDenied, "live promotion requires a persisted verified impact proof")
		}
		if proof.EngagementID != lab.EngagementID || proof.Status != domain.ImpactProofVerified {
			return deny(platform.CodeLivePromotionDenied, "live promotion requires a verified impact proof")
		}
		if err := proof.Validate(); err != nil {
			return deny(platform.CodeLivePromotionDenied, "live promotion impact proof is invalid")
		}
		required := proof.Goal.RequiredEvidence()
		matched := false
		for _, evID := range proof.EvidenceIDs {
			ev, everr := h.Store.GetTargetEvidence(ctx, evID)
			if everr != nil || ev == nil {
				return deny(platform.CodeLivePromotionDenied, "live promotion proof evidence is unavailable")
			}
			if ev.EngagementID != lab.EngagementID || ev.SecretClass != domain.SecretClassTargetEvidence {
				return deny(platform.CodeLivePromotionDenied, "live promotion proof evidence is not authorized")
			}
			if !targetEvidenceProvesGoal(*ev, lab.EngagementID, required) {
				return deny(platform.CodeLivePromotionDenied, "live promotion proof evidence is not verified for the goal")
			}
			matched = true
		}
		if !matched {
			return deny(platform.CodeLivePromotionDenied, "live promotion proof lacks verified target evidence")
		}
		proofsVerified = true
	}
	if !proofsVerified {
		return deny(platform.CodeLivePromotionDenied, "live promotion requires a verified impact proof")
	}

	opsecPlan = strings.TrimSpace(opsecPlan)
	if opsecPlan == "" || len(opsecPlan) > platformLabMaxOpsecBytes || !utf8.ValidString(opsecPlan) {
		return deny(platform.CodeLivePromotionDenied, "live promotion requires a non-empty OPSEC plan")
	}
	operatorID = strings.TrimSpace(operatorID)
	if operatorID == "" || len(operatorID) > 128 || !utf8.ValidString(operatorID) {
		return deny(platform.CodeLivePromotionDenied, "live promotion requires an owner operator confirmation")
	}
	engagement, err := h.Store.GetEngagement(ctx, lab.EngagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return deny(platform.CodeLivePromotionDenied, "engagement was not found")
		}
		return err
	}
	if !engagement.Authorized(h.now()) {
		return deny(platform.CodeLivePromotionDenied, "engagement is not active or authorization is invalid")
	}
	var app *domain.AppArtifact
	if spec.AppArtifactID != "" {
		loadedApp, aerr := h.Store.GetAppArtifact(ctx, spec.AppArtifactID)
		if aerr != nil || loadedApp == nil || loadedApp.EngagementID != lab.EngagementID || loadedApp.Status != domain.AppArtifactValidated {
			return deny(platform.CodeLivePromotionDenied, "live promotion app artifact is not authorized")
		}
		app = loadedApp
	}
	var target *domain.PlatformTarget
	if spec.TargetID != "" {
		loadedTarget, terr := h.Store.GetPlatformTarget(ctx, spec.TargetID)
		if terr != nil || loadedTarget == nil || loadedTarget.EngagementID != lab.EngagementID {
			return deny(platform.CodeLivePromotionDenied, "live promotion target is not authorized in this engagement")
		}
		switch loadedTarget.Status {
		case domain.PlatformTargetAuthorized, domain.PlatformTargetActive:
		default:
			return deny(platform.CodeLivePromotionDenied, "live promotion target is not authorized")
		}
		if strings.TrimSpace(loadedTarget.AuthorizationNote) == "" || strings.TrimSpace(loadedTarget.AuthorizedBy) == "" {
			return deny(platform.CodeLivePromotionDenied, "live promotion target lacks authorization")
		}
		target = loadedTarget
		if target.ArtifactID != "" && app == nil {
			loadedApp, aerr := h.Store.GetAppArtifact(ctx, target.ArtifactID)
			if aerr != nil || loadedApp == nil || loadedApp.EngagementID != lab.EngagementID || loadedApp.Status != domain.AppArtifactValidated {
				return deny(platform.CodeLivePromotionDenied, "live promotion target artifact is not authorized")
			}
			app = loadedApp
		}
	}
	var brief *domain.CampaignBrief
	if loadedBrief, berr := h.Store.GetLatestApprovedCampaignBrief(ctx, lab.EngagementID); berr == nil {
		brief = loadedBrief
	} else if !errors.Is(berr, store.ErrNotFound) {
		return deny(platform.CodeLivePromotionDenied, "live promotion approved brief could not be verified")
	}
	if detail, serr := h.validateLivePromotionScope(ctx, lab, spec, app, target, brief); serr != nil {
		if platform.Code(serr) == platform.CodeApprovalRequired {
			return deny(platform.CodeApprovalRequired, serr.Error())
		}
		return deny(platform.CodeLivePromotionDenied, serr.Error())
	} else if detail != "" {
		return deny(platform.CodeLivePromotionDenied, detail)
	}
	approval, err := h.findLivePromotionApproval(ctx, lab.EngagementID, lab.ID, operatorID)
	if err != nil {
		if platform.Code(err) == platform.CodeApprovalRequired {
			return deny(platform.CodeApprovalRequired, err.Error())
		}
		return err
	}
	if approval == nil {
		return deny(platform.CodeApprovalRequired, "live promotion requires an approved live_promotion owner confirmation")
	}
	// Rate/cap enforcement: a live promotion consumes one action from the
	// engagement cap tracker and fails closed on breach.
	tracker := &policy.CapTracker{Store: h.Store, Now: h.now}
	if err := tracker.IncrementAndCheck(ctx, lab.EngagementID, "live_promotion:"+lab.ID, domain.CapMetricActions, 1); err != nil {
		return deny(platform.CodeLivePromotionDenied, "live promotion denied by engagement caps")
	}
	if err := h.consumeLivePromotionApproval(ctx, approval, "live_promotion:"+lab.ID); err != nil {
		return deny(platform.CodeApprovalRequired, "live promotion approval is no longer valid or was already consumed")
	}

	now := h.now()
	opsecSum := sha256.Sum256([]byte(opsecPlan))
	state.LivePromotion = &platformLivePromotionInfo{
		GrantedAt:       now.Format(time.RFC3339),
		OperatorID:      h.redactor().RedactString(operatorID),
		ApprovalID:      approval.ID,
		OpsecPlanSHA256: "sha256:" + hex.EncodeToString(opsecSum[:]),
	}
	if err := h.persistChainState(ctx, &lab, state); err != nil {
		return err
	}
	payload := map[string]any{
		"milestone":         notify.EventLivePromotionGranted,
		"lab_id":            lab.ID,
		"kind":              spec.Kind,
		"status":            PlatformChainStatusVerified,
		"approval_id":       approval.ID,
		"opsec_plan_sha256": state.LivePromotion.OpsecPlanSHA256,
		"operator_id":       state.LivePromotion.OperatorID,
		"evidence_count":    len(state.EvidenceIDs),
		"proof_count":       len(state.ImpactProofIDs),
	}
	if len(state.EvidenceIDs) > 0 {
		payload["evidence_id"] = state.EvidenceIDs[0]
	}
	if len(state.ImpactProofIDs) > 0 {
		if proof, perr := h.Store.GetImpactProof(ctx, state.ImpactProofIDs[0]); perr == nil && proof != nil {
			payload["proof_sha256"] = proof.ProofSHA256
			payload["goal"] = string(proof.Goal)
		}
	}
	_ = h.appendPlatformAuditEvent(ctx, notify.EventLivePromotionGranted, lab, payload)
	_ = h.emitPlatformTrigger(ctx, lab, spec, domain.TriggerLivePromotionGranted, payload)
	return nil
}

func (h *PlatformChainHandler) findLivePromotionApproval(ctx context.Context, engagementID, labID, operatorID string) (*domain.Approval, error) {
	approvals, err := h.Store.ListApprovals(ctx, domain.ApprovalStatus(""), engagementID)
	if err != nil {
		return nil, err
	}
	now := h.now()
	for i := range approvals {
		apr := approvals[i]
		if apr.EngagementID != engagementID {
			continue
		}
		if apr.ApprovalKind != domain.ApprovalKindToolInvocation {
			continue
		}
		if apr.Status != domain.ApprovalApproved {
			continue
		}
		if !apr.ConsumedAt.IsZero() || strings.TrimSpace(apr.ConsumedRef) != "" {
			continue
		}
		if !apr.ExpiresAt.IsZero() && !now.Before(apr.ExpiresAt.UTC()) {
			continue
		}
		raw := strings.TrimSpace(apr.ProposedActionJSON)
		if raw == "" || raw == "{}" || raw == "null" {
			continue
		}
		var proposed map[string]any
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&proposed); err != nil || proposed == nil {
			continue
		}
		objects := []map[string]any{proposed}
		if args, ok := proposed["args"].(map[string]any); ok && args != nil {
			objects = append(objects, args)
		}
		if !platformObjectsFieldEquals(objects, []string{"approval_class", "approvalClass", "action_class", "actionClass"}, PlatformApprovalLivePromotion, true) {
			continue
		}
		toolOK := false
		for _, obj := range objects {
			if tool, ok := obj["tool"].(string); ok && strings.TrimSpace(tool) != "" {
				toolOK = true
				if !strings.EqualFold(strings.TrimSpace(tool), PlatformApprovalLivePromotion) && !strings.EqualFold(strings.TrimSpace(tool), "platform_lab_promote") && !strings.EqualFold(strings.TrimSpace(tool), "promote_live") {
					toolOK = false
					break
				}
			}
		}
		if !toolOK {
			continue
		}
		if !platformObjectsFieldEquals(objects, []string{"lab_id", "labId"}, labID, true) {
			continue
		}
		if !platformApprovalOwnerMatches(objects, operatorID) {
			continue
		}
		matched := apr
		return &matched, nil
	}
	return nil, platform.NewError(platform.CodeApprovalRequired, "no approved live_promotion owner confirmation matched this lab and operator")
}

func platformObjectsString(objects []map[string]any, fields []string) string {
	for _, obj := range objects {
		for _, field := range fields {
			if raw, ok := obj[field].(string); ok && strings.TrimSpace(raw) != "" {
				return strings.TrimSpace(raw)
			}
		}
	}
	return ""
}

// Prepare validates an existing platform chain for start: engagement
// authorization, spec bindings and honest capability availability. It never
// executes exploit steps. Unavailable capabilities return capability_skip and
// leave the chain skipped.
func (h *PlatformChainHandler) Prepare(ctx context.Context, id string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if h == nil || h.Store == nil {
		return platform.NewError(platform.CodeLabReplayUnavailable, "platform lab store is not configured")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	labPtr, err := h.Store.GetCampaignLab(ctx, strings.TrimSpace(id))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeLabReplayUnavailable, "platform lab %q was not found", id)
		}
		return err
	}
	lab := *labPtr
	if err := h.requireLabEngagement(&lab); err != nil {
		return err
	}
	spec, err := ParsePlatformLabSpec(lab.SpecJSON)
	if err != nil {
		return platform.Wrap(platform.CodeLabReplayUnavailable, err, "invalid platform lab spec")
	}
	eng, err := h.Store.GetEngagement(ctx, lab.EngagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeScopeDenied, "engagement %q was not found", lab.EngagementID)
		}
		return err
	}
	if !eng.Authorized(h.now()) {
		return platform.Errorf(platform.CodeScopeDenied, "engagement %q is not active or authorization is invalid", lab.EngagementID)
	}
	if err := h.validateSpecBindings(ctx, lab.EngagementID, spec); err != nil {
		return err
	}
	state := loadPlatformChainState(lab)
	skip, skipErr := h.checkRequiredCapabilities(ctx, lab, spec)
	if skip == nil && skipErr != nil {
		code := platform.Code(skipErr)
		if code == "" {
			code = platform.CodeCapabilityProbeFailed
		}
		failRes := ChainResult{Status: PlatformChainStatusFailed, EvidenceIDs: []string{}, ImpactProofIDs: []string{}, FailureCode: code}
		state.ChainStatus = PlatformChainStatusFailed
		state.FailureCode = code
		lab.Status = domain.LabFailed
		_ = h.persistChainState(ctx, &lab, state)
		payload := map[string]any{
			"milestone":      notify.EventPlatformLabReplayFailed,
			"status":         PlatformChainStatusFailed,
			"failure_code":   code,
			"lab_id":         lab.ID,
			"evidence_count": 0,
			"proof_count":    0,
		}
		_ = h.appendPlatformAuditEvent(ctx, notify.EventPlatformLabReplayFailed, lab, payload)
		_ = h.emitPlatformTrigger(ctx, lab, spec, domain.TriggerPlatformLabReplayFailed, payload)
		if cleanupErr := h.runPlatformCleanup(ctx, &lab, spec, &failRes); cleanupErr != nil {
			return cleanupErr
		}
		detail := h.redactor().RedactString(skipErr.Error())
		return platform.Wrap(code, nil, detail)
	}
	if skip != nil {
		state.ChainStatus = PlatformChainStatusSkipped
		state.FailureCode = platform.CodeCapabilitySkip
		lab.Status = domain.LabStopped
		_ = h.persistChainState(ctx, &lab, state)
		_ = h.appendPlatformAuditEvent(ctx, notify.EventCapabilitySkip, lab, map[string]any{
			"lab_id":                lab.ID,
			"engagement_id":         lab.EngagementID,
			"kind":                  spec.Kind,
			"capability":            string(skip.capability),
			"capability_status":     skip.status,
			"reason":                skip.reason,
			"capability_error_code": skip.errorCode,
			"failure_code":          platform.CodeCapabilitySkip,
		})
		_ = h.emitPlatformTrigger(ctx, lab, spec, domain.TriggerPlatformLabReplayFailed, map[string]any{
			"milestone":    notify.EventCapabilitySkip,
			"status":       PlatformChainStatusSkipped,
			"failure_code": platform.CodeCapabilitySkip,
			"capability":   string(skip.capability),
		})
		skipRes := ChainResult{Status: PlatformChainStatusSkipped, EvidenceIDs: []string{}, ImpactProofIDs: []string{}, FailureCode: platform.CodeCapabilitySkip}
		if cleanupErr := h.runPlatformCleanup(ctx, &lab, spec, &skipRes); cleanupErr != nil {
			return cleanupErr
		}
		return skipErr
	}
	state.ChainStatus = PlatformChainStatusRunning
	state.FailureCode = ""
	lab.Status = domain.LabReady
	if err := h.persistChainState(ctx, &lab, state); err != nil {
		return err
	}
	return h.appendPlatformAuditEvent(ctx, notify.EventPlatformLabStarted, lab, map[string]any{
		"lab_id":        lab.ID,
		"engagement_id": lab.EngagementID,
		"kind":          spec.Kind,
		"profile":       spec.Profile,
		"status":        PlatformChainStatusRunning,
	})
}

// Stop marks a platform chain stopped and runs cleanup attestation.
func (h *PlatformChainHandler) Stop(ctx context.Context, id string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if h == nil || h.Store == nil {
		return platform.NewError(platform.CodeLabReplayUnavailable, "platform lab store is not configured")
	}
	labPtr, err := h.Store.GetCampaignLab(ctx, strings.TrimSpace(id))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeLabReplayUnavailable, "platform lab %q was not found", id)
		}
		return err
	}
	lab := *labPtr
	if err := h.requireLabEngagement(&lab); err != nil {
		return err
	}
	spec, err := ParsePlatformLabSpec(lab.SpecJSON)
	if err != nil {
		return platform.Wrap(platform.CodeLabReplayUnavailable, err, "invalid platform lab spec")
	}
	state := loadPlatformChainState(lab)
	result := ChainResult{Status: state.ChainStatus, EvidenceIDs: state.EvidenceIDs, ImpactProofIDs: state.ImpactProofIDs, FailureCode: state.FailureCode}
	cleanupErr := h.runPlatformCleanup(ctx, &lab, spec, &result)
	state = loadPlatformChainState(lab)
	state.ChainStatus = PlatformChainStatusStopped
	state.FailureCode = ""
	lab.Status = domain.LabStopped
	_ = h.persistChainState(ctx, &lab, state)
	if cleanupErr != nil {
		return cleanupErr
	}
	return nil
}

func (h *PlatformChainHandler) appendPlatformAuditEvent(ctx context.Context, kind string, lab domain.CampaignLab, payload map[string]any) error {
	if h == nil || h.Store == nil {
		return errors.New("platform lab store is not configured")
	}
	red := h.redactor()
	clean := sanitizeMetadataValue(red, payload, 0)
	raw, err := json.Marshal(clean)
	if err != nil {
		return fmt.Errorf("platform lab event encode: %w", err)
	}
	_, err = h.Store.AppendEvent(ctx, domain.Event{
		Ts:          h.now(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     lab.EngagementID,
		NodeID:      "",
		PayloadJSON: string(raw),
	})
	return err
}

// emitPlatformTrigger emits a V4 platform trigger through the V3 notifier with
// a summary-only payload (IDs, status, codes, counts, hashes; no raw target
// evidence). When no notifier is configured the redacted trigger row is still
// persisted with notified_at empty.
func (h *PlatformChainHandler) emitPlatformTrigger(ctx context.Context, lab domain.CampaignLab, spec PlatformLabSpec, kind domain.TriggerKind, payload map[string]any) error {
	if h == nil || h.Store == nil || !kind.Valid() {
		return errors.New("platform lab trigger is invalid")
	}
	red := h.redactor()
	phase := domain.TriggerPhaseLab
	if kind == domain.TriggerLivePromotionGranted || kind == domain.TriggerLivePromotionDenied {
		phase = domain.TriggerPhaseLive
	}
	body := map[string]any{}
	for k, v := range payload {
		body[k] = v
	}
	body["lab_id"] = lab.ID
	body["lab_kind"] = spec.Kind
	body["event_kind"] = string(kind)
	if _, ok := body["milestone"]; !ok {
		body["milestone"] = string(kind)
	}
	// The V3 campaign_triggers table has a fixed CHECK constraint for the
	// original three trigger kinds, so V4 platform events persist under the
	// existing chain_milestone kind while carrying their additive event kind
	// in the redacted payload and sharing the V3 notifier/Telegram pipeline.
	persistedKind := kind
	switch kind {
	case domain.TriggerPlatformLabCreated, domain.TriggerPlatformLabStarted,
		domain.TriggerPlatformLabReplayPassed, domain.TriggerPlatformLabReplayFailed,
		domain.TriggerPlatformLabCleanup, domain.TriggerImpactGoalVerified,
		domain.TriggerLivePromotionGranted, domain.TriggerLivePromotionDenied:
		persistedKind = domain.TriggerChainMilestone
	}
	if _, ok := body["target"]; !ok {
		target := "lab:" + spec.Kind
		if spec.TargetID != "" {
			target = spec.TargetID
		} else if spec.IAPFixtureID != "" {
			target = spec.IAPFixtureID
		} else if spec.AppArtifactID != "" {
			target = spec.AppArtifactID
		}
		body["target"] = target
	}
	sanitized := notifyRedactJSONValue(red, body)
	raw, err := json.Marshal(sanitized)
	if err != nil {
		return fmt.Errorf("platform lab trigger encode: %w", err)
	}
	dedupe := "platform:" + lab.ID + ":" + string(kind)
	trig := domain.CampaignTrigger{
		EngagementID:        lab.EngagementID,
		Phase:               phase,
		Kind:                persistedKind,
		LabID:               lab.ID,
		DedupeKey:           notifyRedactString(red, dedupe),
		PayloadRedactedJSON: string(raw),
		CreatedAt:           h.now(),
	}
	if existing, err := h.Store.GetCampaignTriggerByDedupe(ctx, lab.EngagementID, trig.DedupeKey); err == nil && existing != nil {
		return nil
	}
	if h.Notifier != nil {
		if enq, ok := h.Notifier.(interface {
			Enqueue(context.Context, domain.CampaignTrigger) (string, error)
		}); ok {
			if _, enqErr := enq.Enqueue(ctx, trig); enqErr != nil {
				return errors.New(red.RedactString(enqErr.Error()))
			}
		} else if nerr := h.Notifier.NotifyTrigger(ctx, trig); nerr != nil {
			return errors.New(red.RedactString(nerr.Error()))
		}
		if got, lookupErr := h.Store.GetCampaignTriggerByDedupe(ctx, lab.EngagementID, trig.DedupeKey); lookupErr == nil && got != nil {
			return nil
		}
	}
	if trig.ID == "" {
		trig.ID = uuid.NewString()
	}
	return h.Store.CreateCampaignTrigger(ctx, trig)
}

func appendUniqueString(values []string, add string) []string {
	if add == "" {
		return values
	}
	for _, existing := range values {
		if existing == add {
			return values
		}
	}
	return append(values, add)
}
