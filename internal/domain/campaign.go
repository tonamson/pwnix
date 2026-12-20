package domain

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Campaign Concierge domain model (V3 Task 1).
//
// The campaign lifecycle lives in campaign_states keyed by engagement so
// existing engagements keep their draft|active|archived status semantics.
// Versioned briefs/plans, coverage items, labs, trigger notifications and
// scope proposals are persisted canonically in English. All validation is
// fail-closed: unknown enums, malformed hashes, invalid JSON columns and
// skipped/blocked coverage reasons without the required reason are rejected.

const (
	campaignMaxIDLen     = 128
	campaignMaxTitleLen  = 255
	campaignMaxDedupeLen = 512
	campaignMaxSourceLen = 64
	campaignMaxReasonLen = 2048
	campaignMaxTextLen   = 8192
	campaignMaxJSON      = 64 * 1024
)

var campaignSHA256Pattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// CampaignStatus is the lifecycle state of a campaign. The spec names both the
// enum and the row struct CampaignState; Go cannot declare both under one
// identifier, so the persisted row struct keeps CampaignState and the enum is
// named CampaignStatus (every status/kind enum has Valid()).
type CampaignStatus string

const (
	CampaignDraft     CampaignStatus = "draft"
	CampaignPlanned   CampaignStatus = "planned"
	CampaignIterating CampaignStatus = "iterating"
	CampaignConverged CampaignStatus = "converged"
	CampaignReporting CampaignStatus = "reporting"
	CampaignCompleted CampaignStatus = "completed"
	CampaignPaused    CampaignStatus = "paused"
	CampaignBlocked   CampaignStatus = "blocked"
	CampaignStopped   CampaignStatus = "stopped"
)

func (s CampaignStatus) Valid() bool {
	switch s {
	case CampaignDraft, CampaignPlanned, CampaignIterating, CampaignConverged,
		CampaignReporting, CampaignCompleted, CampaignPaused, CampaignBlocked,
		CampaignStopped:
		return true
	}
	return false
}

// CanTransitionTo reports whether the campaign state machine allows s -> next.
// Every transition is executed transactionally in the store; this helper is
// the shared domain rule used by services and tests.
func (s CampaignStatus) CanTransitionTo(next CampaignStatus) bool {
	if !s.Valid() || !next.Valid() || s == next {
		return false
	}
	if next == CampaignPaused || next == CampaignStopped {
		return s != CampaignCompleted && s != CampaignStopped && s != CampaignPaused
	}
	switch s {
	case CampaignDraft:
		return next == CampaignPlanned
	case CampaignPlanned:
		return next == CampaignIterating
	case CampaignIterating:
		return next == CampaignConverged || next == CampaignBlocked || next == CampaignReporting
	case CampaignConverged:
		return next == CampaignIterating || next == CampaignReporting
	case CampaignBlocked:
		return next == CampaignIterating || next == CampaignReporting
	case CampaignReporting:
		return next == CampaignCompleted
	case CampaignPaused:
		return next == CampaignPlanned || next == CampaignIterating ||
			next == CampaignBlocked || next == CampaignConverged || next == CampaignReporting
	case CampaignCompleted, CampaignStopped:
		return false
	}
	return false
}

// CampaignBriefStatus is the versioned brief lifecycle status.
type CampaignBriefStatus string

const (
	CampaignBriefProposed   CampaignBriefStatus = "proposed"
	CampaignBriefApproved   CampaignBriefStatus = "approved"
	CampaignBriefSuperseded CampaignBriefStatus = "superseded"
)

func (s CampaignBriefStatus) Valid() bool {
	switch s {
	case CampaignBriefProposed, CampaignBriefApproved, CampaignBriefSuperseded:
		return true
	}
	return false
}

// CampaignPlanStatus is the versioned plan lifecycle status.
type CampaignPlanStatus string

const (
	CampaignPlanProposed   CampaignPlanStatus = "proposed"
	CampaignPlanApproved   CampaignPlanStatus = "approved"
	CampaignPlanRunning    CampaignPlanStatus = "running"
	CampaignPlanCompleted  CampaignPlanStatus = "completed"
	CampaignPlanSuperseded CampaignPlanStatus = "superseded"
	CampaignPlanFailed     CampaignPlanStatus = "failed"
)

func (s CampaignPlanStatus) Valid() bool {
	switch s {
	case CampaignPlanProposed, CampaignPlanApproved, CampaignPlanRunning,
		CampaignPlanCompleted, CampaignPlanSuperseded, CampaignPlanFailed:
		return true
	}
	return false
}

// CampaignPlanKind classifies a plan as initial, active-run update or
// follow-up iteration.
type CampaignPlanKind string

const (
	CampaignPlanInitial  CampaignPlanKind = "initial"
	CampaignPlanUpdate   CampaignPlanKind = "update"
	CampaignPlanFollowup CampaignPlanKind = "followup"
)

func (k CampaignPlanKind) Valid() bool {
	switch k {
	case CampaignPlanInitial, CampaignPlanUpdate, CampaignPlanFollowup:
		return true
	}
	return false
}

// CoverageKind is the coverage ledger item category.
type CoverageKind string

const (
	CoverageAsset          CoverageKind = "asset"
	CoverageEndpoint       CoverageKind = "endpoint"
	CoverageInput          CoverageKind = "input"
	CoverageParam          CoverageKind = "param"
	CoverageAuthState      CoverageKind = "auth_state"
	CoverageHypothesis     CoverageKind = "hypothesis"
	CoverageReconLead      CoverageKind = "recon_lead"
	CoverageChainCandidate CoverageKind = "chain_candidate"
	CoverageImpactGoal     CoverageKind = "impact_goal"
)

func (k CoverageKind) Valid() bool {
	switch k {
	case CoverageAsset, CoverageEndpoint, CoverageInput, CoverageParam,
		CoverageAuthState, CoverageHypothesis, CoverageReconLead,
		CoverageChainCandidate, CoverageImpactGoal:
		return true
	}
	return false
}

// CoverageStatus is the trust-controlled lifecycle status of a coverage item.
type CoverageStatus string

const (
	CoverageUntested      CoverageStatus = "untested"
	CoverageInProgress    CoverageStatus = "in_progress"
	CoverageVerified      CoverageStatus = "verified"
	CoverageNotVulnerable CoverageStatus = "not_vulnerable"
	CoverageBlocked       CoverageStatus = "blocked"
	CoverageSkipped       CoverageStatus = "skipped"
)

func (s CoverageStatus) Valid() bool {
	switch s {
	case CoverageUntested, CoverageInProgress, CoverageVerified,
		CoverageNotVulnerable, CoverageBlocked, CoverageSkipped:
		return true
	}
	return false
}

// CoverageSkipReason is the fixed reason enum required when a coverage item is
// skipped. Free-form skipped reasons are rejected.
type CoverageSkipReason string

const (
	SkipOutOfScope            CoverageSkipReason = "out_of_scope"
	SkipPolicyDenied          CoverageSkipReason = "policy_denied"
	SkipCapBlocked            CoverageSkipReason = "cap_blocked"
	SkipCapabilityUnavailable CoverageSkipReason = "capability_unavailable"
	SkipOwnerWaived           CoverageSkipReason = "owner_waived"
)

func (r CoverageSkipReason) Valid() bool {
	switch r {
	case SkipOutOfScope, SkipPolicyDenied, SkipCapBlocked,
		SkipCapabilityUnavailable, SkipOwnerWaived:
		return true
	}
	return false
}

// LabStatus is the lifecycle status of an isolated replay lab.
type LabStatus string

const (
	LabPlanned  LabStatus = "planned"
	LabBuilding LabStatus = "building"
	LabReady    LabStatus = "ready"
	LabRunning  LabStatus = "running"
	LabVerified LabStatus = "verified"
	LabFailed   LabStatus = "failed"
	LabStopped  LabStatus = "stopped"
)

func (s LabStatus) Valid() bool {
	switch s {
	case LabPlanned, LabBuilding, LabReady, LabRunning, LabVerified, LabFailed, LabStopped:
		return true
	}
	return false
}

// TriggerPhase distinguishes isolated lab triggers from live target triggers.
type TriggerPhase string

const (
	TriggerPhaseLab  TriggerPhase = "lab"
	TriggerPhaseLive TriggerPhase = "live"
)

func (p TriggerPhase) Valid() bool {
	switch p {
	case TriggerPhaseLab, TriggerPhaseLive:
		return true
	}
	return false
}

// TriggerKind classifies a campaign trigger notification event.
type TriggerKind string

const (
	TriggerVictimTrigger  TriggerKind = "victim_trigger"
	TriggerChainMilestone TriggerKind = "chain_milestone"
	TriggerLabInteraction TriggerKind = "lab_interaction"

	// V4 additive platform lab/trigger event kinds (spec section 13.4).
	TriggerPlatformLabCreated      TriggerKind = "platform_lab_created"
	TriggerPlatformLabStarted      TriggerKind = "platform_lab_started"
	TriggerPlatformLabReplayPassed TriggerKind = "platform_lab_replay_passed"
	TriggerPlatformLabReplayFailed TriggerKind = "platform_lab_replay_failed"
	TriggerPlatformLabCleanup      TriggerKind = "platform_lab_cleanup"
	TriggerImpactGoalVerified      TriggerKind = "impact_goal_verified"
	TriggerLivePromotionGranted    TriggerKind = "live_promotion_granted"
	TriggerLivePromotionDenied     TriggerKind = "live_promotion_denied"
)

func (k TriggerKind) Valid() bool {
	switch k {
	case TriggerVictimTrigger, TriggerChainMilestone, TriggerLabInteraction,
		TriggerPlatformLabCreated, TriggerPlatformLabStarted,
		TriggerPlatformLabReplayPassed, TriggerPlatformLabReplayFailed,
		TriggerPlatformLabCleanup, TriggerImpactGoalVerified,
		TriggerLivePromotionGranted, TriggerLivePromotionDenied:
		return true
	}
	return false
}

// ScopeProposalStatus is the lifecycle status of a proposed scope delta.
type ScopeProposalStatus string

const (
	ScopeProposalProposed   ScopeProposalStatus = "proposed"
	ScopeProposalApproved   ScopeProposalStatus = "approved"
	ScopeProposalRejected   ScopeProposalStatus = "rejected"
	ScopeProposalSuperseded ScopeProposalStatus = "superseded"
)

func (s ScopeProposalStatus) Valid() bool {
	switch s {
	case ScopeProposalProposed, ScopeProposalApproved,
		ScopeProposalRejected, ScopeProposalSuperseded:
		return true
	}
	return false
}

// CampaignState is the one-row-per-engagement campaign lifecycle record.
type CampaignState struct {
	EngagementID    string         `json:"engagement_id"`
	State           CampaignStatus `json:"state"`
	CurrentBriefID  string         `json:"current_brief_id"`
	CurrentPlanID   string         `json:"current_plan_id"`
	ConvergenceJSON string         `json:"convergence_json"`
	WaiverJSON      string         `json:"waiver_json"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

func (s CampaignState) Validate() error {
	if err := validateCampaignRequiredID("campaign state engagement_id", s.EngagementID); err != nil {
		return err
	}
	if !s.State.Valid() {
		return fmt.Errorf("unknown campaign state %q", s.State)
	}
	if err := validateCampaignOptionalID("campaign state current_brief_id", s.CurrentBriefID); err != nil {
		return err
	}
	if err := validateCampaignOptionalID("campaign state current_plan_id", s.CurrentPlanID); err != nil {
		return err
	}
	if err := validateCampaignJSON("campaign state convergence_json", s.ConvergenceJSON, "object", false); err != nil {
		return err
	}
	return validateCampaignJSON("campaign state waiver_json", s.WaiverJSON, "object", false)
}

// CampaignBrief is one immutable version of an operator-confirmed brief.
type CampaignBrief struct {
	ID                 string              `json:"id"`
	EngagementID       string              `json:"engagement_id"`
	Version            int                 `json:"version"`
	Status             CampaignBriefStatus `json:"status"`
	BriefJSON          string              `json:"brief_json"`
	ScopeJSON          string              `json:"scope_json"`
	ImpactGoalsJSON    string              `json:"impact_goals_json"`
	TargetSnapshotHash string              `json:"target_snapshot_hash"`
	ConfirmationText   string              `json:"confirmation_text"`
	ContentHash        string              `json:"content_hash"`
	CreatedBy          string              `json:"created_by"`
	ApprovedBy         string              `json:"approved_by"`
	ApprovedAt         time.Time           `json:"approved_at"`
	CreatedAt          time.Time           `json:"created_at"`
}

func (b CampaignBrief) Validate() error {
	// Brief IDs are optional at the domain validation layer (the store and
	// service always assign one); the exact plan validation case validates a
	// brief literal without an ID.
	if err := validateCampaignOptionalID("campaign brief id", b.ID); err != nil {
		return err
	}
	if err := validateCampaignRequiredID("campaign brief engagement_id", b.EngagementID); err != nil {
		return err
	}
	if b.Version < 1 {
		return fmt.Errorf("campaign brief version must be >= 1")
	}
	if !b.Status.Valid() {
		return fmt.Errorf("unknown campaign brief status %q", b.Status)
	}
	if err := validateCampaignJSON("campaign brief brief_json", b.BriefJSON, "object", true); err != nil {
		return err
	}
	if err := validateCampaignJSON("campaign brief scope_json", b.ScopeJSON, "array", false); err != nil {
		return err
	}
	if err := validateCampaignJSON("campaign brief impact_goals_json", b.ImpactGoalsJSON, "array", false); err != nil {
		return err
	}
	if err := validateCampaignHash("campaign brief target_snapshot_hash", b.TargetSnapshotHash); err != nil {
		return err
	}
	if err := validateCampaignHash("campaign brief content_hash", b.ContentHash); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"campaign brief confirmation_text": b.ConfirmationText,
		"campaign brief created_by":        b.CreatedBy,
		"campaign brief approved_by":       b.ApprovedBy,
	} {
		if err := validateCampaignText(field, v, campaignMaxTextLen, true); err != nil {
			return err
		}
	}
	return nil
}

// CampaignPlan is one immutable version of a proposed/approved plan.
type CampaignPlan struct {
	ID           string             `json:"id"`
	EngagementID string             `json:"engagement_id"`
	BriefID      string             `json:"brief_id"`
	Iteration    int                `json:"iteration"`
	RunID        string             `json:"run_id"`
	Kind         CampaignPlanKind   `json:"kind"`
	Status       CampaignPlanStatus `json:"status"`
	PlanJSON     string             `json:"plan_json"`
	ReasonJSON   string             `json:"reason_json"`
	ContentHash  string             `json:"content_hash"`
	ApprovedBy   string             `json:"approved_by"`
	ApprovedAt   time.Time          `json:"approved_at"`
	CreatedAt    time.Time          `json:"created_at"`
}

func (p CampaignPlan) Validate() error {
	if err := validateCampaignRequiredID("campaign plan id", p.ID); err != nil {
		return err
	}
	if err := validateCampaignRequiredID("campaign plan engagement_id", p.EngagementID); err != nil {
		return err
	}
	if err := validateCampaignOptionalID("campaign plan brief_id", p.BriefID); err != nil {
		return err
	}
	if p.Iteration < 1 {
		return fmt.Errorf("campaign plan iteration must be >= 1")
	}
	if err := validateCampaignOptionalID("campaign plan run_id", p.RunID); err != nil {
		return err
	}
	if !p.Kind.Valid() {
		return fmt.Errorf("unknown campaign plan kind %q", p.Kind)
	}
	if !p.Status.Valid() {
		return fmt.Errorf("unknown campaign plan status %q", p.Status)
	}
	if err := validateCampaignJSON("campaign plan plan_json", p.PlanJSON, "object", true); err != nil {
		return err
	}
	if err := validateCampaignJSON("campaign plan reason_json", p.ReasonJSON, "object", false); err != nil {
		return err
	}
	if err := validateCampaignHash("campaign plan content_hash", p.ContentHash); err != nil {
		return err
	}
	return validateCampaignText("campaign plan approved_by", p.ApprovedBy, campaignMaxTextLen, true)
}

// CampaignCoverageItem is one deduplicated coverage ledger entry.
type CampaignCoverageItem struct {
	ID               string         `json:"id"`
	EngagementID     string         `json:"engagement_id"`
	RunID            string         `json:"run_id"`
	NodeID           string         `json:"node_id"`
	Kind             CoverageKind   `json:"kind"`
	DedupeKey        string         `json:"dedupe_key"`
	Title            string         `json:"title"`
	Status           CoverageStatus `json:"status"`
	Source           string         `json:"source"`
	EvidenceRefsJSON string         `json:"evidence_refs_json"`
	FindingIDsJSON   string         `json:"finding_ids_json"`
	Reason           string         `json:"reason"`
	MetadataJSON     string         `json:"metadata_json"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
}

func (c CampaignCoverageItem) Validate() error {
	// Coverage IDs are optional at the domain validation layer (the exact
	// plan case validates a candidate before the extractor assigns an ID);
	// the store requires a non-empty primary key.
	if err := validateCampaignOptionalID("campaign coverage id", c.ID); err != nil {
		return err
	}
	if err := validateCampaignRequiredID("campaign coverage engagement_id", c.EngagementID); err != nil {
		return err
	}
	if err := validateCampaignOptionalID("campaign coverage run_id", c.RunID); err != nil {
		return err
	}
	if err := validateCampaignOptionalID("campaign coverage node_id", c.NodeID); err != nil {
		return err
	}
	if !c.Kind.Valid() {
		return fmt.Errorf("unknown coverage kind %q", c.Kind)
	}
	if err := validateCampaignRequiredText("campaign coverage dedupe_key", c.DedupeKey, campaignMaxDedupeLen); err != nil {
		return err
	}
	if err := validateCampaignRequiredText("campaign coverage title", c.Title, campaignMaxTitleLen); err != nil {
		return err
	}
	if !c.Status.Valid() {
		return fmt.Errorf("unknown coverage status %q", c.Status)
	}
	if err := validateCampaignRequiredText("campaign coverage source", c.Source, campaignMaxSourceLen); err != nil {
		return err
	}
	if err := validateCampaignText("campaign coverage reason", c.Reason, campaignMaxReasonLen, true); err != nil {
		return err
	}
	if err := ValidateCoverageStatusReason(c.Status, c.Reason); err != nil {
		return err
	}
	if err := validateCampaignJSON("campaign coverage evidence_refs_json", c.EvidenceRefsJSON, "array", false); err != nil {
		return err
	}
	if err := validateCampaignJSON("campaign coverage finding_ids_json", c.FindingIDsJSON, "array", false); err != nil {
		return err
	}
	return validateCampaignJSON("campaign coverage metadata_json", c.MetadataJSON, "object", false)
}

// ValidateCoverageStatusReason enforces the coverage reason contract:
// skipped requires a fixed CoverageSkipReason enum and blocked requires a
// non-empty reason string.
func ValidateCoverageStatusReason(status CoverageStatus, reason string) error {
	if !status.Valid() {
		return fmt.Errorf("unknown coverage status %q", status)
	}
	switch status {
	case CoverageSkipped:
		if !CoverageSkipReason(reason).Valid() {
			return fmt.Errorf("coverage skipped requires a valid skip reason enum, got %q", reason)
		}
	case CoverageBlocked:
		if strings.TrimSpace(reason) == "" {
			return fmt.Errorf("coverage blocked requires a reason")
		}
	}
	if reason != "" {
		if err := validateCampaignText("campaign coverage reason", reason, campaignMaxReasonLen, true); err != nil {
			return err
		}
	}
	return nil
}

// CampaignLab is one isolated replay lab bound to an engagement/plan.
type CampaignLab struct {
	ID                  string    `json:"id"`
	EngagementID        string    `json:"engagement_id"`
	PlanID              string    `json:"plan_id"`
	SourceArtifactID    string    `json:"source_artifact_id"`
	Status              LabStatus `json:"status"`
	SpecJSON            string    `json:"spec_json"`
	CredentialsRefsJSON string    `json:"credentials_refs_json"`
	RuntimeRefsJSON     string    `json:"runtime_refs_json"`
	EvidenceRefsJSON    string    `json:"evidence_refs_json"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

func (l CampaignLab) Validate() error {
	if err := validateCampaignRequiredID("campaign lab id", l.ID); err != nil {
		return err
	}
	if err := validateCampaignRequiredID("campaign lab engagement_id", l.EngagementID); err != nil {
		return err
	}
	if err := validateCampaignOptionalID("campaign lab plan_id", l.PlanID); err != nil {
		return err
	}
	if err := validateCampaignOptionalID("campaign lab source_artifact_id", l.SourceArtifactID); err != nil {
		return err
	}
	if !l.Status.Valid() {
		return fmt.Errorf("unknown lab status %q", l.Status)
	}
	if err := validateCampaignJSON("campaign lab spec_json", l.SpecJSON, "object", true); err != nil {
		return err
	}
	if err := validateCampaignJSON("campaign lab credentials_refs_json", l.CredentialsRefsJSON, "array", false); err != nil {
		return err
	}
	if err := validateCampaignJSON("campaign lab runtime_refs_json", l.RuntimeRefsJSON, "object", false); err != nil {
		return err
	}
	return validateCampaignJSON("campaign lab evidence_refs_json", l.EvidenceRefsJSON, "array", false)
}

// CampaignTrigger is one deduplicated redacted trigger notification event.
type CampaignTrigger struct {
	ID                  string       `json:"id"`
	EngagementID        string       `json:"engagement_id"`
	Phase               TriggerPhase `json:"phase"`
	Kind                TriggerKind  `json:"kind"`
	RunID               string       `json:"run_id"`
	NodeID              string       `json:"node_id"`
	LabID               string       `json:"lab_id"`
	DedupeKey           string       `json:"dedupe_key"`
	PayloadRedactedJSON string       `json:"payload_redacted_json"`
	CreatedAt           time.Time    `json:"created_at"`
	NotifiedAt          time.Time    `json:"notified_at"`
	NotifyError         string       `json:"notify_error"`
}

func (t CampaignTrigger) Validate() error {
	if err := validateCampaignRequiredID("campaign trigger id", t.ID); err != nil {
		return err
	}
	if err := validateCampaignRequiredID("campaign trigger engagement_id", t.EngagementID); err != nil {
		return err
	}
	if !t.Phase.Valid() {
		return fmt.Errorf("unknown trigger phase %q", t.Phase)
	}
	if !t.Kind.Valid() {
		return fmt.Errorf("unknown trigger kind %q", t.Kind)
	}
	if err := validateCampaignOptionalID("campaign trigger run_id", t.RunID); err != nil {
		return err
	}
	if err := validateCampaignOptionalID("campaign trigger node_id", t.NodeID); err != nil {
		return err
	}
	if err := validateCampaignOptionalID("campaign trigger lab_id", t.LabID); err != nil {
		return err
	}
	if err := validateCampaignRequiredText("campaign trigger dedupe_key", t.DedupeKey, campaignMaxDedupeLen); err != nil {
		return err
	}
	if err := validateCampaignJSON("campaign trigger payload_redacted_json", t.PayloadRedactedJSON, "object", false); err != nil {
		return err
	}
	return validateCampaignText("campaign trigger notify_error", t.NotifyError, campaignMaxReasonLen, true)
}

// CampaignScopeProposal is one proposed add/remove scope delta awaiting
// operator confirmation.
type CampaignScopeProposal struct {
	ID              string              `json:"id"`
	EngagementID    string              `json:"engagement_id"`
	Status          ScopeProposalStatus `json:"status"`
	DeltaJSON       string              `json:"delta_json"`
	AttestationText string              `json:"attestation_text"`
	CreatedAt       time.Time           `json:"created_at"`
	ApprovedAt      time.Time           `json:"approved_at"`
	ApprovedBy      string              `json:"approved_by"`
}

func (p CampaignScopeProposal) Validate() error {
	if err := validateCampaignRequiredID("campaign scope proposal id", p.ID); err != nil {
		return err
	}
	if err := validateCampaignRequiredID("campaign scope proposal engagement_id", p.EngagementID); err != nil {
		return err
	}
	if !p.Status.Valid() {
		return fmt.Errorf("unknown scope proposal status %q", p.Status)
	}
	if err := validateCampaignJSON("campaign scope proposal delta_json", p.DeltaJSON, "object", true); err != nil {
		return err
	}
	if err := validateCampaignText("campaign scope proposal attestation_text", p.AttestationText, campaignMaxTextLen, true); err != nil {
		return err
	}
	return validateCampaignText("campaign scope proposal approved_by", p.ApprovedBy, campaignMaxTextLen, true)
}

// --- Validation helpers ---

func validateCampaignRequiredID(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	return validateTopologyID(field, v)
}

func validateCampaignOptionalID(field, v string) error {
	if v == "" {
		return nil
	}
	return validateTopologyID(field, v)
}

func validateCampaignRequiredText(field, v string, max int) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if err := validateCampaignText(field, v, max, true); err != nil {
		return err
	}
	if strings.TrimSpace(v) != v {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	return nil
}

func validateCampaignText(field, v string, max int, allowSurroundingWhitespace bool) error {
	if len(v) > max {
		return fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	if !utf8.ValidString(v) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	if !allowSurroundingWhitespace && strings.TrimSpace(v) != v {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	for _, r := range v {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

func validateCampaignHash(field, v string) error {
	if !campaignSHA256Pattern.MatchString(v) {
		return fmt.Errorf("%s must be sha256:<64 lowercase hex>", field)
	}
	return nil
}

func validateCampaignJSON(field, raw, want string, required bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if len(trimmed) > campaignMaxJSON {
		return fmt.Errorf("%s exceeds %d bytes", field, campaignMaxJSON)
	}
	if !json.Valid([]byte(trimmed)) {
		return fmt.Errorf("%s is not valid JSON", field)
	}
	switch want {
	case "object":
		if trimmed[0] != '{' {
			return fmt.Errorf("%s must be a JSON object", field)
		}
	case "array":
		if trimmed[0] != '[' {
			return fmt.Errorf("%s must be a JSON array", field)
		}
	}
	return nil
}
