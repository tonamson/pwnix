package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/labonboard"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// ErrPlanExecutorUnavailable is returned when a plan confirmation needs an
// engine executor and none has been wired (runtime wiring happens in a later
// V3 task; tests inject a fake at the engine boundary).
var ErrPlanExecutorUnavailable = errors.New("campaign: plan executor is not configured")

// PlanExecutor is the engine boundary used when an operator confirms a
// campaign plan. StartCampaignPlan creates/enqueues the run for an initial or
// follow-up plan and returns its run ID. ApplyCampaignPlanUpdate applies a
// pending-only update to the active run and returns no new run ID.
type PlanExecutor interface {
	StartCampaignPlan(ctx context.Context, plan domain.CampaignPlan) (runID string, err error)
	ApplyCampaignPlanUpdate(ctx context.Context, plan domain.CampaignPlan) error
}

// Service owns campaign validation, canonical brief/plan hashing and operator
// confirmation orchestration. All persistence and transactional confirmation
// rules live in store; PlanExecutor is only invoked through store's immediate
// transaction so failures roll back.
type Service struct {
	Store    *store.Store
	Now      func() time.Time
	NewID    func() string
	Executor PlanExecutor
	// Redactor is the operator redaction floor applied to all user/operator
	// text and JSON before validation, canonical hashing and persistence.
	Redactor *vault.Redactor
}

// NewService returns a Service backed by st with production defaults for Now
// and NewID. Executor remains nil until wired by the engine. When redactor is
// provided it is also installed as the store's defensive redaction floor.
func NewService(st *store.Store, redactor ...*vault.Redactor) *Service {
	r := vault.NewRedactor()
	if len(redactor) > 0 && redactor[0] != nil {
		r = redactor[0]
		if st != nil {
			st.SetRedactor(r)
		}
	}
	return &Service{Store: st, Now: time.Now, NewID: uuid.NewString, Redactor: r}
}

// TargetSpec is an operator-visible target in a brief.
type TargetSpec struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Ports string `json:"ports,omitempty"`
	Notes string `json:"notes,omitempty"`
}

// ScopeRuleSpec is a normalized scope rule input for a brief or scope delta.
type ScopeRuleSpec struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Ports string `json:"ports,omitempty"`
	Note  string `json:"note,omitempty"`
}

// BriefInput is the proposal payload for ProposeBrief.
type BriefInput struct {
	Name        string          `json:"name"`
	Objective   string          `json:"objective"`
	Targets     []TargetSpec    `json:"targets"`
	ScopeDelta  []ScopeRuleSpec `json:"scope_delta"`
	ImpactGoals []string        `json:"impact_goals"`
	LabSpec     json.RawMessage `json:"lab_spec,omitempty"`
	Constraints json.RawMessage `json:"constraints,omitempty"`
}

// ScopeDeltaInput is the proposal payload for ProposeScopeUpdate.
type ScopeDeltaInput struct {
	Add           []ScopeRuleSpec `json:"add"`
	RemoveRuleIDs []string        `json:"remove_rule_ids"`
	Attestation   string          `json:"attestation"`
}

// PlanInput is the proposal payload for ProposePlan.
type PlanInput struct {
	Kind        domain.CampaignPlanKind `json:"kind"`
	BriefID     string                  `json:"brief_id"`
	GoalSummary string                  `json:"goal_summary"`
	PlanJSON    json.RawMessage         `json:"plan_json"`
	ReasonJSON  json.RawMessage         `json:"reason_json"`
}

type scopeDeltaDocument struct {
	Add           []normalizedScopeRule `json:"add"`
	RemoveRuleIDs []string              `json:"remove_rule_ids"`
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) newID() string {
	if s != nil && s.NewID != nil {
		return s.NewID()
	}
	return uuid.NewString()
}

func (s *Service) newIDFn() func() string {
	return func() string { return s.newID() }
}

func (s *Service) requireStore() (*store.Store, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("campaign: store is not configured")
	}
	return s.Store, nil
}

func validServiceText(field, raw string, maxLen int, trim bool) (string, error) {
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("campaign %s is not valid UTF-8", field)
	}
	value := raw
	if trim {
		value = strings.TrimSpace(raw)
	}
	if strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("campaign %s is required", field)
	}
	if len(value) > maxLen {
		return "", fmt.Errorf("campaign %s exceeds %d bytes", field, maxLen)
	}
	for _, r := range value {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return "", fmt.Errorf("campaign %s contains a control character", field)
		}
	}
	return value, nil
}

func validateServiceOptionalText(field, raw string, maxLen int) error {
	if !utf8.ValidString(raw) {
		return fmt.Errorf("campaign %s is not valid UTF-8", field)
	}
	if len(raw) > maxLen {
		return fmt.Errorf("campaign %s exceeds %d bytes", field, maxLen)
	}
	for _, r := range raw {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return fmt.Errorf("campaign %s contains a control character", field)
		}
	}
	return nil
}

func validateBriefConstraintsJSON(canonical string) error {
	var constraints map[string]json.RawMessage
	if err := json.Unmarshal([]byte(canonical), &constraints); err != nil {
		return fmt.Errorf("campaign constraints must be a JSON object: %w", err)
	}
	raw, ok := constraints["valid_to"]
	if !ok {
		return nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return errors.New("campaign constraints.valid_to must be an RFC3339 string")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if _, err := time.Parse(time.RFC3339, value); err != nil {
		return errors.New("campaign constraints.valid_to must be an RFC3339 timestamp")
	}
	return nil
}

// CreateDraft creates a draft engagement, its supervisor thread and its draft
// campaign state atomically. Empty names receive a deterministic default.
func (s *Service) CreateDraft(ctx context.Context, name, notes string) (domain.Engagement, domain.SupervisorThread, error) {
	st, err := s.requireStore()
	if err != nil {
		return domain.Engagement{}, domain.SupervisorThread{}, err
	}
	name = strings.TrimSpace(s.redactText(name))
	if name == "" {
		name = "untitled campaign"
	}
	if err := validateServiceOptionalText("name", name, 255); err != nil {
		return domain.Engagement{}, domain.SupervisorThread{}, err
	}
	notes = strings.TrimSpace(s.redactText(notes))
	if err := validateServiceOptionalText("notes", notes, 8192); err != nil {
		return domain.Engagement{}, domain.SupervisorThread{}, err
	}
	now := s.now()
	engID := strings.TrimSpace(s.newID())
	threadID := strings.TrimSpace(s.newID())
	if engID == "" || threadID == "" {
		return domain.Engagement{}, domain.SupervisorThread{}, errors.New("campaign: id generator returned an empty id")
	}
	eng := domain.Engagement{
		ID: engID, Name: name, Notes: notes, Status: domain.EngagementDraft,
		CreatedAt: now, UpdatedAt: now,
	}
	eng = eng.Normalize()
	defaultMode, err := st.TraceCaptureModeSetting(ctx, domain.DefaultTraceCaptureModeSetting)
	if err != nil {
		return domain.Engagement{}, domain.SupervisorThread{}, err
	}
	eng.TraceCaptureMode = defaultMode
	thread := domain.SupervisorThread{
		ID: threadID, EngagementID: engID, Title: name,
		CreatedAt: now, UpdatedAt: now,
	}
	state := domain.CampaignState{
		EngagementID: engID, State: domain.CampaignDraft,
		ConvergenceJSON: "{}", WaiverJSON: "{}", UpdatedAt: now,
	}
	if err := st.CreateCampaignDraft(ctx, eng, thread, state); err != nil {
		return domain.Engagement{}, domain.SupervisorThread{}, err
	}
	return eng, thread, nil
}

func (s *Service) nextBriefVersion(st *store.Store, ctx context.Context, engagementID string) (int, error) {
	briefs, err := st.ListCampaignBriefs(ctx, engagementID)
	if err != nil {
		return 0, err
	}
	maxVersion := 0
	for _, brief := range briefs {
		if brief.Version > maxVersion {
			maxVersion = brief.Version
		}
	}
	return maxVersion + 1, nil
}

// ProposeBrief validates and persists a new proposed brief version. It never
// activates the engagement or applies scope.
func (s *Service) ProposeBrief(ctx context.Context, engagementID string, in BriefInput) (domain.CampaignBrief, error) {
	st, err := s.requireStore()
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return domain.CampaignBrief{}, errors.New("campaign engagement_id is required")
	}
	state, err := st.GetCampaignState(ctx, engagementID)
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	if state.State == domain.CampaignCompleted || state.State == domain.CampaignStopped {
		return domain.CampaignBrief{}, fmt.Errorf("%w: campaign brief cannot be proposed in state %s", store.ErrConflict, state.State)
	}
	name, err := validServiceText("brief name", s.redactText(in.Name), 255, true)
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	objective, err := validServiceText("brief objective", s.redactText(in.Objective), 8192, true)
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	normalizedTargets, err := normalizeTargetSpecs(s.redactTargets(in.Targets))
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	normalizedRules, err := normalizeScopeRuleSpecs(s.redactScopeRules(in.ScopeDelta))
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	if len(normalizedTargets) == 0 && len(normalizedRules) == 0 {
		existingRules, err := st.ListScopeRules(ctx, engagementID)
		if err != nil {
			return domain.CampaignBrief{}, err
		}
		if len(existingRules) == 0 {
			return domain.CampaignBrief{}, errors.New("campaign brief requires at least one target or scope rule")
		}
	}
	if len(normalizedRules) == 0 && len(normalizedTargets) > 0 {
		normalizedRules, err = deriveScopeRulesFromTargets(normalizedTargets)
		if err != nil {
			return domain.CampaignBrief{}, err
		}
	}
	if len(in.ImpactGoals) == 0 {
		return domain.CampaignBrief{}, errors.New("campaign brief requires at least one impact goal")
	}
	goalSet := map[string]bool{}
	for _, goal := range in.ImpactGoals {
		if !ValidImpactGoal(goal) {
			return domain.CampaignBrief{}, fmt.Errorf("campaign brief has unknown impact goal %q", goal)
		}
		goalSet[goal] = true
	}
	goals := make([]string, 0, len(goalSet))
	for goal := range goalSet {
		goals = append(goals, goal)
	}
	sort.Strings(goals)

	labSpec := "{}"
	if len(strings.TrimSpace(string(in.LabSpec))) > 0 {
		labSpec, err = canonicalCampaignObject("lab_spec", s.redactJSONRaw(in.LabSpec), false)
		if err != nil {
			return domain.CampaignBrief{}, err
		}
	}
	constraints := "{}"
	if len(strings.TrimSpace(string(in.Constraints))) > 0 {
		constraints, err = canonicalCampaignObject("constraints", s.redactJSONRaw(in.Constraints), false)
		if err != nil {
			return domain.CampaignBrief{}, err
		}
	}
	if err := validateBriefConstraintsJSON(constraints); err != nil {
		return domain.CampaignBrief{}, err
	}

	doc := briefDocument{
		Name: name, Objective: objective,
		Targets: normalizedTargets, Scope: normalizedRules,
		ImpactGoals: goals,
		LabSpec:     json.RawMessage(labSpec),
		Constraints: json.RawMessage(constraints),
	}
	briefJSONBytes, err := policy.CanonicalApprovalJSON(doc)
	if err != nil {
		return domain.CampaignBrief{}, fmt.Errorf("campaign brief canonical JSON: %w", err)
	}
	briefJSON := string(briefJSONBytes)
	contentHash, err := BriefContentHash(json.RawMessage(briefJSON))
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	targetSnapshotHash, err := targetSnapshotHashNormalized(normalizedTargets, normalizedRules)
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	scopeJSONBytes, err := policy.CanonicalApprovalJSON(normalizedRules)
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	goalsJSONBytes, err := policy.CanonicalApprovalJSON(goals)
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	version, err := s.nextBriefVersion(st, ctx, engagementID)
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	briefID := strings.TrimSpace(s.newID())
	if briefID == "" {
		return domain.CampaignBrief{}, errors.New("campaign: id generator returned an empty brief id")
	}
	brief := domain.CampaignBrief{
		ID: briefID, EngagementID: engagementID, Version: version,
		Status: domain.CampaignBriefProposed, BriefJSON: briefJSON,
		ScopeJSON: string(scopeJSONBytes), ImpactGoalsJSON: string(goalsJSONBytes),
		TargetSnapshotHash: targetSnapshotHash, ContentHash: contentHash,
		CreatedBy: "supervisor", CreatedAt: s.now(),
	}
	if err := st.CreateCampaignBriefProposal(ctx, brief, "supervisor"); err != nil {
		return domain.CampaignBrief{}, err
	}
	return brief, nil
}

func decodeBriefDocument(raw string) (briefDocument, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc briefDocument
	if err := dec.Decode(&doc); err != nil {
		return briefDocument{}, fmt.Errorf("stored brief_json: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return briefDocument{}, fmt.Errorf("stored brief_json: %w", err)
	}
	return doc, nil
}

func verifyStoredBrief(brief domain.CampaignBrief) error {
	contentHash, err := BriefContentHash(json.RawMessage(brief.BriefJSON))
	if err != nil {
		return fmt.Errorf("%w: stored brief content hash: %v", store.ErrConflict, err)
	}
	if contentHash != brief.ContentHash {
		return fmt.Errorf("%w: stored brief content_hash does not match canonical brief_json", store.ErrConflict)
	}
	doc, err := decodeBriefDocument(brief.BriefJSON)
	if err != nil {
		return fmt.Errorf("%w: %v", store.ErrConflict, err)
	}
	if strings.TrimSpace(doc.Name) == "" || strings.TrimSpace(doc.Objective) == "" {
		return fmt.Errorf("%w: stored brief is missing required content", store.ErrConflict)
	}
	snapshot, err := targetSnapshotHashNormalized(doc.Targets, doc.Scope)
	if err != nil {
		return fmt.Errorf("%w: stored brief target snapshot: %v", store.ErrConflict, err)
	}
	if snapshot != brief.TargetSnapshotHash {
		return fmt.Errorf("%w: stored brief target_snapshot_hash does not match stored targets/scope", store.ErrConflict)
	}
	scopeCanonical, err := policy.CanonicalApprovalJSON(doc.Scope)
	if err != nil || strings.TrimSpace(string(scopeCanonical)) != strings.TrimSpace(brief.ScopeJSON) {
		return fmt.Errorf("%w: stored brief scope_json does not match brief_json", store.ErrConflict)
	}
	goalsCanonical, err := policy.CanonicalApprovalJSON(doc.ImpactGoals)
	if err != nil || strings.TrimSpace(string(goalsCanonical)) != strings.TrimSpace(brief.ImpactGoalsJSON) {
		return fmt.Errorf("%w: stored brief impact_goals_json does not match brief_json", store.ErrConflict)
	}
	return nil
}

// ConfirmBrief confirms the latest proposed brief version with the matching
// target snapshot hash. All authorization/scope/state mutations are atomic in
// store and fail closed on stale/tampered/replayed input.
func (s *Service) ConfirmBrief(ctx context.Context, engagementID string, version int, confirmationText, targetSnapshotHash string, scopeProposalIDs []string) (domain.CampaignBrief, error) {
	st, err := s.requireStore()
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	brief, err := st.ConfirmCampaignBrief(ctx, store.CampaignBriefConfirmInput{
		EngagementID:       strings.TrimSpace(engagementID),
		Version:            version,
		ConfirmationText:   s.redactText(confirmationText),
		TargetSnapshotHash: targetSnapshotHash,
		ScopeProposalIDs:   scopeProposalIDs,
		Now:                s.now(),
		NewID:              s.newIDFn(),
		VerifyStored:       verifyStoredBrief,
	})
	if err == nil {
		syncCampaignChatRewards(ctx, st, engagementID)
		s.ensureLabTargetsVerified(ctx, st, engagementID)
	}
	return brief, err
}

// ensureLabTargetsVerified auto-verifies a declared-lab engagement's in-scope
// targets as topology assets after brief confirmation activates it, so a
// GUI-only user's lab run probes without any manual backend step. Best-effort:
// confirmation is already committed, so errors are swallowed.
func (s *Service) ensureLabTargetsVerified(ctx context.Context, st *store.Store, engagementID string) {
	eng, err := st.GetEngagement(ctx, strings.TrimSpace(engagementID))
	if err != nil {
		return
	}
	deps := labonboard.Deps{
		LookupIP: labonboard.NewResolverLookup(net.DefaultResolver),
		NewID:    s.newIDFn(),
		Now:      s.now,
	}
	_ = labonboard.EnsureLabTargetsVerified(ctx, st, deps, *eng)
}

// syncCampaignChatRewards refreshes supervisor chat trajectory rewards after
// an operator confirmation. Best-effort: confirmation already committed and
// rtexport re-syncs before export, so errors are ignored.
func syncCampaignChatRewards(ctx context.Context, st *store.Store, engagementID string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = st.SyncEngagementChatRewards(ctx, strings.TrimSpace(engagementID))
}

// ProposeScopeUpdate validates and persists a proposed scope delta only. The
// operator confirms it later through ConfirmScopeProposal.
func (s *Service) ProposeScopeUpdate(ctx context.Context, engagementID string, in ScopeDeltaInput) (domain.CampaignScopeProposal, error) {
	st, err := s.requireStore()
	if err != nil {
		return domain.CampaignScopeProposal{}, err
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return domain.CampaignScopeProposal{}, errors.New("campaign engagement_id is required")
	}
	state, err := st.GetCampaignState(ctx, engagementID)
	if err != nil {
		return domain.CampaignScopeProposal{}, err
	}
	switch state.State {
	case domain.CampaignDraft, domain.CampaignPlanned, domain.CampaignIterating,
		domain.CampaignConverged, domain.CampaignBlocked, domain.CampaignPaused:
	default:
		return domain.CampaignScopeProposal{}, fmt.Errorf("%w: scope update is not allowed in state %s", store.ErrConflict, state.State)
	}
	attestation, err := validServiceText("scope attestation", s.redactText(in.Attestation), 8192, true)
	if err != nil {
		return domain.CampaignScopeProposal{}, err
	}
	normalizedAdds, err := normalizeScopeRuleSpecs(s.redactScopeRules(in.Add))
	if err != nil {
		return domain.CampaignScopeProposal{}, err
	}
	removeIDs := make([]string, 0, len(in.RemoveRuleIDs))
	seenRemove := map[string]bool{}
	for _, raw := range in.RemoveRuleIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			return domain.CampaignScopeProposal{}, errors.New("campaign scope delta remove_rule_ids contains an empty id")
		}
		if seenRemove[id] {
			return domain.CampaignScopeProposal{}, fmt.Errorf("campaign scope delta duplicates remove_rule_id %q", id)
		}
		seenRemove[id] = true
		removeIDs = append(removeIDs, id)
	}
	if len(normalizedAdds) == 0 && len(removeIDs) == 0 {
		return domain.CampaignScopeProposal{}, errors.New("campaign scope delta must add or remove at least one rule")
	}
	if len(removeIDs) > 0 {
		rules, err := st.ListScopeRules(ctx, engagementID)
		if err != nil {
			return domain.CampaignScopeProposal{}, err
		}
		owned := map[string]bool{}
		for _, rule := range rules {
			owned[rule.ID] = true
		}
		for _, id := range removeIDs {
			if !owned[id] {
				return domain.CampaignScopeProposal{}, fmt.Errorf("%w: scope rule %s does not belong to engagement", store.ErrConflict, id)
			}
		}
	}
	sort.Strings(removeIDs)
	doc := scopeDeltaDocument{Add: normalizedAdds, RemoveRuleIDs: removeIDs}
	if doc.Add == nil {
		doc.Add = []normalizedScopeRule{}
	}
	deltaJSONBytes, err := policy.CanonicalApprovalJSON(doc)
	if err != nil {
		return domain.CampaignScopeProposal{}, fmt.Errorf("campaign scope delta canonical JSON: %w", err)
	}
	proposalID := strings.TrimSpace(s.newID())
	if proposalID == "" {
		return domain.CampaignScopeProposal{}, errors.New("campaign: id generator returned an empty proposal id")
	}
	proposal := domain.CampaignScopeProposal{
		ID: proposalID, EngagementID: engagementID,
		Status: domain.ScopeProposalProposed, DeltaJSON: string(deltaJSONBytes),
		AttestationText: attestation, CreatedAt: s.now(),
	}
	if err := st.CreateCampaignScopeProposalRecord(ctx, proposal); err != nil {
		return domain.CampaignScopeProposal{}, err
	}
	return proposal, nil
}

// ConfirmScopeProposal applies a proposed scope delta after operator
// confirmation and audits the approval. The operator must type the exact
// attestation shown in the proposal; missing, blank or mismatched attestation
// fails closed before any scope mutation.
func (s *Service) ConfirmScopeProposal(ctx context.Context, engagementID, proposalID string, attestation ...string) error {
	st, err := s.requireStore()
	if err != nil {
		return err
	}
	engID := strings.TrimSpace(engagementID)
	propID := strings.TrimSpace(proposalID)
	if len(attestation) != 1 {
		return errors.New("campaign scope confirmation requires the operator attestation")
	}
	typed, err := validServiceText("scope attestation", s.redactText(attestation[0]), 8192, true)
	if err != nil {
		return err
	}
	proposal, err := st.GetCampaignScopeProposal(ctx, propID)
	if err != nil {
		return err
	}
	if proposal.EngagementID != engID {
		return fmt.Errorf("%w: scope proposal %s belongs to another engagement", store.ErrConflict, propID)
	}
	storedAttestation, err := validServiceText("proposal attestation", s.redactText(proposal.AttestationText), 8192, true)
	if err != nil {
		return fmt.Errorf("%w: stored scope proposal attestation is invalid", store.ErrConflict)
	}
	if typed != storedAttestation {
		return fmt.Errorf("%w: scope attestation does not match the proposed attestation", store.ErrConflict)
	}
	err = st.ConfirmCampaignScopeProposal(ctx, store.CampaignScopeConfirmInput{
		EngagementID: engID,
		ProposalID:   propID,
		Attestation:  typed,
		Now:          s.now(),
		NewID:        s.newIDFn(),
	})
	if err == nil {
		syncCampaignChatRewards(ctx, st, engagementID)
	}
	return err
}

// ProposePlan validates and persists a proposed initial, update or follow-up
// plan. Pending-only update JSON is validated against current run nodes when
// the run exists; no run is started and the plan stays proposed.
func (s *Service) ProposePlan(ctx context.Context, engagementID string, in PlanInput) (domain.CampaignPlan, error) {
	st, err := s.requireStore()
	if err != nil {
		return domain.CampaignPlan{}, err
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return domain.CampaignPlan{}, errors.New("campaign engagement_id is required")
	}
	if !in.Kind.Valid() {
		return domain.CampaignPlan{}, fmt.Errorf("campaign plan has unknown kind %q", in.Kind)
	}
	briefID := strings.TrimSpace(in.BriefID)
	if briefID == "" {
		return domain.CampaignPlan{}, errors.New("campaign plan brief_id is required")
	}
	state, err := st.GetCampaignState(ctx, engagementID)
	if err != nil {
		return domain.CampaignPlan{}, err
	}
	if state.State == domain.CampaignCompleted || state.State == domain.CampaignStopped {
		return domain.CampaignPlan{}, fmt.Errorf("%w: campaign plan cannot be proposed in state %s", store.ErrConflict, state.State)
	}
	brief, err := st.GetCampaignBrief(ctx, briefID)
	if err != nil {
		return domain.CampaignPlan{}, err
	}
	if brief.EngagementID != engagementID {
		return domain.CampaignPlan{}, fmt.Errorf("%w: campaign brief %s belongs to another engagement", store.ErrConflict, briefID)
	}
	switch in.Kind {
	case domain.CampaignPlanInitial:
		if brief.Status != domain.CampaignBriefProposed && brief.Status != domain.CampaignBriefApproved {
			return domain.CampaignPlan{}, fmt.Errorf("%w: campaign plan references superseded brief", store.ErrConflict)
		}
	case domain.CampaignPlanUpdate, domain.CampaignPlanFollowup:
		if brief.Status != domain.CampaignBriefApproved {
			return domain.CampaignPlan{}, fmt.Errorf("%w: campaign plan requires an approved brief", store.ErrConflict)
		}
	}
	planJSON, err := canonicalCampaignObject("plan_json", s.redactJSONRaw(in.PlanJSON), true)
	if err != nil {
		return domain.CampaignPlan{}, err
	}
	reasonJSON, err := canonicalCampaignObject("reason_json", s.redactJSONRaw(in.ReasonJSON), true)
	if err != nil {
		return domain.CampaignPlan{}, err
	}
	if in.GoalSummary != "" {
		goalSummary, err := validServiceText("plan goal_summary", s.redactText(in.GoalSummary), 8192, true)
		if err != nil {
			return domain.CampaignPlan{}, err
		}
		var reasonObj map[string]any
		dec := json.NewDecoder(strings.NewReader(reasonJSON))
		dec.UseNumber()
		if err := dec.Decode(&reasonObj); err != nil {
			return domain.CampaignPlan{}, fmt.Errorf("campaign reason_json: %w", err)
		}
		reasonObj["goal_summary"] = goalSummary
		reasonBytes, err := policy.CanonicalApprovalJSON(reasonObj)
		if err != nil {
			return domain.CampaignPlan{}, fmt.Errorf("campaign reason_json: %w", err)
		}
		reasonJSON = string(reasonBytes)
	}

	runID := ""
	switch in.Kind {
	case domain.CampaignPlanInitial:
		if state.State != domain.CampaignDraft && state.State != domain.CampaignPlanned {
			return domain.CampaignPlan{}, fmt.Errorf("%w: initial plan is not allowed in state %s", store.ErrConflict, state.State)
		}
	case domain.CampaignPlanUpdate:
		if state.State != domain.CampaignIterating {
			return domain.CampaignPlan{}, fmt.Errorf("%w: update plan requires iterating state (got %s)", store.ErrConflict, state.State)
		}
		activePlanID := strings.TrimSpace(state.CurrentPlanID)
		var activePlan *domain.CampaignPlan
		if activePlanID != "" {
			got, err := st.GetCampaignPlan(ctx, activePlanID)
			if err != nil {
				return domain.CampaignPlan{}, fmt.Errorf("%w: active campaign plan is unavailable", store.ErrConflict)
			}
			activePlan = got
		} else {
			plans, err := st.ListCampaignPlansByEngagement(ctx, engagementID)
			if err != nil {
				return domain.CampaignPlan{}, err
			}
			for i := len(plans) - 1; i >= 0; i-- {
				p := plans[i]
				if (p.Status == domain.CampaignPlanApproved || p.Status == domain.CampaignPlanRunning) && p.RunID != "" {
					copyPlan := p
					activePlan = &copyPlan
					break
				}
			}
		}
		if activePlan == nil || (activePlan.Status != domain.CampaignPlanApproved && activePlan.Status != domain.CampaignPlanRunning) {
			return domain.CampaignPlan{}, fmt.Errorf("%w: update plan requires an active approved plan", store.ErrConflict)
		}
		runID = strings.TrimSpace(activePlan.RunID)
		if runID == "" {
			return domain.CampaignPlan{}, fmt.Errorf("%w: update plan requires an active run_id", store.ErrConflict)
		}
		var nodes []domain.Node
		if _, err := st.GetRun(ctx, runID); err == nil {
			nodeList, err := st.ListNodesByRun(ctx, runID)
			if err != nil {
				return domain.CampaignPlan{}, err
			}
			if nodeList == nil {
				nodeList = []domain.Node{}
			}
			nodes = nodeList
		} else if !errors.Is(err, store.ErrNotFound) {
			return domain.CampaignPlan{}, err
		}
		if err := store.ValidateCampaignPlanUpdateJSON(planJSON, nodes); err != nil {
			return domain.CampaignPlan{}, fmt.Errorf("%w: %v", store.ErrConflict, err)
		}
	case domain.CampaignPlanFollowup:
		switch state.State {
		case domain.CampaignIterating, domain.CampaignBlocked, domain.CampaignConverged:
		default:
			return domain.CampaignPlan{}, fmt.Errorf("%w: follow-up plan is not allowed in state %s", store.ErrConflict, state.State)
		}
	}
	contentHash, err := PlanContentHash(json.RawMessage(planJSON))
	if err != nil {
		return domain.CampaignPlan{}, err
	}
	plans, err := st.ListCampaignPlansByEngagement(ctx, engagementID)
	if err != nil {
		return domain.CampaignPlan{}, err
	}
	maxIteration := 0
	for _, plan := range plans {
		if plan.Iteration > maxIteration {
			maxIteration = plan.Iteration
		}
	}
	iteration := maxIteration + 1
	if in.Kind == domain.CampaignPlanFollowup {
		parentRunID := ""
		if state.CurrentPlanID != "" {
			if activePlan, perr := st.GetCampaignPlan(ctx, state.CurrentPlanID); perr == nil && strings.TrimSpace(activePlan.RunID) != "" {
				parentRunID = strings.TrimSpace(activePlan.RunID)
			}
		}
		if parentRunID == "" {
			for i := len(plans) - 1; i >= 0; i-- {
				if rid := strings.TrimSpace(plans[i].RunID); rid != "" {
					parentRunID = rid
					break
				}
			}
		}
		var reasonObj map[string]any
		dec := json.NewDecoder(strings.NewReader(reasonJSON))
		dec.UseNumber()
		if derr := dec.Decode(&reasonObj); derr != nil {
			return domain.CampaignPlan{}, fmt.Errorf("campaign reason_json: %w", derr)
		}
		if parentRunID != "" {
			if _, exists := reasonObj["parent_run_id"]; !exists {
				reasonObj["parent_run_id"] = parentRunID
			}
		}
		if _, exists := reasonObj["iteration"]; !exists {
			reasonObj["iteration"] = iteration
		}
		reasonBytes, rerr := policy.CanonicalApprovalJSON(reasonObj)
		if rerr != nil {
			return domain.CampaignPlan{}, fmt.Errorf("campaign reason_json: %w", rerr)
		}
		reasonJSON = string(reasonBytes)
	}
	planID := strings.TrimSpace(s.newID())
	if planID == "" {
		return domain.CampaignPlan{}, errors.New("campaign: id generator returned an empty plan id")
	}
	plan := domain.CampaignPlan{
		ID: planID, EngagementID: engagementID, BriefID: briefID,
		Iteration: iteration, RunID: runID, Kind: in.Kind,
		Status: domain.CampaignPlanProposed, PlanJSON: planJSON, ReasonJSON: reasonJSON,
		ContentHash: contentHash, CreatedAt: s.now(),
	}
	if err := st.CreateCampaignPlanProposal(ctx, plan, "supervisor"); err != nil {
		return domain.CampaignPlan{}, err
	}
	return plan, nil
}

func verifyStoredPlan(plan domain.CampaignPlan) error {
	if err := plan.Validate(); err != nil {
		return fmt.Errorf("%w: stored campaign plan is invalid: %v", store.ErrConflict, err)
	}
	contentHash, err := PlanContentHash(json.RawMessage(plan.PlanJSON))
	if err != nil {
		return fmt.Errorf("%w: stored plan content hash: %v", store.ErrConflict, err)
	}
	if contentHash != plan.ContentHash {
		return fmt.Errorf("%w: stored plan content_hash does not match canonical plan_json", store.ErrConflict)
	}
	return nil
}

// ConfirmPlan confirms a proposed plan with the matching content hash. Initial
// and follow-up plans create/enqueue a run via PlanExecutor; update plans
// apply to the active run. Duplicate/replayed confirmations fail closed with
// store.ErrConflict and never invoke the executor twice.
func (s *Service) ConfirmPlan(ctx context.Context, engagementID, planID, contentHash string) (string, error) {
	st, err := s.requireStore()
	if err != nil {
		return "", err
	}
	executor := s.Executor
	if executor == nil {
		return "", ErrPlanExecutorUnavailable
	}
	confirmed, err := st.ConfirmCampaignPlan(ctx, store.CampaignPlanConfirmInput{
		EngagementID: strings.TrimSpace(engagementID),
		PlanID:       strings.TrimSpace(planID),
		ContentHash:  contentHash,
		Now:          s.now(),
		VerifyStored: verifyStoredPlan,
		Execute: func(plan domain.CampaignPlan) (string, error) {
			if plan.Kind == domain.CampaignPlanUpdate {
				if err := executor.ApplyCampaignPlanUpdate(ctx, plan); err != nil {
					return "", err
				}
				return "", nil
			}
			return executor.StartCampaignPlan(ctx, plan)
		},
	})
	if err != nil {
		return "", err
	}
	syncCampaignChatRewards(ctx, st, engagementID)
	return confirmed.RunID, nil
}

// WaiveReport records an explicit operator report waiver with a reason of at
// least 10 characters in an iterating, blocked or converged campaign.
func (s *Service) WaiveReport(ctx context.Context, engagementID, reason string) error {
	st, err := s.requireStore()
	if err != nil {
		return err
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return errors.New("campaign engagement_id is required")
	}
	reason, err = validServiceText("report waiver reason", s.redactText(reason), 8192, true)
	if err != nil {
		return err
	}
	if utf8.RuneCountInString(reason) < 10 {
		return errors.New("campaign report waiver reason must be at least 10 characters")
	}
	return st.WaiveCampaignReport(ctx, engagementID, reason, s.now())
}

// HasCampaignState reports whether engagementID has a campaign_states row.
// Legacy engagements without one keep existing behavior.
func (s *Service) HasCampaignState(ctx context.Context, engagementID string) (bool, error) {
	st, err := s.requireStore()
	if err != nil {
		return false, err
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return false, nil
	}
	if _, err := st.GetCampaignState(ctx, engagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
