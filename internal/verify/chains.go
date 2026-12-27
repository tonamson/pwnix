package verify

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// V2 U8 Task 5 chain proposal/verification service.
//
// Chains start as candidate with chain_severity bounded by the maximum member
// finding severity; an LLM-proposed severity is stored only as advisory
// proposed_severity. A chain can become verified only after every member
// finding is verified, matching lab_replica replay passes satisfy the U1/U5
// verification policy (research_repro requires at least two), demonstrated
// impact/severity are recorded, and a shared U1 approval (poc_replay or
// research_action) is consumed atomically. in_scope_target passes never verify.
// Failures leave the chain candidate.

const (
	EventFindingChainCreated  = "finding_chain_created"
	EventFindingChainVerified = "finding_chain_verified"
	EventFindingChainRejected = "finding_chain_rejected"
	EventFindingChainDeduped  = "finding_chain_deduped"

	chainEventVerifiedNoUpgrade = "chain_verified"
)

var (
	ErrChainMemberNotFound     = errors.New("verify: chain member finding not found")
	ErrChainNotVerified        = errors.New("verify: chain not verified")
	ErrChainAlreadyVerified    = errors.New("verify: chain already verified")
	ErrChainAlreadyRejected    = errors.New("verify: chain already rejected")
	ErrChainMemberNotVerified  = errors.New("verify: chain member finding is not verified")
	ErrChainReplayFailed       = errors.New("verify: chain replay pass failed")
	ErrChainReplayInsufficient = errors.New("verify: chain replay passes insufficient")
	ErrChainApprovalRequired   = errors.New("verify: chain verification approval required")
	ErrChainInvalid            = errors.New("verify: invalid chain proposal")
)

// chainStatusLocks serialize candidate->verified/rejected transitions for the
// same chain within a process so concurrent VerifyChain calls cannot both read
// candidate and consume two distinct approvals. The store CAS on the verified
// update is the cross-process guard.
var chainStatusLocks [64]sync.Mutex

func chainStatusLock(chainID string) *sync.Mutex {
	var hash uint32
	for i := 0; i < len(chainID); i++ {
		hash = hash*31 + uint32(chainID[i])
	}
	return &chainStatusLocks[hash%uint32(len(chainStatusLocks))]
}

// ChainReplayPass is one end-to-end chain replay pass record supplied by the
// poc_verifier / U4 replay pipeline. Only Passed && Mode == lab_replica passes
// count; in_scope_target passes are ignored and never verify a chain.
type ChainReplayPass struct {
	POCRunID   string            `json:"poc_run_id"`
	ArtifactID string            `json:"artifact_id"`
	FindingID  string            `json:"finding_id"`
	Passed     bool              `json:"passed"`
	Mode       domain.POCRunMode `json:"mode"`
}

// ChainApprovalBinding is the canonical shared-approval binding for one chain
// verification request. It binds the approval to the chain/engagement/run, the
// canonical member set and the complete verification body (all replay pass
// fields, evidence/artifact IDs, demonstrated impact/severity and verifier) so
// an approval cannot be replayed for another chain/run or a tampered request.
type ChainApprovalBinding struct {
	Kind                    string            `json:"kind"`
	EngagementID            string            `json:"engagement_id"`
	RunID                   string            `json:"run_id"`
	ChainID                 string            `json:"chain_id"`
	MemberFindingIDs        []string          `json:"member_finding_ids"`
	ReplayPasses            []ChainReplayPass `json:"replay_passes"`
	Mode                    string            `json:"mode"`
	EvidenceIDs             []string          `json:"evidence_ids"`
	ReproductionArtifactIDs []string          `json:"reproduction_artifact_ids"`
	DemonstratedImpact      string            `json:"demonstrated_impact"`
	DemonstratedSeverity    string            `json:"demonstrated_severity"`
	VerifiedBy              string            `json:"verified_by"`
}

// NewChainApprovalBinding builds the canonical binding from the chain and the
// verification input. Slices are normalized and non-nil, impact/verified_by use
// the same sanitization as verification, and every replay pass field is bound
// exactly as supplied.
func NewChainApprovalBinding(chain *domain.FindingChain, memberIDs []string, kind domain.ApprovalKind, input ChainVerificationInput, redactor *vault.Redactor) ChainApprovalBinding {
	boundMemberIDs := memberIDs
	if len(input.FindingIDs) > 0 {
		boundMemberIDs = input.FindingIDs
	}
	binding := ChainApprovalBinding{
		Kind:                    string(kind),
		MemberFindingIDs:        normalizeChainIDs(boundMemberIDs),
		ReplayPasses:            make([]ChainReplayPass, 0, len(input.ReplayPasses)),
		Mode:                    strings.TrimSpace(string(input.Mode)),
		EvidenceIDs:             normalizeChainIDs(input.EvidenceIDs),
		ReproductionArtifactIDs: normalizeChainIDs(input.ReproductionArtifactIDs),
		DemonstratedImpact:      sanitizeChainTextWithRedactor(redactor, input.DemonstratedImpact, 2000),
		DemonstratedSeverity:    strings.TrimSpace(string(input.DemonstratedSeverity)),
		VerifiedBy:              sanitizeChainTextWithRedactor(redactor, input.VerifiedBy, 200),
	}
	if binding.VerifiedBy == "" {
		binding.VerifiedBy = "verifier"
	}
	if chain != nil {
		binding.EngagementID = chain.EngagementID
		binding.RunID = chain.RunID
		binding.ChainID = chain.ID
	}
	for _, pass := range input.ReplayPasses {
		binding.ReplayPasses = append(binding.ReplayPasses, ChainReplayPass{
			POCRunID:   strings.TrimSpace(pass.POCRunID),
			ArtifactID: strings.TrimSpace(pass.ArtifactID),
			FindingID:  strings.TrimSpace(pass.FindingID),
			Passed:     pass.Passed,
			Mode:       pass.Mode,
		})
	}
	return binding
}

// ParseChainApprovalBinding strictly parses a stored ProposedActionJSON chain
// approval binding (unknown fields and trailing content are rejected).
func ParseChainApprovalBinding(raw string) (ChainApprovalBinding, error) {
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	var binding ChainApprovalBinding
	if err := dec.Decode(&binding); err != nil {
		return ChainApprovalBinding{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing JSON content")
		}
		return ChainApprovalBinding{}, err
	}
	if strings.TrimSpace(binding.Kind) == "" {
		return ChainApprovalBinding{}, errors.New("approval binding kind is required")
	}
	return binding, nil
}

// CanonicalJSON returns the deterministic canonical JSON for the binding.
func (b ChainApprovalBinding) CanonicalJSON() (string, error) {
	raw, err := policy.CanonicalApprovalJSON(b)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// Hash returns the canonical shared-approval hash for the binding.
func (b ChainApprovalBinding) Hash() (string, error) {
	if strings.TrimSpace(b.Kind) == "" {
		return "", errors.New("approval binding kind is required")
	}
	return policy.CanonicalApprovalHash(b.Kind, b)
}

// ChainVerificationInput carries the evidence and shared approval needed to
// verify a candidate chain. ResearchOrigin optionally marks a standard-policy
// member chain as research-origin so a research_action approval is required.
type ChainVerificationInput struct {
	FindingIDs              []string
	ReplayPasses            []ChainReplayPass
	Mode                    domain.POCRunMode
	EvidenceIDs             []string
	ReproductionArtifactIDs []string
	DemonstratedImpact      string
	DemonstratedSeverity    string
	VerifiedBy              string
	ApprovalID              string
	ApprovalHash            string
	ResearchOrigin          bool
}

// ChainEventHook is the optional best-effort notification hook invoked after
// chain proposal/verification commits. Panics are recovered and hook problems
// never fail chain operations.
type ChainEventHook func(ctx context.Context, chain domain.FindingChain, eventKind string)

// ChainService coordinates chain proposal, verification and rejection with
// the canonical store, U1 shared approvals and U1/U5 verification policy.
type ChainService struct {
	Store        *store.Store
	Now          func() time.Time
	Approvals    *approval.Service
	Findings     *Service
	OnChainEvent func(ctx context.Context, chain domain.FindingChain, eventKind string)
	// Redactor optionally supplies exact-secret redaction for persisted chain
	// text, verification records and events. Nil uses the default redactor.
	Redactor *vault.Redactor
}

type chainRecordPass struct {
	FindingID  string `json:"finding_id"`
	POCRunID   string `json:"poc_run_id"`
	ArtifactID string `json:"artifact_id"`
	Mode       string `json:"mode"`
}

type chainVerificationRecord struct {
	MemberFindingIDs        []string          `json:"member_finding_ids"`
	ReplayPOCRunIDs         []string          `json:"replay_poc_run_ids"`
	ReplayArtifactIDs       []string          `json:"replay_artifact_ids"`
	ReplayPasses            []chainRecordPass `json:"replay_passes"`
	EvidenceIDs             []string          `json:"evidence_ids"`
	ReproductionArtifactIDs []string          `json:"reproduction_artifact_ids"`
	Mode                    string            `json:"mode"`
	DemonstratedImpact      string            `json:"demonstrated_impact"`
	DemonstratedSeverity    string            `json:"demonstrated_severity"`
	VerifiedBy              string            `json:"verified_by"`
	ApprovalID              string            `json:"approval_id"`
	ApprovalHash            string            `json:"approval_hash"`
	ConsumedRef             string            `json:"consumed_ref"`
	VerifiedAt              string            `json:"verified_at"`
}

func (s *ChainService) check(ctx context.Context) error {
	if s == nil || s.Store == nil {
		return errors.New("verify: chain service store is required")
	}
	if ctx == nil {
		return errors.New("verify: context is required")
	}
	return ctx.Err()
}

func (s *ChainService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *ChainService) effectiveApprovals() *approval.Service {
	if s == nil {
		return nil
	}
	if s.Approvals != nil {
		return s.Approvals
	}
	if s.Store == nil {
		return nil
	}
	return &approval.Service{Store: s.Store, Now: s.nowUTC}
}

func sanitizeChainTextWithRedactor(red *vault.Redactor, raw string, maxRunes int) string {
	if red == nil {
		red = vault.NewRedactor()
	}
	s := strings.ToValidUTF8(raw, "")
	s = red.RedactString(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if maxRunes > 0 {
		runes := []rune(out)
		if len(runes) > maxRunes {
			out = strings.TrimSpace(string(runes[:maxRunes]))
		}
	}
	return out
}

func (s *ChainService) sanitizeText(raw string, maxRunes int) string {
	var red *vault.Redactor
	if s != nil {
		red = s.Redactor
	}
	return sanitizeChainTextWithRedactor(red, raw, maxRunes)
}

func truncateChainBytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	b := []byte(s[:maxBytes])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return strings.TrimSpace(string(b))
}

func chainSeverityRank(sev domain.Severity) int {
	switch sev {
	case domain.SeverityInfo:
		return 0
	case domain.SeverityLow:
		return 1
	case domain.SeverityMedium:
		return 2
	case domain.SeverityHigh:
		return 3
	case domain.SeverityCritical:
		return 4
	}
	return -1
}

func validDemonstratedChainSeverity(sev domain.Severity) bool {
	switch sev {
	case domain.SeverityLow, domain.SeverityMedium, domain.SeverityHigh, domain.SeverityCritical:
		return true
	}
	return false
}

func maxChainMemberSeverity(findings []domain.Finding) domain.Severity {
	best := domain.Severity("")
	bestRank := -1
	for _, f := range findings {
		rank := chainSeverityRank(f.Severity)
		if rank > bestRank {
			best = f.Severity
			bestRank = rank
		}
	}
	if best == "" {
		return domain.SeverityLow
	}
	return best
}

func normalizeChainIDs(ids []string) []string {
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func chainMemberIDsFromSteps(steps []domain.FindingChainStep) []string {
	ids := make([]string, 0, len(steps))
	for _, step := range steps {
		ids = append(ids, step.FindingID)
	}
	return normalizeChainIDs(ids)
}

func equalChainIDSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func normalizeChainKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	for {
		s = strings.TrimSpace(s)
		idx := strings.LastIndex(s, " (")
		if idx <= 0 || !strings.HasSuffix(s, ")") {
			break
		}
		s = strings.TrimSpace(s[:idx])
	}
	for _, marker := range []string{" (independently ", " (confirmed", " (verified"} {
		if idx := strings.LastIndex(s, marker); idx > 0 {
			s = strings.TrimSpace(s[:idx])
		}
	}
	return strings.Join(strings.Fields(s), " ")
}

func (s *ChainService) sanitizeList(items []string, maxRunes int) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if clean := s.sanitizeText(item, maxRunes); clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

type resolvedChainStep struct {
	findingID    string
	role         string
	description  string
	evidence     string
	evidenceJSON string
}

func (s *ChainService) resolveChainProposalSteps(proposal agents.ChainProposal, members []domain.Finding) ([]resolvedChainStep, error) {
	if len(proposal.Steps) == 0 {
		out := make([]resolvedChainStep, 0, len(members))
		for _, m := range members {
			out = append(out, resolvedChainStep{
				findingID: m.ID, role: "member",
				description: s.sanitizeText(m.Title, 500), evidenceJSON: "[]",
			})
		}
		return out, nil
	}
	byID := make(map[string]struct{}, len(members))
	byTitle := make(map[string]string, len(members))
	for _, m := range members {
		byID[m.ID] = struct{}{}
		byTitle[normalizeChainKey(m.Title)] = m.ID
	}
	type orderedStep struct {
		idx  int
		step agents.ChainStep
	}
	ordered := make([]orderedStep, 0, len(proposal.Steps))
	for i, step := range proposal.Steps {
		ordered = append(ordered, orderedStep{idx: i, step: step})
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		oi, oj := ordered[i].step.Order, ordered[j].step.Order
		if oi <= 0 {
			oi = ordered[i].idx + 1
		}
		if oj <= 0 {
			oj = ordered[j].idx + 1
		}
		return oi < oj
	})
	out := make([]resolvedChainStep, 0, len(ordered))
	for _, item := range ordered {
		step := item.step
		fid := strings.TrimSpace(step.FindingID)
		if fid != "" {
			if _, ok := byID[fid]; !ok {
				return nil, fmt.Errorf("%w: step references a member outside proposal", ErrChainMemberNotFound)
			}
		} else {
			titleKey := normalizeChainKey(step.FindingTitle)
			if titleKey == "" {
				return nil, fmt.Errorf("%w: step is missing finding reference", ErrChainInvalid)
			}
			id, ok := byTitle[titleKey]
			if !ok {
				return nil, fmt.Errorf("%w: step references unknown member title %q", ErrChainMemberNotFound, step.FindingTitle)
			}
			fid = id
		}
		action := s.sanitizeText(step.Action, 1000)
		if action == "" {
			action = "step"
		}
		evidence := s.sanitizeText(step.Evidence, 1000)
		evBytes, err := json.Marshal([]map[string]string{{"finding_id": fid, "evidence": evidence}})
		if err != nil {
			return nil, fmt.Errorf("verify: encode chain step evidence: %w", err)
		}
		out = append(out, resolvedChainStep{
			findingID: fid, role: "step", description: action,
			evidence: evidence, evidenceJSON: string(evBytes),
		})
	}
	return out, nil
}

func (s *ChainService) resolveChainMembers(ctx context.Context, runID, engagementID string, memberIDs []string) ([]domain.Finding, error) {
	findings, err := s.Store.ListFindingsByIDs(ctx, memberIDs)
	if err != nil {
		return nil, err
	}
	if len(findings) != len(memberIDs) {
		return nil, fmt.Errorf("%w: one or more member findings do not exist", ErrChainMemberNotFound)
	}
	runFindings, err := s.Store.ListFindingsByRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	runByID := make(map[string]struct{}, len(runFindings))
	for _, f := range runFindings {
		if f.EngagementID == engagementID {
			runByID[f.ID] = struct{}{}
		}
	}
	byID := make(map[string]domain.Finding, len(findings))
	for _, f := range findings {
		if f.EngagementID != engagementID || f.RunID != runID {
			return nil, fmt.Errorf("%w: member finding is outside engagement/run", ErrChainMemberNotFound)
		}
		if _, ok := runByID[f.ID]; !ok {
			return nil, fmt.Errorf("%w: member finding is not in scope", ErrChainMemberNotFound)
		}
		byID[f.ID] = f
	}
	out := make([]domain.Finding, 0, len(memberIDs))
	for _, id := range memberIDs {
		f, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("%w: member finding is not in engagement/run", ErrChainMemberNotFound)
		}
		out = append(out, f)
	}
	return out, nil
}

func (s *ChainService) appendChainEvent(ctx context.Context, chain domain.FindingChain, nodeID, kind string, payload map[string]any) error {
	if payload == nil {
		payload = map[string]any{}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("verify: encode %s event payload: %w", kind, err)
	}
	var runPtr *string
	if strings.TrimSpace(chain.RunID) != "" {
		rid := chain.RunID
		runPtr = &rid
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		RunID: runPtr, Ts: s.nowUTC(), Kind: kind,
		ActorType: domain.EventActorSystem, ActorID: "chain_service",
		NodeID: nodeID, PayloadJSON: string(raw),
	})
	if err != nil {
		return fmt.Errorf("verify: append %s event: %w", kind, err)
	}
	return nil
}

func (s *ChainService) emitChainEvent(ctx context.Context, chain domain.FindingChain, eventKind string) {
	if s == nil || s.OnChainEvent == nil {
		return
	}
	defer func() { _ = recover() }()
	s.OnChainEvent(ctx, chain, eventKind)
}

// ProposeChain validates every member finding exists in the same engagement
// and run (never auto-creating findings), dedupes by sorted member set within
// the run, and persists a candidate chain whose chain_severity is the maximum
// member severity. The proposal's proposed_severity is advisory only.
func (s *ChainService) ProposeChain(ctx context.Context, runID, engagementID, nodeID string, proposal agents.ChainProposal, memberFindingIDs []string) (*domain.FindingChain, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	runID = strings.TrimSpace(runID)
	engagementID = strings.TrimSpace(engagementID)
	if runID == "" || engagementID == "" {
		return nil, fmt.Errorf("%w: run_id and engagement_id are required", ErrChainInvalid)
	}
	allMemberIDs := append(append([]string{}, memberFindingIDs...), proposal.MemberFindingIDs...)
	memberIDs := normalizeChainIDs(allMemberIDs)
	if len(memberIDs) == 0 {
		return nil, fmt.Errorf("%w: at least one member finding is required", ErrChainMemberNotFound)
	}
	members, err := s.resolveChainMembers(ctx, runID, engagementID, memberIDs)
	if err != nil {
		return nil, err
	}

	title := truncateChainBytes(s.sanitizeText(proposal.Title, 255), 255)
	if title == "" {
		return nil, fmt.Errorf("%w: title is required", ErrChainInvalid)
	}
	proposed := domain.Severity(strings.TrimSpace(string(proposal.ProposedSeverity)))
	if proposed != "" && !proposed.Valid() {
		return nil, fmt.Errorf("%w: invalid proposed_severity %q", ErrChainInvalid, proposal.ProposedSeverity)
	}
	resolvedSteps, err := s.resolveChainProposalSteps(proposal, members)
	if err != nil {
		return nil, err
	}
	coveredMembers := make(map[string]struct{}, len(resolvedSteps))
	for _, step := range resolvedSteps {
		coveredMembers[step.findingID] = struct{}{}
	}
	missingMembers := make([]string, 0)
	for _, id := range memberIDs {
		if _, ok := coveredMembers[id]; !ok {
			missingMembers = append(missingMembers, id)
		}
	}
	if len(missingMembers) > 0 {
		sort.Strings(missingMembers)
		return nil, fmt.Errorf("%w: %w: chain steps must cover every member finding (missing %s)",
			ErrChainInvalid, ErrChainMemberNotFound, strings.Join(missingMembers, ","))
	}

	existingChains, err := s.Store.ListFindingChainsByRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	for _, existing := range existingChains {
		steps, err := s.Store.ListFindingChainSteps(ctx, existing.ID)
		if err != nil {
			return nil, err
		}
		if equalChainIDSet(chainMemberIDsFromSteps(steps), memberIDs) {
			payload := map[string]any{
				"chain_id":           existing.ID,
				"engagement_id":      existing.EngagementID,
				"run_id":             existing.RunID,
				"node_id":            nodeID,
				"status":             existing.Status,
				"chain_severity":     string(existing.ChainSeverity),
				"proposed_severity":  string(existing.ProposedSeverity),
				"member_finding_ids": memberIDs,
				"dedupe_key":         "chain:" + existing.ID + ":" + domain.NotificationEventChainCreated + ":" + string(existing.ChainSeverity),
			}
			if err := s.appendChainEvent(ctx, existing, nodeID, EventFindingChainDeduped, payload); err != nil {
				return nil, err
			}
			cp := existing
			return &cp, nil
		}
	}

	prereqJSON, err := json.Marshal(s.sanitizeList(proposal.Prerequisites, 2000))
	if err != nil {
		return nil, fmt.Errorf("verify: encode chain prerequisites: %w", err)
	}
	stepSummaries := make([]map[string]any, 0, len(resolvedSteps))
	for i, step := range resolvedSteps {
		stepSummaries = append(stepSummaries, map[string]any{
			"seq": i + 1, "finding_id": step.findingID,
			"action": step.description, "evidence": step.evidence,
		})
	}
	stepsJSON, err := json.Marshal(stepSummaries)
	if err != nil {
		return nil, fmt.Errorf("verify: encode chain steps: %w", err)
	}
	now := s.nowUTC()
	chain := domain.FindingChain{
		ID:                     uuid.NewString(),
		EngagementID:           engagementID,
		RunID:                  runID,
		Title:                  title,
		Status:                 domain.FindingChainStatusCandidate,
		ChainSeverity:          maxChainMemberSeverity(members),
		ProposedSeverity:       proposed,
		Summary:                s.sanitizeText(proposal.Summary, 2000),
		PrerequisitesJSON:      string(prereqJSON),
		StepsJSON:              string(stepsJSON),
		Impact:                 s.sanitizeText(proposal.Impact, 2000),
		Remediation:            s.sanitizeText(proposal.Remediation, 2000),
		VerificationRecordJSON: "{}",
		ProvenanceAgent:        "worker",
		ProvenanceNode:         strings.TrimSpace(nodeID),
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	if err := s.Store.CreateFindingChain(ctx, chain); err != nil {
		return nil, err
	}
	for i, step := range resolvedSteps {
		if err := s.Store.AddFindingChainStep(ctx, domain.FindingChainStep{
			ID: uuid.NewString(), ChainID: chain.ID, Seq: i + 1,
			FindingID: step.findingID, StepRole: step.role,
			Description: step.description, EvidenceRefJSON: step.evidenceJSON,
		}); err != nil {
			return nil, err
		}
	}
	payload := map[string]any{
		"chain_id":           chain.ID,
		"engagement_id":      chain.EngagementID,
		"run_id":             chain.RunID,
		"node_id":            nodeID,
		"title":              chain.Title,
		"status":             chain.Status,
		"chain_severity":     string(chain.ChainSeverity),
		"proposed_severity":  string(chain.ProposedSeverity),
		"member_finding_ids": memberIDs,
		"dedupe_key":         "chain:" + chain.ID + ":" + domain.NotificationEventChainCreated + ":" + string(chain.ChainSeverity),
	}
	if err := s.appendChainEvent(ctx, chain, nodeID, EventFindingChainCreated, payload); err != nil {
		return nil, err
	}
	s.emitChainEvent(ctx, chain, domain.NotificationEventChainCreated)
	return &chain, nil
}

// VerifyChain verifies a candidate chain with evidence-backed severity and
// atomically consumed shared approval. Every failure before persistence leaves
// the chain candidate.
func (s *ChainService) VerifyChain(ctx context.Context, chainID string, input ChainVerificationInput) (*domain.FindingChain, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	chainID = strings.TrimSpace(chainID)
	if chainID == "" {
		return nil, fmt.Errorf("%w: chain id is required", ErrChainNotVerified)
	}
	lock := chainStatusLock(chainID)
	lock.Lock()
	defer lock.Unlock()
	chain, err := s.Store.GetFindingChain(ctx, chainID)
	if err != nil {
		return nil, err
	}
	switch chain.Status {
	case domain.FindingChainStatusCandidate:
	case domain.FindingChainStatusVerified:
		return nil, fmt.Errorf("%w: chain %s is already verified", ErrChainAlreadyVerified, chainID)
	case domain.FindingChainStatusRejected:
		return nil, fmt.Errorf("%w: chain %s is rejected", ErrChainNotVerified, chainID)
	default:
		return nil, fmt.Errorf("%w: chain %s has unsupported status %q", ErrChainNotVerified, chainID, chain.Status)
	}
	steps, err := s.Store.ListFindingChainSteps(ctx, chain.ID)
	if err != nil {
		return nil, err
	}
	memberIDs := chainMemberIDsFromSteps(steps)
	if len(memberIDs) == 0 {
		return nil, fmt.Errorf("%w: chain has no member findings", ErrChainNotVerified)
	}
	if len(input.FindingIDs) > 0 {
		inputIDs := normalizeChainIDs(input.FindingIDs)
		if !equalChainIDSet(inputIDs, memberIDs) {
			return nil, fmt.Errorf("%w: %w: member findings do not match chain proposal", ErrChainNotVerified, ErrChainMemberNotFound)
		}
	}
	members, err := s.Store.ListFindingsByIDs(ctx, memberIDs)
	if err != nil {
		return nil, err
	}
	if len(members) != len(memberIDs) {
		return nil, fmt.Errorf("%w: %w: chain member finding is missing", ErrChainNotVerified, ErrChainMemberNotFound)
	}
	memberByID := make(map[string]domain.Finding, len(members))
	for _, f := range members {
		if f.EngagementID != chain.EngagementID || (chain.RunID != "" && f.RunID != chain.RunID) {
			return nil, fmt.Errorf("%w: %w: member finding is outside chain engagement/run", ErrChainNotVerified, ErrChainMemberNotFound)
		}
		if f.Status != domain.FindingStatusVerified {
			return nil, fmt.Errorf("%w: %w: member finding is not verified", ErrChainNotVerified, ErrChainMemberNotVerified)
		}
		memberByID[f.ID] = f
	}
	expectedCandidateSeverity := maxChainMemberSeverity(members)
	if chain.ChainSeverity != expectedCandidateSeverity {
		return nil, fmt.Errorf("%w: %w: candidate chain severity %s does not match max member severity %s",
			ErrChainNotVerified, ErrChainInvalid, chain.ChainSeverity, expectedCandidateSeverity)
	}

	if input.Mode != domain.POCRunModeLabReplica {
		return nil, fmt.Errorf("%w: replay mode %q cannot verify a chain; lab_replica is required", ErrChainNotVerified, input.Mode)
	}
	requiredPasses := 1
	for _, f := range members {
		required := s.Findings.RequiredLabReplays(f)
		if required > requiredPasses {
			requiredPasses = required
		}
	}
	passCounts := make(map[string]int, len(memberIDs))
	seenPasses := make(map[string]struct{})
	replayPOCRunIDs := make([]string, 0, len(input.ReplayPasses))
	replayArtifactIDs := make([]string, 0, len(input.ReplayPasses))
	recordPasses := make([]chainRecordPass, 0, len(input.ReplayPasses))
	for _, pass := range input.ReplayPasses {
		switch pass.Mode {
		case domain.POCRunModeInScopeTarget:
			continue
		case domain.POCRunModeLabReplica:
		default:
			return nil, fmt.Errorf("%w: replay pass %q has unsupported mode %q", ErrChainNotVerified, pass.POCRunID, pass.Mode)
		}
		if !pass.Passed {
			return nil, fmt.Errorf("%w: %w: replay pass %s failed", ErrChainNotVerified, ErrChainReplayFailed, pass.POCRunID)
		}
		fid := strings.TrimSpace(pass.FindingID)
		if _, ok := memberByID[fid]; !ok {
			return nil, fmt.Errorf("%w: replay pass references a non-member finding", ErrChainNotVerified)
		}
		runID := strings.TrimSpace(pass.POCRunID)
		artifactID := strings.TrimSpace(pass.ArtifactID)
		if runID == "" || artifactID == "" {
			return nil, fmt.Errorf("%w: replay pass is missing poc_run_id or artifact_id", ErrChainNotVerified)
		}
		key := fid + "\x00" + runID
		if _, dup := seenPasses[key]; dup {
			return nil, fmt.Errorf("%w: duplicate replay pass for member finding", ErrChainNotVerified)
		}
		seenPasses[key] = struct{}{}
		passCounts[fid]++
		replayPOCRunIDs = append(replayPOCRunIDs, runID)
		replayArtifactIDs = append(replayArtifactIDs, artifactID)
		recordPasses = append(recordPasses, chainRecordPass{
			FindingID: fid, POCRunID: runID, ArtifactID: artifactID, Mode: string(pass.Mode),
		})
	}
	for _, id := range memberIDs {
		if passCounts[id] < requiredPasses {
			return nil, fmt.Errorf("%w: %w: member finding has insufficient matching lab_replica passes (requires %d)",
				ErrChainNotVerified, ErrChainReplayInsufficient, requiredPasses)
		}
	}

	impact := s.sanitizeText(input.DemonstratedImpact, 2000)
	if impact == "" {
		return nil, fmt.Errorf("%w: demonstrated impact is required", ErrChainNotVerified)
	}
	demonstrated := domain.Severity(strings.TrimSpace(input.DemonstratedSeverity))
	if !validDemonstratedChainSeverity(demonstrated) {
		return nil, fmt.Errorf("%w: invalid demonstrated severity %q", ErrChainNotVerified, input.DemonstratedSeverity)
	}
	verifiedBy := s.sanitizeText(input.VerifiedBy, 200)
	if verifiedBy == "" {
		verifiedBy = "verifier"
	}
	approvalID := strings.TrimSpace(input.ApprovalID)
	approvalHash := strings.TrimSpace(input.ApprovalHash)
	if approvalID == "" || approvalHash == "" {
		return nil, fmt.Errorf("%w: %w: %w: approval_id and approval_hash are required",
			ErrChainNotVerified, ErrChainApprovalRequired, approval.ErrApprovalInvalid)
	}
	requiredKind := domain.ApprovalKindPocReplay
	if input.ResearchOrigin {
		requiredKind = domain.ApprovalKindResearchAction
	}
	for _, f := range members {
		if domain.EffectiveVerificationPolicy(f.VerificationPolicy) == domain.VerificationPolicyResearchRepro {
			requiredKind = domain.ApprovalKindResearchAction
			break
		}
	}
	approvals := s.effectiveApprovals()
	if approvals == nil || approvals.Store == nil {
		return nil, fmt.Errorf("%w: approval service is not configured", ErrChainNotVerified)
	}
	approvalRow, err := approvals.Store.GetApproval(ctx, approvalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: %w: approval %s not found", ErrChainNotVerified, approval.ErrApprovalInvalid, approvalID)
		}
		return nil, err
	}
	if approvalRow.ApprovalKind != requiredKind {
		return nil, fmt.Errorf("%w: %w: approval kind %s is not valid for this chain (requires %s)",
			ErrChainNotVerified, approval.ErrApprovalInvalid, approvalRow.ApprovalKind, requiredKind)
	}
	if approvalRow.EngagementID != chain.EngagementID {
		return nil, fmt.Errorf("%w: %w: approval engagement mismatch", ErrChainNotVerified, approval.ErrApprovalInvalid)
	}
	if approvalRow.RunID != chain.RunID {
		return nil, fmt.Errorf("%w: %w: approval run mismatch", ErrChainNotVerified, approval.ErrApprovalInvalid)
	}
	if !approvalRow.ConsumedAt.IsZero() || strings.TrimSpace(approvalRow.ConsumedRef) != "" {
		return nil, fmt.Errorf("%w: %w: approval %s already consumed", ErrChainNotVerified, approval.ErrApprovalConsumed, approvalID)
	}
	evidenceIDs := normalizeChainIDs(input.EvidenceIDs)
	reproductionArtifactIDs := normalizeChainIDs(input.ReproductionArtifactIDs)
	artifactID := ""
	if len(reproductionArtifactIDs) > 0 {
		artifactID = reproductionArtifactIDs[0]
	}
	if artifactID == "" && len(replayArtifactIDs) > 0 {
		artifactID = replayArtifactIDs[0]
	}
	if artifactID == "" {
		return nil, fmt.Errorf("%w: verification artifact is required", ErrChainNotVerified)
	}
	now := s.nowUTC()
	consumedRef := "chain:" + chain.ID
	updated := *chain
	updated.Status = domain.FindingChainStatusVerified
	updated.ChainSeverity = demonstrated
	updated.VerificationArtifactID = artifactID
	updated.ApprovalID = approvalID
	updated.UpdatedAt = now
	record := chainVerificationRecord{
		MemberFindingIDs:        memberIDs,
		ReplayPOCRunIDs:         replayPOCRunIDs,
		ReplayArtifactIDs:       replayArtifactIDs,
		ReplayPasses:            recordPasses,
		EvidenceIDs:             evidenceIDs,
		ReproductionArtifactIDs: reproductionArtifactIDs,
		Mode:                    string(input.Mode),
		DemonstratedImpact:      impact,
		DemonstratedSeverity:    string(demonstrated),
		VerifiedBy:              verifiedBy,
		ApprovalID:              approvalID,
		ApprovalHash:            approvalHash,
		ConsumedRef:             consumedRef,
		VerifiedAt:              formatVerifyTime(now),
	}
	recordRaw, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("verify: encode chain verification record: %w", err)
	}
	updated.VerificationRecordJSON = string(recordRaw)
	// Prevalidate the full verified chain (artifact/approval IDs, record JSON
	// bounds/object shape) BEFORE consuming the approval so malformed evidence
	// cannot burn an approved shared approval.
	if err := updated.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w: %v", ErrChainNotVerified, ErrChainInvalid, err)
	}

	// Independently validate the shared approval binding against the current
	// chain/run/input and the presented hash BEFORE consuming the approval. A
	// valid approval row/hash for another chain, run or tampered request must
	// never verify or consume.
	expectedBinding := NewChainApprovalBinding(chain, memberIDs, requiredKind, input, s.Redactor)
	expectedRaw, err := expectedBinding.CanonicalJSON()
	if err != nil {
		return nil, fmt.Errorf("%w: encode chain approval binding: %w", ErrChainNotVerified, err)
	}
	expectedHash, err := expectedBinding.Hash()
	if err != nil {
		return nil, fmt.Errorf("%w: compute chain approval hash: %w", ErrChainNotVerified, err)
	}
	if subtle.ConstantTimeCompare([]byte(approvalRow.InvocationHash), []byte(expectedHash)) != 1 ||
		subtle.ConstantTimeCompare([]byte(approvalHash), []byte(expectedHash)) != 1 {
		return nil, fmt.Errorf("%w: %w: approval hash does not match the chain verification request",
			ErrChainNotVerified, approval.ErrApprovalHashMismatch)
	}
	storedBinding, err := ParseChainApprovalBinding(approvalRow.ProposedActionJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: approval binding is invalid", ErrChainNotVerified, approval.ErrApprovalInvalid)
	}
	storedRaw, err := storedBinding.CanonicalJSON()
	if err != nil || storedRaw != expectedRaw {
		return nil, fmt.Errorf("%w: %w: approval binding does not match the chain verification request",
			ErrChainNotVerified, approval.ErrApprovalHashMismatch)
	}

	// Consume the shared approval atomically BEFORE persisting verified status.
	if _, err := approvals.Consume(ctx, approvalID, approvalHash, "verifier", consumedRef); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChainNotVerified, err)
	}
	if err := s.Store.UpdateFindingChainStatusCAS(ctx, updated, domain.FindingChainStatusCandidate); err != nil {
		if errors.Is(err, store.ErrConflict) {
			if current, getErr := s.Store.GetFindingChain(ctx, chain.ID); getErr == nil && current != nil && current.Status == domain.FindingChainStatusVerified {
				return nil, fmt.Errorf("%w: chain %s was verified concurrently", ErrChainAlreadyVerified, chain.ID)
			}
		}
		return nil, fmt.Errorf("%w: %w", ErrChainNotVerified, err)
	}
	stored, err := s.Store.GetFindingChain(ctx, chain.ID)
	if err != nil {
		return nil, err
	}
	eventKind := chainEventVerifiedNoUpgrade
	maxMemberRank := -1
	for _, f := range members {
		if rank := chainSeverityRank(f.Severity); rank > maxMemberRank {
			maxMemberRank = rank
		}
	}
	if chainSeverityRank(demonstrated) > maxMemberRank {
		eventKind = domain.NotificationEventChainUpgraded
	}
	dedupeKey := "chain:" + stored.ID + ":" + eventKind + ":" + string(stored.ChainSeverity)
	payload := map[string]any{
		"chain_id":                 stored.ID,
		"engagement_id":            stored.EngagementID,
		"run_id":                   stored.RunID,
		"status":                   stored.Status,
		"chain_severity":           string(stored.ChainSeverity),
		"proposed_severity":        string(stored.ProposedSeverity),
		"demonstrated_impact":      impact,
		"demonstrated_severity":    string(demonstrated),
		"verified_by":              verifiedBy,
		"approval_id":              approvalID,
		"consumed_ref":             consumedRef,
		"member_finding_ids":       memberIDs,
		"replay_poc_run_ids":       replayPOCRunIDs,
		"replay_artifact_ids":      replayArtifactIDs,
		"evidence_ids":             evidenceIDs,
		"verification_artifact_id": artifactID,
		"dedupe_key":               dedupeKey,
	}
	if err := s.appendChainEvent(ctx, *stored, chain.ProvenanceNode, EventFindingChainVerified, payload); err != nil {
		return nil, err
	}
	s.emitChainEvent(ctx, *stored, eventKind)
	return stored, nil
}

// RejectChain rejects a candidate chain with a required non-empty reason.
// Verified chains cannot be rejected or silently downgraded.
func (s *ChainService) RejectChain(ctx context.Context, chainID, reason string) error {
	if err := s.check(ctx); err != nil {
		return err
	}
	chainID = strings.TrimSpace(chainID)
	if chainID == "" {
		return fmt.Errorf("%w: chain id is required", ErrChainInvalid)
	}
	lock := chainStatusLock(chainID)
	lock.Lock()
	defer lock.Unlock()
	chain, err := s.Store.GetFindingChain(ctx, chainID)
	if err != nil {
		return err
	}
	switch chain.Status {
	case domain.FindingChainStatusCandidate:
	case domain.FindingChainStatusVerified:
		return fmt.Errorf("%w: chain %s cannot be rejected", ErrChainAlreadyVerified, chainID)
	case domain.FindingChainStatusRejected:
		return fmt.Errorf("%w: chain %s is already rejected", ErrChainAlreadyRejected, chainID)
	default:
		return fmt.Errorf("%w: chain %s has unsupported status %q", ErrChainInvalid, chainID, chain.Status)
	}
	cleanReason := s.sanitizeText(reason, 1024)
	if cleanReason == "" {
		return fmt.Errorf("%w: rejection reason is required", ErrChainInvalid)
	}
	now := s.nowUTC()
	updated := *chain
	updated.Status = domain.FindingChainStatusRejected
	updated.UpdatedAt = now
	if err := s.Store.UpdateFindingChainStatusCAS(ctx, updated, domain.FindingChainStatusCandidate); err != nil {
		if errors.Is(err, store.ErrConflict) {
			if current, getErr := s.Store.GetFindingChain(ctx, chain.ID); getErr == nil && current != nil && current.Status == domain.FindingChainStatusVerified {
				return fmt.Errorf("%w: chain %s cannot be rejected", ErrChainAlreadyVerified, chain.ID)
			}
		}
		return err
	}
	steps, err := s.Store.ListFindingChainSteps(ctx, chain.ID)
	if err != nil {
		return err
	}
	payload := map[string]any{
		"chain_id":           chain.ID,
		"engagement_id":      chain.EngagementID,
		"run_id":             chain.RunID,
		"status":             domain.FindingChainStatusRejected,
		"reason":             cleanReason,
		"member_finding_ids": chainMemberIDsFromSteps(steps),
	}
	if err := s.appendChainEvent(ctx, *chain, chain.ProvenanceNode, EventFindingChainRejected, payload); err != nil {
		return err
	}
	return nil
}
