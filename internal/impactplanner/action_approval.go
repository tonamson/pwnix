package impactplanner

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

// Autonomous Impact Maximization Task A8 follow-up: canonical shared U1
// approval lifecycle for gated planner actions.
//
// When a planner-selectable action declares RequiresApproval, the planner
// creates (or reuses) one pending shared U1 approval through the existing
// approval.Service/approvals table. The approval's ProposedActionJSON and
// InvocationHash bind the exact engagement, run/campaign, node, goal, action,
// tool, canonical args, plan hash, verified-state hash, action key, approval
// class and approval kind. Pausing records the approval ID/hash/action/class in
// the durable iteration ledger/checkpoint so the API read-model and Approvals
// inbox expose the same pending approval.
//
// Resume validates the presented approval against the same canonical binding
// and consumes it atomically once via approval.Service (or, for legacy direct
// unit-test fixtures only, the old unbound ConsumeApprovalForRef path) before
// the action executor is called. No model-supplied approval ID/params are
// accepted and no duplicate approval table or route is introduced.

const (
	// ActionApprovalBindingVersion is the fixed schema version of the
	// canonical planner action approval binding.
	ActionApprovalBindingVersion = "impact-action-approval-v2"
)

// ActionApprovalBinding is the canonical shared-approval payload for one
// planner action execution. Every field is server-derived from the validated
// plan/state/registry entry; no raw evidence, prompts or secrets are included.
type ActionApprovalBinding struct {
	Version       string            `json:"version"`
	Kind          string            `json:"kind"`
	EngagementID  string            `json:"engagement_id"`
	RunID         string            `json:"run_id"`
	CampaignID    string            `json:"campaign_id"`
	NodeID        string            `json:"node_id"`
	Goal          string            `json:"goal"`
	ActionID      string            `json:"action_id"`
	ToolName      string            `json:"tool_name"`
	ActionClass   string            `json:"action_class"`
	ApprovalClass string            `json:"approval_class"`
	Risk          string            `json:"risk"`
	PlanHash      string            `json:"plan_hash"`
	StateHash     string            `json:"state_hash"`
	ActionKey     string            `json:"action_key"`
	Params        map[string]string `json:"params"`
	Budget        PlannerConfig     `json:"budget"`
}

func (b ActionApprovalBinding) normalized() ActionApprovalBinding {
	if b.Params == nil {
		b.Params = map[string]string{}
	}
	return b
}

// CanonicalJSON returns the deterministic canonical JSON for the binding.
func (b ActionApprovalBinding) CanonicalJSON() (string, error) {
	raw, err := policy.CanonicalApprovalJSON(b.normalized())
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// Hash returns the shared canonical approval hash for the binding.
func (b ActionApprovalBinding) Hash() (string, error) {
	n := b.normalized()
	if strings.TrimSpace(n.Kind) == "" {
		return "", errors.New("impactplanner: action approval binding kind is required")
	}
	return policy.CanonicalApprovalHash(n.Kind, n)
}

type actionApprovalInfo struct {
	ActionID              string
	ApprovalHash          string
	ApprovalKind          string
	RequiredApprovalClass string
}

type actionApprovalResolution struct {
	Approval   *domain.Approval
	Info       actionApprovalInfo
	LegacyOnly bool
	// RequireCredentials marks a reusable approved action approval found
	// server-side. It is never auto-consumed: the caller must present the
	// approval_id/approval_hash credentials on a later resume request.
	RequireCredentials bool
}

func validateActionApprovalEntryKind(entry ActionEntry) error {
	if strings.TrimSpace(entry.ApprovalKind) == string(domain.ApprovalKindPhase) {
		return fmt.Errorf("%w: planner action approval kind phase is reserved for campaign start", ErrApprovalInvalid)
	}
	return nil
}

func actionApprovalKind(entry ActionEntry) domain.ApprovalKind {
	kind := domain.ApprovalKind(strings.TrimSpace(entry.ApprovalKind))
	if kind.Valid() && kind != domain.ApprovalKindPhase {
		return kind
	}
	return domain.ApprovalKindToolInvocation
}

func actionApprovalRisk(entry ActionEntry) string {
	switch strings.ToLower(strings.TrimSpace(entry.Risk)) {
	case "low", "medium", "high", "critical":
		return strings.ToLower(strings.TrimSpace(entry.Risk))
	default:
		return "medium"
	}
}

func requiredActionApprovalClass(entry ActionEntry, kind domain.ApprovalKind) string {
	if class := strings.TrimSpace(entry.ApprovalClass); class != "" {
		return class
	}
	return string(kind)
}

func newActionApprovalBinding(cfg PlannerConfig, req RunGoalRequest, campaignID, goal string, entry ActionEntry, step PlanStep, planHash, stateHash, actionKey string) ActionApprovalBinding {
	kind := actionApprovalKind(entry)
	approvalClass := strings.TrimSpace(entry.ApprovalClass)
	if approvalClass == "" {
		approvalClass = requiredActionApprovalClass(entry, kind)
	}
	params := map[string]string{}
	for k, v := range step.Params {
		params[k] = v
	}
	toolName := strings.TrimSpace(entry.ToolName)
	if toolName == "" {
		toolName = entry.ID
	}
	return ActionApprovalBinding{
		Version:       ActionApprovalBindingVersion,
		Kind:          string(kind),
		EngagementID:  req.EngagementID,
		RunID:         req.RunID,
		CampaignID:    campaignID,
		NodeID:        req.NodeID,
		Goal:          goal,
		ActionID:      entry.ID,
		ToolName:      toolName,
		ActionClass:   strings.TrimSpace(entry.ActionClass),
		ApprovalClass: approvalClass,
		Risk:          actionApprovalRisk(entry),
		PlanHash:      planHash,
		StateHash:     stateHash,
		ActionKey:     actionKey,
		Params:        params,
		Budget:        cfg,
	}
}

func canonicalActionApprovalBindingMatches(stored, expected string) bool {
	trimmed := strings.TrimSpace(stored)
	if trimmed == "" {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var binding ActionApprovalBinding
	if err := dec.Decode(&binding); err != nil {
		return false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return false
	}
	canonical, err := binding.CanonicalJSON()
	if err != nil {
		return false
	}
	return canonical == expected
}

func isLegacyUnboundActionApproval(apr *domain.Approval) bool {
	if apr == nil || strings.TrimSpace(apr.InvocationHash) != "" {
		return false
	}
	proposed := strings.TrimSpace(apr.ProposedActionJSON)
	return proposed == "" || proposed == "{}" || proposed == "null"
}

func actionApprovalHashMismatch(red string) error {
	return fmt.Errorf("%w: %w: approval hash mismatch (%s)", ErrApprovalInvalid, approval.ErrApprovalHashMismatch, red)
}

func validateActionApprovalBinding(expected ActionApprovalBinding, expectedCanonical, expectedHash string, reqHash string, apr *domain.Approval) error {
	if apr == nil {
		return fmt.Errorf("%w: approval is required", ErrApprovalInvalid)
	}
	if apr.ApprovalKind != domain.ApprovalKind(expected.Kind) {
		return fmt.Errorf("%w: approval kind does not match action policy", ErrApprovalInvalid)
	}
	reqHash = strings.TrimSpace(reqHash)
	if isLegacyUnboundActionApproval(apr) {
		// Compatibility only for existing direct-unit-test callers that supply
		// a manually created unbound approval fixture with ApprovalID only.
		// The HTTP API always requires approval_id + approval_hash and rejects
		// unbound approvals before reaching the planner.
		if reqHash != "" {
			return actionApprovalHashMismatch("unbound approval cannot carry a presented hash")
		}
		return nil
	}
	rowHash := strings.TrimSpace(apr.InvocationHash)
	if rowHash == "" || subtle.ConstantTimeCompare([]byte(rowHash), []byte(expectedHash)) != 1 {
		return actionApprovalHashMismatch("stored hash does not match canonical action binding")
	}
	if reqHash == "" {
		return actionApprovalHashMismatch("presented hash is required for bound approval")
	}
	if subtle.ConstantTimeCompare([]byte(reqHash), []byte(expectedHash)) != 1 {
		return actionApprovalHashMismatch("presented hash does not match canonical action binding")
	}
	if !canonicalActionApprovalBindingMatches(apr.ProposedActionJSON, expectedCanonical) {
		return fmt.Errorf("%w: approval binding does not match the planned action", ErrApprovalInvalid)
	}
	return nil
}

func (p *Planner) matchActionApproval(apr domain.Approval, req RunGoalRequest, kind domain.ApprovalKind, expectedHash, expectedCanonical string, now time.Time) bool {
	if apr.ApprovalKind != kind || apr.EngagementID != req.EngagementID ||
		apr.RunID != req.RunID || apr.NodeID != req.NodeID {
		return false
	}
	if strings.TrimSpace(apr.InvocationHash) == "" ||
		subtle.ConstantTimeCompare([]byte(apr.InvocationHash), []byte(expectedHash)) != 1 {
		return false
	}
	if !canonicalActionApprovalBindingMatches(apr.ProposedActionJSON, expectedCanonical) {
		return false
	}
	if !apr.ExpiresAt.IsZero() && !apr.ExpiresAt.After(now) {
		return false
	}
	switch apr.Status {
	case domain.ApprovalPending:
		return true
	case domain.ApprovalApproved:
		return apr.ConsumedAt.IsZero() && strings.TrimSpace(apr.ConsumedRef) == ""
	default:
		return false
	}
}

func (p *Planner) findReusableActionApproval(ctx context.Context, req RunGoalRequest, kind domain.ApprovalKind, expectedHash, expectedCanonical string, now time.Time) (*domain.Approval, error) {
	if p.approvals == nil || p.approvals.Store == nil {
		return nil, ErrPlannerNotConfigured
	}
	if err := p.approvals.Store.ExpireApprovals(ctx, now); err != nil {
		return nil, fmt.Errorf("impactplanner: expire action approvals: %w", err)
	}
	for _, status := range []domain.ApprovalStatus{domain.ApprovalApproved, domain.ApprovalPending} {
		rows, err := p.approvals.Store.ListApprovals(ctx, status, req.EngagementID)
		if err != nil {
			return nil, fmt.Errorf("impactplanner: list action approvals: %w", err)
		}
		for i := range rows {
			apr := rows[i]
			if p.matchActionApproval(apr, req, kind, expectedHash, expectedCanonical, now) {
				cp := apr
				return &cp, nil
			}
		}
	}
	return nil, nil
}

func (p *Planner) resolveActionApproval(ctx context.Context, req RunGoalRequest, campaignID, goal string, entry ActionEntry, step PlanStep, planHash, stateHash, actionKey string, provided *domain.Approval, providedUsed bool) (actionApprovalResolution, error) {
	var out actionApprovalResolution
	if err := validateActionApprovalEntryKind(entry); err != nil {
		return out, err
	}
	binding := newActionApprovalBinding(p.cfg, req, campaignID, goal, entry, step, planHash, stateHash, actionKey)
	canonical, err := binding.CanonicalJSON()
	if err != nil {
		return out, fmt.Errorf("impactplanner: encode action approval binding: %w", err)
	}
	expectedHash, err := binding.Hash()
	if err != nil {
		return out, fmt.Errorf("impactplanner: hash action approval binding: %w", err)
	}
	kind := actionApprovalKind(entry)
	info := actionApprovalInfo{
		ActionID:              entry.ID,
		ApprovalHash:          expectedHash,
		ApprovalKind:          string(kind),
		RequiredApprovalClass: requiredActionApprovalClass(entry, kind),
	}
	if provided != nil && !providedUsed {
		if err := validateActionApprovalBinding(binding, canonical, expectedHash, req.ApprovalHash, provided); err != nil {
			return out, err
		}
		info.ApprovalHash = strings.TrimSpace(provided.InvocationHash)
		info.ApprovalKind = string(provided.ApprovalKind)
		return actionApprovalResolution{
			Approval:   provided,
			Info:       info,
			LegacyOnly: isLegacyUnboundActionApproval(provided),
		}, nil
	}
	now := p.nowUTC()
	existing, err := p.findReusableActionApproval(ctx, req, kind, expectedHash, canonical, now)
	if err != nil {
		return out, err
	}
	if existing != nil {
		info.ApprovalHash = strings.TrimSpace(existing.InvocationHash)
		info.ApprovalKind = string(existing.ApprovalKind)
		return actionApprovalResolution{
			Approval: existing, Info: info,
			RequireCredentials: existing.Status == domain.ApprovalApproved,
		}, nil
	}
	if p.approvals == nil || p.approvals.Store == nil {
		return out, ErrPlannerNotConfigured
	}
	description := sanitizeReason(p.redactor, "Approve impact action "+entry.ID+" for goal "+goal, "Approve impact planner action")
	created, err := p.approvals.Request(ctx, approval.RequestInput{
		EngagementID:       req.EngagementID,
		ApprovalKind:       kind,
		RunID:              req.RunID,
		NodeID:             req.NodeID,
		Description:        description,
		Risk:               actionApprovalRisk(entry),
		ProposedActionJSON: canonical,
		InvocationHash:     expectedHash,
		RequestedAt:        now,
		ExpiresAt:          now.Add(approval.DefaultExpiry(kind)),
	})
	if err != nil {
		return out, fmt.Errorf("impactplanner: create action approval: %w", err)
	}
	info.ApprovalHash = strings.TrimSpace(created.InvocationHash)
	info.ApprovalKind = string(created.ApprovalKind)
	return actionApprovalResolution{Approval: created, Info: info}, nil
}
