package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/scope"
)

// Campaign Concierge transactional confirmations, authorization writes,
// scope application, plan transitions and report waivers (V3 Task 2).
//
// Every mutation validates against current database state inside one
// BEGIN IMMEDIATE transaction and appends its audit event(s) through
// AppendEventTx so the global event hash chain remains linear. Replays and
// stale/tampered confirmations fail closed with ErrConflict before any side
// effect.

const confirmActorOperator = "operator"
const confirmActorSupervisor = "supervisor"

var confirmHashPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// storedScopeRuleSpec is the canonical JSON shape persisted in
// campaign_briefs.scope_json and referenced by scope proposal deltas.
type storedScopeRuleSpec struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Ports string `json:"ports"`
	Note  string `json:"note"`
}

type storedScopeDelta struct {
	Add           []storedScopeRuleSpec `json:"add"`
	RemoveRuleIDs []string              `json:"remove_rule_ids"`
}

// CampaignBriefConfirmInput drives ConfirmCampaignBrief. Now/NewID default
// when omitted. VerifyStored lets the caller (campaign service) recompute the
// canonical content/target hashes without introducing a package cycle.
type CampaignBriefConfirmInput struct {
	EngagementID       string
	Version            int
	ConfirmationText   string
	TargetSnapshotHash string
	ScopeProposalIDs   []string
	Now                time.Time
	NewID              func() string
	VerifyStored       func(domain.CampaignBrief) error
}

// CampaignScopeConfirmInput drives ConfirmCampaignScopeProposal.
type CampaignScopeConfirmInput struct {
	EngagementID string
	ProposalID   string
	// Attestation is the operator-typed scope attestation and must match the
	// stored proposal attestation exactly (after trimming).
	Attestation  string
	Now          time.Time
	NewID        func() string
	VerifyStored func(domain.CampaignScopeProposal) error
}

// CampaignPlanConfirmInput drives ConfirmCampaignPlan. Execute runs inside the
// immediate transaction so executor failures roll back every database change
// and validation/duplicate failures never invoke the executor twice.
type CampaignPlanConfirmInput struct {
	EngagementID string
	PlanID       string
	ContentHash  string
	Now          time.Time
	VerifyStored func(domain.CampaignPlan) error
	Execute      func(domain.CampaignPlan) (string, error)
}

func confirmDefaultNow(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now.UTC()
}

func confirmDefaultNowStore(s *Store, now time.Time) time.Time {
	if now.IsZero() {
		return s.nowUTC()
	}
	return now.UTC()
}

func confirmNextID(fn func() string) (string, error) {
	var id string
	if fn == nil {
		id = uuid.NewString()
	} else {
		id = strings.TrimSpace(fn())
	}
	if id == "" {
		return "", errors.New("campaign confirmation: generated id is empty")
	}
	if len(id) > 128 {
		return "", errors.New("campaign confirmation: generated id exceeds 128 bytes")
	}
	return id, nil
}

func confirmValidText(field, value string, maxLen int, trim bool) (string, error) {
	if !utf8.ValidString(value) {
		return "", fmt.Errorf("%s is not valid UTF-8", field)
	}
	if trim {
		value = strings.TrimSpace(value)
	}
	if value == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(value) > maxLen {
		return "", fmt.Errorf("%s exceeds %d bytes", field, maxLen)
	}
	for _, r := range value {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return "", fmt.Errorf("%s contains a control character", field)
		}
	}
	return value, nil
}

func confirmValidOptionalText(field, value string, maxLen int) error {
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	if len(value) > maxLen {
		return fmt.Errorf("%s exceeds %d bytes", field, maxLen)
	}
	for _, r := range value {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

func confirmEventPayloadJSON(payload map[string]any) (string, error) {
	if payload == nil {
		payload = map[string]any{}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("campaign event payload: %w", err)
	}
	return string(b), nil
}

func (s *Store) appendCampaignEventTx(ctx context.Context, conn *sql.Conn, kind, actorType, actorID string, payload map[string]any, ts time.Time) error {
	body, err := confirmEventPayloadJSON(payload)
	if err != nil {
		return err
	}
	body = s.redactJSONDocument(body)
	_, err = s.AppendEventTx(ctx, conn, domain.Event{
		Ts:          ts.UTC(),
		Kind:        kind,
		ActorType:   actorType,
		ActorID:     actorID,
		PayloadJSON: body,
	})
	return err
}

func campaignConfirmActor(actor string) (string, string, error) {
	switch strings.TrimSpace(actor) {
	case "", confirmActorSupervisor:
		return domain.EventActorSupervisor, confirmActorSupervisor, nil
	case confirmActorOperator:
		return domain.EventActorOperator, confirmActorOperator, nil
	default:
		return "", "", fmt.Errorf("unsupported campaign actor %q", actor)
	}
}

func requireConfirmID(field, id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if strings.TrimSpace(id) != id {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	if len(id) > 128 {
		return fmt.Errorf("%s exceeds 128 bytes", field)
	}
	return nil
}

// --- Tx query helpers ---

func getCampaignStateTx(ctx context.Context, conn *sql.Conn, engagementID string) (domain.CampaignState, error) {
	state, err := scanCampaignState(conn.QueryRowContext(ctx,
		`SELECT `+campaignStateCols+` FROM campaign_states WHERE engagement_id=?`, engagementID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.CampaignState{}, ErrNotFound
	}
	return state, err
}

func getEngagementTx(ctx context.Context, conn *sql.Conn, id string) (domain.Engagement, error) {
	row := conn.QueryRowContext(ctx, `SELECT `+engagementCols+` FROM engagements WHERE id=?`, id)
	e, err := scanEngagement(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Engagement{}, ErrNotFound
	}
	return e, err
}

func getCampaignBriefByIDTx(ctx context.Context, conn *sql.Conn, id string) (domain.CampaignBrief, error) {
	brief, err := scanCampaignBrief(conn.QueryRowContext(ctx,
		`SELECT `+campaignBriefCols+` FROM campaign_briefs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.CampaignBrief{}, ErrNotFound
	}
	return brief, err
}

func getLatestCampaignBriefTx(ctx context.Context, conn *sql.Conn, engagementID string) (domain.CampaignBrief, error) {
	brief, err := scanCampaignBrief(conn.QueryRowContext(ctx,
		`SELECT `+campaignBriefCols+` FROM campaign_briefs WHERE engagement_id=? ORDER BY version DESC, created_at DESC, id DESC LIMIT 1`, engagementID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.CampaignBrief{}, ErrNotFound
	}
	return brief, err
}

func getLatestApprovedCampaignBriefTx(ctx context.Context, conn *sql.Conn, engagementID string) (domain.CampaignBrief, error) {
	brief, err := scanCampaignBrief(conn.QueryRowContext(ctx,
		`SELECT `+campaignBriefCols+` FROM campaign_briefs WHERE engagement_id=? AND status='approved' ORDER BY version DESC, created_at DESC, id DESC LIMIT 1`, engagementID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.CampaignBrief{}, ErrNotFound
	}
	return brief, err
}

func getCampaignScopeProposalTx(ctx context.Context, conn *sql.Conn, id string) (domain.CampaignScopeProposal, error) {
	proposal, err := scanCampaignScopeProposal(conn.QueryRowContext(ctx,
		`SELECT `+campaignScopeProposalCols+` FROM campaign_scope_proposals WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.CampaignScopeProposal{}, ErrNotFound
	}
	return proposal, err
}

func getCampaignPlanTx(ctx context.Context, conn *sql.Conn, id string) (domain.CampaignPlan, error) {
	plan, err := scanCampaignPlan(conn.QueryRowContext(ctx,
		`SELECT `+campaignPlanCols+` FROM campaign_plans WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.CampaignPlan{}, ErrNotFound
	}
	return plan, err
}

func getLatestCampaignPlanTx(ctx context.Context, conn *sql.Conn, engagementID string) (domain.CampaignPlan, error) {
	plan, err := scanCampaignPlan(conn.QueryRowContext(ctx,
		`SELECT `+campaignPlanCols+` FROM campaign_plans WHERE engagement_id=? ORDER BY iteration DESC, created_at DESC, id DESC LIMIT 1`, engagementID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.CampaignPlan{}, ErrNotFound
	}
	return plan, err
}

func listScopeRulesTx(ctx context.Context, conn *sql.Conn, engagementID string) ([]domain.ScopeRule, error) {
	rows, err := conn.QueryContext(ctx,
		`SELECT `+scopeRuleCols+` FROM scope_rules WHERE engagement_id=? ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ScopeRule{}
	for rows.Next() {
		rule, err := scanScopeRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}

func loadRunNodesTx(ctx context.Context, conn *sql.Conn, runID, engagementID string) (bool, []domain.Node, error) {
	var found string
	err := conn.QueryRowContext(ctx, `SELECT id FROM runs WHERE id=? AND engagement_id=?`, runID, engagementID).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	rows, err := conn.QueryContext(ctx, `SELECT `+nodeCols+` FROM nodes WHERE run_id=? ORDER BY created_at ASC, id ASC`, runID)
	if err != nil {
		return false, nil, err
	}
	defer rows.Close()
	nodes := []domain.Node{}
	for rows.Next() {
		node, err := scanNode(rows)
		if err != nil {
			return false, nil, err
		}
		nodes = append(nodes, node)
	}
	if err := rows.Err(); err != nil {
		return false, nil, err
	}
	return true, nodes, nil
}

// --- Scope delta validation and application ---

func validateStoredScopeRuleSpec(spec storedScopeRuleSpec) (storedScopeRuleSpec, error) {
	out := storedScopeRuleSpec{
		Type:  strings.TrimSpace(spec.Type),
		Value: strings.TrimSpace(spec.Value),
		Ports: strings.TrimSpace(spec.Ports),
		Note:  strings.TrimSpace(spec.Note),
	}
	typ := domain.ScopeRuleType(out.Type)
	if !typ.Valid() {
		return storedScopeRuleSpec{}, fmt.Errorf("invalid scope rule type %q", out.Type)
	}
	if out.Value == "" {
		return storedScopeRuleSpec{}, errors.New("scope rule value is required")
	}
	if err := confirmValidOptionalText("scope rule note", out.Note, 2048); err != nil {
		return storedScopeRuleSpec{}, err
	}
	if _, err := scope.Compile([]domain.ScopeRule{{
		ID: "validate", Type: typ, Value: out.Value, Ports: out.Ports,
	}}); err != nil {
		return storedScopeRuleSpec{}, fmt.Errorf("invalid scope rule: %w", err)
	}
	return out, nil
}

func parseStoredScopeRules(raw string) ([]storedScopeRuleSpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var rules []storedScopeRuleSpec
	if err := dec.Decode(&rules); err != nil {
		return nil, fmt.Errorf("invalid scope json: %w", err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return nil, fmt.Errorf("invalid scope json: %w", err)
	}
	out := make([]storedScopeRuleSpec, 0, len(rules))
	for _, rule := range rules {
		normalized, err := validateStoredScopeRuleSpec(rule)
		if err != nil {
			return nil, err
		}
		out = append(out, normalized)
	}
	return out, nil
}

func parseStoredScopeDelta(raw string) (storedScopeDelta, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return storedScopeDelta{}, errors.New("scope delta_json is required")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var delta storedScopeDelta
	if err := dec.Decode(&delta); err != nil {
		return storedScopeDelta{}, fmt.Errorf("invalid scope delta_json: %w", err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return storedScopeDelta{}, fmt.Errorf("invalid scope delta_json: %w", err)
	}
	if len(delta.Add) == 0 && len(delta.RemoveRuleIDs) == 0 {
		return storedScopeDelta{}, errors.New("scope delta must add or remove at least one rule")
	}
	adds := make([]storedScopeRuleSpec, 0, len(delta.Add))
	for _, rule := range delta.Add {
		normalized, err := validateStoredScopeRuleSpec(rule)
		if err != nil {
			return storedScopeDelta{}, err
		}
		adds = append(adds, normalized)
	}
	removes := make([]string, 0, len(delta.RemoveRuleIDs))
	seenRemove := map[string]bool{}
	for _, id := range delta.RemoveRuleIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			return storedScopeDelta{}, errors.New("scope delta remove_rule_ids contains empty id")
		}
		if seenRemove[id] {
			return storedScopeDelta{}, fmt.Errorf("scope delta duplicate remove_rule_id %q", id)
		}
		seenRemove[id] = true
		removes = append(removes, id)
	}
	return storedScopeDelta{Add: adds, RemoveRuleIDs: removes}, nil
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected trailing JSON content")
		}
		return err
	}
	return nil
}

func scopeRuleKey(rule domain.ScopeRule) string {
	return string(rule.Type) + "\x00" + rule.Value + "\x00" + rule.Ports
}

func applyScopeDeltaTx(ctx context.Context, s *Store, conn *sql.Conn, engagementID string, delta storedScopeDelta, meta map[string]any, now time.Time, newID func() string) ([]domain.ScopeRule, []string, error) {
	existing, err := listScopeRulesTx(ctx, conn, engagementID)
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[string]domain.ScopeRule, len(existing))
	byKey := make(map[string]domain.ScopeRule, len(existing))
	for _, rule := range existing {
		byID[rule.ID] = rule
		byKey[scopeRuleKey(rule)] = rule
	}
	added := []domain.ScopeRule{}
	removed := []string{}
	for _, removeID := range delta.RemoveRuleIDs {
		rule, ok := byID[removeID]
		if !ok || rule.EngagementID != engagementID {
			return nil, nil, fmt.Errorf("%w: scope rule %s not found in engagement", ErrConflict, removeID)
		}
		res, err := conn.ExecContext(ctx, `DELETE FROM scope_rules WHERE id=? AND engagement_id=?`, removeID, engagementID)
		if err != nil {
			return nil, nil, mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil, nil, fmt.Errorf("%w: scope rule %s could not be removed", ErrConflict, removeID)
		}
		delete(byID, removeID)
		if byKey[scopeRuleKey(rule)].ID == removeID {
			delete(byKey, scopeRuleKey(rule))
		}
		removed = append(removed, removeID)
		payload := map[string]any{
			"engagement_id": engagementID,
			"rule_id":       removeID,
			"type":          string(rule.Type),
			"value":         rule.Value,
			"ports":         rule.Ports,
		}
		for k, v := range meta {
			if _, exists := payload[k]; !exists {
				payload[k] = v
			}
		}
		if err := s.appendCampaignEventTx(ctx, conn, "campaign_scope_rule_removed", domain.EventActorOperator, confirmActorOperator, payload, now); err != nil {
			return nil, nil, err
		}
	}
	for _, spec := range delta.Add {
		normalized, err := validateStoredScopeRuleSpec(spec)
		if err != nil {
			return nil, nil, err
		}
		normalized.Value = s.redactString(normalized.Value)
		normalized.Ports = s.redactString(normalized.Ports)
		normalized.Note = s.redactString(normalized.Note)
		key := normalized.Type + "\x00" + normalized.Value + "\x00" + normalized.Ports
		if _, exists := byKey[key]; exists {
			continue
		}
		ruleID, err := confirmNextID(newID)
		if err != nil {
			return nil, nil, err
		}
		if _, exists := byID[ruleID]; exists {
			return nil, nil, fmt.Errorf("%w: duplicate scope rule id %s", ErrConflict, ruleID)
		}
		rule := domain.ScopeRule{
			ID: ruleID, EngagementID: engagementID,
			Type: domain.ScopeRuleType(normalized.Type), Value: normalized.Value,
			Ports: normalized.Ports, Note: normalized.Note, CreatedAt: now,
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO scope_rules (`+scopeRuleCols+`) VALUES (?,?,?,?,?,?,?)`,
			rule.ID, rule.EngagementID, string(rule.Type), rule.Value, rule.Ports, rule.Note, formatTime(rule.CreatedAt)); err != nil {
			return nil, nil, mapConstraintErr(err)
		}
		byID[rule.ID] = rule
		byKey[key] = rule
		added = append(added, rule)
		payload := map[string]any{
			"engagement_id": engagementID,
			"rule_id":       rule.ID,
			"type":          string(rule.Type),
			"value":         rule.Value,
			"ports":         rule.Ports,
			"note":          rule.Note,
		}
		for k, v := range meta {
			if _, exists := payload[k]; !exists {
				payload[k] = v
			}
		}
		if err := s.appendCampaignEventTx(ctx, conn, "campaign_scope_rule_added", domain.EventActorOperator, confirmActorOperator, payload, now); err != nil {
			return nil, nil, err
		}
	}
	final := make([]domain.ScopeRule, 0, len(byID))
	for _, rule := range byID {
		final = append(final, rule)
	}
	if _, err := scope.Compile(final); err != nil {
		return nil, nil, fmt.Errorf("%w: resulting scope is invalid: %v", ErrConflict, err)
	}
	return added, removed, nil
}

// briefConstraintsValidTo extracts optional constraints.valid_to from the
// stored canonical brief JSON. Empty constraints yield the zero time.
func briefConstraintsValidTo(briefJSON string) (time.Time, error) {
	var top map[string]json.RawMessage
	dec := json.NewDecoder(strings.NewReader(briefJSON))
	if err := dec.Decode(&top); err != nil {
		return time.Time{}, fmt.Errorf("invalid stored brief_json: %w", err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return time.Time{}, fmt.Errorf("invalid stored brief_json: %w", err)
	}
	rawConstraints, ok := top["constraints"]
	if !ok || len(strings.TrimSpace(string(rawConstraints))) == 0 || strings.TrimSpace(string(rawConstraints)) == "null" {
		return time.Time{}, nil
	}
	var constraints map[string]json.RawMessage
	if err := json.Unmarshal(rawConstraints, &constraints); err != nil {
		return time.Time{}, fmt.Errorf("invalid stored brief constraints: %w", err)
	}
	rawValidTo, ok := constraints["valid_to"]
	if !ok || len(strings.TrimSpace(string(rawValidTo))) == 0 || strings.TrimSpace(string(rawValidTo)) == "null" {
		return time.Time{}, nil
	}
	var raw string
	if err := json.Unmarshal(rawValidTo, &raw); err != nil {
		return time.Time{}, fmt.Errorf("stored constraints valid_to must be a string")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("stored constraints valid_to must be RFC3339")
	}
	return parsed.UTC(), nil
}

// ConfirmCampaignBrief atomically confirms the latest proposed brief, applies
// referenced scope proposals and the brief scope delta, activates the
// engagement with the internal authorization record, transitions the campaign
// state draft -> planned, supersedes older briefs and appends audit events.
func (s *Store) ConfirmCampaignBrief(ctx context.Context, in CampaignBriefConfirmInput) (domain.CampaignBrief, error) {
	if s == nil || s.db == nil {
		return domain.CampaignBrief{}, errors.New("store: not initialized")
	}
	if err := requireConfirmID("engagement_id", in.EngagementID); err != nil {
		return domain.CampaignBrief{}, err
	}
	if in.Version < 1 {
		return domain.CampaignBrief{}, errors.New("campaign brief version must be >= 1")
	}
	confirmationText, err := confirmValidText("confirmation_text", s.redactString(in.ConfirmationText), 8192, true)
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	inputHash := strings.TrimSpace(in.TargetSnapshotHash)
	if !confirmHashPattern.MatchString(inputHash) {
		return domain.CampaignBrief{}, fmt.Errorf("%w: target_snapshot_hash must be sha256:<64 lowercase hex>", ErrConflict)
	}
	seenProposals := map[string]bool{}
	proposalIDs := make([]string, 0, len(in.ScopeProposalIDs))
	for _, id := range in.ScopeProposalIDs {
		id = strings.TrimSpace(id)
		if id == "" || seenProposals[id] {
			return domain.CampaignBrief{}, fmt.Errorf("%w: scope_proposal_ids contains empty or duplicate id", ErrConflict)
		}
		seenProposals[id] = true
		proposalIDs = append(proposalIDs, id)
	}
	now := confirmDefaultNowStore(s, in.Now)
	var result domain.CampaignBrief
	err = s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		state, err := getCampaignStateTx(ctx, conn, in.EngagementID)
		if err != nil {
			return err
		}
		if state.State != domain.CampaignDraft {
			return fmt.Errorf("%w: brief confirmation requires draft campaign state (got %s)", ErrConflict, state.State)
		}
		eng, err := getEngagementTx(ctx, conn, in.EngagementID)
		if err != nil {
			return err
		}
		if eng.Status != domain.EngagementDraft {
			return fmt.Errorf("%w: brief confirmation requires draft engagement (got %s)", ErrConflict, eng.Status)
		}
		latest, err := getLatestCampaignBriefTx(ctx, conn, in.EngagementID)
		if err != nil {
			return err
		}
		if latest.Version != in.Version {
			return fmt.Errorf("%w: campaign brief version %d is stale (latest is %d)", ErrConflict, in.Version, latest.Version)
		}
		if latest.ID == "" || latest.Status != domain.CampaignBriefProposed {
			return fmt.Errorf("%w: campaign brief is not in proposed status", ErrConflict)
		}
		if latest.TargetSnapshotHash != inputHash {
			return fmt.Errorf("%w: target_snapshot_hash mismatch", ErrConflict)
		}
		if in.VerifyStored != nil {
			if err := in.VerifyStored(latest); err != nil {
				return err
			}
		}
		validTo, err := briefConstraintsValidTo(latest.BriefJSON)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrConflict, err)
		}
		if !validTo.IsZero() && !validTo.After(now) {
			return fmt.Errorf("%w: authorization valid_to must be in the future", ErrConflict)
		}
		approved := latest
		approved.Status = domain.CampaignBriefApproved
		approved.ConfirmationText = confirmationText
		approved.ApprovedBy = confirmActorOperator
		approved.ApprovedAt = now
		if err := approved.Validate(); err != nil {
			return err
		}

		briefRules, err := parseStoredScopeRules(latest.ScopeJSON)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrConflict, err)
		}
		appliedRuleIDs := []string{}
		appliedRemoveIDs := []string{}
		for _, proposalID := range proposalIDs {
			proposal, err := getCampaignScopeProposalTx(ctx, conn, proposalID)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					return fmt.Errorf("%w: scope proposal %s not found", ErrConflict, proposalID)
				}
				return err
			}
			if proposal.EngagementID != in.EngagementID {
				return fmt.Errorf("%w: scope proposal %s belongs to another engagement", ErrConflict, proposalID)
			}
			if proposal.Status != domain.ScopeProposalProposed && proposal.Status != domain.ScopeProposalApproved {
				return fmt.Errorf("%w: scope proposal %s is neither proposed nor approved (got %s)", ErrConflict, proposalID, proposal.Status)
			}
			if strings.TrimSpace(proposal.AttestationText) == "" {
				return fmt.Errorf("%w: scope proposal %s requires an attestation", ErrConflict, proposalID)
			}
			if proposal.Status == domain.ScopeProposalApproved {
				continue
			}
			delta, err := parseStoredScopeDelta(proposal.DeltaJSON)
			if err != nil {
				return fmt.Errorf("%w: scope proposal %s: %v", ErrConflict, proposalID, err)
			}
			added, removed, err := applyScopeDeltaTx(ctx, s, conn, in.EngagementID, delta, map[string]any{
				"source": "scope_proposal", "proposal_id": proposalID,
			}, now, in.NewID)
			if err != nil {
				return err
			}
			for _, rule := range added {
				appliedRuleIDs = append(appliedRuleIDs, rule.ID)
			}
			appliedRemoveIDs = append(appliedRemoveIDs, removed...)
			res, err := conn.ExecContext(ctx,
				`UPDATE campaign_scope_proposals SET status=?, approved_by=?, approved_at=? WHERE id=? AND status='proposed'`,
				string(domain.ScopeProposalApproved), confirmActorOperator, formatTime(now), proposalID)
			if err != nil {
				return mapConstraintErr(err)
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return fmt.Errorf("%w: scope proposal %s changed concurrently", ErrConflict, proposalID)
			}
		}
		if len(briefRules) > 0 {
			added, removed, err := applyScopeDeltaTx(ctx, s, conn, in.EngagementID, storedScopeDelta{Add: briefRules}, map[string]any{
				"source": "brief", "brief_id": latest.ID, "brief_version": latest.Version,
			}, now, in.NewID)
			if err != nil {
				return err
			}
			for _, rule := range added {
				appliedRuleIDs = append(appliedRuleIDs, rule.ID)
			}
			appliedRemoveIDs = append(appliedRemoveIDs, removed...)
		}

		res, err := conn.ExecContext(ctx,
			`UPDATE campaign_briefs SET status=?, confirmation_text=?, approved_by=?, approved_at=? WHERE id=? AND status='proposed'`,
			string(domain.CampaignBriefApproved), confirmationText, confirmActorOperator, formatTime(now), latest.ID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("%w: campaign brief changed concurrently", ErrConflict)
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE campaign_briefs SET status='superseded' WHERE engagement_id=? AND version < ? AND status IN ('proposed','approved')`,
			in.EngagementID, latest.Version); err != nil {
			return mapConstraintErr(err)
		}
		// Retire plan proposals bound to any earlier brief. ConfirmCampaignPlan
		// requires the plan's brief to be the latest approved brief, so a plan
		// proposed against a superseded brief can never be confirmed; leaving it
		// `proposed` keeps an Approve button on screen that always returns 409.
		if _, err := conn.ExecContext(ctx,
			`UPDATE campaign_plans SET status='superseded'
			 WHERE engagement_id=? AND status='proposed' AND kind IN ('initial','followup') AND brief_id <> ?`,
			in.EngagementID, latest.ID); err != nil {
			return mapConstraintErr(err)
		}

		eng.Status = domain.EngagementActive
		eng.ContractRef = "campaign:" + eng.ID
		eng.AuthorizedBy = confirmActorOperator
		eng.ValidFrom = now
		eng.ValidTo = validTo
		eng.UpdatedAt = now
		if err := eng.Validate(); err != nil {
			return err
		}
		res, err = conn.ExecContext(ctx,
			`UPDATE engagements SET status=?, contract_ref=?, authorized_by=?, valid_from=?, valid_to=?, updated_at=? WHERE id=?`,
			string(eng.Status), eng.ContractRef, eng.AuthorizedBy, formatTime(eng.ValidFrom),
			formatTime(eng.ValidTo), formatTime(eng.UpdatedAt), eng.ID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}

		state.State = domain.CampaignPlanned
		state.CurrentBriefID = latest.ID
		state.UpdatedAt = now
		if err := state.Validate(); err != nil {
			return err
		}
		res, err = conn.ExecContext(ctx,
			`UPDATE campaign_states SET state=?, current_brief_id=?, updated_at=? WHERE engagement_id=?`,
			string(state.State), state.CurrentBriefID, formatTime(state.UpdatedAt), state.EngagementID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}

		if len(proposalIDs) > 0 || len(briefRules) > 0 {
			payload := map[string]any{
				"engagement_id":      in.EngagementID,
				"brief_id":           latest.ID,
				"brief_version":      latest.Version,
				"source":             "brief_confirmation",
				"scope_proposal_ids": proposalIDs,
				"rule_ids_added":     appliedRuleIDs,
				"rule_ids_removed":   appliedRemoveIDs,
				"approved_by":        confirmActorOperator,
				"approved_at":        formatTime(now),
				"contract_ref":       eng.ContractRef,
				"authorized_by":      eng.AuthorizedBy,
				"valid_from":         formatTime(eng.ValidFrom),
			}
			if !eng.ValidTo.IsZero() {
				payload["valid_to"] = formatTime(eng.ValidTo)
			}
			if err := s.appendCampaignEventTx(ctx, conn, "campaign_scope_approved", domain.EventActorOperator, confirmActorOperator, payload, now); err != nil {
				return err
			}
		}
		payload := map[string]any{
			"engagement_id":        in.EngagementID,
			"brief_id":             latest.ID,
			"version":              latest.Version,
			"status":               string(approved.Status),
			"content_hash":         approved.ContentHash,
			"target_snapshot_hash": approved.TargetSnapshotHash,
			"confirmation_text":    confirmationText,
			"approved_by":          approved.ApprovedBy,
			"approved_at":          formatTime(approved.ApprovedAt),
			"contract_ref":         eng.ContractRef,
			"authorized_by":        eng.AuthorizedBy,
			"valid_from":           formatTime(eng.ValidFrom),
			"scope_proposal_ids":   proposalIDs,
		}
		if !eng.ValidTo.IsZero() {
			payload["valid_to"] = formatTime(eng.ValidTo)
		}
		if err := s.appendCampaignEventTx(ctx, conn, "campaign_brief_approved", domain.EventActorOperator, confirmActorOperator, payload, now); err != nil {
			return err
		}
		result = approved
		return nil
	})
	if err != nil {
		return domain.CampaignBrief{}, err
	}
	return result, nil
}

// ConfirmCampaignScopeProposal atomically applies a proposed scope delta and
// audits the approval. Replayed/foreign/stale proposals fail closed.
func (s *Store) ConfirmCampaignScopeProposal(ctx context.Context, in CampaignScopeConfirmInput) error {
	if s == nil || s.db == nil {
		return errors.New("store: not initialized")
	}
	if err := requireConfirmID("engagement_id", in.EngagementID); err != nil {
		return err
	}
	if err := requireConfirmID("proposal_id", in.ProposalID); err != nil {
		return err
	}
	now := confirmDefaultNowStore(s, in.Now)
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		state, err := getCampaignStateTx(ctx, conn, in.EngagementID)
		if err != nil {
			return err
		}
		switch state.State {
		case domain.CampaignDraft, domain.CampaignPlanned, domain.CampaignIterating,
			domain.CampaignConverged, domain.CampaignBlocked, domain.CampaignPaused:
		default:
			return fmt.Errorf("%w: scope confirmation is not allowed in state %s", ErrConflict, state.State)
		}
		eng, err := getEngagementTx(ctx, conn, in.EngagementID)
		if err != nil {
			return err
		}
		proposal, err := getCampaignScopeProposalTx(ctx, conn, in.ProposalID)
		if err != nil {
			return err
		}
		if proposal.EngagementID != in.EngagementID {
			return fmt.Errorf("%w: scope proposal %s belongs to another engagement", ErrConflict, in.ProposalID)
		}
		if proposal.Status != domain.ScopeProposalProposed {
			return fmt.Errorf("%w: scope proposal %s is not proposed (got %s)", ErrConflict, in.ProposalID, proposal.Status)
		}
		storedAttestation, err := confirmValidText("attestation_text", s.redactString(proposal.AttestationText), 8192, true)
		if err != nil {
			return err
		}
		operatorAttestation, err := confirmValidText("attestation", s.redactString(in.Attestation), 8192, true)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrConflict, err)
		}
		if operatorAttestation != storedAttestation {
			return fmt.Errorf("%w: scope attestation does not match the proposed attestation", ErrConflict)
		}
		attestation := operatorAttestation
		if in.VerifyStored != nil {
			if err := in.VerifyStored(proposal); err != nil {
				return err
			}
		}
		delta, err := parseStoredScopeDelta(proposal.DeltaJSON)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrConflict, err)
		}
		added, removed, err := applyScopeDeltaTx(ctx, s, conn, in.EngagementID, delta, map[string]any{
			"source": "scope_proposal", "proposal_id": proposal.ID,
		}, now, in.NewID)
		if err != nil {
			return err
		}
		proposal.Status = domain.ScopeProposalApproved
		proposal.ApprovedBy = confirmActorOperator
		proposal.ApprovedAt = now
		if err := proposal.Validate(); err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE campaign_scope_proposals SET status=?, approved_by=?, approved_at=? WHERE id=? AND status='proposed'`,
			string(proposal.Status), proposal.ApprovedBy, formatTime(proposal.ApprovedAt), proposal.ID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("%w: scope proposal changed concurrently", ErrConflict)
		}
		if _, err := conn.ExecContext(ctx, `UPDATE engagements SET updated_at=? WHERE id=?`, formatTime(now), in.EngagementID); err != nil {
			return mapConstraintErr(err)
		}
		addedIDs := make([]string, 0, len(added))
		for _, rule := range added {
			addedIDs = append(addedIDs, rule.ID)
		}
		payload := map[string]any{
			"engagement_id":    in.EngagementID,
			"proposal_id":      proposal.ID,
			"status":           string(proposal.Status),
			"attestation_text": attestation,
			"approved_by":      proposal.ApprovedBy,
			"approved_at":      formatTime(proposal.ApprovedAt),
			"rule_ids_added":   addedIDs,
			"rule_ids_removed": removed,
			"contract_ref":     eng.ContractRef,
			"authorized_by":    eng.AuthorizedBy,
			"valid_from":       formatTime(eng.ValidFrom),
		}
		if !eng.ValidTo.IsZero() {
			payload["valid_to"] = formatTime(eng.ValidTo)
		}
		return s.appendCampaignEventTx(ctx, conn, "campaign_scope_approved", domain.EventActorOperator, confirmActorOperator, payload, now)
	})
}

// ConfirmCampaignPlan atomically claims and approves the latest proposed plan,
// invokes the plan executor outside the database write lock so the engine can
// create/enqueue its run through normal store calls, then finalizes the plan,
// supersedes older plans, transitions the campaign state and appends the audit
// event. Executor or finalization failures revert the claim so replays and
// failed confirmations have no side effects and never invoke the executor
// twice.
func (s *Store) ConfirmCampaignPlan(ctx context.Context, in CampaignPlanConfirmInput) (domain.CampaignPlan, error) {
	if s == nil || s.db == nil {
		return domain.CampaignPlan{}, errors.New("store: not initialized")
	}
	if err := requireConfirmID("engagement_id", in.EngagementID); err != nil {
		return domain.CampaignPlan{}, err
	}
	if err := requireConfirmID("plan_id", in.PlanID); err != nil {
		return domain.CampaignPlan{}, err
	}
	contentHash := strings.TrimSpace(in.ContentHash)
	if contentHash == "" {
		return domain.CampaignPlan{}, fmt.Errorf("%w: content_hash is required", ErrConflict)
	}
	if in.Execute == nil {
		return domain.CampaignPlan{}, errors.New("campaign plan confirmation requires an executor")
	}
	now := confirmDefaultNowStore(s, in.Now)
	var original domain.CampaignPlan
	var confirmed domain.CampaignPlan
	// Phase 1: validate everything and claim the proposed plan by marking it
	// approved. The immediate transaction serializes concurrent confirmations;
	// any competing/replayed call observes a non-proposed plan and conflicts
	// without invoking the executor.
	err := s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		state, err := getCampaignStateTx(ctx, conn, in.EngagementID)
		if err != nil {
			return err
		}
		eng, err := getEngagementTx(ctx, conn, in.EngagementID)
		if err != nil {
			return err
		}
		plan, err := getCampaignPlanTx(ctx, conn, in.PlanID)
		if err != nil {
			return err
		}
		if plan.EngagementID != in.EngagementID {
			return fmt.Errorf("%w: campaign plan %s belongs to another engagement", ErrConflict, in.PlanID)
		}
		if plan.Status != domain.CampaignPlanProposed {
			return fmt.Errorf("%w: campaign plan is not proposed (got %s)", ErrConflict, plan.Status)
		}
		latest, err := getLatestCampaignPlanTx(ctx, conn, in.EngagementID)
		if err != nil {
			return err
		}
		if latest.ID != plan.ID {
			return fmt.Errorf("%w: campaign plan %s is stale (latest is %s)", ErrConflict, plan.ID, latest.ID)
		}
		if !confirmHashPattern.MatchString(contentHash) || contentHash != plan.ContentHash {
			return fmt.Errorf("%w: campaign plan content_hash mismatch", ErrConflict)
		}
		if in.VerifyStored != nil {
			if err := in.VerifyStored(plan); err != nil {
				return err
			}
		}
		if eng.Status != domain.EngagementActive || !eng.Authorized(now) {
			return fmt.Errorf("%w: campaign plan confirmation requires an active authorized engagement", ErrConflict)
		}
		if plan.BriefID == "" {
			return fmt.Errorf("%w: campaign plan requires an approved brief", ErrConflict)
		}
		latestBrief, err := getLatestApprovedCampaignBriefTx(ctx, conn, in.EngagementID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return fmt.Errorf("%w: campaign plan requires an approved brief", ErrConflict)
			}
			return err
		}
		if latestBrief.ID != plan.BriefID {
			return fmt.Errorf("%w: campaign plan brief %s is not the latest approved brief %s", ErrConflict, plan.BriefID, latestBrief.ID)
		}
		if state.CurrentBriefID != "" && state.CurrentBriefID != plan.BriefID {
			return fmt.Errorf("%w: campaign state current brief does not match plan brief", ErrConflict)
		}

		candidate := plan
		candidate.Status = domain.CampaignPlanApproved
		candidate.ApprovedBy = confirmActorOperator
		candidate.ApprovedAt = now
		switch plan.Kind {
		case domain.CampaignPlanInitial:
			if state.State != domain.CampaignPlanned {
				return fmt.Errorf("%w: initial plan requires planned campaign state (got %s)", ErrConflict, state.State)
			}
			if !state.State.CanTransitionTo(domain.CampaignIterating) {
				return fmt.Errorf("%w: invalid state transition %s -> iterating", ErrConflict, state.State)
			}
			candidate.RunID = ""
		case domain.CampaignPlanUpdate:
			if strings.TrimSpace(plan.RunID) == "" {
				return fmt.Errorf("%w: update plan requires an active run_id", ErrConflict)
			}
			if state.State != domain.CampaignIterating {
				return fmt.Errorf("%w: update plan requires iterating campaign state (got %s)", ErrConflict, state.State)
			}
			activeRunID := ""
			if state.CurrentPlanID != "" {
				current, err := getCampaignPlanTx(ctx, conn, state.CurrentPlanID)
				if err != nil {
					if errors.Is(err, ErrNotFound) {
						return fmt.Errorf("%w: current campaign plan is missing", ErrConflict)
					}
					return err
				}
				if current.Status != domain.CampaignPlanApproved && current.Status != domain.CampaignPlanRunning {
					return fmt.Errorf("%w: current campaign plan %s is not active (got %s)", ErrConflict, current.ID, current.Status)
				}
				activeRunID = strings.TrimSpace(current.RunID)
			}
			if activeRunID == "" {
				return fmt.Errorf("%w: update plan requires an active approved plan with run_id", ErrConflict)
			}
			if activeRunID != plan.RunID {
				return fmt.Errorf("%w: update plan run_id %s does not match active run %s", ErrConflict, plan.RunID, activeRunID)
			}
			runExists, nodes, err := loadRunNodesTx(ctx, conn, plan.RunID, in.EngagementID)
			if err != nil {
				return err
			}
			if runExists {
				if err := ValidateCampaignPlanUpdateJSON(plan.PlanJSON, nodes); err != nil {
					return fmt.Errorf("%w: %v", ErrConflict, err)
				}
			} else if err := ValidateCampaignPlanUpdateJSON(plan.PlanJSON, nil); err != nil {
				return fmt.Errorf("%w: %v", ErrConflict, err)
			}
			candidate.RunID = plan.RunID
		case domain.CampaignPlanFollowup:
			switch state.State {
			case domain.CampaignIterating:
			case domain.CampaignBlocked, domain.CampaignConverged:
				if !state.State.CanTransitionTo(domain.CampaignIterating) {
					return fmt.Errorf("%w: invalid state transition %s -> iterating", ErrConflict, state.State)
				}
			default:
				return fmt.Errorf("%w: follow-up plan is not allowed in state %s", ErrConflict, state.State)
			}
			candidate.RunID = ""
		default:
			return fmt.Errorf("%w: unsupported campaign plan kind %q", ErrConflict, plan.Kind)
		}
		if err := candidate.Validate(); err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE campaign_plans SET status=?, approved_by=?, approved_at=? WHERE id=? AND status='proposed'`,
			string(candidate.Status), candidate.ApprovedBy, formatTime(candidate.ApprovedAt), candidate.ID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("%w: campaign plan changed concurrently", ErrConflict)
		}
		original = plan
		confirmed = candidate
		return nil
	})
	if err != nil {
		return domain.CampaignPlan{}, err
	}

	// Phase 2: invoke the executor outside the transaction so real engine
	// implementations can create/enqueue their run via ordinary store calls.
	runID, execErr := in.Execute(confirmed)
	if execErr != nil {
		if revertErr := s.revertClaimedCampaignPlan(ctx, original); revertErr != nil {
			return domain.CampaignPlan{}, errors.Join(execErr, revertErr)
		}
		return domain.CampaignPlan{}, execErr
	}
	runID = strings.TrimSpace(runID)
	var runErr error
	if confirmed.Kind == domain.CampaignPlanUpdate {
		if runID != "" {
			runErr = fmt.Errorf("%w: update plan executor must not create a run", ErrConflict)
		}
	} else {
		if runID == "" {
			runErr = fmt.Errorf("%w: plan executor returned empty run_id", ErrConflict)
		} else {
			confirmed.RunID = runID
		}
	}
	if runErr != nil {
		if revertErr := s.revertClaimedCampaignPlan(ctx, original); revertErr != nil {
			return domain.CampaignPlan{}, errors.Join(runErr, revertErr)
		}
		return domain.CampaignPlan{}, runErr
	}
	if err := confirmed.Validate(); err != nil {
		if revertErr := s.revertClaimedCampaignPlan(ctx, original); revertErr != nil {
			return domain.CampaignPlan{}, errors.Join(err, revertErr)
		}
		return domain.CampaignPlan{}, err
	}

	var result domain.CampaignPlan
	err = s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		state, err := getCampaignStateTx(ctx, conn, in.EngagementID)
		if err != nil {
			return err
		}
		planNow, err := getCampaignPlanTx(ctx, conn, in.PlanID)
		if err != nil {
			return err
		}
		if planNow.Status != domain.CampaignPlanApproved || planNow.ApprovedBy != confirmActorOperator ||
			formatTime(planNow.ApprovedAt) != formatTime(confirmed.ApprovedAt) ||
			(planNow.RunID != original.RunID &&
				!(confirmed.Kind != domain.CampaignPlanUpdate && runID != "" && planNow.RunID == runID)) {
			return fmt.Errorf("%w: campaign plan confirmation claim changed concurrently", ErrConflict)
		}
		switch confirmed.Kind {
		case domain.CampaignPlanInitial:
			if state.State != domain.CampaignPlanned {
				return fmt.Errorf("%w: initial plan requires planned campaign state (got %s)", ErrConflict, state.State)
			}
		case domain.CampaignPlanUpdate:
			if state.State != domain.CampaignIterating {
				return fmt.Errorf("%w: update plan requires iterating campaign state (got %s)", ErrConflict, state.State)
			}
		case domain.CampaignPlanFollowup:
			switch state.State {
			case domain.CampaignIterating, domain.CampaignBlocked, domain.CampaignConverged:
			default:
				return fmt.Errorf("%w: follow-up plan is not allowed in state %s", ErrConflict, state.State)
			}
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE campaign_plans SET status=?, approved_by=?, approved_at=?, run_id=? WHERE id=? AND status='approved'`,
			string(confirmed.Status), confirmed.ApprovedBy, formatTime(confirmed.ApprovedAt), confirmed.RunID, confirmed.ID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("%w: campaign plan changed concurrently", ErrConflict)
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE campaign_plans SET status='superseded' WHERE engagement_id=? AND id<>? AND status IN ('proposed','approved','running')`,
			in.EngagementID, confirmed.ID); err != nil {
			return mapConstraintErr(err)
		}
		if state.State != domain.CampaignIterating {
			if !state.State.CanTransitionTo(domain.CampaignIterating) {
				return fmt.Errorf("%w: invalid campaign state transition %s -> iterating", ErrConflict, state.State)
			}
			state.State = domain.CampaignIterating
		}
		state.CurrentPlanID = confirmed.ID
		state.UpdatedAt = now
		if err := state.Validate(); err != nil {
			return err
		}
		res, err = conn.ExecContext(ctx,
			`UPDATE campaign_states SET state=?, current_plan_id=?, updated_at=? WHERE engagement_id=?`,
			string(state.State), state.CurrentPlanID, formatTime(state.UpdatedAt), state.EngagementID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		payload := map[string]any{
			"engagement_id":  in.EngagementID,
			"plan_id":        confirmed.ID,
			"brief_id":       confirmed.BriefID,
			"iteration":      confirmed.Iteration,
			"kind":           string(confirmed.Kind),
			"status":         string(confirmed.Status),
			"run_id":         confirmed.RunID,
			"content_hash":   confirmed.ContentHash,
			"approved_by":    confirmed.ApprovedBy,
			"approved_at":    formatTime(confirmed.ApprovedAt),
			"campaign_state": string(state.State),
		}
		if parentRunID := campaignReasonStringField(confirmed.ReasonJSON, "parent_run_id"); parentRunID != "" {
			payload["parent_run_id"] = parentRunID
		}
		if err := s.appendCampaignEventTx(ctx, conn, "campaign_plan_approved", domain.EventActorOperator, confirmActorOperator, payload, now); err != nil {
			return err
		}
		result = confirmed
		return nil
	})
	if err != nil {
		if revertErr := s.revertClaimedCampaignPlan(ctx, original); revertErr != nil {
			return domain.CampaignPlan{}, errors.Join(err, revertErr)
		}
		return domain.CampaignPlan{}, err
	}
	return result, nil
}

func (s *Store) revertClaimedCampaignPlan(ctx context.Context, original domain.CampaignPlan) error {
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx,
			`UPDATE campaign_plans SET status=?, approved_by=?, approved_at=?, run_id=? WHERE id=? AND status='approved'`,
			string(original.Status), original.ApprovedBy, formatCampaignOptionalTime(original.ApprovedAt), original.RunID, original.ID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("%w: campaign plan confirmation claim could not be reverted", ErrConflict)
		}
		return nil
	})
}

func campaignReasonStringField(raw, field string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return ""
	}
	value, _ := obj[field].(string)
	return strings.TrimSpace(value)
}

// WaiveCampaignReport stores an explicit operator report waiver for a campaign
// in iterating, blocked or converged state and appends audit events. Replays
// and short/unsafe reasons fail closed without side effects.
func (s *Store) WaiveCampaignReport(ctx context.Context, engagementID, reason string, now time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("store: not initialized")
	}
	if err := requireConfirmID("engagement_id", engagementID); err != nil {
		return err
	}
	reason, err := confirmValidText("reason", s.redactString(reason), 8192, true)
	if err != nil {
		return err
	}
	if utf8.RuneCountInString(reason) < 10 {
		return errors.New("campaign report waiver reason must be at least 10 characters")
	}
	now = confirmDefaultNowStore(s, now)
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		state, err := getCampaignStateTx(ctx, conn, engagementID)
		if err != nil {
			return err
		}
		switch state.State {
		case domain.CampaignIterating, domain.CampaignBlocked, domain.CampaignConverged:
		default:
			return fmt.Errorf("%w: report waiver is not allowed in state %s", ErrConflict, state.State)
		}
		trimmedWaiver := strings.TrimSpace(state.WaiverJSON)
		if trimmedWaiver != "" && trimmedWaiver != "{}" {
			return fmt.Errorf("%w: campaign report waiver already recorded", ErrConflict)
		}
		doc := map[string]any{
			"reason":     reason,
			"waived_at":  formatTime(now),
			"waived_by":  confirmActorOperator,
			"incomplete": true,
			"state":      string(state.State),
		}
		if trimmedConvergence := strings.TrimSpace(state.ConvergenceJSON); trimmedConvergence != "" && trimmedConvergence != "{}" {
			var convergence map[string]any
			if err := json.Unmarshal([]byte(trimmedConvergence), &convergence); err == nil {
				if hash, ok := convergence["audit_hash"].(string); ok && hash != "" {
					doc["convergence_audit_hash"] = hash
				}
				if gaps, ok := convergence["gaps"]; ok {
					doc["gaps"] = gaps
				}
			}
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		state.WaiverJSON = s.redactJSONDocument(string(raw))
		state.UpdatedAt = now
		if err := state.Validate(); err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE campaign_states SET waiver_json=?, updated_at=? WHERE engagement_id=?`,
			state.WaiverJSON, formatTime(state.UpdatedAt), state.EngagementID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		payload := map[string]any{
			"engagement_id": engagementID,
			"reason":        reason,
			"waived_by":     confirmActorOperator,
			"waived_at":     formatTime(now),
			"incomplete":    true,
			"state":         string(state.State),
		}
		if err := s.appendCampaignEventTx(ctx, conn, "campaign_waiver", domain.EventActorOperator, confirmActorOperator, payload, now); err != nil {
			return err
		}
		return s.appendCampaignEventTx(ctx, conn, "campaign_report_waived", domain.EventActorOperator, confirmActorOperator, payload, now)
	})
}

// --- Transactional draft/proposal creation helpers ---

// CreateCampaignDraft atomically inserts the draft engagement, supervisor
// thread and draft campaign state and appends campaign_created.
func (s *Store) CreateCampaignDraft(ctx context.Context, eng domain.Engagement, thread domain.SupervisorThread, state domain.CampaignState) error {
	if s == nil || s.db == nil {
		return errors.New("store: not initialized")
	}
	if err := requireConfirmID("engagement id", eng.ID); err != nil {
		return err
	}
	if err := requireConfirmID("supervisor thread id", thread.ID); err != nil {
		return err
	}
	if thread.EngagementID != eng.ID {
		return errors.New("supervisor thread engagement_id must match engagement id")
	}
	if state.EngagementID != eng.ID {
		return errors.New("campaign state engagement_id must match engagement id")
	}
	if state.State != domain.CampaignDraft {
		return fmt.Errorf("campaign draft state must be draft, got %s", state.State)
	}
	eng.Name = s.redactString(eng.Name)
	eng.Client = s.redactString(eng.Client)
	eng.ContractRef = s.redactString(eng.ContractRef)
	eng.AuthorizedBy = s.redactString(eng.AuthorizedBy)
	eng.Notes = s.redactString(eng.Notes)
	eng.SourceRef = s.redactString(eng.SourceRef)
	thread.Title = s.redactString(thread.Title)
	state = s.redactCampaignState(state)
	now := s.nowUTC()
	if eng.CreatedAt.IsZero() {
		eng.CreatedAt = now
	}
	if eng.UpdatedAt.IsZero() {
		eng.UpdatedAt = now
	}
	if thread.CreatedAt.IsZero() {
		thread.CreatedAt = now
	}
	if thread.UpdatedAt.IsZero() {
		thread.UpdatedAt = now
	}
	if state.UpdatedAt.IsZero() {
		state.UpdatedAt = now
	}
	eng = eng.Normalize()
	eng.TraceCaptureMode = eng.TraceCaptureMode.Effective()
	if err := eng.Validate(); err != nil {
		return err
	}
	state.ConvergenceJSON = campaignJSONOr(state.ConvergenceJSON, "{}")
	state.WaiverJSON = campaignJSONOr(state.WaiverJSON, "{}")
	if err := state.Validate(); err != nil {
		return err
	}
	if err := confirmValidOptionalText("engagement name", eng.Name, 255); err != nil {
		return err
	}
	if strings.TrimSpace(eng.Name) == "" {
		return errors.New("engagement name is required")
	}
	if err := confirmValidOptionalText("supervisor thread title", thread.Title, 255); err != nil {
		return err
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO engagements (`+engagementCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			eng.ID, eng.Name, eng.Client, eng.ContractRef, eng.AuthorizedBy, eng.Notes,
			formatTime(eng.ValidFrom), formatTime(eng.ValidTo), string(eng.Status),
			formatTime(eng.CreatedAt), formatTime(eng.UpdatedAt),
			string(eng.Profile), string(eng.Environment), string(eng.TraceCaptureMode),
			string(eng.TestType.Effective()), eng.SourceRef); err != nil {
			return mapConstraintErr(err)
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO supervisor_threads (`+supervisorThreadCols+`) VALUES (?,?,?,?,?)`,
			thread.ID, thread.EngagementID, thread.Title, formatTime(thread.CreatedAt), formatTime(thread.UpdatedAt)); err != nil {
			return mapConstraintErr(err)
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO campaign_states (`+campaignStateCols+`) VALUES (?,?,?,?,?,?,?)`,
			state.EngagementID, string(state.State), state.CurrentBriefID, state.CurrentPlanID,
			state.ConvergenceJSON, state.WaiverJSON, formatTime(state.UpdatedAt)); err != nil {
			return mapConstraintErr(err)
		}
		return s.appendCampaignEventTx(ctx, conn, "campaign_created", domain.EventActorOperator, confirmActorOperator, map[string]any{
			"engagement_id": state.EngagementID,
			"thread_id":     thread.ID,
			"state":         string(state.State),
			"name":          eng.Name,
		}, state.UpdatedAt)
	})
}

// CreateCampaignBriefProposal inserts a proposed brief version and appends
// campaign_brief_proposed atomically.
func (s *Store) CreateCampaignBriefProposal(ctx context.Context, brief domain.CampaignBrief, actor string) error {
	if s == nil || s.db == nil {
		return errors.New("store: not initialized")
	}
	if err := requireConfirmID("campaign brief id", brief.ID); err != nil {
		return err
	}
	actorType, actorID, err := campaignConfirmActor(actor)
	if err != nil {
		return err
	}
	if brief.Status != domain.CampaignBriefProposed {
		return fmt.Errorf("campaign brief proposal status must be proposed, got %s", brief.Status)
	}
	brief.ScopeJSON = campaignJSONOr(brief.ScopeJSON, "[]")
	brief.ImpactGoalsJSON = campaignJSONOr(brief.ImpactGoalsJSON, "[]")
	brief = s.redactCampaignBrief(brief)
	if brief.CreatedAt.IsZero() {
		brief.CreatedAt = s.nowUTC()
	}
	if err := brief.Validate(); err != nil {
		return err
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO campaign_briefs (`+campaignBriefCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			brief.ID, brief.EngagementID, brief.Version, string(brief.Status), brief.BriefJSON,
			brief.ScopeJSON, brief.ImpactGoalsJSON, brief.TargetSnapshotHash, brief.ConfirmationText,
			brief.ContentHash, brief.CreatedBy, brief.ApprovedBy, formatCampaignOptionalTime(brief.ApprovedAt),
			formatTime(brief.CreatedAt)); err != nil {
			return mapConstraintErr(err)
		}
		return s.appendCampaignEventTx(ctx, conn, "campaign_brief_proposed", actorType, actorID, map[string]any{
			"engagement_id":        brief.EngagementID,
			"brief_id":             brief.ID,
			"version":              brief.Version,
			"status":               string(brief.Status),
			"target_snapshot_hash": brief.TargetSnapshotHash,
			"content_hash":         brief.ContentHash,
			"created_by":           brief.CreatedBy,
		}, brief.CreatedAt)
	})
}

// CreateCampaignScopeProposalRecord inserts a proposed scope delta and appends
// campaign_scope_proposed atomically.
func (s *Store) CreateCampaignScopeProposalRecord(ctx context.Context, proposal domain.CampaignScopeProposal) error {
	if s == nil || s.db == nil {
		return errors.New("store: not initialized")
	}
	if err := requireConfirmID("campaign scope proposal id", proposal.ID); err != nil {
		return err
	}
	if proposal.Status != domain.ScopeProposalProposed {
		return fmt.Errorf("campaign scope proposal status must be proposed, got %s", proposal.Status)
	}
	proposal = s.redactCampaignScopeProposal(proposal)
	if proposal.CreatedAt.IsZero() {
		proposal.CreatedAt = s.nowUTC()
	}
	if err := proposal.Validate(); err != nil {
		return err
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO campaign_scope_proposals (`+campaignScopeProposalCols+`) VALUES (?,?,?,?,?,?,?,?)`,
			proposal.ID, proposal.EngagementID, string(proposal.Status), proposal.DeltaJSON,
			proposal.AttestationText, formatTime(proposal.CreatedAt),
			formatCampaignOptionalTime(proposal.ApprovedAt), proposal.ApprovedBy); err != nil {
			return mapConstraintErr(err)
		}
		return s.appendCampaignEventTx(ctx, conn, "campaign_scope_proposed", domain.EventActorSupervisor, confirmActorSupervisor, map[string]any{
			"engagement_id":    proposal.EngagementID,
			"proposal_id":      proposal.ID,
			"status":           string(proposal.Status),
			"delta_json":       proposal.DeltaJSON,
			"attestation_text": proposal.AttestationText,
		}, proposal.CreatedAt)
	})
}

// CreateCampaignPlanProposal inserts a proposed plan version and appends
// campaign_plan_proposed atomically.
func (s *Store) CreateCampaignPlanProposal(ctx context.Context, plan domain.CampaignPlan, actor string) error {
	if s == nil || s.db == nil {
		return errors.New("store: not initialized")
	}
	if err := requireConfirmID("campaign plan id", plan.ID); err != nil {
		return err
	}
	actorType, actorID, err := campaignConfirmActor(actor)
	if err != nil {
		return err
	}
	if plan.Status != domain.CampaignPlanProposed {
		return fmt.Errorf("campaign plan proposal status must be proposed, got %s", plan.Status)
	}
	plan.ReasonJSON = campaignJSONOr(plan.ReasonJSON, "{}")
	plan = s.redactCampaignPlan(plan)
	if plan.CreatedAt.IsZero() {
		plan.CreatedAt = s.nowUTC()
	}
	if err := plan.Validate(); err != nil {
		return err
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO campaign_plans (`+campaignPlanCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			plan.ID, plan.EngagementID, plan.BriefID, plan.Iteration, plan.RunID, string(plan.Kind),
			string(plan.Status), plan.PlanJSON, plan.ReasonJSON, plan.ContentHash, plan.ApprovedBy,
			formatCampaignOptionalTime(plan.ApprovedAt), formatTime(plan.CreatedAt)); err != nil {
			return mapConstraintErr(err)
		}
		return s.appendCampaignEventTx(ctx, conn, "campaign_plan_proposed", actorType, actorID, map[string]any{
			"engagement_id": plan.EngagementID,
			"plan_id":       plan.ID,
			"brief_id":      plan.BriefID,
			"iteration":     plan.Iteration,
			"kind":          string(plan.Kind),
			"run_id":        plan.RunID,
			"content_hash":  plan.ContentHash,
		}, plan.CreatedAt)
	})
}

// ValidateCampaignPlanUpdateJSON validates the pending-only plan update JSON
// shape. When nodes is non-nil, cancel_node_ids must resolve to existing
// pending non-plan nodes (ID or unique title), so completed/running nodes can
// never be modified or cancelled. Passing nil nodes validates shape only.
func ValidateCampaignPlanUpdateJSON(raw string, nodes []domain.Node) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("plan_json is required")
	}
	if len(trimmed) > 64*1024 {
		return errors.New("plan_json exceeds 65536 bytes")
	}
	if !strings.HasPrefix(trimmed, "{") {
		return errors.New("plan_json must be a JSON object")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return fmt.Errorf("invalid plan_json: %w", err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return fmt.Errorf("invalid plan_json: %w", err)
	}
	allowedTop := map[string]bool{
		"rationale": true, "summary": true, "add_nodes": true,
		"cancel_node_ids": true, "edges": true,
	}
	for key := range top {
		if !allowedTop[key] {
			return fmt.Errorf("unsupported plan update field %q", key)
		}
	}
	var addNodes []map[string]json.RawMessage
	if rawAdd, ok := top["add_nodes"]; ok {
		if err := decodeStrictObjectArray(rawAdd, &addNodes); err != nil {
			return fmt.Errorf("add_nodes: %w", err)
		}
	}
	var cancelRefs []string
	if rawCancel, ok := top["cancel_node_ids"]; ok {
		if !strings.HasPrefix(strings.TrimSpace(string(rawCancel)), "[") {
			return errors.New("cancel_node_ids must be an array of strings")
		}
		if err := json.Unmarshal(rawCancel, &cancelRefs); err != nil {
			return errors.New("cancel_node_ids must be an array of strings")
		}
	}
	var edges []map[string]json.RawMessage
	if rawEdges, ok := top["edges"]; ok {
		if err := decodeStrictObjectArray(rawEdges, &edges); err != nil {
			return fmt.Errorf("edges: %w", err)
		}
	}
	if len(addNodes) == 0 && len(cancelRefs) == 0 {
		return errors.New("plan update must include add_nodes or cancel_node_ids")
	}
	allowedNode := map[string]bool{
		"title": true, "agent_role": true, "instructions": true,
		"tool_intent": true, "expected_output": true,
		"success_criteria": true, "depends_on_node_ids": true,
	}
	seenTitles := map[string]bool{}
	for i, node := range addNodes {
		for key := range node {
			if !allowedNode[key] {
				return fmt.Errorf("add_nodes[%d]: unsupported field %q", i, key)
			}
		}
		var title, role string
		if rawTitle, ok := node["title"]; !ok || json.Unmarshal(rawTitle, &title) != nil {
			return fmt.Errorf("add_nodes[%d]: title is required", i)
		}
		title = strings.TrimSpace(title)
		if title == "" {
			return fmt.Errorf("add_nodes[%d]: title is required", i)
		}
		if seenTitles[title] {
			return fmt.Errorf("add_nodes[%d]: duplicate title %q", i, title)
		}
		seenTitles[title] = true
		if rawRole, ok := node["agent_role"]; !ok || json.Unmarshal(rawRole, &role) != nil {
			return fmt.Errorf("add_nodes[%d]: agent_role is required", i)
		}
		role = strings.TrimSpace(role)
		if role == "" {
			return fmt.Errorf("add_nodes[%d]: agent_role is required", i)
		}
		if !domain.ValidWorkerRole(role) {
			return fmt.Errorf("add_nodes[%d]: invalid agent_role %q", i, role)
		}
		for _, key := range []string{"instructions", "expected_output", "success_criteria"} {
			if rawVal, ok := node[key]; ok {
				var s string
				if err := json.Unmarshal(rawVal, &s); err != nil {
					return fmt.Errorf("add_nodes[%d]: %s must be a string", i, key)
				}
			}
		}
		for _, key := range []string{"tool_intent", "depends_on_node_ids"} {
			if rawVal, ok := node[key]; ok {
				var list []string
				if err := json.Unmarshal(rawVal, &list); err != nil {
					return fmt.Errorf("add_nodes[%d]: %s must be an array of strings", i, key)
				}
				for j, item := range list {
					if strings.TrimSpace(item) == "" {
						return fmt.Errorf("add_nodes[%d]: %s[%d] is empty", i, key, j)
					}
				}
			}
		}
	}
	allowedEdge := map[string]bool{"from": true, "to": true, "kind": true}
	for i, edge := range edges {
		for key := range edge {
			if !allowedEdge[key] {
				return fmt.Errorf("edges[%d]: unsupported field %q", i, key)
			}
		}
		var from, to, kind string
		if rawFrom, ok := edge["from"]; !ok || json.Unmarshal(rawFrom, &from) != nil || strings.TrimSpace(from) == "" {
			return fmt.Errorf("edges[%d]: from is required", i)
		}
		if rawTo, ok := edge["to"]; !ok || json.Unmarshal(rawTo, &to) != nil || strings.TrimSpace(to) == "" {
			return fmt.Errorf("edges[%d]: to is required", i)
		}
		if strings.TrimSpace(from) == strings.TrimSpace(to) {
			return fmt.Errorf("edges[%d]: self edge is not allowed", i)
		}
		if rawKind, ok := edge["kind"]; ok {
			if err := json.Unmarshal(rawKind, &kind); err != nil {
				return fmt.Errorf("edges[%d]: kind must be a string", i)
			}
		}
		switch kind {
		case "", "depends_on", "handoff", "evidence":
		default:
			return fmt.Errorf("edges[%d]: invalid kind %q", i, kind)
		}
	}
	seenCancel := map[string]bool{}
	for i, rawRef := range cancelRefs {
		ref := strings.TrimSpace(rawRef)
		if ref == "" {
			return fmt.Errorf("cancel_node_ids[%d] is empty", i)
		}
		if seenCancel[ref] {
			return fmt.Errorf("cancel_node_ids[%d] duplicates %q", i, ref)
		}
		seenCancel[ref] = true
		cancelRefs[i] = ref
	}
	if nodes == nil {
		return nil
	}
	nodesByID := make(map[string]domain.Node, len(nodes))
	nodesByTitle := make(map[string][]domain.Node, len(nodes))
	for _, node := range nodes {
		nodesByID[node.ID] = node
		nodesByTitle[node.Title] = append(nodesByTitle[node.Title], node)
		if seenTitles[node.ID] {
			return fmt.Errorf("add_nodes: title %q duplicates an existing node id", node.ID)
		}
		if len(nodesByTitle[node.Title]) > 0 && seenTitles[node.Title] {
			return fmt.Errorf("add_nodes: title %q duplicates an existing node title", node.Title)
		}
	}
	resolved := map[string]bool{}
	for i, ref := range cancelRefs {
		var target domain.Node
		if node, ok := nodesByID[ref]; ok {
			target = node
		} else {
			matches := nodesByTitle[ref]
			switch len(matches) {
			case 0:
				return fmt.Errorf("cancel_node_ids[%d] %q does not match any existing node", i, ref)
			case 1:
				target = matches[0]
			default:
				return fmt.Errorf("cancel_node_ids[%d] %q is ambiguous", i, ref)
			}
		}
		if resolved[target.ID] {
			return fmt.Errorf("cancel_node_ids[%d] resolves duplicate node %s", i, target.ID)
		}
		resolved[target.ID] = true
		if target.Type == domain.NodePlan {
			return fmt.Errorf("cancel_node_ids[%d] cannot cancel plan node %s", i, target.ID)
		}
		if target.Status != domain.NodePending {
			return fmt.Errorf("cancel_node_ids[%d]: only pending nodes may be cancelled (node %s is %s)", i, target.ID, target.Status)
		}
	}
	return nil
}

func decodeStrictObjectArray(raw json.RawMessage, out *[]map[string]json.RawMessage) error {
	trimmed := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(trimmed, "[") {
		return errors.New("must be a JSON array")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var values []json.RawMessage
	if err := dec.Decode(&values); err != nil {
		return err
	}
	if err := ensureJSONEOF(dec); err != nil {
		return err
	}
	for i, value := range values {
		valueTrim := strings.TrimSpace(string(value))
		if !strings.HasPrefix(valueTrim, "{") {
			return fmt.Errorf("entry %d must be a JSON object", i)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(value, &obj); err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		*out = append(*out, obj)
	}
	return nil
}
