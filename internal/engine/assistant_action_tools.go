package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
	"pwnix/internal/store"
)

// Action proposal tools. They validate enough to reject obviously invalid
// requests, persist one pending assistant_actions row and return a bounded
// server-generated summary. They never mutate the target, call engine
// execution methods or expose payload_json.
const (
	assistantActionPayloadMaxBytes = 64 << 10
	assistantActionPolicyJSONMax   = 2048
	assistantActionMaxGoalRunes    = 2000
	assistantActionMaxReasonRunes  = 300
	assistantActionMaxNotesRunes   = 2000
	assistantActionMaxNameRunes    = 200
	assistantActionMaxScopeRunes   = 2048
	assistantActionMaxPortsRunes   = 256
	assistantActionMaxNoteRunes    = 1000
	assistantActionMaxPlaybook     = 128
	assistantActionMaxVersion      = 64
	assistantActionMaxParams       = 50
	assistantActionMaxRouting      = 20
	assistantActionMaxRoutesText   = 128
)

// assistantEventActorAssistant is the audit actor for assistant proposals and
// replies.
const assistantEventActorAssistant = domain.EventActorAssistant

func (t *assistantTools) proposalError(code, detail string) agents.AssistantToolResult {
	payload := map[string]string{"error": code}
	if detail != "" {
		payload["detail"] = detail
	}
	raw, _ := json.Marshal(payload)
	return agents.AssistantToolResult{Payload: raw, IsError: true}
}

func (t *assistantTools) storeProposalError(err error) agents.AssistantToolResult {
	if errors.Is(err, store.ErrNotFound) {
		return t.proposalError("not_found", "")
	}
	if errors.Is(err, domain.ErrAssistantSummaryInvalid) {
		return t.proposalError("invalid_argument", "summary_incomplete")
	}
	return t.proposalError("unavailable", "")
}

// jsonSecretChanged decodes a JSON document and compares its canonical form
// with the same document after redacting every string value and map key. The
// marshal-time bytes are never searched directly: Go escapes characters such as
// &, <, > and quotes, which would let a registered secret containing those
// bytes bypass an exact-string pre-check.
func (t *assistantTools) jsonSecretChanged(raw []byte) (bool, error) {
	if t == nil || t.redactor == nil {
		return false, nil
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return false, err
	}
	original, err := json.Marshal(decoded)
	if err != nil {
		return false, err
	}
	redacted, err := json.Marshal(redactJSONKeysAndValues(decoded, t.redactor))
	if err != nil {
		return false, err
	}
	return string(original) != string(redacted), nil
}

func assistantTargetKindForAction(actionType string) string {
	switch actionType {
	case domain.AssistantActionEngagementCreate, domain.AssistantActionEngagementUpdate,
		domain.AssistantActionEngagementActivate, domain.AssistantActionEngagementArchive:
		return domain.AssistantActionTargetEngagement
	case domain.AssistantActionScopeAdd, domain.AssistantActionScopeDelete:
		return domain.AssistantActionTargetScope
	case domain.AssistantActionPolicyUpdate:
		return domain.AssistantActionTargetPolicy
	case domain.AssistantActionRunStart, domain.AssistantActionRunControl:
		return domain.AssistantActionTargetRun
	case domain.AssistantActionPlaybookRun:
		return domain.AssistantActionTargetPlaybook
	case domain.AssistantActionReportRequest:
		return domain.AssistantActionTargetReport
	case domain.AssistantActionCleanupPropose:
		return domain.AssistantActionTargetCleanup
	}
	return ""
}

// propose validates the server-built summary, stores exactly one pending
// proposal and emits a best-effort proposal event containing ids/type/target
// only. It never carries model prose or payload_json into the event.
func (t *assistantTools) propose(ctx context.Context, actionType, targetKey string, payload any, summary domain.AssistantActionSummary) (agents.AssistantToolResult, error) {
	if t == nil || t.engine == nil || t.engine.Store == nil {
		return t.proposalError("unavailable", ""), nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return agents.AssistantToolResult{}, ctxErr
	}
	if strings.TrimSpace(t.threadID) == "" || strings.TrimSpace(t.requestMessageID) == "" {
		return t.proposalError("unavailable", ""), nil
	}
	if !domain.ValidAssistantActionType(actionType) {
		return t.proposalError("invalid_argument", ""), nil
	}
	if strings.TrimSpace(targetKey) == "" {
		return t.proposalError("invalid_argument", ""), nil
	}
	wantKind := assistantTargetKindForAction(actionType)
	if wantKind == "" || summary.Target.Kind != wantKind {
		return t.proposalError("invalid_argument", ""), nil
	}
	if t.redactor == nil {
		t.redactor = t.engine.redactor().Clone()
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil || len(payloadJSON) > assistantActionPayloadMaxBytes || !json.Valid(payloadJSON) || !strings.HasPrefix(strings.TrimSpace(string(payloadJSON)), "{") {
		return t.proposalError("invalid_argument", ""), nil
	}
	summary.Complete = true
	summaryJSON, err := domain.MarshalAssistantActionSummary(summary)
	if err != nil {
		return t.proposalError("invalid_argument", "summary_incomplete"), nil
	}
	payloadSecret, err := t.jsonSecretChanged(payloadJSON)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	summarySecret, err := t.jsonSecretChanged(summaryJSON)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	if payloadSecret || summarySecret {
		return t.proposalError("invalid_argument", "secret_material"), nil
	}

	contextJSON := strings.TrimSpace(t.contextJSON)
	if contextJSON == "" {
		contextJSON = "{}"
	}
	normalizedContext, err := domain.NormalizeAssistantContext(json.RawMessage(contextJSON))
	if err != nil {
		return t.proposalError("invalid_argument", "context_invalid"), nil
	}

	now := t.now()
	action := domain.AssistantAction{
		ID:               uuid.NewString(),
		ThreadID:         strings.TrimSpace(t.threadID),
		RequestMessageID: strings.TrimSpace(t.requestMessageID),
		ContextJSON:      string(normalizedContext),
		ActionType:       actionType,
		TargetKey:        strings.TrimSpace(targetKey),
		Status:           domain.AssistantActionPending,
		PayloadJSON:      string(payloadJSON),
		PayloadHash:      domain.HashAssistantActionPayload(payloadJSON),
		SummaryJSON:      string(summaryJSON),
		ResultJSON:       "{}",
		CreatedAt:        now,
		UpdatedAt:        now,
		ExpiresAt:        now.Add(domain.AssistantActionTTL),
	}
	createdAction, created, err := t.engine.Store.CreateAssistantAction(ctx, action)
	if err != nil {
		return t.storeProposalError(err), nil
	}
	if created {
		_ = t.engine.appendEvent(ctx, nil, "", "assistant_action_proposed", assistantEventActorAssistant, "", map[string]any{
			"thread_id":          createdAction.ThreadID,
			"action_id":          createdAction.ID,
			"action_type":        createdAction.ActionType,
			"request_message_id": createdAction.RequestMessageID,
			"target_kind":        summary.Target.Kind,
			"target_id":          summary.Target.ID,
		})
	}
	return t.readResult(map[string]any{
		"action_id":             createdAction.ID,
		"action_type":           createdAction.ActionType,
		"status":                createdAction.Status,
		"expires_at":            createdAction.ExpiresAt.UTC(),
		"summary":               json.RawMessage(createdAction.SummaryJSON),
		"confirmation_required": true,
		"deduplicated":          !created,
	}), nil
}

func (t *assistantTools) loadEngagement(ctx context.Context, engagementID string) (*domain.Engagement, agents.AssistantToolResult) {
	eng, err := t.engine.Store.GetEngagement(ctx, strings.TrimSpace(engagementID))
	if err != nil {
		return nil, t.storeProposalError(err)
	}
	return eng, agents.AssistantToolResult{}
}

func (t *assistantTools) loadRun(ctx context.Context, runID string) (*domain.Run, agents.AssistantToolResult) {
	run, err := t.engine.Store.GetRun(ctx, strings.TrimSpace(runID))
	if err != nil {
		return nil, t.storeProposalError(err)
	}
	return run, agents.AssistantToolResult{}
}

func proposalText(field, value string, maxRunes int, multiline bool) (string, error) {
	value = strings.TrimSpace(value)
	if !utf8.ValidString(value) {
		return "", fmt.Errorf("%s is not valid UTF-8", field)
	}
	if utf8.RuneCountInString(value) > maxRunes {
		return "", fmt.Errorf("%s exceeds %d runes", field, maxRunes)
	}
	for _, r := range value {
		if (r < 0x20 && (!multiline || (r != '\t' && r != '\n' && r != '\r'))) || r == 0x7f {
			return "", fmt.Errorf("%s contains a control character", field)
		}
	}
	return value, nil
}

func proposalDate(field, raw string) (string, time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%s must be RFC3339", field)
	}
	parsed = parsed.UTC()
	return parsed.Format(time.RFC3339), parsed, nil
}

func proposalDateRange(fromRaw, toRaw string) (string, string, error) {
	fromText, _, err := proposalDate("valid_from", fromRaw)
	if err != nil {
		return "", "", err
	}
	toText, _, err := proposalDate("valid_to", toRaw)
	if err != nil {
		return "", "", err
	}
	return fromText, toText, nil
}

func proposalProfile(raw domain.EngagementProfile) (domain.EngagementProfile, error) {
	value := raw.Effective()
	if !value.Valid() {
		return "", errors.New("profile must be web, apt_internal, cloud, or research")
	}
	return value, nil
}

func proposalEnvironment(raw domain.Environment) (domain.Environment, error) {
	value := raw.Effective()
	if !value.Valid() {
		return "", errors.New("environment must be lab or production")
	}
	return value, nil
}

func proposalTraceMode(raw domain.TraceCaptureMode) (domain.TraceCaptureMode, error) {
	value := raw.Effective()
	if !value.Valid() {
		return "", errors.New("trace_capture_mode must be off, metadata, or full")
	}
	return value, nil
}

func proposalTimeText(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339)
}

func proposalField(key string, value any) domain.AssistantActionField {
	return domain.AssistantActionField{Key: key, Value: value}
}

func proposalChange(key string, from, to any) domain.AssistantActionField {
	return domain.AssistantActionField{Key: key, From: from, To: to}
}

func actionTarget(t *assistantTools, kind, id, label, uiPath string) domain.AssistantActionTarget {
	return domain.AssistantActionTarget{
		Kind:   kind,
		ID:     strings.TrimSpace(id),
		Label:  truncateRunes(strings.TrimSpace(label), domain.AssistantSummaryMaxTargetLabel),
		UIPath: uiPath,
	}
}

// --- Engagement create/update/status ---

type assistantEngagementCreateArgs struct {
	Name             string                   `json:"name"`
	Client           string                   `json:"client"`
	ContractRef      string                   `json:"contract_ref"`
	AuthorizedBy     string                   `json:"authorized_by"`
	ValidFrom        string                   `json:"valid_from"`
	ValidTo          string                   `json:"valid_to"`
	Notes            string                   `json:"notes"`
	Profile          domain.EngagementProfile `json:"profile"`
	Environment      domain.Environment       `json:"environment"`
	TraceCaptureMode domain.TraceCaptureMode  `json:"trace_capture_mode"`
	TestType         domain.TestType          `json:"test_type"`
	SourceRef        string                   `json:"source_ref"`
}

func (t *assistantTools) proposeCreateEngagement(ctx context.Context, raw json.RawMessage) (agents.AssistantToolResult, error) {
	var args assistantEngagementCreateArgs
	if err := decodeArgs(raw, &args); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	name, err := proposalText("name", args.Name, assistantActionMaxNameRunes, false)
	if err != nil || name == "" {
		return t.proposalError("invalid_argument", ""), nil
	}
	client, err := proposalText("client", args.Client, assistantActionMaxNameRunes, false)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	contract, err := proposalText("contract_ref", args.ContractRef, assistantActionMaxNameRunes, false)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	authorizedBy, err := proposalText("authorized_by", args.AuthorizedBy, assistantActionMaxNameRunes, false)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	notes, err := proposalText("notes", args.Notes, assistantActionMaxNotesRunes, true)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	from, to, err := proposalDateRange(args.ValidFrom, args.ValidTo)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	profile, err := proposalProfile(args.Profile)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	env, err := proposalEnvironment(args.Environment)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	requestedTrace := args.TraceCaptureMode
	if requestedTrace == "" {
		// Resolve the global default now so the proposal shows exactly
		// the mode that approving it will create.
		requestedTrace, err = t.engine.Store.TraceCaptureModeSetting(ctx, domain.DefaultTraceCaptureModeSetting)
		if err != nil {
			return t.proposalError("internal_error", ""), nil
		}
	}
	trace, err := proposalTraceMode(requestedTrace)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	testType := args.TestType.Effective()
	if !testType.Valid() {
		return t.proposalError("invalid_argument", ""), nil
	}
	sourceRef, err := proposalText("source_ref", args.SourceRef, assistantActionMaxNotesRunes, false)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	if testType == domain.TestBlackbox {
		// Source only applies to whitebox; drop a stray blackbox source.
		sourceRef = ""
	}

	payload := domain.AssistantEngagementCreatePayload{
		Name: name, Client: client, ContractRef: contract, AuthorizedBy: authorizedBy,
		ValidFrom: from, ValidTo: to, Notes: notes, Profile: profile,
		Environment: env, TraceCaptureMode: trace,
		TestType: testType, SourceRef: sourceRef,
	}
	summary := domain.AssistantActionSummary{
		Complete: true,
		Target:   actionTarget(t, domain.AssistantActionTargetEngagement, "", name, ""),
		Fields: []domain.AssistantActionField{
			proposalField("name", name),
			proposalField("client", client),
			proposalField("contract_ref", contract),
			proposalField("authorized_by", authorizedBy),
			proposalField("valid_from", from),
			proposalField("valid_to", to),
			proposalField("notes", notes),
			proposalField("profile", string(profile)),
			proposalField("environment", string(env)),
			proposalField("trace_capture_mode", string(trace)),
			proposalField("test_type", string(testType)),
			proposalField("source_ref", sourceRef),
			proposalField("status", string(domain.EngagementDraft)),
		},
		Consequences: []string{"createsDraft"},
	}
	return t.propose(ctx, domain.AssistantActionEngagementCreate, "engagement:new:"+strings.ToLower(name), payload, summary)
}

func (t *assistantTools) proposeUpdateEngagement(ctx context.Context, raw json.RawMessage) (agents.AssistantToolResult, error) {
	var args domain.AssistantEngagementUpdatePayload
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.proposalError("invalid_argument", ""), nil
	}
	existing, failure := t.loadEngagement(ctx, args.EngagementID)
	if failure.Payload != nil {
		return failure, nil
	}
	payload := domain.AssistantEngagementUpdatePayload{EngagementID: existing.ID}
	fields := []domain.AssistantActionField{}
	changed := false

	setString := func(key string, src *string, dst **string, maxRunes int, multiline bool) error {
		if src == nil {
			return nil
		}
		value, err := proposalText(key, *src, maxRunes, multiline)
		if err != nil {
			return err
		}
		*dst = &value
		changed = true
		return nil
	}

	if args.Name != nil {
		value, err := proposalText("name", *args.Name, assistantActionMaxNameRunes, false)
		if err != nil || value == "" {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.Name = &value
		fields = append(fields, proposalChange("name", existing.Name, value))
		changed = true
	}
	if err := setString("client", args.Client, &payload.Client, assistantActionMaxNameRunes, false); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	if payload.Client != nil {
		fields = append(fields, proposalChange("client", existing.Client, *payload.Client))
	}
	if err := setString("contract_ref", args.ContractRef, &payload.ContractRef, assistantActionMaxNameRunes, false); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	if payload.ContractRef != nil {
		fields = append(fields, proposalChange("contract_ref", existing.ContractRef, *payload.ContractRef))
	}
	if err := setString("authorized_by", args.AuthorizedBy, &payload.AuthorizedBy, assistantActionMaxNameRunes, false); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	if payload.AuthorizedBy != nil {
		fields = append(fields, proposalChange("authorized_by", existing.AuthorizedBy, *payload.AuthorizedBy))
	}
	if args.ValidFrom != nil {
		value, parsed, err := proposalDate("valid_from", *args.ValidFrom)
		if err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.ValidFrom = &value
		fromText := proposalTimeText(parsed)
		fields = append(fields, proposalChange("valid_from", proposalTimeText(existing.ValidFrom), fromText))
		changed = true
	}
	if args.ValidTo != nil {
		value, parsed, err := proposalDate("valid_to", *args.ValidTo)
		if err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.ValidTo = &value
		toText := proposalTimeText(parsed)
		fields = append(fields, proposalChange("valid_to", proposalTimeText(existing.ValidTo), toText))
		changed = true
	}
	if err := setString("notes", args.Notes, &payload.Notes, assistantActionMaxNotesRunes, true); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	if payload.Notes != nil {
		fields = append(fields, proposalChange("notes", existing.Notes, *payload.Notes))
	}
	if args.Profile != nil {
		value, err := proposalProfile(*args.Profile)
		if err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.Profile = &value
		fields = append(fields, proposalChange("profile", string(existing.Profile.Effective()), string(value)))
		changed = true
	}
	if args.Environment != nil {
		value, err := proposalEnvironment(*args.Environment)
		if err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.Environment = &value
		fields = append(fields, proposalChange("environment", string(existing.Environment.Effective()), string(value)))
		changed = true
	}
	if args.TraceCaptureMode != nil {
		value, err := proposalTraceMode(*args.TraceCaptureMode)
		if err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.TraceCaptureMode = &value
		fields = append(fields, proposalChange("trace_capture_mode", string(existing.TraceCaptureMode.Effective()), string(value)))
		changed = true
	}
	if !changed {
		return t.proposalError("invalid_argument", ""), nil
	}
	summary := domain.AssistantActionSummary{
		Complete:     true,
		Target:       actionTarget(t, domain.AssistantActionTargetEngagement, existing.ID, existing.Name, t.uiPath("engagement", existing.ID)),
		Fields:       fields,
		Consequences: []string{"updatesFields", "authorizationWindowApplies"},
	}
	return t.propose(ctx, domain.AssistantActionEngagementUpdate, "engagement:"+existing.ID, payload, summary)
}

func (t *assistantTools) proposeEngagementStatus(ctx context.Context, raw json.RawMessage, actionType string) (agents.AssistantToolResult, error) {
	var args domain.AssistantEngagementStatusPayload
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.proposalError("invalid_argument", ""), nil
	}
	existing, failure := t.loadEngagement(ctx, args.EngagementID)
	if failure.Payload != nil {
		return failure, nil
	}
	nextStatus := domain.EngagementArchived
	consequences := []string{"archives"}
	if actionType == domain.AssistantActionEngagementActivate {
		nextStatus = domain.EngagementActive
		consequences = []string{"activates", "authorizationWindowApplies"}
		if !existing.ValidFrom.IsZero() && !existing.ValidTo.IsZero() && !existing.ValidTo.After(existing.ValidFrom) {
			return t.proposalError("invalid_argument", ""), nil
		}
	}
	if !existing.Status.Valid() {
		return t.proposalError("invalid_argument", ""), nil
	}
	payload := domain.AssistantEngagementStatusPayload{EngagementID: existing.ID}
	summary := domain.AssistantActionSummary{
		Complete: true,
		Target:   actionTarget(t, domain.AssistantActionTargetEngagement, existing.ID, existing.Name, t.uiPath("engagement", existing.ID)),
		Fields: []domain.AssistantActionField{
			proposalChange("status", string(existing.Status), string(nextStatus)),
			proposalField("valid_from", proposalTimeText(existing.ValidFrom)),
			proposalField("valid_to", proposalTimeText(existing.ValidTo)),
		},
		Consequences: consequences,
	}
	return t.propose(ctx, actionType, "engagement:"+existing.ID, payload, summary)
}

// --- Scope ---

func (t *assistantTools) proposeAddScopeRule(ctx context.Context, raw json.RawMessage) (agents.AssistantToolResult, error) {
	var args domain.AssistantScopeAddPayload
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.proposalError("invalid_argument", ""), nil
	}
	engagement, failure := t.loadEngagement(ctx, args.EngagementID)
	if failure.Payload != nil {
		return failure, nil
	}
	ruleType := domain.ScopeRuleType(strings.TrimSpace(args.Type))
	if !ruleType.Valid() {
		return t.proposalError("invalid_argument", ""), nil
	}
	value, err := proposalText("value", args.Value, assistantActionMaxScopeRunes, false)
	if err != nil || value == "" {
		return t.proposalError("invalid_argument", ""), nil
	}
	ports, err := proposalText("ports", args.Ports, assistantActionMaxPortsRunes, false)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	note, err := proposalText("note", args.Note, assistantActionMaxNoteRunes, true)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	payload := domain.AssistantScopeAddPayload{
		EngagementID: engagement.ID, Type: string(ruleType), Value: value, Ports: ports, Note: note,
	}
	summary := domain.AssistantActionSummary{
		Complete: true,
		Target:   actionTarget(t, domain.AssistantActionTargetScope, "", value, ""),
		Fields: []domain.AssistantActionField{
			proposalField("type", string(ruleType)),
			proposalField("value", value),
			proposalField("ports", ports),
			proposalField("note", note),
		},
		Consequences: []string{"addsScope"},
	}
	targetKey := fmt.Sprintf("scope:%s:%s:%s:%s", engagement.ID, ruleType, strings.ToLower(value), ports)
	return t.propose(ctx, domain.AssistantActionScopeAdd, targetKey, payload, summary)
}

func (t *assistantTools) proposeDeleteScopeRule(ctx context.Context, raw json.RawMessage) (agents.AssistantToolResult, error) {
	var args domain.AssistantScopeDeletePayload
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) || !validID(args.RuleID) {
		return t.proposalError("invalid_argument", ""), nil
	}
	engagement, failure := t.loadEngagement(ctx, args.EngagementID)
	if failure.Payload != nil {
		return failure, nil
	}
	rules, err := t.engine.Store.ListScopeRules(ctx, engagement.ID)
	if err != nil {
		return t.storeProposalError(err), nil
	}
	var target *domain.ScopeRule
	for i := range rules {
		if rules[i].ID == strings.TrimSpace(args.RuleID) {
			target = &rules[i]
			break
		}
	}
	if target == nil {
		return t.proposalError("not_found", ""), nil
	}
	payload := domain.AssistantScopeDeletePayload{EngagementID: engagement.ID, RuleID: target.ID}
	summary := domain.AssistantActionSummary{
		Complete: true,
		Target:   actionTarget(t, domain.AssistantActionTargetScope, target.ID, target.Value, t.uiPath("engagement", engagement.ID)),
		Fields: []domain.AssistantActionField{
			proposalField("rule_id", target.ID),
			proposalField("type", string(target.Type)),
			proposalField("value", target.Value),
			proposalField("ports", target.Ports),
		},
		Consequences: []string{"deletesScope"},
	}
	return t.propose(ctx, domain.AssistantActionScopeDelete, "scope-rule:"+target.ID, payload, summary)
}

// --- Policy ---

func proposalStringList(field string, values []string, maxItems, maxLen int) ([]string, error) {
	if len(values) > maxItems {
		return nil, fmt.Errorf("%s exceeds %d entries", field, maxItems)
	}
	out := make([]string, 0, len(values))
	for _, item := range values {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !utf8.ValidString(item) {
			return nil, fmt.Errorf("%s item is not valid UTF-8", field)
		}
		if utf8.RuneCountInString(item) > maxLen {
			return nil, fmt.Errorf("%s item exceeds %d runes", field, maxLen)
		}
		out = append(out, item)
	}
	return out, nil
}

func proposalPolicyJSON(field, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if len(value) > assistantActionPolicyJSONMax || utf8.RuneCountInString(value) > assistantActionPolicyJSONMax {
		return "", fmt.Errorf("%s exceeds %d bytes", field, assistantActionPolicyJSONMax)
	}
	if !utf8.ValidString(value) || !json.Valid([]byte(value)) {
		return "", fmt.Errorf("%s must be valid JSON", field)
	}
	return value, nil
}

func proposalPolicyInt(field string, value *int, max int) (*int, error) {
	if value == nil {
		return nil, nil
	}
	if *value < 0 || *value > max {
		return nil, fmt.Errorf("%s must be between 0 and %d", field, max)
	}
	copied := *value
	return &copied, nil
}

func (t *assistantTools) proposeUpdatePolicy(ctx context.Context, raw json.RawMessage) (agents.AssistantToolResult, error) {
	var args domain.AssistantPolicyUpdatePayload
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.proposalError("invalid_argument", ""), nil
	}
	engagement, failure := t.loadEngagement(ctx, args.EngagementID)
	if failure.Payload != nil {
		return failure, nil
	}
	payload := domain.AssistantPolicyUpdatePayload{EngagementID: engagement.ID}
	fields := []domain.AssistantActionField{}
	count := 0

	if args.ApprovalMode != nil {
		value := domain.ApprovalMode(strings.TrimSpace(string(*args.ApprovalMode)))
		if !value.Valid() {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.ApprovalMode = &value
		fields = append(fields, proposalField("approval_mode", string(value)))
		count++
	}
	if args.PassiveSourcesEnabled != nil {
		value, err := proposalStringList("passive_sources_enabled", *args.PassiveSourcesEnabled, 50, 128)
		if err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.PassiveSourcesEnabled = &value
		fields = append(fields, proposalField("passive_sources_enabled", value))
		count++
	}
	if args.AllowedPacksTools != nil {
		value, err := proposalStringList("allowed_packs_tools", *args.AllowedPacksTools, 50, 128)
		if err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.AllowedPacksTools = &value
		fields = append(fields, proposalField("allowed_packs_tools", value))
		count++
	}
	var err error
	if payload.MaxRatePerMin, err = proposalPolicyInt("max_rate_per_min", args.MaxRatePerMin, 1000000); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	} else if payload.MaxRatePerMin != nil {
		fields = append(fields, proposalField("max_rate_per_min", *payload.MaxRatePerMin))
		count++
	}
	if args.AutoWebResearch != nil {
		value := *args.AutoWebResearch
		payload.AutoWebResearch = &value
		fields = append(fields, proposalField("auto_web_research", value))
		count++
	}
	if args.CVEWatchEnabled != nil {
		value := *args.CVEWatchEnabled
		payload.CVEWatchEnabled = &value
		fields = append(fields, proposalField("cve_watch_enabled", value))
		count++
	}
	if payload.DefaultBudgetTokens, err = proposalPolicyInt("default_budget_tokens", args.DefaultBudgetTokens, 100000000); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	} else if payload.DefaultBudgetTokens != nil {
		fields = append(fields, proposalField("default_budget_tokens", *payload.DefaultBudgetTokens))
		count++
	}
	if args.L3GatewayEnabled != nil {
		value := *args.L3GatewayEnabled
		payload.L3GatewayEnabled = &value
		fields = append(fields, proposalField("l3_gateway_enabled", value))
		count++
	}
	if payload.L3MaxPacketsPerSecond, err = proposalPolicyInt("l3_max_packets_per_second", args.L3MaxPacketsPerSecond, 10000000); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	} else if payload.L3MaxPacketsPerSecond != nil {
		fields = append(fields, proposalField("l3_max_packets_per_second", *payload.L3MaxPacketsPerSecond))
		count++
	}
	if payload.L3MaxPacketBurst, err = proposalPolicyInt("l3_max_packet_burst", args.L3MaxPacketBurst, 10000000); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	} else if payload.L3MaxPacketBurst != nil {
		fields = append(fields, proposalField("l3_max_packet_burst", *payload.L3MaxPacketBurst))
		count++
	}
	if payload.L3MaxConnectionsPerMinute, err = proposalPolicyInt("l3_max_connections_per_minute", args.L3MaxConnectionsPerMinute, 10000000); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	} else if payload.L3MaxConnectionsPerMinute != nil {
		fields = append(fields, proposalField("l3_max_connections_per_minute", *payload.L3MaxConnectionsPerMinute))
		count++
	}
	if payload.L3MaxConnectionBurst, err = proposalPolicyInt("l3_max_connection_burst", args.L3MaxConnectionBurst, 10000000); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	} else if payload.L3MaxConnectionBurst != nil {
		fields = append(fields, proposalField("l3_max_connection_burst", *payload.L3MaxConnectionBurst))
		count++
	}
	if payload.L3MaxConcurrent, err = proposalPolicyInt("l3_max_concurrent", args.L3MaxConcurrent, 1000000); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	} else if payload.L3MaxConcurrent != nil {
		fields = append(fields, proposalField("l3_max_concurrent", *payload.L3MaxConcurrent))
		count++
	}
	if payload.L3DNSQueriesPerMinute, err = proposalPolicyInt("l3_dns_queries_per_minute", args.L3DNSQueriesPerMinute, 10000000); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	} else if payload.L3DNSQueriesPerMinute != nil {
		fields = append(fields, proposalField("l3_dns_queries_per_minute", *payload.L3DNSQueriesPerMinute))
		count++
	}
	if payload.L3DNSBurst, err = proposalPolicyInt("l3_dns_burst", args.L3DNSBurst, 10000000); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	} else if payload.L3DNSBurst != nil {
		fields = append(fields, proposalField("l3_dns_burst", *payload.L3DNSBurst))
		count++
	}
	if args.CloudEnabled != nil {
		value := *args.CloudEnabled
		payload.CloudEnabled = &value
		fields = append(fields, proposalField("cloud_enabled", value))
		count++
	}
	if args.Phase3Enabled != nil {
		value := *args.Phase3Enabled
		payload.Phase3Enabled = &value
		fields = append(fields, proposalField("phase3_enabled", value))
		count++
	}
	if args.LabProfiles != nil {
		value, err := proposalStringList("lab_profiles", *args.LabProfiles, 20, 64)
		if err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		if err := domain.ValidateLabProfiles(value); err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.LabProfiles = &value
		fields = append(fields, proposalField("lab_profiles", value))
		count++
	}
	if args.CampaignRulesJSON != nil {
		value, err := proposalPolicyJSON("campaign_rules_json", *args.CampaignRulesJSON)
		if err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.CampaignRulesJSON = &value
		fields = append(fields, proposalField("campaign_rules_json", value))
		count++
	}
	if args.CapsJSON != nil {
		value, err := proposalPolicyJSON("caps_json", *args.CapsJSON)
		if err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.CapsJSON = &value
		fields = append(fields, proposalField("caps_json", value))
		count++
	}
	if args.StepUpClassesJSON != nil {
		value, err := proposalPolicyJSON("step_up_classes_json", *args.StepUpClassesJSON)
		if err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.StepUpClassesJSON = &value
		fields = append(fields, proposalField("step_up_classes_json", value))
		count++
	}
	if args.AllowedCapabilitiesJSON != nil {
		value, err := proposalPolicyJSON("allowed_capabilities_json", *args.AllowedCapabilitiesJSON)
		if err != nil {
			return t.proposalError("invalid_argument", ""), nil
		}
		payload.AllowedCapabilitiesJSON = &value
		fields = append(fields, proposalField("allowed_capabilities_json", value))
		count++
	}
	if count == 0 {
		return t.proposalError("invalid_argument", ""), nil
	}
	summary := domain.AssistantActionSummary{
		Complete:     true,
		Target:       actionTarget(t, domain.AssistantActionTargetPolicy, engagement.ID, engagement.Name, t.uiPath("engagement", engagement.ID)),
		Fields:       fields,
		Consequences: []string{"updatesPolicy", "capsApply"},
	}
	return t.propose(ctx, domain.AssistantActionPolicyUpdate, "engagement:"+engagement.ID, payload, summary)
}

// --- Run start ---

type assistantRunStartArgs struct {
	EngagementID string          `json:"engagement_id"`
	Goal         string          `json:"goal"`
	ModelRouting json.RawMessage `json:"model_routing"`
}

func canonicalAssistantRouting(raw json.RawMessage) (map[string]routeEntry, json.RawMessage, error) {
	entries, err := parseModelRouting(string(raw))
	if err != nil {
		return nil, nil, err
	}
	if len(entries) > assistantActionMaxRouting {
		return nil, nil, errors.New("model_routing exceeds 20 entries")
	}
	normalized := make(map[string]routeEntry, len(entries))
	for role, entry := range entries {
		if role != strings.TrimSpace(role) {
			return nil, nil, errors.New("model_routing role has surrounding whitespace")
		}
		if role == "" || utf8.RuneCountInString(role) > 64 {
			return nil, nil, errors.New("model_routing role is invalid")
		}
		for _, r := range role {
			if r < 0x20 || r == 0x7f {
				return nil, nil, errors.New("model_routing role contains a control character")
			}
		}
		entry.ProviderProfileID = strings.TrimSpace(entry.ProviderProfileID)
		entry.Model = strings.TrimSpace(entry.Model)
		if utf8.RuneCountInString(entry.ProviderProfileID) > assistantActionMaxRoutesText ||
			utf8.RuneCountInString(entry.Model) > assistantActionMaxRoutesText {
			return nil, nil, errors.New("model_routing value exceeds 128 runes")
		}
		if _, exists := normalized[role]; exists {
			return nil, nil, errors.New("duplicate model_routing role")
		}
		normalized[role] = entry
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return nil, nil, err
	}
	return normalized, encoded, nil
}

func (t *assistantTools) proposeStartRun(ctx context.Context, raw json.RawMessage) (agents.AssistantToolResult, error) {
	var args assistantRunStartArgs
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.proposalError("invalid_argument", ""), nil
	}
	engagement, failure := t.loadEngagement(ctx, args.EngagementID)
	if failure.Payload != nil {
		return failure, nil
	}
	if !engagement.Authorized(t.now()) {
		return t.proposalError("unauthorized", ""), nil
	}
	goal, err := proposalText("goal", args.Goal, assistantActionMaxGoalRunes, true)
	if err != nil || goal == "" {
		return t.proposalError("invalid_argument", ""), nil
	}
	entries, routingJSON, err := canonicalAssistantRouting(args.ModelRouting)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	payload := domain.AssistantRunStartPayload{
		EngagementID: engagement.ID,
		Goal:         goal,
		ModelRouting: routingJSON,
	}
	fields := []domain.AssistantActionField{proposalField("goal", goal)}
	roles := make([]string, 0, len(entries))
	for role := range entries {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	for _, role := range roles {
		entry := entries[role]
		value := fmt.Sprintf("provider_profile_id=%s; model=%s", entry.ProviderProfileID, entry.Model)
		fields = append(fields, proposalField("model_routing."+role, value))
	}
	summary := domain.AssistantActionSummary{
		Complete: true,
		Target:   actionTarget(t, domain.AssistantActionTargetRun, "", goal, ""),
		Fields:   fields,
		Consequences: []string{
			"startsRun", "authorizationWindowApplies", "capsApply", "existingApprovalsApply",
		},
	}
	return t.propose(ctx, domain.AssistantActionRunStart, "run:new:"+engagement.ID, payload, summary)
}

// --- Playbook ---

type assistantPlaybookRunArgs struct {
	EngagementID string            `json:"engagement_id"`
	Playbook     string            `json:"playbook"`
	Version      string            `json:"version"`
	Params       map[string]string `json:"params"`
}

func (t *assistantTools) enabledPlaybook(ctx context.Context, name, version string) (domain.Playbook, agents.AssistantToolResult, error) {
	if t.engine.Playbooks != nil {
		playbook, err := t.engine.Playbooks.GetEnabled(ctx, name, version)
		if err != nil {
			if errors.Is(err, playbooks.ErrPlaybookNotFound) {
				return domain.Playbook{}, t.proposalError("not_found", ""), nil
			}
			if errors.Is(err, playbooks.ErrPlaybookDisabled) {
				return domain.Playbook{}, t.proposalError("invalid_argument", ""), nil
			}
			return domain.Playbook{}, t.proposalError("unavailable", ""), nil
		}
		return playbook, agents.AssistantToolResult{}, nil
	}
	return domain.Playbook{}, t.proposalError("unavailable", ""), nil
}

func (t *assistantTools) proposeRunPlaybook(ctx context.Context, raw json.RawMessage) (agents.AssistantToolResult, error) {
	var args assistantPlaybookRunArgs
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.proposalError("invalid_argument", ""), nil
	}
	engagement, failure := t.loadEngagement(ctx, args.EngagementID)
	if failure.Payload != nil {
		return failure, nil
	}
	if !engagement.Authorized(t.now()) {
		return t.proposalError("unauthorized", ""), nil
	}
	name, err := proposalText("playbook", args.Playbook, assistantActionMaxPlaybook, false)
	if err != nil || name == "" {
		return t.proposalError("invalid_argument", ""), nil
	}
	version, err := proposalText("version", args.Version, assistantActionMaxVersion, false)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	if len(args.Params) > assistantActionMaxParams {
		return t.proposalError("invalid_argument", "params_invalid"), nil
	}
	params := make(map[string]string, len(args.Params))
	for key, value := range args.Params {
		// Do not trim: the schema permits whitespace and trimming would collapse
		// distinct keys such as " port " and "port" into one silently.
		if key != strings.TrimSpace(key) || key == "" || utf8.RuneCountInString(key) > 64 {
			return t.proposalError("invalid_argument", "params_invalid"), nil
		}
		params[key] = value
	}
	if err := playbooks.ValidateRunParams(params); err != nil {
		return t.proposalError("invalid_argument", "params_invalid"), nil
	}
	playbook, failure, err := t.enabledPlaybook(ctx, name, version)
	if err != nil || failure.Payload != nil {
		return failure, err
	}
	spec, err := playbooks.ParseSpec([]byte(playbook.SpecJSON))
	if err != nil {
		return t.proposalError("unavailable", ""), nil
	}
	if err := t.engine.checkPlaybookEnvironment(engagement, spec.Environment); err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	payload := domain.AssistantPlaybookRunPayload{
		EngagementID: engagement.ID,
		Playbook:     playbook.Name,
		Version:      playbook.Version,
		Params:       params,
	}
	fields := []domain.AssistantActionField{
		proposalField("playbook", playbook.Name),
		proposalField("version", playbook.Version),
	}
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		fields = append(fields, proposalField("params."+key, params[key]))
	}
	summary := domain.AssistantActionSummary{
		Complete: true,
		Target:   actionTarget(t, domain.AssistantActionTargetPlaybook, playbook.ID, playbook.Name, t.uiPath("playbook", playbook.ID)),
		Fields:   fields,
		Consequences: []string{
			"startsPlaybook", "authorizationWindowApplies", "capsApply", "existingApprovalsApply",
		},
	}
	targetKey := fmt.Sprintf("playbook:%s:%s:%s", engagement.ID, playbook.Name, playbook.Version)
	return t.propose(ctx, domain.AssistantActionPlaybookRun, targetKey, payload, summary)
}

// --- Report, run control, cleanup ---

type assistantReportArgs struct {
	RunID string `json:"run_id"`
}

func (t *assistantTools) proposeRequestReport(ctx context.Context, raw json.RawMessage) (agents.AssistantToolResult, error) {
	var args assistantReportArgs
	if err := decodeArgs(raw, &args); err != nil || !validID(args.RunID) {
		return t.proposalError("invalid_argument", ""), nil
	}
	run, failure := t.loadRun(ctx, args.RunID)
	if failure.Payload != nil {
		return failure, nil
	}
	payload := domain.AssistantReportRequestPayload{RunID: run.ID}
	summary := domain.AssistantActionSummary{
		Complete: true,
		Target:   actionTarget(t, domain.AssistantActionTargetReport, run.ID, run.Goal, t.uiPath("run", run.ID)),
		Fields: []domain.AssistantActionField{
			proposalField("run_id", run.ID),
			proposalField("goal", run.Goal),
		},
		Consequences: []string{"requestsReport"},
	}
	return t.propose(ctx, domain.AssistantActionReportRequest, "report:"+run.ID, payload, summary)
}

type assistantRunControlArgs struct {
	RunID  string `json:"run_id"`
	Action string `json:"action"`
	Reason string `json:"reason"`
}

func (t *assistantTools) proposeRunControl(ctx context.Context, raw json.RawMessage) (agents.AssistantToolResult, error) {
	var args assistantRunControlArgs
	if err := decodeArgs(raw, &args); err != nil || !validID(args.RunID) {
		return t.proposalError("invalid_argument", ""), nil
	}
	action := strings.ToLower(strings.TrimSpace(args.Action))
	switch action {
	case "pause", "resume", "stop":
	default:
		return t.proposalError("invalid_argument", ""), nil
	}
	reason, err := proposalText("reason", args.Reason, assistantActionMaxReasonRunes, true)
	if err != nil {
		return t.proposalError("invalid_argument", ""), nil
	}
	run, failure := t.loadRun(ctx, args.RunID)
	if failure.Payload != nil {
		return failure, nil
	}
	payload := domain.AssistantRunControlPayload{RunID: run.ID, Action: action, Reason: reason}
	summary := domain.AssistantActionSummary{
		Complete: true,
		Target:   actionTarget(t, domain.AssistantActionTargetRun, run.ID, run.Goal, t.uiPath("run", run.ID)),
		Fields: []domain.AssistantActionField{
			proposalField("run_action", action),
			proposalField("status", string(run.Status)),
			proposalField("reason", reason),
		},
		Consequences: []string{"controlsRun"},
	}
	return t.propose(ctx, domain.AssistantActionRunControl, "run-control:"+run.ID, payload, summary)
}

type assistantCleanupArgs struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	Reason       string `json:"reason"`
}

func (t *assistantTools) proposeCleanup(ctx context.Context, raw json.RawMessage) (agents.AssistantToolResult, error) {
	var args assistantCleanupArgs
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) || !validID(args.RunID) {
		return t.proposalError("invalid_argument", ""), nil
	}
	engagement, failure := t.loadEngagement(ctx, args.EngagementID)
	if failure.Payload != nil {
		return failure, nil
	}
	run, failure := t.loadRun(ctx, args.RunID)
	if failure.Payload != nil {
		return failure, nil
	}
	if run.EngagementID != engagement.ID {
		return t.proposalError("invalid_argument", ""), nil
	}
	reason, err := proposalText("reason", args.Reason, assistantActionMaxReasonRunes, true)
	if err != nil || reason == "" {
		return t.proposalError("invalid_argument", ""), nil
	}
	payload := domain.AssistantCleanupProposePayload{EngagementID: engagement.ID, RunID: run.ID, Reason: reason}
	summary := domain.AssistantActionSummary{
		Complete: true,
		Target:   actionTarget(t, domain.AssistantActionTargetCleanup, run.ID, run.Goal, t.uiPath("run", run.ID)),
		Fields: []domain.AssistantActionField{
			proposalField("engagement_id", engagement.ID),
			proposalField("run_id", run.ID),
			proposalField("reason", reason),
		},
		Consequences: []string{"cleanupAdvisory"},
	}
	return t.propose(ctx, domain.AssistantActionCleanupPropose, "cleanup:"+run.ID, payload, summary)
}

// --- Action reads ---

func (t *assistantTools) actionView(action domain.AssistantAction) map[string]any {
	return map[string]any{
		"action_id":          action.ID,
		"thread_id":          action.ThreadID,
		"request_message_id": action.RequestMessageID,
		"reply_message_id":   action.ReplyMessageID,
		"action_type":        action.ActionType,
		"target_key":         action.TargetKey,
		"status":             action.Status,
		"summary":            json.RawMessage(action.SummaryJSON),
		"result":             json.RawMessage(action.ResultJSON),
		"error_code":         action.ErrorCode,
		"created_at":         action.CreatedAt.UTC(),
		"updated_at":         action.UpdatedAt.UTC(),
		"expires_at":         action.ExpiresAt.UTC(),
		"confirmed_at":       optTime(action.ConfirmedAt),
		"executed_at":        optTime(action.ExecutedAt),
	}
}

func (t *assistantTools) getAssistantAction(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		ActionID string `json:"action_id"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.ActionID) {
		return t.readError("invalid_argument")
	}
	if strings.TrimSpace(t.threadID) == "" {
		return t.readError("unavailable")
	}
	if err := t.engine.Store.ExpireAssistantActions(ctx, t.threadID, t.now()); err != nil {
		return t.readError("unavailable")
	}
	action, err := t.engine.Store.GetAssistantAction(ctx, strings.TrimSpace(args.ActionID))
	if err != nil {
		return t.storeError(err)
	}
	if action.ThreadID != t.threadID {
		return t.readError("not_found")
	}
	return t.readResult(t.actionView(*action))
}

func (t *assistantTools) listAssistantActions(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		Status string `json:"status"`
		Limit  *int   `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	if strings.TrimSpace(t.threadID) == "" {
		return t.readError("unavailable")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	var statuses []string
	for _, status := range strings.Split(args.Status, ",") {
		status = strings.TrimSpace(status)
		if status == "" {
			continue
		}
		if !domain.ValidAssistantActionStatus(status) {
			return t.readError("invalid_argument")
		}
		statuses = append(statuses, status)
	}
	if err := t.engine.Store.ExpireAssistantActions(ctx, t.threadID, t.now()); err != nil {
		return t.readError("unavailable")
	}
	rows, err := t.engine.Store.ListAssistantActionsByThread(ctx, t.threadID, statuses, limit)
	if err != nil {
		return t.storeError(err)
	}
	items := make([]any, 0, len(rows))
	seen := make(map[string]bool, len(rows))
	for _, action := range rows {
		if seen[action.ID] {
			continue
		}
		seen[action.ID] = true
		items = append(items, t.actionView(action))
	}
	return t.readList(items, nil)
}
