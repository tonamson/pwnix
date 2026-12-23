package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/inteltools"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// H4 U8 chain read integration: safe, bounded, engagement-scoped read-only
// agent tools exposed through the shared internal tool registry. Chain
// proposals remain worker AgentReport JSON only (never a chain_propose tool),
// chain_analysis stays the U8 experiment node kind, and verification/rejection
// remain U8 Task 5/7 shared-approval/operator surfaces (no chain_write/verify
// agent tool and no new approval kind).
const (
	ToolChainList = "chain_list"
	ToolChainGet  = "chain_get"
)

const (
	chainReadMaxArgsBytes   = 4096
	chainReadDefaultLimit   = 20
	chainReadMaxLimit       = 50
	chainReadMaxSteps       = 50
	chainReadMaxMembers     = 20
	chainReadMaxEvidenceIDs = 20
	chainReadMaxPrereqs     = 20
)

const chainReadIDSchema = `{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}`

const chainListSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id"],"properties":{"engagement_id":` + chainReadIDSchema + `,"run_id":` + chainReadIDSchema + `,"finding_id":` + chainReadIDSchema + `,"status":{"type":"string","enum":["candidate","verified","rejected"]},"limit":{"type":"integer","minimum":1,"maximum":50}}}`

const chainGetSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id","chain_id"],"properties":{"engagement_id":` + chainReadIDSchema + `,"chain_id":` + chainReadIDSchema + `}}`

var (
	errChainReadNotFound = errors.New("not found")
	errChainReadFailed   = errors.New("read failed")
)

func chainReadRoles() []string {
	return []string{
		agents.RoleRecon,
		agents.RoleAnalyst,
		agents.RoleExploit,
		agents.RoleVerifier,
		agents.RoleReporter,
		agents.RoleCurator,
		agents.RoleCodeAnalyst,
		agents.RoleVulnResearcher,
		agents.RoleExploitDev,
		agents.RolePOCVerifier,
	}
}

func chainReadRoleAllowed(role string) bool {
	for _, allowed := range chainReadRoles() {
		if role == allowed {
			return true
		}
	}
	return false
}

func chainReadPolicyMeta(name string) policy.ToolMeta {
	return policy.ToolMeta{
		Name:             name,
		Pack:             "",
		Class:            policy.ClassInternal,
		Risk:             "low",
		RequiresApproval: false,
		NetworkMode:      "local",
		ApprovalClass:    "recon",
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": "recon"},
	}
}

func chainListSpec() InternalToolSpec {
	return InternalToolSpec{
		Name: ToolChainList,
		Description: "List bounded, engagement-scoped U8 finding chains with status, chain/proposed severity, member finding IDs and " +
			"verification record reference presence. Read-only local control-plane tool; never returns raw evidence bytes, artifacts, OAST tokens or secrets, and never proposes, verifies, rejects or mutates chains.",
		Roles:             chainReadRoles(),
		AllowedRoles:      chainReadRoles(),
		Schema:            json.RawMessage(chainListSchema),
		GateMode:          GateModeReadonlyLocal,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		NetworkMode:       "local",
		CapMetric:         "",
		PlannerSelectable: true,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return chainReadPolicyMeta(ToolChainList), nil
		},
		Validate: validateChainListArgs,
		Sanitize: sanitizeChainReadArgs,
		Execute:  executeChainListTool,
	}
}

func chainGetSpec() InternalToolSpec {
	return InternalToolSpec{
		Name: ToolChainGet,
		Description: "Read one bounded, engagement-scoped U8 finding chain detail (steps, member findings, same-engagement evidence IDs, " +
			"status, severities and verification record references only). Read-only local control-plane tool; never returns raw evidence bytes, artifacts, OAST tokens or secrets, and never verifies, rejects or mutates chains.",
		Roles:             chainReadRoles(),
		AllowedRoles:      chainReadRoles(),
		Schema:            json.RawMessage(chainGetSchema),
		GateMode:          GateModeReadonlyLocal,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		NetworkMode:       "local",
		CapMetric:         "",
		PlannerSelectable: true,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return chainReadPolicyMeta(ToolChainGet), nil
		},
		Validate: validateChainGetArgs,
		Sanitize: sanitizeChainReadArgs,
		Execute:  executeChainGetTool,
	}
}

func init() {
	for _, spec := range []InternalToolSpec{chainListSpec(), chainGetSpec()} {
		if err := RegisterInternalTool(spec); err != nil {
			panic(fmt.Sprintf("engine: register %s internal tool: %v", spec.Name, err))
		}
	}
}

// --- strict argument validation -------------------------------------------

type chainListArgs struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id,omitempty"`
	FindingID    string `json:"finding_id,omitempty"`
	Status       string `json:"status,omitempty"`
	Limit        *int   `json:"limit,omitempty"`
}

type chainGetArgs struct {
	EngagementID string `json:"engagement_id"`
	ChainID      string `json:"chain_id"`
}

func decodeChainReadArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("arguments are required")
	}
	if len(trimmed) > chainReadMaxArgsBytes {
		return errors.New("arguments exceed 4KiB")
	}
	if trimmed[0] != '{' {
		return errors.New("arguments must be a JSON object")
	}
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawFields); err != nil {
		return err
	}
	for field, value := range rawFields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("%s must not be null", field)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return err
	}
	return nil
}

func validateChainReadID(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if !validListAvailableEngagementID(value) {
		return fmt.Errorf("%s is invalid", field)
	}
	return nil
}

func validateChainListArgs(raw json.RawMessage) (json.RawMessage, error) {
	var args chainListArgs
	if err := decodeChainReadArgs(raw, &args); err != nil {
		return nil, fmt.Errorf("chain_list args: %w", err)
	}
	if err := validateChainReadID("engagement_id", args.EngagementID, true); err != nil {
		return nil, err
	}
	if err := validateChainReadID("run_id", args.RunID, false); err != nil {
		return nil, err
	}
	if err := validateChainReadID("finding_id", args.FindingID, false); err != nil {
		return nil, err
	}
	switch args.Status {
	case "", domain.FindingChainStatusCandidate, domain.FindingChainStatusVerified, domain.FindingChainStatusRejected:
	default:
		return nil, errors.New("status must be candidate, verified or rejected")
	}
	limit := chainReadDefaultLimit
	if args.Limit != nil {
		limit = *args.Limit
	}
	if limit < 1 || limit > chainReadMaxLimit {
		return nil, fmt.Errorf("limit must be between 1 and %d", chainReadMaxLimit)
	}
	args.Limit = &limit
	return json.Marshal(args)
}

func validateChainGetArgs(raw json.RawMessage) (json.RawMessage, error) {
	var args chainGetArgs
	if err := decodeChainReadArgs(raw, &args); err != nil {
		return nil, fmt.Errorf("chain_get args: %w", err)
	}
	if err := validateChainReadID("engagement_id", args.EngagementID, true); err != nil {
		return nil, err
	}
	if err := validateChainReadID("chain_id", args.ChainID, true); err != nil {
		return nil, err
	}
	return json.Marshal(args)
}

func sanitizeChainReadArgs(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	return append(json.RawMessage(nil), canonical...), nil
}

// --- redaction / bounded output views ------------------------------------

type chainReadSummaryView struct {
	ChainID                   string   `json:"chain_id"`
	EngagementID              string   `json:"engagement_id"`
	RunID                     string   `json:"run_id"`
	Title                     string   `json:"title"`
	Status                    string   `json:"status"`
	ChainSeverity             string   `json:"chain_severity"`
	ProposedSeverity          string   `json:"proposed_severity,omitempty"`
	MemberFindingIDs          []string `json:"member_finding_ids"`
	VerificationRecordPresent bool     `json:"verification_record_present"`
	VerificationArtifactID    string   `json:"verification_artifact_id,omitempty"`
	ApprovalID                string   `json:"approval_id,omitempty"`
	CreatedAt                 string   `json:"created_at"`
	UpdatedAt                 string   `json:"updated_at"`
}

type chainReadStepView struct {
	StepID      string   `json:"step_id"`
	Seq         int      `json:"seq"`
	FindingID   string   `json:"finding_id"`
	StepRole    string   `json:"step_role"`
	Description string   `json:"description"`
	EvidenceIDs []string `json:"evidence_ids"`
}

type chainReadMemberView struct {
	FindingID          string   `json:"finding_id"`
	Title              string   `json:"title"`
	Status             string   `json:"status"`
	Severity           string   `json:"severity"`
	VerificationPolicy string   `json:"verification_policy"`
	EvidenceIDs        []string `json:"evidence_ids"`
}

type chainReadVerificationView struct {
	Present                 bool     `json:"present"`
	Valid                   bool     `json:"valid,omitempty"`
	Mode                    string   `json:"mode,omitempty"`
	DemonstratedSeverity    string   `json:"demonstrated_severity,omitempty"`
	VerifiedBy              string   `json:"verified_by,omitempty"`
	VerifiedAt              string   `json:"verified_at,omitempty"`
	ApprovalID              string   `json:"approval_id,omitempty"`
	ConsumedRef             string   `json:"consumed_ref,omitempty"`
	MemberFindingIDs        []string `json:"member_finding_ids,omitempty"`
	ReplayPOCRunIDs         []string `json:"replay_poc_run_ids,omitempty"`
	ReplayArtifactIDs       []string `json:"replay_artifact_ids,omitempty"`
	EvidenceIDs             []string `json:"evidence_ids,omitempty"`
	ReproductionArtifactIDs []string `json:"reproduction_artifact_ids,omitempty"`
}

type chainReadDetailView struct {
	chainReadSummaryView
	Summary            string                     `json:"summary,omitempty"`
	Prerequisites      []string                   `json:"prerequisites"`
	Steps              []chainReadStepView        `json:"steps"`
	Members            []chainReadMemberView      `json:"members"`
	VerificationRecord *chainReadVerificationView `json:"verification_record,omitempty"`
}

type chainReadDetail struct {
	Summary          chainReadSummaryView
	Prerequisites    []string
	Steps            []chainReadStepView
	Members          []chainReadMemberView
	Verification     *chainReadVerificationView
	MemberFindingIDs []string
}

type chainListResponse struct {
	Trust        string                 `json:"trust"`
	EngagementID string                 `json:"engagement_id"`
	Count        int                    `json:"count"`
	Truncated    bool                   `json:"truncated"`
	Chains       []chainReadSummaryView `json:"chains"`
}

type chainGetResponse struct {
	Trust        string              `json:"trust"`
	EngagementID string              `json:"engagement_id"`
	Chain        chainReadDetailView `json:"chain"`
}

func sanitizeChainReadText(red *vault.Redactor, raw string, maxRunes int) string {
	out := inteltools.RedactText(raw)
	if red != nil {
		out = red.RedactString(out)
	}
	out = strings.ToValidUTF8(out, "")
	var b strings.Builder
	b.Grow(len(out))
	for _, r := range out {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out = strings.TrimSpace(b.String())
	if maxRunes > 0 {
		runes := []rune(out)
		if len(runes) > maxRunes {
			out = strings.TrimSpace(string(runes[:maxRunes]))
		}
	}
	return out
}

func sanitizeChainReadID(red *vault.Redactor, raw string) string {
	return sanitizeChainReadText(red, strings.TrimSpace(raw), 128)
}

// --- authorization / loaders ---------------------------------------------

func requireChainReadEngine(ctx context.Context, name string) (*Engine, error) {
	eng := internalToolEngine(ctx)
	if eng == nil || eng.Store == nil {
		return nil, fmt.Errorf("%s: engine store is not configured", name)
	}
	return eng, nil
}

func authorizeChainReadEngagement(ctx context.Context, eng *Engine, toolName, requestEngagement, argsEngagement string) error {
	if strings.TrimSpace(requestEngagement) == "" || argsEngagement != requestEngagement {
		return fmt.Errorf("%s: access denied", toolName)
	}
	engagement, err := eng.Store.GetEngagement(ctx, argsEngagement)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%s: access denied", toolName)
		}
		return fmt.Errorf("%s: read failed", toolName)
	}
	if engagement == nil || !engagement.Authorized(eng.now()) {
		return fmt.Errorf("%s: access denied", toolName)
	}
	return nil
}

func chainReadStoreError(toolName string, err error) error {
	if err == nil || errors.Is(err, store.ErrNotFound) || errors.Is(err, errChainReadNotFound) {
		return fmt.Errorf("%s: %w", toolName, errChainReadNotFound)
	}
	return fmt.Errorf("%s: %w", toolName, errChainReadFailed)
}

func chainReadRoleCheck(toolName string, req InternalToolRequest) error {
	if !chainReadRoleAllowed(strings.TrimSpace(req.Role)) {
		return fmt.Errorf("%s: role is not allowed", toolName)
	}
	return nil
}

func collectJSONStrings(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, child := range x {
			collectJSONStrings(child, out)
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectJSONStrings(x[k], out)
		}
	}
}

// extractChainReadEvidenceIDs returns only same-engagement evidence IDs that
// actually appear in the stored step evidence reference JSON. Free-text step
// evidence is never echoed verbatim, preventing cross-engagement evidence ID
// or raw evidence text leakage.
func extractChainReadEvidenceIDs(raw string, known map[string]bool, red *vault.Redactor) []string {
	trimmed := strings.TrimSpace(raw)
	out := []string{}
	if trimmed == "" || trimmed == "null" {
		return out
	}
	var value any
	if err := json.Unmarshal([]byte(trimmed), &value); err != nil {
		return out
	}
	var stringsFound []string
	collectJSONStrings(value, &stringsFound)
	seen := map[string]bool{}
	for _, s := range stringsFound {
		candidates := []string{s}
		for _, split := range strings.FieldsFunc(s, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			candidates = append(candidates, split)
		}
		for _, candidate := range candidates {
			id := sanitizeChainReadID(red, candidate)
			if id == "" || !known[id] || seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
			if len(out) >= chainReadMaxEvidenceIDs {
				return out
			}
		}
	}
	return out
}

func parseChainReadPrerequisites(raw string, red *vault.Redactor) []string {
	out := []string{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return out
	}
	var values []string
	if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
		return out
	}
	for _, v := range values {
		clean := sanitizeChainReadText(red, v, 200)
		if clean == "" {
			continue
		}
		out = append(out, clean)
		if len(out) >= chainReadMaxPrereqs {
			break
		}
	}
	return out
}

func stringFieldFromMap(m map[string]any, key string) string {
	v, ok := m[key].(string)
	if !ok {
		return ""
	}
	return v
}

func stringListFieldFromMap(m map[string]any, key string) []string {
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func filterChainReadIDList(red *vault.Redactor, raw []string, allowed map[string]bool, max int) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, item := range raw {
		id := sanitizeChainReadID(red, item)
		if id == "" || seen[id] {
			continue
		}
		if allowed != nil && !allowed[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if max > 0 && len(out) >= max {
			break
		}
	}
	return out
}

func parseChainReadVerification(chain domain.FindingChain, memberSet, evidenceSet map[string]bool, red *vault.Redactor) *chainReadVerificationView {
	raw := strings.TrimSpace(chain.VerificationRecordJSON)
	if raw == "" || raw == "{}" || raw == "null" {
		return nil
	}
	view := &chainReadVerificationView{Present: true}
	var record map[string]any
	if err := json.Unmarshal([]byte(raw), &record); err != nil || record == nil {
		return view
	}
	view.Valid = true
	view.Mode = sanitizeChainReadText(red, stringFieldFromMap(record, "mode"), 64)
	view.DemonstratedSeverity = sanitizeChainReadText(red, stringFieldFromMap(record, "demonstrated_severity"), 32)
	view.VerifiedBy = sanitizeChainReadText(red, stringFieldFromMap(record, "verified_by"), 200)
	view.VerifiedAt = sanitizeChainReadText(red, stringFieldFromMap(record, "verified_at"), 64)
	view.ApprovalID = sanitizeChainReadID(red, stringFieldFromMap(record, "approval_id"))
	view.ConsumedRef = sanitizeChainReadText(red, stringFieldFromMap(record, "consumed_ref"), 200)
	view.MemberFindingIDs = filterChainReadIDList(red, stringListFieldFromMap(record, "member_finding_ids"), memberSet, chainReadMaxMembers)
	view.ReplayPOCRunIDs = filterChainReadIDList(red, stringListFieldFromMap(record, "replay_poc_run_ids"), nil, chainReadMaxMembers)
	view.ReplayArtifactIDs = filterChainReadIDList(red, stringListFieldFromMap(record, "replay_artifact_ids"), nil, chainReadMaxMembers)
	view.EvidenceIDs = filterChainReadIDList(red, stringListFieldFromMap(record, "evidence_ids"), evidenceSet, chainReadMaxEvidenceIDs)
	view.ReproductionArtifactIDs = filterChainReadIDList(red, stringListFieldFromMap(record, "reproduction_artifact_ids"), nil, chainReadMaxMembers)
	return view
}

func loadChainReadDetail(ctx context.Context, eng *Engine, chain domain.FindingChain, red *vault.Redactor) (chainReadDetail, error) {
	var detail chainReadDetail
	// Chain row ownership and optional run ownership fail closed.
	if strings.TrimSpace(chain.ID) == "" || strings.TrimSpace(chain.EngagementID) == "" {
		return detail, errChainReadNotFound
	}
	if strings.TrimSpace(chain.RunID) != "" {
		run, err := eng.Store.GetRun(ctx, chain.RunID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return detail, errChainReadNotFound
			}
			return detail, errChainReadFailed
		}
		if run == nil || run.EngagementID != chain.EngagementID {
			return detail, errChainReadNotFound
		}
	}
	steps, err := eng.Store.ListFindingChainSteps(ctx, chain.ID)
	if err != nil {
		return detail, errChainReadFailed
	}
	if len(steps) > chainReadMaxSteps {
		return detail, errChainReadNotFound
	}
	memberSeen := map[string]bool{}
	memberIDs := make([]string, 0)
	for _, step := range steps {
		id := strings.TrimSpace(step.FindingID)
		if id == "" || memberSeen[id] {
			continue
		}
		memberSeen[id] = true
		memberIDs = append(memberIDs, id)
	}
	if len(memberIDs) > chainReadMaxMembers {
		return detail, errChainReadNotFound
	}
	findings, err := eng.Store.ListFindingsByIDs(ctx, memberIDs)
	if err != nil {
		return detail, errChainReadFailed
	}
	if len(findings) != len(memberIDs) {
		return detail, errChainReadNotFound
	}
	findingByID := make(map[string]domain.Finding, len(findings))
	for _, f := range findings {
		if f.EngagementID != chain.EngagementID {
			return detail, errChainReadNotFound
		}
		if chain.RunID != "" && f.RunID != chain.RunID {
			return detail, errChainReadNotFound
		}
		findingByID[f.ID] = f
	}
	for _, id := range memberIDs {
		if _, ok := findingByID[id]; !ok {
			return detail, errChainReadNotFound
		}
	}
	evidenceSet := map[string]bool{}
	members := make([]chainReadMemberView, 0, len(memberIDs))
	sortedMemberIDs := append([]string{}, memberIDs...)
	sort.Strings(sortedMemberIDs)
	for _, id := range sortedMemberIDs {
		f := findingByID[id]
		evs, err := eng.Store.ListEvidenceByFinding(ctx, id)
		if err != nil {
			return detail, errChainReadFailed
		}
		ids := make([]string, 0, len(evs))
		seenEv := map[string]bool{}
		for _, ev := range evs {
			if ev.EngagementID != chain.EngagementID {
				continue
			}
			evID := sanitizeChainReadID(red, ev.ID)
			if evID == "" || seenEv[evID] {
				continue
			}
			seenEv[evID] = true
			evidenceSet[evID] = true
			ids = append(ids, evID)
			if len(ids) >= chainReadMaxEvidenceIDs {
				break
			}
		}
		members = append(members, chainReadMemberView{
			FindingID:          sanitizeChainReadID(red, f.ID),
			Title:              sanitizeChainReadText(red, f.Title, 255),
			Status:             sanitizeChainReadText(red, string(f.Status), 32),
			Severity:           sanitizeChainReadText(red, string(f.Severity), 32),
			VerificationPolicy: sanitizeChainReadText(red, string(domain.EffectiveVerificationPolicy(f.VerificationPolicy)), 32),
			EvidenceIDs:        append([]string{}, ids...),
		})
	}
	stepViews := make([]chainReadStepView, 0, len(steps))
	for _, step := range steps {
		stepViews = append(stepViews, chainReadStepView{
			StepID:      sanitizeChainReadID(red, step.ID),
			Seq:         step.Seq,
			FindingID:   sanitizeChainReadID(red, step.FindingID),
			StepRole:    sanitizeChainReadText(red, step.StepRole, 64),
			Description: sanitizeChainReadText(red, step.Description, 1000),
			EvidenceIDs: extractChainReadEvidenceIDs(step.EvidenceRefJSON, evidenceSet, red),
		})
	}
	verification := parseChainReadVerification(chain, memberSeen, evidenceSet, red)
	summary := chainReadSummaryView{
		ChainID:                   sanitizeChainReadID(red, chain.ID),
		EngagementID:              sanitizeChainReadID(red, chain.EngagementID),
		RunID:                     sanitizeChainReadID(red, chain.RunID),
		Title:                     sanitizeChainReadText(red, chain.Title, 255),
		Status:                    sanitizeChainReadText(red, chain.Status, 32),
		ChainSeverity:             sanitizeChainReadText(red, string(chain.ChainSeverity), 32),
		ProposedSeverity:          sanitizeChainReadText(red, string(chain.ProposedSeverity), 32),
		MemberFindingIDs:          append([]string{}, sortedMemberIDs...),
		VerificationRecordPresent: verification != nil,
		VerificationArtifactID:    sanitizeChainReadID(red, chain.VerificationArtifactID),
		ApprovalID:                sanitizeChainReadID(red, chain.ApprovalID),
		CreatedAt:                 chain.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
		UpdatedAt:                 chain.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z"),
	}
	detail = chainReadDetail{
		Summary:          summary,
		Prerequisites:    parseChainReadPrerequisites(chain.PrerequisitesJSON, red),
		Steps:            stepViews,
		Members:          members,
		Verification:     verification,
		MemberFindingIDs: sortedMemberIDs,
	}
	if detail.Prerequisites == nil {
		detail.Prerequisites = []string{}
	}
	if detail.Steps == nil {
		detail.Steps = []chainReadStepView{}
	}
	if detail.Members == nil {
		detail.Members = []chainReadMemberView{}
	}
	return detail, nil
}

func chainReadDetailViewOf(detail chainReadDetail, chain domain.FindingChain, red *vault.Redactor) chainReadDetailView {
	members := make([]chainReadMemberView, len(detail.Members))
	for i, m := range detail.Members {
		m.EvidenceIDs = append([]string{}, m.EvidenceIDs...)
		members[i] = m
	}
	steps := make([]chainReadStepView, len(detail.Steps))
	for i, s := range detail.Steps {
		s.EvidenceIDs = append([]string{}, s.EvidenceIDs...)
		steps[i] = s
	}
	prereqs := append([]string{}, detail.Prerequisites...)
	return chainReadDetailView{
		chainReadSummaryView: detail.Summary,
		Summary:              sanitizeChainReadText(red, chain.Summary, 2000),
		Prerequisites:        prereqs,
		Steps:                steps,
		Members:              members,
		VerificationRecord:   detail.Verification,
	}
}

// --- executors ------------------------------------------------------------

func executeChainListTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	if err := chainReadRoleCheck(ToolChainList, req); err != nil {
		return InternalToolResult{}, err
	}
	eng, err := requireChainReadEngine(ctx, ToolChainList)
	if err != nil {
		return InternalToolResult{}, err
	}
	canonical, err := validateChainListArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return InternalToolResult{}, err
	}
	var args chainListArgs
	if err := json.Unmarshal(canonical, &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("%s: invalid arguments", ToolChainList)
	}
	if err := authorizeChainReadEngagement(ctx, eng, ToolChainList, strings.TrimSpace(req.EngagementID), args.EngagementID); err != nil {
		return InternalToolResult{}, err
	}
	if args.RunID != "" {
		run, err := eng.Store.GetRun(ctx, args.RunID)
		if err != nil || run == nil || run.EngagementID != args.EngagementID {
			return InternalToolResult{}, chainReadStoreError(ToolChainList, err)
		}
	}
	if args.FindingID != "" {
		finding, err := eng.Store.GetFinding(ctx, args.FindingID)
		if err != nil || finding == nil || finding.EngagementID != args.EngagementID {
			return InternalToolResult{}, chainReadStoreError(ToolChainList, err)
		}
	}
	all, err := eng.Store.ListFindingChainsByEngagement(ctx, args.EngagementID)
	if err != nil {
		return InternalToolResult{}, chainReadStoreError(ToolChainList, err)
	}
	red := eng.effectiveRedactor()
	filtered := make([]chainReadSummaryView, 0, len(all))
	for _, chain := range all {
		if chain.EngagementID != args.EngagementID {
			continue
		}
		if args.RunID != "" && chain.RunID != args.RunID {
			continue
		}
		if args.Status != "" && chain.Status != args.Status {
			continue
		}
		detail, derr := loadChainReadDetail(ctx, eng, chain, red)
		if derr != nil {
			return InternalToolResult{}, chainReadStoreError(ToolChainList, derr)
		}
		if args.FindingID != "" {
			member := false
			for _, id := range detail.MemberFindingIDs {
				if id == args.FindingID {
					member = true
					break
				}
			}
			if !member {
				continue
			}
		}
		filtered = append(filtered, detail.Summary)
	}
	total := len(filtered)
	limit := chainReadDefaultLimit
	if args.Limit != nil {
		limit = *args.Limit
	}
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	if filtered == nil {
		filtered = []chainReadSummaryView{}
	}
	response := chainListResponse{
		Trust:        "untrusted",
		EngagementID: args.EngagementID,
		Count:        len(filtered),
		Truncated:    total > len(filtered),
		Chains:       filtered,
	}
	output, err := json.Marshal(response)
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("%s: encode result failed", ToolChainList)
	}
	if len(output) > maxInternalToolOutputBytes {
		return InternalToolResult{}, fmt.Errorf("%s: bounded response exceeds output cap", ToolChainList)
	}
	return InternalToolResult{Output: string(output)}, nil
}

func executeChainGetTool(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
	if err := chainReadRoleCheck(ToolChainGet, req); err != nil {
		return InternalToolResult{}, err
	}
	eng, err := requireChainReadEngine(ctx, ToolChainGet)
	if err != nil {
		return InternalToolResult{}, err
	}
	canonical, err := validateChainGetArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return InternalToolResult{}, err
	}
	var args chainGetArgs
	if err := json.Unmarshal(canonical, &args); err != nil {
		return InternalToolResult{}, fmt.Errorf("%s: invalid arguments", ToolChainGet)
	}
	if err := authorizeChainReadEngagement(ctx, eng, ToolChainGet, strings.TrimSpace(req.EngagementID), args.EngagementID); err != nil {
		return InternalToolResult{}, err
	}
	chain, err := eng.Store.GetFindingChain(ctx, args.ChainID)
	if err != nil || chain == nil || chain.EngagementID != args.EngagementID {
		return InternalToolResult{}, chainReadStoreError(ToolChainGet, err)
	}
	red := eng.effectiveRedactor()
	detail, err := loadChainReadDetail(ctx, eng, *chain, red)
	if err != nil {
		return InternalToolResult{}, chainReadStoreError(ToolChainGet, err)
	}
	response := chainGetResponse{
		Trust:        "untrusted",
		EngagementID: args.EngagementID,
		Chain:        chainReadDetailViewOf(detail, *chain, red),
	}
	output, err := json.Marshal(response)
	if err != nil {
		return InternalToolResult{}, fmt.Errorf("%s: encode result failed", ToolChainGet)
	}
	if len(output) > maxInternalToolOutputBytes {
		return InternalToolResult{}, fmt.Errorf("%s: bounded response exceeds output cap", ToolChainGet)
	}
	return InternalToolResult{Output: string(output)}, nil
}
