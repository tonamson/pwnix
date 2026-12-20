// Package v4contract records the post-V3 baseline contract consumed by the
// Pwnix V4 mobile/desktop/game-IAP workstream and verifies it against a real
// migrated store. It intentionally contains no V4 schema or runtime adapter
// implementation: Task 1 gates and pins only.
package v4contract

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"pwnix/internal/agents"
	"pwnix/internal/campaign"
	"pwnix/internal/engine"
	"pwnix/internal/store"
)

// Stable contract error codes. These mirror the canonical platform error codes
// owned by V4 Task 2 without creating internal/platform ahead of Task 2.
const (
	CodeV3ContractMissing    = "v3_contract_missing"
	CodeREAVersionUnverified = "rea_version_unverified"
	CodeREANodeUnsupported   = "rea_node_unsupported"
)

// Pinned runtime values required by the V4 REA contract.
const (
	PinnedREAVersion  = "7.1.0"
	PinnedNodeVersion = "24.22.1"
	PinnedImageRef    = "pwnix-tools-rea:local"
)

// Baseline snapshot values recorded on main at V4 Task 1 execution.
const (
	LatestAppliedMigration = "00024_engagement_test_type.sql"
	NextV4Migration        = "00025_v4_mobile_desktop.sql"
)

// Error is a contract failure carrying a stable machine-readable code and the
// exact missing table/symbol when applicable. V4 Task 2 introduces the full
// canonical platform error type; until then this small local type keeps Task 1
// independently compilable.
type Error struct {
	Code   string
	Symbol string
	Detail string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Code == CodeV3ContractMissing {
		return e.Code + ": " + e.Symbol
	}
	if e.Detail != "" {
		return e.Code + ": " + e.Detail
	}
	if e.Symbol != "" {
		return e.Code + ": " + e.Symbol
	}
	return e.Code
}

// ErrorCode implements the coded-error interface consumed by platform.Code so
// Task 1 contract errors interoperate with the canonical V4 platform package.
func (e *Error) ErrorCode() string {
	if e == nil {
		return ""
	}
	return e.Code
}

// Code returns the stable contract error code from err, or "" when err is nil
// or not a v4contract error. It mirrors platform.Code for Task 1 callers.
func Code(err error) string {
	if err == nil {
		return ""
	}
	var contractErr *Error
	if errors.As(err, &contractErr) {
		return contractErr.Code
	}
	return ""
}

func contractMissing(symbol string) error {
	return &Error{Code: CodeV3ContractMissing, Symbol: symbol}
}

// Baseline is the post-V3 baseline contract that V4 must preserve and extend.
type Baseline struct {
	LatestMigration string   // actual applied max migration at Task 1 execution
	V4Migration     string   // next free migration number assigned to V4
	Tables          []string // V3 campaign tables V4 extends/consumes
	Roles           []string // worker roles, including rea_analyst
	Skills          []string // immutable core, shared doctrines and rea_analyst
	Routes          []string // existing /api/v1 route conventions V4 consumes
}

// CurrentBaseline returns a fresh copy of the recorded post-V3 baseline.
func CurrentBaseline() Baseline {
	return Baseline{
		LatestMigration: LatestAppliedMigration,
		V4Migration:     NextV4Migration,
		Tables: []string{
			"campaign_states",
			"campaign_briefs",
			"campaign_plans",
			"campaign_coverage_items",
			"campaign_labs",
			"campaign_triggers",
		},
		Roles: []string{
			agents.RoleRecon,
			agents.RoleAnalyst,
			agents.RoleExploit,
			agents.RoleVerifier,
			agents.RoleLabReplay,
			agents.RoleREAAnalyst,
		},
		Skills: []string{
			"core",
			"shared/role-boundaries",
			"shared/impact-escalation",
			"shared/lab-opsec",
			"shared/reverse-engineering",
			"shared/evidence-capture",
			agents.RoleREAAnalyst,
		},
		Routes: []string{
			"/api/v1/engagements/{id}/policy/campaign",
			"/api/v1/engagements/{id}/lab/services",
			"/api/v1/engagements/{id}/lab/services/{serviceID}/actions",
			"/api/v1/approvals",
			"/api/v1/artifacts/{id}",
			"/api/v1/artifacts/{id}/content",
			"/api/v1/findings/{id}/evidence",
			"/api/v1/settings/lab",
			"/api/v1/settings/rate-limits",
			"/api/v1/settings/oast",
		},
	}
}

// Pins is the Task 1 REA runtime pin contract. Exact versions are mandatory;
// empty, mismatched or "latest" values fail closed.
type Pins struct {
	REAVersion  string
	NodeVersion string
	ImageRef    string
}

// ValidatePins enforces the pinned REA 7.1.0 / Node 24.22.1 /
// pwnix-tools-rea:local contract. Unverified REA or image pins return
// rea_version_unverified; unsupported Node pins return rea_node_unsupported.
func ValidatePins(pins Pins) error {
	rea := strings.TrimSpace(pins.REAVersion)
	if rea == "" || strings.EqualFold(rea, "latest") || rea != PinnedREAVersion {
		return &Error{
			Code:   CodeREAVersionUnverified,
			Symbol: "rea_version",
			Detail: fmt.Sprintf("expected REA %s, got %q", PinnedREAVersion, pins.REAVersion),
		}
	}
	node := strings.TrimSpace(pins.NodeVersion)
	if node == "" || strings.EqualFold(node, "latest") || node != PinnedNodeVersion {
		return &Error{
			Code:   CodeREANodeUnsupported,
			Symbol: "node_version",
			Detail: fmt.Sprintf("expected Node %s, got %q", PinnedNodeVersion, pins.NodeVersion),
		}
	}
	image := strings.TrimSpace(pins.ImageRef)
	if image == "" || strings.EqualFold(image, "latest") ||
		strings.HasSuffix(strings.ToLower(image), ":latest") || image != PinnedImageRef {
		return &Error{
			Code:   CodeREAVersionUnverified,
			Symbol: "image_ref",
			Detail: fmt.Sprintf("expected image %s, got %q", PinnedImageRef, pins.ImageRef),
		}
	}
	return nil
}

type symbolCheck struct {
	name string
	ok   func() bool
}

func methodExists(target any, method string) bool {
	t := reflect.TypeOf(target)
	if t == nil {
		return false
	}
	_, ok := t.MethodByName(method)
	return ok
}

func interfaceExists(target any) bool {
	t := reflect.TypeOf(target)
	if t == nil || t.Kind() != reflect.Ptr {
		return false
	}
	return t.Elem().Kind() == reflect.Interface
}

func structOrPtrExists(target any) bool {
	t := reflect.TypeOf(target)
	if t == nil {
		return false
	}
	if t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	return t.Kind() == reflect.Struct
}

// CheckV3 verifies that the V3 campaign stack V4 builds on has landed: the
// required campaign tables exist in the migrated SQLite store, the worker
// roles and embedded skills (including rea_analyst) load through the V3
// accessors, and the V3 campaign/coverage/lab/notify engine symbols exist.
// Any missing contract fails with "v3_contract_missing: <symbol>".
func CheckV3(ctx context.Context, st *store.Store) error {
	if st == nil || st.DB() == nil {
		return contractMissing("store")
	}
	baseline := CurrentBaseline()

	for _, table := range baseline.Tables {
		var found string
		err := st.DB().QueryRowContext(ctx,
			`SELECT name FROM sqlite_master WHERE type='table' AND name = ? LIMIT 1`, table).Scan(&found)
		if errors.Is(err, sql.ErrNoRows) {
			return contractMissing(table)
		}
		if err != nil {
			return fmt.Errorf("v4contract: check V3 table %s: %w", table, err)
		}
		if found != table {
			return contractMissing(table)
		}
	}

	for _, role := range baseline.Roles {
		if !agents.ValidWorkerRole(role) {
			return contractMissing(role)
		}
	}
	if agents.RoleREAAnalyst != "rea_analyst" || !agents.ValidWorkerRole("rea_analyst") {
		return contractMissing("rea_analyst")
	}

	if err := checkSkills(); err != nil {
		return err
	}
	if err := checkSymbols(st); err != nil {
		return err
	}
	if err := checkRoutes(baseline.Routes); err != nil {
		return err
	}
	return nil
}

func checkSkills() error {
	table := agents.EmbeddedSkills()
	roleSkill, err := agents.RoleSkill(agents.RoleREAAnalyst)
	if err != nil || roleSkill.Role != agents.RoleREAAnalyst ||
		strings.TrimSpace(roleSkill.Content) == "" || len(roleSkill.Hash) != 64 {
		return contractMissing(agents.RoleREAAnalyst)
	}

	const coreSentinel = "v4-contract-core-sentinel"
	const schemaSentinel = "v4-contract-schema-sentinel"
	prompt, _, err := agents.ComposeSystemPrompt(agents.RoleREAAnalyst, coreSentinel, schemaSentinel)
	if err != nil || !strings.HasPrefix(prompt, coreSentinel) ||
		!strings.HasSuffix(prompt, schemaSentinel) {
		return contractMissing("core")
	}

	lastIdx := -1
	for _, skillName := range CurrentBaseline().Skills {
		if skillName == "core" {
			continue
		}
		skill, ok := table[skillName]
		if !ok || strings.TrimSpace(skill.Content) == "" || len(skill.Hash) != 64 {
			return contractMissing(skillName)
		}
		content := strings.TrimSpace(skill.Content)
		idx := strings.Index(prompt, content)
		if idx < 0 || idx <= lastIdx {
			return contractMissing(skillName)
		}
		lastIdx = idx
	}
	if !strings.Contains(prompt, strings.TrimSpace(roleSkill.Content)) {
		return contractMissing(agents.RoleREAAnalyst)
	}
	return nil
}

func checkSymbols(st *store.Store) error {
	checks := []symbolCheck{
		{"engine.JobKindCampaignLabReplay", func() bool { return engine.JobKindCampaignLabReplay == "campaign_lab_replay" }},
		{"engine.LabReplayPayload", func() bool { var p engine.LabReplayPayload; return structOrPtrExists(p) }},
		{"engine.LabService", func() bool { var svc engine.LabService; return structOrPtrExists(svc) }},
		{"engine.LabEventStarting", func() bool { return engine.LabEventStarting == "campaign_lab_starting" }},
		{"engine.EnqueueCampaignLab", func() bool { return methodExists((*engine.Engine)(nil), "EnqueueCampaignLab") }},
		{"engine.ExecuteLabReplay", func() bool { return methodExists((*engine.Engine)(nil), "ExecuteLabReplay") }},
		{"campaign.Service", func() bool { return structOrPtrExists((*campaign.Service)(nil)) }},
		{"campaign.Service.CreateDraft", func() bool { return methodExists((*campaign.Service)(nil), "CreateDraft") }},
		{"campaign.Service.ProposeBrief", func() bool { return methodExists((*campaign.Service)(nil), "ProposeBrief") }},
		{"campaign.Service.ConfirmBrief", func() bool { return methodExists((*campaign.Service)(nil), "ConfirmBrief") }},
		{"campaign.Service.ProposeScopeUpdate", func() bool { return methodExists((*campaign.Service)(nil), "ProposeScopeUpdate") }},
		{"campaign.Service.ConfirmScopeProposal", func() bool { return methodExists((*campaign.Service)(nil), "ConfirmScopeProposal") }},
		{"campaign.Service.ProposePlan", func() bool { return methodExists((*campaign.Service)(nil), "ProposePlan") }},
		{"campaign.Service.ConfirmPlan", func() bool { return methodExists((*campaign.Service)(nil), "ConfirmPlan") }},
		{"campaign.Service.WaiveReport", func() bool { return methodExists((*campaign.Service)(nil), "WaiveReport") }},
		{"campaign.Service.HasCampaignState", func() bool { return methodExists((*campaign.Service)(nil), "HasCampaignState") }},
		{"campaign.CoverageService", func() bool { return structOrPtrExists((*campaign.CoverageService)(nil)) }},
		{"campaign.CoverageService.AddCandidate", func() bool { return methodExists((*campaign.CoverageService)(nil), "AddCandidate") }},
		{"campaign.CoverageService.UpdateStatus", func() bool { return methodExists((*campaign.CoverageService)(nil), "UpdateStatus") }},
		{"campaign.CoverageService.ExtractFromToolInvocation", func() bool {
			return methodExists((*campaign.CoverageService)(nil), "ExtractFromToolInvocation")
		}},
		{"campaign.CoverageService.Review", func() bool { return methodExists((*campaign.CoverageService)(nil), "Review") }},
		{"campaign.CoverageService.ConvergenceAudit", func() bool {
			return methodExists((*campaign.CoverageService)(nil), "ConvergenceAudit")
		}},
		{"campaign.NotifyService", func() bool { return structOrPtrExists((*campaign.NotifyService)(nil)) }},
		{"campaign.NotifyService.Enqueue", func() bool { return methodExists((*campaign.NotifyService)(nil), "Enqueue") }},
		{"campaign.NotifyService.NotifyTrigger", func() bool {
			return methodExists((*campaign.NotifyService)(nil), "NotifyTrigger")
		}},
		{"campaign.NotifyService.DispatchPending", func() bool {
			return methodExists((*campaign.NotifyService)(nil), "DispatchPending")
		}},
		{"campaign.Notifier", func() bool { return interfaceExists((*campaign.Notifier)(nil)) }},
		{"campaign.LabSpec", func() bool { var spec campaign.LabSpec; return structOrPtrExists(spec) }},
		{"campaign.ParseLabSpec", func() bool { return reflect.TypeOf(campaign.ParseLabSpec).Kind() == reflect.Func }},
		{"campaign.ValidateLabSpec", func() bool { return reflect.TypeOf(campaign.ValidateLabSpec).Kind() == reflect.Func }},
		{"campaign.ValidLabKind", func() bool { return reflect.TypeOf(campaign.ValidLabKind).Kind() == reflect.Func }},
		{"campaign.ValidImpactGoal", func() bool { return reflect.TypeOf(campaign.ValidImpactGoal).Kind() == reflect.Func }},
		{"campaign.ImpactGoalLadder", func() bool { return reflect.TypeOf(campaign.ImpactGoalLadder).Kind() == reflect.Func }},
		{"campaign.CanonicalCampaignHash", func() bool {
			return reflect.TypeOf(campaign.CanonicalCampaignHash).Kind() == reflect.Func
		}},
		{"agents.RoleREAAnalyst", func() bool { return agents.RoleREAAnalyst == "rea_analyst" }},
		{"agents.RoleLabReplay", func() bool { return agents.RoleLabReplay == "lab_replay" }},
		{"agents.ValidWorkerRole", func() bool { return reflect.TypeOf(agents.ValidWorkerRole).Kind() == reflect.Func }},
		{"agents.ComposeSystemPrompt", func() bool {
			return reflect.TypeOf(agents.ComposeSystemPrompt).Kind() == reflect.Func
		}},
		{"agents.ToolUpdateCampaignBrief", func() bool {
			return agents.ToolUpdateCampaignBrief == "update_campaign_brief"
		}},
		{"agents.ToolProposeScopeUpdate", func() bool {
			return agents.ToolProposeScopeUpdate == "propose_scope_update"
		}},
		{"agents.ToolProposeCampaignPlan", func() bool {
			return agents.ToolProposeCampaignPlan == "propose_campaign_plan"
		}},
		{"agents.ToolReviewCampaignProgress", func() bool {
			return agents.ToolReviewCampaignProgress == "review_campaign_progress"
		}},
		{"agents.ToolCampaignConvergenceAudit", func() bool {
			return agents.ToolCampaignConvergenceAudit == "campaign_convergence_audit"
		}},
		{"store.GetCampaignState", func() bool { return methodExists(st, "GetCampaignState") }},
		{"store.ConfirmCampaignBrief", func() bool { return methodExists(st, "ConfirmCampaignBrief") }},
		{"store.ConfirmCampaignPlan", func() bool { return methodExists(st, "ConfirmCampaignPlan") }},
		{"store.ConfirmCampaignScopeProposal", func() bool { return methodExists(st, "ConfirmCampaignScopeProposal") }},
		{"store.WaiveCampaignReport", func() bool { return methodExists(st, "WaiveCampaignReport") }},
		{"store.ListCampaignCoverageItems", func() bool { return methodExists(st, "ListCampaignCoverageItems") }},
		{"store.ListCampaignLabsByEngagement", func() bool {
			return methodExists(st, "ListCampaignLabsByEngagement")
		}},
		{"store.ListCampaignTriggersByEngagement", func() bool {
			return methodExists(st, "ListCampaignTriggersByEngagement")
		}},
	}
	for _, check := range checks {
		if !check.ok() {
			return contractMissing(check.name)
		}
	}
	return nil
}

func checkRoutes(routes []string) error {
	if len(routes) == 0 {
		return contractMissing("routes")
	}
	seen := make(map[string]struct{}, len(routes))
	for _, route := range routes {
		if !strings.HasPrefix(route, "/api/v1/") || strings.ContainsAny(route, " \t\r\n") {
			return contractMissing("route:" + route)
		}
		if _, dup := seen[route]; dup {
			return contractMissing("route:" + route)
		}
		seen[route] = struct{}{}
	}
	return nil
}
