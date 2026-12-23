package researchtools

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Additional U5 research agent tool names (Task H3). These extend the U5
// researchtools registry; source_* remains owned and unchanged.
const (
	ToolResearchSourceBuild      = "research_source_build"
	ToolResearchStaticScan       = "research_static_scan"
	ToolResearchPatchSearch      = "research_patch_search"
	ToolResearchVariantAnalyze   = "research_variant_analyze"
	ToolResearchFuzzRun          = "research_fuzz_run"
	ToolResearchCrashTriage      = "research_crash_triage"
	ToolResearchExperimentRun    = "research_experiment_run"
	ToolResearchOASTSession      = "research_oast_session"
	ToolResearchOASTInteractions = "research_oast_interactions"
	ToolResearchVerifySubmit     = "research_verify_submit"
	ToolResearchCandidateReport  = "research_candidate_report"
)

const (
	MaxBudgetJSONBytes  = 8192
	MaxRulesetLength    = 128
	MaxTargetRefLength  = 2048
	MaxQueryLength      = 256
	MaxPatchLimit       = 20
	RoleRecon           = "recon"
	additionalIDPattern = `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`
)

const additionalIDSchema = `{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}`

func additionalRoleNames(roles ...string) []string {
	return append([]string(nil), roles...)
}

func additionalSpec(name, description, schema, actionClass, risk, approvalClass string, roles []string) Spec {
	return Spec{
		Name:             name,
		Description:      description,
		Pack:             PackResearch,
		Class:            ClassInternal,
		Risk:             risk,
		NetworkMode:      NetworkModeLocal,
		ActionClass:      actionClass,
		ApprovalClass:    approvalClass,
		AllowedRoles:     additionalRoleNames(roles...),
		InputSchema:      json.RawMessage(schema),
		RequiresApproval: risk == "high" || risk == "critical",
	}
}

func additionalSpecs() []Spec {
	sourceRoles := SourceToolRoles()
	return []Spec{
		additionalSpec(
			ToolResearchSourceBuild,
			"Run one server-configured isolated source build profile for an engagement-scoped indexed source asset. Executes only in the pinned sandbox runner; unavailable images/profiles fail closed with typed unavailable status. Approval kind is tool_invocation (policy step-up when required); consumes actions cap.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["engagement_id","source_asset_id"],
  "properties":{
    "engagement_id":`+additionalIDSchema+`,
    "source_asset_id":`+additionalIDSchema+`,
    "profile":{"type":"string","enum":["go_build","go_test","c_compile","python_compile"]},
    "timeout_s":{"type":"integer","minimum":1,"maximum":600},
    "network_mode":{"type":"string","enum":["none","internal_mirror"]}
  }
}`,
			"source_build", "medium", "research", sourceRoles,
		),
		additionalSpec(
			ToolResearchStaticScan,
			"Run a bounded local static analyzer (builtin, semgrep or codeql adapter) on one engagement-scoped indexed source asset. Unavailable analyzers return an explicit unavailable status/reason, never a fake finding; consumes actions cap.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["engagement_id","source_asset_id"],
  "properties":{
    "engagement_id":`+additionalIDSchema+`,
    "source_asset_id":`+additionalIDSchema+`,
    "analyzer":{"type":"string","enum":["builtin","semgrep","codeql"]},
    "ruleset":{"type":"string","minLength":1,"maxLength":128}
  }
}`,
			"static_scan", "low", "research", sourceRoles,
		),
		additionalSpec(
			ToolResearchPatchSearch,
			"Search engagement-local imported KB patches (CVE/title/source text) with a bounded sanitized query; optional canonical CVE filter. Read-only local control-plane tool; no caps or raw secret content.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["engagement_id","query"],
  "properties":{
    "engagement_id":`+additionalIDSchema+`,
    "query":{"type":"string","minLength":1,"maxLength":256},
    "cve_id":{"type":"string","minLength":1,"maxLength":32,"pattern":"^[Cc][Vv][Ee]-[0-9]{4}-[0-9]{4,}$"},
    "limit":{"type":"integer","minimum":1,"maximum":20}
  }
}`,
			"source_query", "low", "recon", sourceRoles,
		),
		additionalSpec(
			ToolResearchVariantAnalyze,
			"Search engagement-scoped indexed source assets for grounded file:line variants of one imported patch pattern. Candidate-only local analysis; consumes actions cap and never auto-verifies.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["engagement_id","source_asset_id","patch_id"],
  "properties":{
    "engagement_id":`+additionalIDSchema+`,
    "source_asset_id":`+additionalIDSchema+`,
    "patch_id":`+additionalIDSchema+`
  }
}`,
			"source_patch_variant", "low", "research", sourceRoles,
		),
		additionalSpec(
			ToolResearchFuzzRun,
			"Run a bounded harness artifact through a pinned fuzzing engine in an isolated sandbox for an engagement-scoped indexed source asset. Consumes actions, time_box_minutes and max_tokens caps; unavailable engines/images fail closed with typed unavailable status.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["engagement_id","source_asset_id","harness_artifact_id","engine"],
  "properties":{
    "engagement_id":`+additionalIDSchema+`,
    "source_asset_id":`+additionalIDSchema+`,
    "harness_artifact_id":`+additionalIDSchema+`,
    "engine":{"type":"string","enum":["libfuzzer","aflpp","jazzer","atheris","go_fuzz"]},
    "budget_json":{"type":"string","maxLength":8192},
    "timeout_s":{"type":"integer","minimum":1,"maximum":600}
  }
}`,
			"fuzz_run", "medium", "research", additionalRoleNames(RoleVulnResearcher, RoleExploitDev),
		),
		additionalSpec(
			ToolResearchCrashTriage,
			"Triage one recorded fuzz crash belonging to the specified campaign/engagement. Redacted bounded triage output only; consumes actions cap and never converts/verifies findings.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["engagement_id","campaign_id","crash_id"],
  "properties":{
    "engagement_id":`+additionalIDSchema+`,
    "campaign_id":`+additionalIDSchema+`,
    "crash_id":`+additionalIDSchema+`
  }
}`,
			"source_query", "low", "research", additionalRoleNames(RoleVulnResearcher, RoleExploitDev, RolePOCVerifier),
		),
		additionalSpec(
			ToolResearchExperimentRun,
			"Run one bounded research experiment kind (hypothesis, differential, oast, replica or generic) under the current run. Enforces actions/hosts/sessions/vms/time_box_minutes/max_tokens caps, scope and typed unavailable status; output is untrusted and bounded.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["engagement_id","kind"],
  "properties":{
    "engagement_id":`+additionalIDSchema+`,
    "kind":{"type":"string","enum":["hypothesis","differential","oast","replica","generic"]},
    "source_asset_id":`+additionalIDSchema+`,
    "hypothesis_id":`+additionalIDSchema+`,
    "target_ref":{"type":"string","minLength":1,"maxLength":2048},
    "budget_json":{"type":"string","maxLength":8192}
  }
}`,
			"experiment_run", "medium", "research", additionalRoleNames(RoleVulnResearcher, RoleExploitDev),
		),
		additionalSpec(
			ToolResearchOASTSession,
			"Start, stop or inspect one self-hosted OAST listener session for the engagement. Start consumes sessions+actions caps and requires policy-gated approval via tool_invocation; responses never contain tokens, sealed token bytes or raw listener internals.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["engagement_id","op"],
  "properties":{
    "engagement_id":`+additionalIDSchema+`,
    "op":{"type":"string","enum":["start","stop","status"]},
    "session_id":`+additionalIDSchema+`,
    "ttl_s":{"type":"integer","minimum":60,"maximum":3600}
  }
}`,
			"oast_listener", "high", "research", additionalRoleNames(RoleRecon, RoleVulnResearcher, RoleExploitDev),
		),
		additionalSpec(
			ToolResearchOASTInteractions,
			"List bounded redacted OAST interaction metadata for one engagement-scoped session. Read-only; never returns raw tokens, secrets or unbounded interaction content.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["engagement_id","session_id"],
  "properties":{
    "engagement_id":`+additionalIDSchema+`,
    "session_id":`+additionalIDSchema+`,
    "limit":{"type":"integer","minimum":1,"maximum":50}
  }
}`,
			"source_query", "low", "recon", additionalRoleNames(RoleRecon, RoleVulnResearcher, RoleExploitDev),
		),
		additionalSpec(
			ToolResearchVerifySubmit,
			"Submit one lab_replica (or in_scope_target when lab_replay=false) verification replay pass for a finding's PoC artifact through the shared verify.Service policy. Standard findings require at least one matching lab_replica pass; research_repro requires at least two; in_scope_target passes never verify research findings. Consumes actions cap.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["engagement_id","finding_id","poc_artifact_id"],
  "properties":{
    "engagement_id":`+additionalIDSchema+`,
    "finding_id":`+additionalIDSchema+`,
    "poc_artifact_id":`+additionalIDSchema+`,
    "lab_replay":{"type":"boolean"}
  }
}`,
			"poc_replay", "high", "research", additionalRoleNames(RolePOCVerifier),
		),
		additionalSpec(
			ToolResearchCandidateReport,
			"Read bounded, redacted CVE/KEV candidate report metadata for verified research_repro findings in the engagement. Read-only; never returns raw evidence or submits reports externally.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["engagement_id","kind"],
  "properties":{
    "engagement_id":`+additionalIDSchema+`,
    "kind":{"type":"string","enum":["cve_candidate","kev_candidate"]},
    "limit":{"type":"integer","minimum":1,"maximum":20}
  }
}`,
			"source_query", "low", "recon", additionalRoleNames(RoleVulnResearcher, RolePOCVerifier, RoleReporter),
		),
	}
}

// IsAdditionalTool reports whether name is one of the H3 additional research
// tools.
func IsAdditionalTool(name string) bool {
	return isAdditionalTool(name)
}

func isAdditionalTool(name string) bool {
	switch name {
	case ToolResearchSourceBuild, ToolResearchStaticScan, ToolResearchPatchSearch,
		ToolResearchVariantAnalyze, ToolResearchFuzzRun, ToolResearchCrashTriage,
		ToolResearchExperimentRun, ToolResearchOASTSession, ToolResearchOASTInteractions,
		ToolResearchVerifySubmit, ToolResearchCandidateReport:
		return true
	}
	return false
}

func validateAdditionalArgs(name string, obj map[string]any) error {
	if !isAdditionalTool(name) {
		return nil
	}
	ids := []string{"engagement_id", "source_asset_id", "patch_id", "campaign_id", "crash_id", "session_id", "finding_id", "poc_artifact_id", "harness_artifact_id", "hypothesis_id"}
	for _, field := range ids {
		if _, ok := obj[field]; !ok {
			continue
		}
		if err := validateOptionalRoleString(obj, field, false, false); err != nil {
			return err
		}
		s, _ := obj[field].(string)
		if len(s) > 128 || strings.TrimSpace(s) == "" {
			return fmt.Errorf("args: %s must be a bounded non-empty identifier", field)
		}
	}
	if raw, ok := obj["query"]; ok {
		s, ok := raw.(string)
		if !ok {
			return errors.New("args: query must be a string")
		}
		if strings.TrimSpace(s) == "" || hasControlOrInvalidUTF8(s) {
			return errors.New("args: query must be non-empty without control characters")
		}
		if utf8.RuneCountInString(s) > MaxQueryLength {
			return fmt.Errorf("args: query exceeds %d characters", MaxQueryLength)
		}
	}
	if raw, ok := obj["cve_id"]; ok {
		s, ok := raw.(string)
		if !ok {
			return errors.New("args: cve_id must be a string")
		}
		if !strings.EqualFold(s, strings.TrimSpace(s)) || hasControlOrInvalidUTF8(s) {
			return errors.New("args: cve_id is invalid")
		}
		if !patchToolCVEIDRE.MatchString(strings.ToUpper(strings.TrimSpace(s))) {
			return errors.New("args: cve_id must be a canonical CVE identifier")
		}
	}
	if raw, ok := obj["ruleset"]; ok {
		s, ok := raw.(string)
		if !ok {
			return errors.New("args: ruleset must be a string")
		}
		if strings.TrimSpace(s) == "" || hasControlOrInvalidUTF8(s) || len(s) > MaxRulesetLength {
			return errors.New("args: ruleset must be a bounded non-empty string")
		}
	}
	if raw, ok := obj["target_ref"]; ok {
		s, ok := raw.(string)
		if !ok {
			return errors.New("args: target_ref must be a string")
		}
		if strings.TrimSpace(s) == "" || hasControlOrInvalidUTF8(s) || len(s) > MaxTargetRefLength || strings.ContainsAny(s, "\r\n\t") {
			return errors.New("args: target_ref must be a bounded string without control characters")
		}
	}
	if raw, ok := obj["budget_json"]; ok {
		s, ok := raw.(string)
		if !ok {
			return errors.New("args: budget_json must be a JSON object string")
		}
		if len(s) > MaxBudgetJSONBytes || !utf8.ValidString(s) || hasControlOrInvalidUTF8(s) && strings.ContainsAny(s, "\x00") {
			return errors.New("args: budget_json exceeds size bound or is invalid")
		}
		value, err := decodeJSONValue([]byte(s))
		if err != nil {
			return fmt.Errorf("args: budget_json is not valid JSON: %w", err)
		}
		objValue, ok := value.(map[string]any)
		if !ok {
			return errors.New("args: budget_json must be a JSON object")
		}
		if err := rejectApprovalFieldsInValue(objValue); err != nil {
			return err
		}
	}
	// Cross-field rules: session_id is required for stop/status.
	if name == ToolResearchOASTSession {
		op, _ := obj["op"].(string)
		sessionID, _ := obj["session_id"].(string)
		if (op == "stop" || op == "status") && strings.TrimSpace(sessionID) == "" {
			return errors.New("args: session_id is required for stop/status")
		}
	}
	return nil
}

func rejectApprovalFieldsInValue(v any) error {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "approval_id", "approval_hash", "confirmation_approval_id", "confirmation_hash":
				return errors.New("args: approval identifiers must not be supplied")
			}
			if err := rejectApprovalFieldsInValue(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range x {
			if err := rejectApprovalFieldsInValue(child); err != nil {
				return err
			}
		}
	}
	return nil
}
