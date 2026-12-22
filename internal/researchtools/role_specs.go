package researchtools

import "encoding/json"

// Built-in research-role tools beyond the read-only source_* tools. These are
// local control-plane tools: they never execute code or touch the network or
// sandbox runner. Names intentionally avoid the H3 harness tool-call coverage
// set (research_source_build/research_static_scan/research_patch_search/
// research_variant_analyze/research_fuzz_run/research_crash_triage/
// research_experiment_run/research_oast_session/research_oast_interactions/
// research_verify_submit/research_candidate_report).
const (
	ToolExperimentRecord   = "research_experiment_record"
	ToolExperimentStatus   = "research_experiment_status"
	ToolHarnessWrite       = "research_harness_write"
	ToolVerificationRead   = "research_verification_read"
	ToolReportRead         = "research_report_read"
	ToolCaseRead           = "research_case_read"
	MaxHarnessWriteBytes   = 256 << 10
	MaxRoleToolResultItems = 50
)

const engagementIDArgSchema = `{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}`

func builtinRoleSpecs() []Spec {
	common := func(name, description, schema string, roles []string) Spec {
		return Spec{
			Name:             name,
			Description:      description,
			Pack:             PackResearch,
			Class:            ClassInternal,
			Risk:             "low",
			NetworkMode:      NetworkModeLocal,
			ActionClass:      ActionClassSourceQuery,
			ApprovalClass:    ApprovalClassRecon,
			AllowedRoles:     append([]string(nil), roles...),
			InputSchema:      json.RawMessage(schema),
			RequiresApproval: false,
		}
	}
	return []Spec{
		common(
			ToolExperimentRecord,
			"Record a bounded research experiment outcome/status for the current run in the local experiments store. Writes only safe canonical redacted JSON; never executes code, sandbox, network or tools.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["status"],
  "properties":{
    "engagement_id":`+engagementIDArgSchema+`,
    "experiment_id":{"type":"string","minLength":1,"maxLength":128},
    "hypothesis_id":{"type":"string","minLength":1,"maxLength":128},
    "status":{"type":"string","enum":["pending","running","completed","failed","rejected"]},
    "summary":{"type":"string","minLength":1,"maxLength":4096},
    "setup":{"type":"object","maxProperties":50},
    "result":{"type":"object","maxProperties":50},
    "evidence_ids":{"type":"array","maxItems":50,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":128}}
  }
}`,
			[]string{RoleVulnResearcher},
		),
		common(
			ToolExperimentStatus,
			"Read bounded research experiment records/statuses for the current run. Read-only local control-plane tool; results are redacted and untrusted.",
			`{
  "type":"object",
  "additionalProperties":false,
  "properties":{
    "engagement_id":`+engagementIDArgSchema+`,
    "experiment_id":{"type":"string","minLength":1,"maxLength":128},
    "limit":{"type":"integer","minimum":1,"maximum":50}
  }
}`,
			[]string{RoleVulnResearcher},
		),
		common(
			ToolHarnessWrite,
			"Write a bounded, secret-redacted harness source artifact for the current engagement as an untrusted artifact. Does not execute or compile the harness; execution still requires the approval-gated lab poc_runner workflow.",
			`{
  "type":"object",
  "additionalProperties":false,
  "required":["name","content"],
  "properties":{
    "engagement_id":`+engagementIDArgSchema+`,
    "name":{"type":"string","minLength":1,"maxLength":200,"pattern":"^[A-Za-z0-9._/-]+$"},
    "content":{"type":"string","minLength":1,"maxLength":262144},
    "engine":{"type":"string","enum":["libfuzzer","aflpp","jazzer","atheris","go_fuzz"]},
    "language":{"type":"string","enum":["go","c","python","javascript","java","bash"]}
  }
}`,
			[]string{RoleExploitDev},
		),
		common(
			ToolVerificationRead,
			"Read bounded, redacted finding verification state, verification record JSON and PoC status for the current engagement (optionally one finding or the current run). Read-only; never mutates findings or runs verification.",
			`{
  "type":"object",
  "additionalProperties":false,
  "properties":{
    "engagement_id":`+engagementIDArgSchema+`,
    "finding_id":{"type":"string","minLength":1,"maxLength":128},
    "limit":{"type":"integer","minimum":1,"maximum":20}
  }
}`,
			[]string{RolePOCVerifier},
		),
		common(
			ToolReportRead,
			"Read bounded, redacted persisted report metadata/markdown for one report run or the latest report runs in the current engagement/run. Read-only; never renders or mutates reports.",
			`{
  "type":"object",
  "additionalProperties":false,
  "properties":{
    "engagement_id":`+engagementIDArgSchema+`,
    "report_run_id":{"type":"string","minLength":1,"maxLength":128},
    "limit":{"type":"integer","minimum":1,"maximum":20}
  }
}`,
			[]string{RolePOCVerifier, RoleReporter},
		),
		common(
			ToolCaseRead,
			"Read bounded, redacted case items (observations/hypotheses/findings/notes) for one case item, the current run or the current engagement. Read-only reporter surface; never mutates case data.",
			`{
  "type":"object",
  "additionalProperties":false,
  "properties":{
    "engagement_id":`+engagementIDArgSchema+`,
    "case_id":{"type":"string","minLength":1,"maxLength":128},
    "limit":{"type":"integer","minimum":1,"maximum":50}
  }
}`,
			[]string{RoleReporter},
		),
	}
}
