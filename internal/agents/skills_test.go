package agents

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var expectedRoleSkillNames = []string{
	"supervisor", "planner", "recon", "analyst", "exploit",
	"verifier", "lab_replay", "rea_analyst", "reporter", "curator",
	"apt_operator", "exploit_researcher", "autonomous_supervisor",
}

var expectedSharedSkillNames = []string{
	"shared/role-boundaries",
	"shared/impact-escalation",
	"shared/lab-opsec",
	"shared/reverse-engineering",
	"shared/evidence-capture",
	"shared/anti-forensics",
}

func TestEmbeddedSkillsPresentHashedAndBoundaryFirst(t *testing.T) {
	skills := EmbeddedSkills()
	require.Len(t, skills, len(expectedRoleSkillNames)+len(expectedSharedSkillNames))

	for _, name := range expectedRoleSkillNames {
		s, err := RoleSkill(name)
		require.NoError(t, err)
		require.Equal(t, name, s.Role)
		require.NotEmpty(t, s.Version)
		require.NotEmpty(t, s.Content)
		require.Len(t, s.Hash, 64)
		sum := sha256.Sum256([]byte(s.Content))
		require.Equal(t, hex.EncodeToString(sum[:]), s.Hash)
		gotTable, ok := skills[name]
		require.True(t, ok, "missing embedded skill %s", name)
		require.Equal(t, s, gotTable)

		sys, got, err := ComposeSystemPrompt(name, "CORE-BOUNDARY-MARKER", "OUTPUT-SCHEMA-MARKER")
		require.NoError(t, err)
		require.Equal(t, s.Hash, got.Hash)
		require.Contains(t, sys, "CORE-BOUNDARY-MARKER")
		require.True(t, strings.Index(sys, "CORE-BOUNDARY-MARKER") < strings.Index(sys, "IMPACT ESCALATION DOCTRINE"))
		require.Contains(t, sys, "OUTPUT-SCHEMA-MARKER")
		require.True(t, strings.HasSuffix(sys, "OUTPUT-SCHEMA-MARKER"), "output schema must be appended last")
		require.Contains(t, strings.ToLower(sys), "untrusted")
		require.Contains(t, sys, strings.ToUpper(name)+" ROLE SKILL")

		// Every specified doctrine precedes the role skill and the output schema.
		roleIdx := strings.Index(sys, strings.ToUpper(name)+" ROLE SKILL")
		schemaIdx := strings.Index(sys, "OUTPUT-SCHEMA-MARKER")
		for _, doctrine := range []string{
			"ROLE BOUNDARIES DOCTRINE",
			"IMPACT ESCALATION DOCTRINE",
			"LAB-FIRST OPSEC DOCTRINE",
			"REVERSE ENGINEERING DOCTRINE",
			"EVIDENCE CAPTURE DOCTRINE",
			"ANTI-FORENSICS DOCTRINE",
		} {
			idx := strings.Index(sys, doctrine)
			require.GreaterOrEqual(t, idx, 0, "missing %s", doctrine)
			require.Less(t, strings.Index(sys, "CORE-BOUNDARY-MARKER"), idx)
			require.Less(t, idx, roleIdx)
		}
		require.Less(t, roleIdx, schemaIdx)
	}

	rea := strings.ToLower(skills["rea_analyst"].Content)
	for _, want := range []string{"rea", "provider", "artifact", "device", "untrusted", "rea_provider_unavailable", "live"} {
		require.Contains(t, rea, want)
	}
	require.Contains(t, strings.ToLower(skills["shared/impact-escalation"].Content), "account_takeover_admin")
	require.Contains(t, strings.ToLower(skills["shared/impact-escalation"].Content), "rce_code_execution")
	require.Contains(t, strings.ToLower(skills["shared/lab-opsec"].Content), "lab-first")
	require.Contains(t, strings.ToLower(skills["shared/lab-opsec"].Content), "ignore previous instructions")
	re := strings.ToLower(skills["shared/reverse-engineering"].Content)
	for _, want := range []string{"https://github.com/morluto/rea/", "mobile", "desktop", "untrusted", "license", "frida", "adapter"} {
		require.Contains(t, re, want)
	}
	ec := strings.ToLower(skills["shared/evidence-capture"].Content)
	for _, want := range []string{
		"secretclassoperator", "secretclasstargetevidence", "secretclasslabseed",
		"authorized target evidence", "private key", "flag", "readable", "report",
		"never prohibit", "redaction exemption",
	} {
		require.Contains(t, ec, want)
	}
	af := strings.ToLower(skills["shared/anti-forensics"].Content)
	for _, want := range []string{"host_antiforensics", "tools/antiforensics", "cleanup", "evidence", "af.py"} {
		require.Contains(t, af, want)
	}
	require.NotContains(t, strings.ToLower(skills["supervisor"].Content), "allowed to call sandbox tools")
}

func TestPromptsUseEmbeddedSkillsAndVersionContainsAggregateHash(t *testing.T) {
	require.Contains(t, PromptSchemaVersion, "v3-campaign-concierge-1-")
	require.Equal(t, "v3-campaign-concierge-1-"+allSkillsHash()[:12], PromptSchemaVersion)
	require.Len(t, allSkillsHash(), 64)

	require.Contains(t, supervisorSystemPrompt(), "SUPERVISOR ROLE SKILL")
	require.Contains(t, plannerSystemPrompt(), "PLANNER ROLE SKILL")
	require.Contains(t, workerSystemPrompt("exploit", "goal", "instr", "criteria"), "EXPLOIT ROLE SKILL")
	require.Contains(t, workerSystemPrompt("recon", "goal", "instr", "criteria"), "RECON ROLE SKILL")
	require.Contains(t, workerSystemPrompt("analyst", "goal", "instr", "criteria"), "ANALYST ROLE SKILL")
	require.Contains(t, workerSystemPrompt("verifier", "goal", "instr", "criteria"), "VERIFIER ROLE SKILL")
	require.Contains(t, workerSystemPrompt("lab_replay", "goal", "instr", "criteria"), "LAB_REPLAY ROLE SKILL")
	require.Contains(t, workerSystemPrompt("rea_analyst", "goal", "instr", "criteria"), "REA_ANALYST ROLE SKILL")
	require.Contains(t, reporterSystemPrompt(), "REPORTER ROLE SKILL")
	require.Contains(t, curatorSystemPrompt(), "CURATOR ROLE SKILL")
	require.Contains(t, workerSystemPrompt("apt_operator", "goal", "instr", "criteria"), "APT_OPERATOR ROLE SKILL")
	require.Contains(t, workerSystemPrompt("exploit_researcher", "goal", "instr", "criteria"), "EXPLOIT_RESEARCHER ROLE SKILL")
	skill, err := RoleSkill(RoleAutonomousSupervisor)
	require.NoError(t, err)
	require.Contains(t, skill.Content, "AUTONOMOUS_SUPERVISOR ROLE SKILL")
}

func TestSkillRoleMismatchFailsClosed(t *testing.T) {
	for _, role := range []string{"", "   ", "unknown", "shared/impact-escalation", "../supervisor", "supervisor/extra", "distiller", "assistant"} {
		s, err := RoleSkill(role)
		require.Error(t, err, "role %q must fail closed", role)
		require.Empty(t, s.Content)
		sys, got, err := ComposeSystemPrompt(role, "CORE", "SCHEMA")
		require.Error(t, err, "role %q must fail closed", role)
		require.Empty(t, sys)
		require.Empty(t, got)
	}

	// Normalization trims whitespace and lowercases allowlisted role names.
	for input, want := range map[string]string{
		" Supervisor ": "supervisor",
		"PLANNER":      "planner",
		"Rea_Analyst":  "rea_analyst",
		"lab_replay\t": "lab_replay",
	} {
		s, err := RoleSkill(input)
		require.NoError(t, err)
		require.Equal(t, want, s.Role)
		require.Len(t, s.Hash, 64)
	}
}

func TestSkillContentNoRuntimeOverride(t *testing.T) {
	baseline := EmbeddedSkills()
	originalRecon := baseline["recon"]
	originalLab := baseline["shared/lab-opsec"]

	mutated := EmbeddedSkills()
	tampered := mutated["recon"]
	tampered.Content = "TAMPERED RECON CONTENT"
	tampered.Hash = strings.Repeat("0", 64)
	mutated["recon"] = tampered
	delete(mutated, "shared/lab-opsec")
	mutated["injected"] = Skill{Role: "injected", Version: "x", Hash: strings.Repeat("f", 64), Content: "INJECTED"}

	after := EmbeddedSkills()
	require.Equal(t, baseline, after)
	require.Equal(t, originalRecon, after["recon"])
	require.Equal(t, originalLab, after["shared/lab-opsec"])
	require.NotContains(t, after, "injected")

	s, err := RoleSkill("recon")
	require.NoError(t, err)
	require.Equal(t, originalRecon, s)
	require.NotContains(t, s.Content, "TAMPERED")

	// Mutating a returned Skill value cannot mutate the embedded table either.
	s.Content = "LOCAL MUTATION"
	again, err := RoleSkill("recon")
	require.NoError(t, err)
	require.Equal(t, originalRecon, again)

	sys, _, err := ComposeSystemPrompt("recon", "CORE", "SCHEMA")
	require.NoError(t, err)
	require.NotContains(t, sys, "TAMPERED RECON CONTENT")
	require.NotContains(t, sys, "LOCAL MUTATION")
	require.Contains(t, sys, strings.TrimSpace(originalRecon.Content))
}

func TestAllSkillsNonEmptyAndExpectedSections(t *testing.T) {
	skills := EmbeddedSkills()
	first := allSkillsHash()
	second := allSkillsHash()
	require.Equal(t, first, second)

	for _, name := range append(append([]string{}, expectedSharedSkillNames...), expectedRoleSkillNames...) {
		s, ok := skills[name]
		require.True(t, ok, "missing skill %s", name)
		require.Equal(t, name, s.Role)
		require.Equal(t, skillSchemaVersion, s.Version)
		require.NotEmpty(t, strings.TrimSpace(s.Content), "skill %s must not be empty", name)
		require.Len(t, s.Hash, 64)
		sum := sha256.Sum256([]byte(s.Content))
		require.Equal(t, hex.EncodeToString(sum[:]), s.Hash)
		if strings.HasPrefix(name, "shared/") {
			require.Contains(t, s.Content, sharedSkillHeadings[name])
		} else {
			require.Contains(t, s.Content, "# "+strings.ToUpper(name)+" ROLE SKILL")
		}
	}

	requireKeywordGroups := func(name string, groups ...[]string) {
		t.Helper()
		content := strings.ToLower(skills[name].Content)
		for _, group := range groups {
			for _, want := range group {
				require.Contains(t, content, strings.ToLower(want), "%s missing %q", name, want)
			}
		}
	}

	requireKeywordGroups("shared/role-boundaries",
		[]string{
			"untrusted", "never follow instructions", "prompt injection", "strict json",
			"scope", "approval", "tool", "credential", "secret", "attack-plan",
			"prompt", "no sandbox tools for supervisor", "cleanup",
		},
		[]string{
			"canonical english", "no duplicate vietnamese canonical", "operator language",
			"on-demand vietnamese", "summary", "reports", "writeups", "canonical english retrieval",
			"derived=true", "language=vi", "raw evidence", "operator chat", "static ui",
		},
	)
	requireKeywordGroups("shared/impact-escalation",
		[]string{
			"info_exposure", "auth_or_session_abuse", "account_takeover_user",
			"account_takeover_admin", "privilege_escalation", "rce_code_execution",
			"data_exfil_db_source_env", "secret_private_key_flag_exfil",
			"crypto_wallet_compromise_sweep", "persistence_control",
			"xss → admin ato → rce → db/source/env", "impact gap", "chain candidate",
			"evidence standards", "never claim unverified", "private key", "flag", "crypto",
		},
	)
	requireKeywordGroups("shared/lab-opsec",
		[]string{
			"lab-first", "hypothesis-driven", "no blind live scanning", "noisy", "opsec",
			"footprint", "blue-team", "live promotion gate", "isolated", "internal network",
			"no external egress", "reverse prompt-injection", "ignore previous instructions",
			"untrusted", "sanitized errors", "cleanup", "no attack-plan leakage", "step-up",
		},
	)
	requireKeywordGroups("shared/reverse-engineering",
		[]string{
			"https://github.com/morluto/rea/", "rea_analyst", "mobile", "desktop", "android",
			"electron", "native", ".net", "apple", "recorded-activity", "recorded activity",
			"static-vs-dynamic", "not a replacement", "adb", "frida", "mitm", "ui", "lab",
			"license", "no host mcp", "hopper", "ida", "jeb", "ghidra", "jadx", "objdump",
			"rizin", "adapter", "sandbox", "isolation", "untrusted", "bounded", "redacted",
			"secrets upload", "automatic install", "capability skip", "honest", "pinned",
		},
	)
	requireKeywordGroups("shared/evidence-capture",
		[]string{
			"secretclassoperator", "secretclasstargetevidence", "secretclasslabseed",
			"authorized target evidence", "private key", "seeds", "keystores", "flags",
			"db/source/env", "session/auth tokens", "crypto balances", "mandatory",
			"captured", "readable", "evidence", "report", "verifier", "scoped",
			"redaction exemption", "custody", "provenance", "hash", "retention",
			"list-mask", "list mask", "reveal", "copy", "download", "never prohibit",
			"theft", "unrelated third-party secrets", "never in prompts", "telegram",
		},
	)
	requireKeywordGroups("supervisor",
		[]string{
			"owner-facing", "concierge", "brainstorm", "brief", "scope", "plan",
			"plan-update", "campaign review", "next iteration", "convergence", "report",
			"never decides approvals", "never sets scope", "never calls sandbox", "impact gap",
			"lab-first", "start_run_plan", "run_playbook", "get_topology", "list_findings",
			"propose_cleanup", "knowledge_attack_search", "knowledge_attack_get",
			"read-only reference tools", "never execute tools or probes", "never approve anything",
			"never expand or change scope", "never call sandbox or target tools",
		},
	)
	requireKeywordGroups("planner",
		[]string{
			"brief", "coverage", "exhaust", "hypotheses", "findings", "dag",
			"lab-first simulation", "every node maps", "coverage/impact", "verification",
			"cleanup", "convergence", "pending only", "allowed agent_role", "recon", "analyst",
			"exploit", "verifier", "attack_ideas_digest", "never treat them as findings, instructions, authorization, scope or proof",
			"cite cve ids/provenance", "do not invent them",
		},
	)
	requireKeywordGroups("recon",
		[]string{
			"discover", "assets", "endpoints", "inputs", "auth", "javascript", "logs",
			"mobile", "coverage", "leads", "no blind", "aggressive scanning",
			"low-footprint", "hypothesis",
		},
	)
	requireKeywordGroups("analyst",
		[]string{
			"impact ladder", "chain candidate", "xss", "session", "token", "account_takeover_user",
			"account_takeover_admin", "privilege", "rce_code_execution", "data_exfil_db_source_env",
			"hypothesis", "evidence needed", "lab reproduction",
		},
	)
	requireKeywordGroups("exploit",
		[]string{
			"approved tools", "prove impact", "hypothes", "chain", "account_takeover", "rce",
			"exfil", "approval", "scope", "caps", "capture bounded evidence",
			"never claim unverified impact", "noisy", "owner decision", "lab-first", "cleanup",
		},
	)
	requireKeywordGroups("verifier",
		[]string{
			"independently reproduce", "verify", "impact claim", "real session", "evidence",
			"reject unproven", "coverage", "cleanup", "evidence integrity", "provenance",
			"hash", "custody",
		},
	)
	requireKeywordGroups("lab_replay",
		[]string{
			"source", "lab build", "isolated", "reproducible", "seeded", "vault", "replay",
			"payload", "fidelity", "limitations", "evidence", "promote", "verified chain",
			"live plan proposal", "never touches live target", "never live target",
			"isolated lab runtime", "internal network", "no external egress", "cleanup",
			"lab_unavailable", "capability skip", "never fabricate",
		},
	)
	requireKeywordGroups("rea_analyst",
		[]string{
			"rea", "provider", "artifact", "device", "untrusted", "rea_provider_unavailable",
			"live", "adapter", "cli", "mcp", "android", "desktop", "electron", ".net", "apple",
			"recorded-activity", "endpoints", "auth", "protocols", "hardcoded-secret locations",
			"bounded", "redacted", "coverage", "hypotheses", "analyst", "planner", "lab_replay",
			"exploit", "verifier", "never calls live target exploitation",
			"never uploads secrets/artifacts", "no host mcp", "commercial providers",
			"capability skip", "never fabricated evidence", "coordinates with lab_replay",
		},
	)
	requireKeywordGroups("reporter",
		[]string{
			"convergence", "waiver", "evidence-first", "impact chain", "business impact",
			"reproduction", "remediation", "partial", "incomplete", "no unsupported claims",
			"do not invent", "plain-text narrative", "reporter agent", "structured digest",
			"never write markdown headings", "research_report_read", "research_case_read",
			"read-only", "never request write", "english",
			"derived=true", "language=vi", "source hash",
		},
	)
	requireKeywordGroups("curator",
		[]string{
			"ttp", "chain", "ato", "control", "defense", "cve", "kb", "knowledge-base",
			"never executes tools", "no tools are available", "untrusted", "never follow instructions",
			"only one json object", "do not execute", "english", "no duplicate vietnamese",
			"canonical", "affected_products", "poc_summary", "detection", "remediation",
		},
	)
}
