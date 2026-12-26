package attcoverage

// Code generated from docs/superpowers/specs/2026-12-18-pwnix-platform-expansion-addendum.md §5.1 (ATT&CK Enterprise v20 Kubernetes mappings, 8 rows).
func init() {
	rows := []PlatformTechnique{
		{ID: "T1613", Name: "Container and Resource Discovery", TacticID: "TA0007", TacticName: "Discovery", Platform: PlatformEnterprise, Workstream: "kubernetes", Status: TechniqueStatus("executable"), Mechanism: "`kubectl_action` allowlisted `get_pods`/`describe`/`auth_can_i` on the assigned cluster", Note: ""},
		{ID: "T1526", Name: "Cloud Service Discovery", TacticID: "TA0007", TacticName: "Discovery", Platform: PlatformEnterprise, Workstream: "kubernetes", Status: TechniqueStatus("executable"), Mechanism: "`kubectl_action get_resources` allowlisted resource/API discovery on the assigned cluster (read-only; unconditional Recorder mapping to T1613,T1526; other read-only actions map T1613)", Note: ""},
		{ID: "T1552.007", Name: "Container API", TacticID: "TA0006", TacticName: "Credential Access", Platform: PlatformEnterprise, Workstream: "kubernetes", Status: TechniqueStatus("executable"), Mechanism: "`kubectl_action get_secrets` reads allowlisted namespaces; values go only to `CredentialSink` (never artifacts)", Note: ""},
		{ID: "T1609", Name: "Container Administration Command", TacticID: "TA0002", TacticName: "Execution", Platform: PlatformEnterprise, Workstream: "kubernetes", Status: TechniqueStatus("executable"), Mechanism: "`kubectl_action exec_pod` fixed command allowlist; token/env output goes only to `CredentialSink`", Note: ""},
		{ID: "T1610", Name: "Deploy Container", TacticID: "TA0002", TacticName: "Execution", Platform: PlatformEnterprise, Workstream: "kubernetes", Status: TechniqueStatus("executable"), Mechanism: "`kubectl_action apply_scenario` applies allowlisted M10 scenario manifests (step-up; cleanup/attestation)", Note: ""},
		{ID: "T1611", Name: "Escape to Host", TacticID: "TA0004", TacticName: "Privilege Escalation", Platform: PlatformEnterprise, Workstream: "kubernetes", Status: TechniqueStatus("executable"), Mechanism: "`kubectl_action apply_scenario privileged_escape` + fixed `exec_pod` confined to the assigned cluster node (step-up; cleanup; no host mounts)", Note: ""},
		{ID: "T1068", Name: "Exploitation for Privilege Escalation", TacticID: "TA0004", TacticName: "Privilege Escalation", Platform: PlatformEnterprise, Workstream: "kubernetes", Status: TechniqueStatus("mapped"), Mechanism: "no real privilege-escalation exploit; scenario manifests only", Note: ""},
		{ID: "T1612", Name: "Build Image on Host", TacticID: "TA0005", TacticName: "Stealth", Platform: PlatformEnterprise, Workstream: "kubernetes", Status: TechniqueStatus("skipped"), Mechanism: "no image build/push/registry credentials", Note: ""},
	}
	if err := RegisterPlatformTechniques(rows...); err != nil {
		panic(err)
	}
}
