package attcoverage

// Code generated from docs/superpowers/specs/2026-12-18-pwnix-platform-expansion-addendum.md §6 (ATT&CK Enterprise v20 endpoint mappings, 20 rows).
func init() {
	rows := []PlatformTechnique{
		{ID: "T1082", Name: "System Information Discovery", TacticID: "TA0007", TacticName: "Discovery", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("executable"), Mechanism: "`linux_enum system_info` fixed SSH command on the assigned host", Note: ""},
		{ID: "T1057", Name: "Process Discovery", TacticID: "TA0007", TacticName: "Discovery", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("executable"), Mechanism: "`linux_enum services` / `pspy_capture` fixed SSH command", Note: ""},
		{ID: "T1083", Name: "File and Directory Discovery", TacticID: "TA0007", TacticName: "Discovery", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("executable"), Mechanism: "`linux_enum suid`/`capabilities`/`cron` bounded fixed SSH commands", Note: ""},
		{ID: "T1049", Name: "System Network Connections Discovery", TacticID: "TA0007", TacticName: "Discovery", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("executable"), Mechanism: "`linux_enum network` (`ss -tulpn`) and `lsof_enum` on the assigned host", Note: ""},
		{ID: "T1548.001", Name: "Setuid and Setgid", TacticID: "TA0004", TacticName: "Privilege Escalation", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "SUID enumeration is discovery, not privilege-escalation abuse", Note: ""},
		{ID: "T1548.003", Name: "Sudo and Sudo Caching", TacticID: "TA0004", TacticName: "Privilege Escalation", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "sudo rule enumeration only; no sudo abuse action", Note: ""},
		{ID: "T1053.003", Name: "Cron", TacticID: "TA0002", TacticName: "Execution", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "cron file inspection only; no cron persistence created", Note: ""},
		{ID: "T1053.003", Name: "Cron", TacticID: "TA0003", TacticName: "Persistence", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "cron file inspection only; no cron persistence created", Note: ""},
		{ID: "T1053.003", Name: "Cron", TacticID: "TA0004", TacticName: "Privilege Escalation", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "cron file inspection only; no cron persistence created", Note: ""},
		{ID: "T1543.002", Name: "Systemd Service", TacticID: "TA0003", TacticName: "Persistence", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "service enumeration only; no service created/modified", Note: ""},
		{ID: "T1543.002", Name: "Systemd Service", TacticID: "TA0004", TacticName: "Privilege Escalation", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "service enumeration only; no service created/modified", Note: ""},
		{ID: "T1003.007", Name: "Proc Filesystem", TacticID: "TA0006", TacticName: "Credential Access", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "read-only enumeration of process metadata; no credential extraction", Note: ""},
		{ID: "T1068", Name: "Exploitation for Privilege Escalation", TacticID: "TA0004", TacticName: "Privilege Escalation", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("excluded"), Mechanism: "no real privilege-escalation exploit", Note: ""},
		{ID: "T1553.001", Name: "Gatekeeper Bypass", TacticID: "TA0112", TacticName: "Defense Impairment", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "macOS static codesign/quarantine metadata only; no bypass action", Note: ""},
		{ID: "T1553.002", Name: "Code Signing", TacticID: "TA0112", TacticName: "Defense Impairment", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "macOS static signature inspection only", Note: ""},
		{ID: "T1543.001", Name: "Launch Agent", TacticID: "TA0003", TacticName: "Persistence", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "macOS static plist inspection only; no persistence created", Note: ""},
		{ID: "T1543.001", Name: "Launch Agent", TacticID: "TA0004", TacticName: "Privilege Escalation", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "macOS static plist inspection only; no persistence created", Note: ""},
		{ID: "T1547.015", Name: "Login Items", TacticID: "TA0003", TacticName: "Persistence", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "macOS static plist inspection only", Note: ""},
		{ID: "T1547.015", Name: "Login Items", TacticID: "TA0004", TacticName: "Privilege Escalation", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "macOS static plist inspection only", Note: ""},
		{ID: "T1059.002", Name: "AppleScript", TacticID: "TA0002", TacticName: "Execution", Platform: PlatformEnterprise, Workstream: "endpoint", Status: TechniqueStatus("mapped"), Mechanism: "macOS static strings/plist inspection only; no execution", Note: ""},
	}
	if err := RegisterPlatformTechniques(rows...); err != nil {
		panic(err)
	}
}
