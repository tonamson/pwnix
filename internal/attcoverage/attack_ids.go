package attcoverage

import (
	"fmt"
	"regexp"
	"strings"
)

// Technique is one exact ATT&CK technique/sub-technique registry row.
type Technique struct {
	ID         string
	Tactic     string
	Name       string
	Workstream string
	Status     string
	Mechanism  string
	Note       string
}

const (
	StatusImplemented = "implemented"
	StatusDeferred    = "deferred"
	StatusExcluded    = "excluded"
)

var techniqueIDPattern = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

func techniques() []Technique {
	return []Technique{
		// Collection
		{ID: "T1005", Tactic: "TA0009", Name: "Data from Local System", Workstream: "Collection", Status: StatusImplemented, Mechanism: "session_collect local session"},
		{ID: "T1039", Tactic: "TA0009", Name: "Data from Network Shared Drive", Workstream: "Collection", Status: StatusImplemented, Mechanism: "session_collect over SMB session path", Note: "Implemented where the session targets a share"},
		{ID: "T1074", Tactic: "TA0009", Name: "Data Staged", Workstream: "Collection + Exfil", Status: StatusImplemented, Mechanism: "stage_data, exfil_stage"},
		{ID: "T1074.001", Tactic: "TA0009", Name: "Local Data Staging", Workstream: "Collection + Exfil", Status: StatusImplemented, Mechanism: "stage_data, exfil_stage"},
		{ID: "T1560", Tactic: "TA0009", Name: "Archive Collected Data", Workstream: "Collection + Exfil", Status: StatusImplemented, Mechanism: "stage_data tar.gz/zip"},
		{ID: "T1560.001", Tactic: "TA0009", Name: "Archive via Utility", Workstream: "Collection + Exfil", Status: StatusImplemented, Mechanism: "stage_data tar.gz/zip"},
		{ID: "T1113", Tactic: "TA0009", Name: "Screen Capture", Workstream: "Collection", Status: StatusImplemented, Mechanism: "PNG evidence hardening on gowitness_scan", Note: "Implemented only if browser image verified (extends M6 gowitness_scan)"},
		{ID: "T1115", Tactic: "TA0009", Name: "Clipboard Data", Workstream: "Collection", Status: StatusDeferred, Mechanism: "skip record", Note: "clipboard_capture: interactive desktop + pinned capture agent absent"},
		{ID: "T1056", Tactic: "TA0009", Name: "Input Capture", Workstream: "Collection", Status: StatusDeferred, Mechanism: "skip record", Note: "input_capture: invasive, no detection value"},
		{ID: "T1056.001", Tactic: "TA0009", Name: "Keylogging", Workstream: "Collection", Status: StatusDeferred, Mechanism: "skip record", Note: "input_capture: invasive, no detection value"},
		{ID: "T1114", Tactic: "TA0009", Name: "Email Collection", Workstream: "Collection", Status: StatusDeferred, Mechanism: "no M365 pack", Note: "m365_collection: no M365/Entra pack or scope"},
		{ID: "T1213", Tactic: "TA0009", Name: "Data from Information Repositories", Workstream: "Collection", Status: StatusDeferred, Mechanism: "no SharePoint/OneDrive pack", Note: "m365_collection: no M365/Entra pack or scope"},

		// Exfiltration
		{ID: "T1041", Tactic: "TA0010", Name: "Exfiltration Over C2 Channel", Workstream: "Exfiltration", Status: StatusImplemented, Mechanism: "exfil_c2_send"},
		{ID: "T1048", Tactic: "TA0010", Name: "Exfiltration Over Alternative Protocol", Workstream: "Exfiltration", Status: StatusImplemented, Mechanism: "exfil_send", Note: "DNS/SMB"},
		{ID: "T1567", Tactic: "TA0010", Name: "Exfiltration Over Web Service", Workstream: "Exfiltration", Status: StatusImplemented, Mechanism: "exfil_send HTTP", Note: "Implemented against harness-controlled mock only"},
		{ID: "T1030", Tactic: "TA0010", Name: "Data Transfer Size Limits", Workstream: "Exfiltration", Status: StatusImplemented, Mechanism: "size caps/chunking"},
		{ID: "T1029", Tactic: "TA0010", Name: "Scheduled Transfer", Workstream: "Exfiltration", Status: StatusImplemented, Mechanism: "repeat/interval_s caps", Note: "Implemented bounded"},
		{ID: "T1052", Tactic: "TA0010", Name: "Exfiltration Over Physical Medium", Workstream: "Exfiltration", Status: StatusExcluded, Mechanism: "no physical medium"},
		{ID: "T1052.001", Tactic: "TA0010", Name: "Exfiltration Over Physical Medium", Workstream: "Exfiltration", Status: StatusExcluded, Mechanism: "no physical medium"},

		// Defense impairment
		{ID: "T1562", Tactic: "TA0005", Name: "Impair Defenses", Workstream: "Defense impairment", Status: StatusImplemented, Mechanism: "defense_impairment atomics", Note: "Implemented on assigned target"},
		{ID: "T1562.001", Tactic: "TA0005", Name: "Disable or Modify Tools", Workstream: "Defense impairment", Status: StatusImplemented, Mechanism: "defense_impairment atomics", Note: "Implemented on assigned target"},
		{ID: "T1562.002", Tactic: "TA0005", Name: "Disable Windows Event Logging", Workstream: "Defense impairment", Status: StatusImplemented, Mechanism: "log_tamper", Note: "Implemented on assigned target"},
		{ID: "T1055", Tactic: "TA0004", Name: "Process Injection", Workstream: "Defense impairment", Status: StatusImplemented, Mechanism: "process_inject", Note: "Implemented on assigned target"},
		{ID: "T1070", Tactic: "TA0005", Name: "Indicator Removal", Workstream: "Defense impairment", Status: StatusImplemented, Mechanism: "log_clear", Note: "Implemented on assigned target"},
		{ID: "T1070.001", Tactic: "TA0005", Name: "Clear Windows Event Logs", Workstream: "Defense impairment", Status: StatusImplemented, Mechanism: "log_clear", Note: "Implemented on assigned target"},

		// Impact
		{ID: "T1485", Tactic: "TA0040", Name: "Data Destruction", Workstream: "Impact", Status: StatusImplemented, Mechanism: "canary_delete_restore", Note: "Implemented assigned-target, canary restore only"},
		{ID: "T1486", Tactic: "TA0040", Name: "Data Encrypted for Impact", Workstream: "Impact", Status: StatusImplemented, Mechanism: "canary_encrypt_restore", Note: "Implemented assigned-target, canary restore only"},
		{ID: "T1489", Tactic: "TA0040", Name: "Service Stop", Workstream: "Impact", Status: StatusImplemented, Mechanism: "service_stop_restart", Note: "Implemented assigned-target"},
		{ID: "T1490", Tactic: "TA0040", Name: "Inhibit System Recovery", Workstream: "Impact", Status: StatusImplemented, Mechanism: "config_toggle_restore", Note: "Implemented assigned-target, reversible config only"},
		{ID: "T1491", Tactic: "TA0040", Name: "Defacement", Workstream: "Impact", Status: StatusImplemented, Mechanism: "deface_marker", Note: "Implemented assigned-target"},
		{ID: "T1491.001", Tactic: "TA0040", Name: "Internal Defacement", Workstream: "Impact", Status: StatusImplemented, Mechanism: "deface_marker", Note: "Implemented assigned-target"},
		{ID: "T1565.001", Tactic: "TA0040", Name: "Stored Data Manipulation", Workstream: "Impact", Status: StatusImplemented, Mechanism: "canary_modify", Note: "Implemented assigned-target"},
		{ID: "T1498", Tactic: "TA0040", Name: "Network Denial of Service", Workstream: "Impact", Status: StatusExcluded, Mechanism: "DoS remains out of scope"},
		{ID: "T1499", Tactic: "TA0040", Name: "Endpoint Denial of Service", Workstream: "Impact", Status: StatusExcluded, Mechanism: "DoS remains out of scope"},

		// Initial Access
		{ID: "T1566", Tactic: "TA0001", Name: "Phishing", Workstream: "Initial Access", Status: StatusImplemented, Mechanism: "phishing_simulate", Note: "Operator SMTP/landing endpoints, inert markers"},
		{ID: "T1566.001", Tactic: "TA0001", Name: "Spearphishing Attachment", Workstream: "Initial Access", Status: StatusImplemented, Mechanism: "phishing_simulate", Note: "Operator SMTP/landing endpoints, inert markers"},
		{ID: "T1566.002", Tactic: "TA0001", Name: "Spearphishing Link", Workstream: "Initial Access", Status: StatusImplemented, Mechanism: "phishing_simulate", Note: "Operator SMTP/landing endpoints, inert markers"},
		{ID: "T1566.003", Tactic: "TA0001", Name: "Spearphishing via Service", Workstream: "Initial Access", Status: StatusDeferred, Mechanism: "documented skip", Note: "Only operator-provided mail/landing services exist; no third-party service channel is simulated"},
		{ID: "T1133", Tactic: "TA0001", Name: "External Remote Services", Workstream: "Initial Access", Status: StatusImplemented, Mechanism: "remote_access_check with assigned SSH/SMB/WinRM/RDP endpoints", Note: "Implemented against assigned target"},
		{ID: "T1078", Tactic: "TA0001", Name: "Valid Accounts", Workstream: "Initial Access", Status: StatusImplemented, Mechanism: "U1 vault credential_ref, no duplicate store", Note: "Implemented (reuse)"},
		{ID: "T1078.002", Tactic: "TA0001", Name: "Domain Accounts", Workstream: "Initial Access", Status: StatusImplemented, Mechanism: "U1 vault credential_ref, no duplicate store", Note: "Implemented (reuse)"},
		{ID: "T1078.004", Tactic: "TA0001", Name: "Cloud Accounts", Workstream: "Initial Access", Status: StatusDeferred, Mechanism: "documented skip", Note: "No M9 task exercises a cloud account; U3 cloud credential paths stay outside M9"},
		{ID: "T1195", Tactic: "TA0001", Name: "Supply Chain Compromise", Workstream: "Initial Access", Status: StatusImplemented, Mechanism: "supply_chain_simulate against the target registry service", Note: "Implemented when assigned target has a registry"},
		{ID: "T1195.001", Tactic: "TA0001", Name: "Software Dependencies and Development Tools", Workstream: "Initial Access", Status: StatusImplemented, Mechanism: "supply_chain_simulate against the target registry service", Note: "Implemented when assigned target has a registry"},
		{ID: "T1195.002", Tactic: "TA0001", Name: "Software Supply Chain", Workstream: "Initial Access", Status: StatusImplemented, Mechanism: "supply_chain_simulate against the target registry service", Note: "Implemented when assigned target has a registry"},
		{ID: "T1195.003", Tactic: "TA0001", Name: "Compromise Hardware Supply Chain", Workstream: "Initial Access", Status: StatusExcluded, Mechanism: "No physical hardware in scope"},
		{ID: "T1189", Tactic: "TA0001", Name: "Drive-by Compromise", Workstream: "Initial Access", Status: StatusExcluded, Mechanism: "No browser exploit; documented skip"},
		{ID: "T1200", Tactic: "TA0001", Name: "Hardware Additions", Workstream: "Initial Access", Status: StatusExcluded, Mechanism: "No physical device; documented skip"},
		{ID: "T1199", Tactic: "TA0001", Name: "Trusted Relationship", Workstream: "Initial Access", Status: StatusExcluded, Mechanism: "No federated tenant; documented skip"},

		// Resource Development (assigned-target context only)
		{ID: "T1583", Tactic: "TA0042", Name: "Acquire Infrastructure", Workstream: "Resource Development", Status: StatusDeferred, Mechanism: "operator-provided target services and existing harness components", Note: "Assigned-target context only; never real VPS/domain purchases"},
		{ID: "T1587", Tactic: "TA0042", Name: "Develop Capabilities", Workstream: "Resource Development", Status: StatusDeferred, Mechanism: "operator-provided target services and existing harness components", Note: "Assigned-target context only; never real VPS/domain purchases"},
		{ID: "T1588", Tactic: "TA0042", Name: "Obtain Capabilities", Workstream: "Resource Development", Status: StatusDeferred, Mechanism: "operator-provided target services and existing harness components", Note: "Assigned-target context only; never real VPS/domain purchases"},
		{ID: "T1608", Tactic: "TA0042", Name: "Stage Capabilities", Workstream: "Resource Development", Status: StatusDeferred, Mechanism: "operator-provided target services and existing harness components", Note: "Assigned-target context only; never real VPS/domain purchases"},
	}
}

// Techniques returns the complete expanded per-ID ATT&CK technique registry.
func Techniques() []Technique {
	out := techniques()
	return out
}

// TechniquesByWorkstream returns registry entries for workstream (exact,
// case-insensitive match on the Workstream label).
func TechniquesByWorkstream(workstream string) []Technique {
	want := strings.TrimSpace(workstream)
	out := make([]Technique, 0)
	for _, t := range techniques() {
		if strings.EqualFold(strings.TrimSpace(t.Workstream), want) {
			out = append(out, t)
		}
	}
	return out
}

// ValidateTechniqueID validates an ATT&CK technique ID syntax.
func ValidateTechniqueID(id string) error {
	if !techniqueIDPattern.MatchString(id) {
		return fmt.Errorf("attcoverage: invalid ATT&CK technique id %q", id)
	}
	return nil
}
