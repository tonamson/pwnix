package playbooks

import (
	"sort"
	"strings"
)

// Technique is one verified MITRE ATT&CK Enterprise technique used by the U2
// playbook catalog and the invocation hook mapping. Only real, checked IDs are
// present; unknown IDs fail closed in ValidateSpec.
type Technique struct {
	ID     string
	Tactic string
	Name   string
}

// verifiedTechniques is the authoritative verified ATT&CK map. It contains
// exactly the IDs referenced by the U2 catalog, compiler and attack hooks.
var verifiedTechniques = map[string]Technique{
	"T1046":     {ID: "T1046", Tactic: "discovery", Name: "Network Service Discovery"},
	"T1087.002": {ID: "T1087.002", Tactic: "discovery", Name: "Domain Account"},
	"T1069.002": {ID: "T1069.002", Tactic: "discovery", Name: "Domain Groups"},
	"T1482":     {ID: "T1482", Tactic: "discovery", Name: "Domain Trust Discovery"},
	"T1615":     {ID: "T1615", Tactic: "discovery", Name: "Group Policy Discovery"},
	"T1558.003": {ID: "T1558.003", Tactic: "credential-access", Name: "Kerberoasting"},
	"T1558.004": {ID: "T1558.004", Tactic: "credential-access", Name: "AS-REP Roasting"},
	"T1003.006": {ID: "T1003.006", Tactic: "credential-access", Name: "DCSync"},
	"T1649":     {ID: "T1649", Tactic: "credential-access", Name: "Steal or Forge Authentication Certificates"},
	"T1021.006": {ID: "T1021.006", Tactic: "lateral-movement", Name: "Windows Remote Management"},
	"T1047":     {ID: "T1047", Tactic: "execution", Name: "Windows Management Instrumentation"},
	"T1059.001": {ID: "T1059.001", Tactic: "execution", Name: "PowerShell"},
	"T1021.002": {ID: "T1021.002", Tactic: "lateral-movement", Name: "SMB/Windows Admin Shares"},
	"T1053.005": {ID: "T1053.005", Tactic: "persistence", Name: "Scheduled Task"},
	"T1136.001": {ID: "T1136.001", Tactic: "persistence", Name: "Local Account"},
	"T1547.001": {ID: "T1547.001", Tactic: "persistence", Name: "Registry Run Keys / Startup Folder"},
	"T1110.003": {ID: "T1110.003", Tactic: "credential-access", Name: "Password Spraying"},
	"T1078":     {ID: "T1078", Tactic: "defense-evasion", Name: "Valid Accounts"},
	"T1018":     {ID: "T1018", Tactic: "discovery", Name: "Remote System Discovery"},
	// U3 service/C2/pivot/persistence hooks.
	"T1033": {ID: "T1033", Tactic: "discovery", Name: "System Owner/User Discovery"},
	"T1082": {ID: "T1082", Tactic: "discovery", Name: "System Information Discovery"},
	"T1057": {ID: "T1057", Tactic: "discovery", Name: "Process Discovery"},
	"T1049": {ID: "T1049", Tactic: "discovery", Name: "System Network Connections Discovery"},
	"T1071": {ID: "T1071", Tactic: "command-and-control", Name: "Application Layer Protocol"},
	"T1571": {ID: "T1571", Tactic: "command-and-control", Name: "Non-Standard Port"},
	"T1572": {ID: "T1572", Tactic: "command-and-control", Name: "Protocol Tunneling"},
	"T1570": {ID: "T1570", Tactic: "lateral-movement", Name: "Lateral Tool Transfer"},
	"T1219": {ID: "T1219", Tactic: "command-and-control", Name: "Remote Access Software"},
	"T1053": {ID: "T1053", Tactic: "persistence", Name: "Scheduled Task/Job"},
	"T1136": {ID: "T1136", Tactic: "persistence", Name: "Create Account"},
	"T1547": {ID: "T1547", Tactic: "persistence", Name: "Boot or Logon Autostart Execution"},
	// U3 defense-evasion timeline hooks (RecordEvasion).
	"T1027":     {ID: "T1027", Tactic: "defense-evasion", Name: "Obfuscated Files or Information"},
	"T1036":     {ID: "T1036", Tactic: "defense-evasion", Name: "Masquerading"},
	"T1055":     {ID: "T1055", Tactic: "defense-evasion", Name: "Process Injection"},
	"T1070":     {ID: "T1070", Tactic: "defense-evasion", Name: "Indicator Removal"},
	"T1070.001": {ID: "T1070.001", Tactic: "defense-evasion", Name: "Clear Windows Event Logs"},
	"T1070.004": {ID: "T1070.004", Tactic: "defense-evasion", Name: "File Deletion"},
	"T1112":     {ID: "T1112", Tactic: "defense-evasion", Name: "Modify Registry"},
	"T1134":     {ID: "T1134", Tactic: "defense-evasion", Name: "Access Token Manipulation"},
	"T1140":     {ID: "T1140", Tactic: "defense-evasion", Name: "Deobfuscate/Decode Files or Information"},
	"T1197":     {ID: "T1197", Tactic: "defense-evasion", Name: "BITS Jobs"},
	"T1202":     {ID: "T1202", Tactic: "defense-evasion", Name: "Indirect Command Execution"},
	"T1218":     {ID: "T1218", Tactic: "defense-evasion", Name: "System Binary Proxy Execution"},
	"T1222":     {ID: "T1222", Tactic: "defense-evasion", Name: "File and Directory Permissions Modification"},
	"T1497":     {ID: "T1497", Tactic: "defense-evasion", Name: "Virtualization/Sandbox Evasion"},
	"T1550":     {ID: "T1550", Tactic: "defense-evasion", Name: "Use Alternate Authentication Material"},
	"T1556":     {ID: "T1556", Tactic: "defense-evasion", Name: "Modify Authentication Process"},
	"T1562":     {ID: "T1562", Tactic: "defense-evasion", Name: "Impair Defenses"},
	"T1562.001": {ID: "T1562.001", Tactic: "defense-evasion", Name: "Disable or Modify Tools"},
	"T1562.002": {ID: "T1562.002", Tactic: "defense-evasion", Name: "Disable Windows Event Logging"},
	"T1564":     {ID: "T1564", Tactic: "defense-evasion", Name: "Hide Artifacts"},
	"T1574":     {ID: "T1574", Tactic: "defense-evasion", Name: "Hijack Execution Flow"},
	"T1620":     {ID: "T1620", Tactic: "defense-evasion", Name: "Reflective Code Loading"},
	// U3 cloud attribution/cleanup techniques (Task 10/11).
	"T1078.004": {ID: "T1078.004", Tactic: "defense-evasion", Name: "Valid Accounts: Cloud"},
	"T1526":     {ID: "T1526", Tactic: "discovery", Name: "Cloud Service Discovery"},
	"T1530":     {ID: "T1530", Tactic: "collection", Name: "Data from Cloud Storage"},
	"T1537":     {ID: "T1537", Tactic: "exfiltration", Name: "Transfer Data to Cloud Account"},
	"T1580":     {ID: "T1580", Tactic: "discovery", Name: "Cloud Infrastructure Discovery"},
	"T1619":     {ID: "T1619", Tactic: "discovery", Name: "Cloud Storage Object Discovery"},
	"T1623.001": {ID: "T1623.001", Tactic: "execution", Name: "Unix Shell"},
	"T1418":     {ID: "T1418", Tactic: "discovery", Name: "Software Discovery"},
	"T1424":     {ID: "T1424", Tactic: "discovery", Name: "Process Discovery"},
	"T1418.001": {ID: "T1418.001", Tactic: "discovery", Name: "Security Software Discovery"},
	"T1513":     {ID: "T1513", Tactic: "collection", Name: "Screen Capture"},
	"T1533":     {ID: "T1533", Tactic: "collection", Name: "Data from Local System"},
	"T1409":     {ID: "T1409", Tactic: "collection", Name: "Access Stored Application Data"},
	"T1521.003": {ID: "T1521.003", Tactic: "command-and-control", Name: "SSL Pinning"},
	"T1630.003": {ID: "T1630.003", Tactic: "defense-evasion", Name: "Disable or Modify System Firewall"},
	"T1617":     {ID: "T1617", Tactic: "defense-evasion", Name: "Hooking"},
	"T1633.001": {ID: "T1633.001", Tactic: "defense-evasion", Name: "System Checks"},
	"T1426":     {ID: "T1426", Tactic: "discovery", Name: "System Information Discovery"},
	// M10 platform techniques.
	"T1610": {ID: "T1610", Tactic: "execution", Name: "Deploy Container"},
	"T1611": {ID: "T1611", Tactic: "privilege-escalation", Name: "Escape to Host"},
	// M9 initial-access and staging techniques.
	"T1566":     {ID: "T1566", Tactic: "initial-access", Name: "Phishing"},
	"T1566.001": {ID: "T1566.001", Tactic: "initial-access", Name: "Spearphishing Attachment"},
	"T1566.002": {ID: "T1566.002", Tactic: "initial-access", Name: "Spearphishing Link"},
	"T1074":     {ID: "T1074", Tactic: "collection", Name: "Data Staged"},
	"T1074.001": {ID: "T1074.001", Tactic: "collection", Name: "Local Data Staging"},
	// M9 exfiltration techniques.
	"T1029": {ID: "T1029", Tactic: "exfiltration", Name: "Scheduled Transfer"},
	"T1030": {ID: "T1030", Tactic: "exfiltration", Name: "Data Transfer Size Limits"},
	"T1041": {ID: "T1041", Tactic: "exfiltration", Name: "Exfiltration Over C2 Channel"},
	"T1048": {ID: "T1048", Tactic: "exfiltration", Name: "Exfiltration Over Alternative Protocol"},
	"T1567": {ID: "T1567", Tactic: "exfiltration", Name: "Exfiltration Over Web Service"},
	// M9 impact simulation and collection techniques.
	"T1005":     {ID: "T1005", Tactic: "collection", Name: "Data from Local System"},
	"T1485":     {ID: "T1485", Tactic: "impact", Name: "Data Destruction"},
	"T1486":     {ID: "T1486", Tactic: "impact", Name: "Data Encrypted for Impact"},
	"T1489":     {ID: "T1489", Tactic: "impact", Name: "Service Stop"},
	"T1490":     {ID: "T1490", Tactic: "impact", Name: "Inhibit System Recovery"},
	"T1491":     {ID: "T1491", Tactic: "impact", Name: "Defacement"},
	"T1491.001": {ID: "T1491.001", Tactic: "impact", Name: "Internal Defacement"},
	"T1565":     {ID: "T1565", Tactic: "impact", Name: "Data Manipulation"},
	"T1565.001": {ID: "T1565.001", Tactic: "impact", Name: "Stored Data Manipulation"},
	"T1528":     {ID: "T1528", Tactic: "credential-access", Name: "Steal Application Access Token"},
	"T1550.001": {ID: "T1550.001", Tactic: "lateral-movement", Name: "Application Access Token"},
	"T1098.001": {ID: "T1098.001", Tactic: "persistence", Name: "Additional Cloud Credentials"},
	"T1098.003": {ID: "T1098.003", Tactic: "persistence", Name: "Additional Cloud Roles"},
	"T1087.004": {ID: "T1087.004", Tactic: "discovery", Name: "Cloud Account"},
	"T1613":     {ID: "T1613", Tactic: "discovery", Name: "Container and Resource Discovery"},
	"T1552.007": {ID: "T1552.007", Tactic: "credential-access", Name: "Container API"},
	"T1609":     {ID: "T1609", Tactic: "execution", Name: "Container Administration Command"},
	"T1068":     {ID: "T1068", Tactic: "privilege-escalation", Name: "Exploitation for Privilege Escalation"},
	"T1612":     {ID: "T1612", Tactic: "defense-evasion", Name: "Build Image on Host"},
	"T1548.001": {ID: "T1548.001", Tactic: "privilege-escalation", Name: "Setuid and Setgid"},
	"T1548.003": {ID: "T1548.003", Tactic: "privilege-escalation", Name: "Sudo and Sudo Caching"},
	"T1053.003": {ID: "T1053.003", Tactic: "execution", Name: "Cron"},
	"T1543.002": {ID: "T1543.002", Tactic: "persistence", Name: "Systemd Service"},
	"T1003.007": {ID: "T1003.007", Tactic: "credential-access", Name: "Proc Filesystem"},
	"T1553.001": {ID: "T1553.001", Tactic: "defense-evasion", Name: "Gatekeeper Bypass"},
	"T1553.002": {ID: "T1553.002", Tactic: "defense-evasion", Name: "Code Signing"},
	"T1543.001": {ID: "T1543.001", Tactic: "persistence", Name: "Launch Agent"},
	"T1547.015": {ID: "T1547.015", Tactic: "persistence", Name: "Login Items"},
	"T1059.002": {ID: "T1059.002", Tactic: "execution", Name: "AppleScript"},
	// U3 Phase 3 Atomic/Caldera discovery mapping additions.
	"T1016": {ID: "T1016", Tactic: "discovery", Name: "System Network Configuration Discovery"},
	"T1083": {ID: "T1083", Tactic: "discovery", Name: "File and Directory Discovery"},
}

// LookupTechnique returns the verified ATT&CK metadata for id.
func LookupTechnique(id string) (Technique, bool) {
	t, ok := verifiedTechniques[id]
	return t, ok
}

// IsVerifiedTechnique reports whether id is in the verified map.
func IsVerifiedTechnique(id string) bool {
	_, ok := verifiedTechniques[id]
	return ok
}

// VerifiedTechniqueIDs returns the sorted verified ID set for tests and
// downstream mapping validation.
func VerifiedTechniqueIDs() []string {
	ids := make([]string, 0, len(verifiedTechniques))
	for id := range verifiedTechniques {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// TechniqueName returns the verified display name, or the ID when unknown.
func TechniqueName(id string) string {
	if t, ok := verifiedTechniques[id]; ok {
		return t.Name
	}
	return strings.TrimSpace(id)
}
