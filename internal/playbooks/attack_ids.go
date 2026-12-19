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
