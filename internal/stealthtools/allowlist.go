// Package stealthtools implements the M9 defense-impairment action pack:
// a fixed allowlist of pinned Windows atomic actions executed against the
// operator-assigned target with step-up approval, pre-registered cleanup,
// restore verification, attestation and redaction. There is no arbitrary
// host command and no process-kill path.
package stealthtools

import (
	"strings"

	"pwnix/internal/domain"
)

// Action is one allowlisted defense-impairment action.
type Action struct {
	Name                    string
	TechniqueIDs            []string
	AtomicTechniqueID       string
	CleanupKind             string
	RequiresWindowsEndpoint bool
}

// Actions returns the fixed five-action M9 defense-impairment allowlist.
func Actions() []Action {
	return []Action{
		{
			Name: "amsi_patch", TechniqueIDs: []string{"T1562.001"},
			AtomicTechniqueID: "T1562.001", CleanupKind: string(domain.CleanupKindOther),
			RequiresWindowsEndpoint: true,
		},
		{
			Name: "etw_patch", TechniqueIDs: []string{"T1562.001"},
			AtomicTechniqueID: "T1562.001", CleanupKind: string(domain.CleanupKindOther),
			RequiresWindowsEndpoint: true,
		},
		{
			Name: "process_inject", TechniqueIDs: []string{"T1055"},
			AtomicTechniqueID: "T1055", CleanupKind: string(domain.CleanupKindOther),
			RequiresWindowsEndpoint: true,
		},
		{
			Name: "log_tamper", TechniqueIDs: []string{"T1562.002"},
			AtomicTechniqueID: "T1562.002", CleanupKind: string(domain.CleanupKindOther),
			RequiresWindowsEndpoint: true,
		},
		{
			Name: "log_clear", TechniqueIDs: []string{"T1070.001"},
			AtomicTechniqueID: "T1070.001", CleanupKind: string(domain.CleanupKindOther),
			RequiresWindowsEndpoint: true,
		},
	}
}

// LookupAction resolves one allowlisted action by name.
func LookupAction(name string) (Action, bool) {
	name = strings.TrimSpace(name)
	for _, a := range Actions() {
		if a.Name == name {
			return a, true
		}
	}
	return Action{}, false
}
