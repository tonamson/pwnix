// Package stealth implements the M12 fixed-allowlist defense-evasion action
// pack with mandatory profile authorization, optional/required restore,
// attestation/evidence and redaction. It never builds arbitrary host commands.
package stealth

import (
	"fmt"
	"sort"
	"strings"
)

type Action string

const (
	ActionAMSIPatch       Action = "amsi_patch"
	ActionETWPatch        Action = "etw_patch"
	ActionProcessInject   Action = "process_inject"
	ActionLogTamper       Action = "log_tamper"
	ActionLogClear        Action = "log_clear"
	ActionHookEvasion     Action = "hook_evasion"
	ActionInMemoryExec    Action = "in_memory_exec"
	ActionObfuscateLoader Action = "obfuscate_loader"
)

// ActionSpec is the code-level fixed allowlist entry for one stealth action.
// It maps to a verified ATT&CK technique and supported target platforms.
type ActionSpec struct {
	Action            Action   `json:"action"`
	TechniqueID       string   `json:"technique_id"`
	Tactic            string   `json:"tactic"`
	TechniqueName     string   `json:"technique_name"`
	Platforms         []string `json:"platforms"`
	RequiresRestore   bool     `json:"requires_restore"`
	RequiresElevation bool     `json:"requires_elevation"`
	Description       string   `json:"description"`
}

var catalog = []ActionSpec{
	{Action: ActionAMSIPatch, TechniqueID: "T1562.001", Tactic: "defense-evasion", TechniqueName: "Disable or Modify Tools", Platforms: []string{"windows"}, RequiresRestore: true, RequiresElevation: true, Description: "Patch AMSI provider in the current process for assigned-target validation"},
	{Action: ActionETWPatch, TechniqueID: "T1562.001", Tactic: "defense-evasion", TechniqueName: "Disable or Modify Tools", Platforms: []string{"windows"}, RequiresRestore: true, RequiresElevation: true, Description: "Patch ETW event provider in the current process for assigned-target validation"},
	{Action: ActionProcessInject, TechniqueID: "T1055", Tactic: "defense-evasion", TechniqueName: "Process Injection", Platforms: []string{"windows", "linux"}, RequiresRestore: false, RequiresElevation: false, Description: "Perform bounded test process injection through an assigned target session"},
	{Action: ActionLogTamper, TechniqueID: "T1070", Tactic: "defense-evasion", TechniqueName: "Indicator Removal", Platforms: []string{"windows", "linux", "darwin"}, RequiresRestore: true, RequiresElevation: true, Description: "Tamper with assigned-target log marker for detection validation with restore"},
	{Action: ActionLogClear, TechniqueID: "T1070.001", Tactic: "defense-evasion", TechniqueName: "Clear Windows Event Logs", Platforms: []string{"windows", "linux"}, RequiresRestore: false, RequiresElevation: true, Description: "Clear a bounded assigned-target test log through an approved session"},
	{Action: ActionHookEvasion, TechniqueID: "T1562.001", Tactic: "defense-evasion", TechniqueName: "Disable or Modify Tools", Platforms: []string{"windows", "linux"}, RequiresRestore: true, RequiresElevation: false, Description: "Apply a bounded in-process hook evasion change with restore"},
	{Action: ActionInMemoryExec, TechniqueID: "T1059.001", Tactic: "execution", TechniqueName: "PowerShell", Platforms: []string{"windows", "linux", "darwin"}, RequiresRestore: false, RequiresElevation: false, Description: "Execute a fixed in-memory loader payload through an approved session"},
	{Action: ActionObfuscateLoader, TechniqueID: "T1027", Tactic: "defense-evasion", TechniqueName: "Obfuscated Files or Information", Platforms: []string{"windows", "linux", "darwin"}, RequiresRestore: false, RequiresElevation: false, Description: "Run a fixed obfuscated loader flow against an assigned target"},
}

// ActionCatalog returns a deterministic copy of the fixed action allowlist.
func ActionCatalog() []ActionSpec {
	out := make([]ActionSpec, 0, len(catalog))
	for _, spec := range catalog {
		cp := spec
		cp.Platforms = append([]string(nil), spec.Platforms...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Action < out[j].Action })
	return out
}

// LookupAction resolves one fixed allowlisted action. Unknown/free-form action
// names fail closed.
func LookupAction(action Action) (ActionSpec, bool) {
	action = Action(strings.ToLower(strings.TrimSpace(string(action))))
	for _, spec := range catalog {
		if spec.Action == action {
			cp := spec
			cp.Platforms = append([]string(nil), spec.Platforms...)
			return cp, true
		}
	}
	return ActionSpec{}, false
}

// SupportedPlatforms returns platforms for one allowlisted action.
func SupportedPlatforms(action Action) ([]string, bool) {
	spec, ok := LookupAction(action)
	if !ok {
		return nil, false
	}
	return append([]string(nil), spec.Platforms...), true
}

func specSupportsPlatform(spec ActionSpec, platform string) bool {
	platform = strings.ToLower(strings.TrimSpace(platform))
	for _, p := range spec.Platforms {
		if p == platform {
			return true
		}
	}
	return false
}

// ValidateActionCatalog enforces uniqueness, valid action names, platforms and
// technique mapping shape at the package boundary.
func ValidateActionCatalog() error {
	seen := map[Action]bool{}
	if len(catalog) != 8 {
		return fmt.Errorf("stealth: fixed action catalog must contain 8 actions")
	}
	for _, spec := range catalog {
		if spec.Action == "" || seen[spec.Action] {
			return fmt.Errorf("stealth: duplicate or empty action %q", spec.Action)
		}
		seen[spec.Action] = true
		if !strings.HasPrefix(spec.TechniqueID, "T") || len(spec.TechniqueID) < 4 {
			return fmt.Errorf("stealth: invalid technique id for %s", spec.Action)
		}
		if len(spec.Platforms) == 0 {
			return fmt.Errorf("stealth: action %s has no platforms", spec.Action)
		}
		for _, p := range spec.Platforms {
			switch p {
			case "windows", "linux", "darwin":
			default:
				return fmt.Errorf("stealth: action %s has unsupported platform %q", spec.Action, p)
			}
		}
	}
	return nil
}

// ActionFromString validates a caller-provided action string against the fixed
// allowlist (used by strict parsers). Free-form host commands are rejected.
func ActionFromString(raw string) (Action, error) {
	action := Action(strings.ToLower(strings.TrimSpace(raw)))
	if _, ok := LookupAction(action); !ok {
		return "", fmt.Errorf("%w: %q", ErrUnsupportedAction, raw)
	}
	return action, nil
}
