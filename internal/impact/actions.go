// Package impact implements the M9 assigned-target impact simulation:
// non-destructive default actions, two-key owner-confirmed destructive
// actions (V5 impact_confirmation + tool_invocation), verified preconditions,
// fixed allowlisted commands on a U1 session, backup/restore verification and
// attestation. There is no wiper, ransomware or DoS action.
package impact

import (
	"strings"
)

// Mode identifies destructive versus non-destructive impact modes.
type Mode string

const (
	ModeNonDestructive Mode = "non_destructive"
	ModeDestructive    Mode = "destructive"
)

// TargetPathPlaceholder is replaced with the validated allowlisted target
// path when building fixed command argv. Callers can never inject arbitrary
// command strings.
const TargetPathPlaceholder = "{target_path}"

// Action is one allowlisted impact simulation action. Commands are fixed
// templates executed inside the U1 session workload on the assigned target.
type Action struct {
	Name           string
	TechniqueIDs   []string
	Destructive    bool
	LinuxCommand   []string
	WindowsCommand []string
	RestoreCommand []string
	TargetKind     string
}

// Actions returns the fixed eight-action M9 impact allowlist (four
// non-destructive, four destructive).
func Actions() []Action {
	return []Action{
		{
			Name: "canary_create", TechniqueIDs: []string{"T1005", "T1565.001"},
			Destructive: false, TargetKind: "canary_file",
			LinuxCommand:   []string{"sh", "-c", `printf 'rt-impact-canary' > "$1"`, "rt-impact", "{target_path}"},
			WindowsCommand: []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", "Set-Content -NoNewline -LiteralPath '{target_path}' -Value 'rt-impact-canary'"},
		},
		{
			Name: "canary_modify", TechniqueIDs: []string{"T1565.001"},
			Destructive: false, TargetKind: "canary_file",
			LinuxCommand:   []string{"sh", "-c", `printf 'rt-impact-modified' >> "$1"`, "rt-impact", "{target_path}"},
			WindowsCommand: []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", "Add-Content -LiteralPath '{target_path}' -Value 'rt-impact-modified'"},
		},
		{
			Name: "config_toggle_restore", TechniqueIDs: []string{"T1490"},
			Destructive: false, TargetKind: "target_config",
			LinuxCommand:   []string{"sh", "-c", `printf 'rt-impact-toggle' >> "$1"`, "rt-impact", "{target_path}"},
			WindowsCommand: []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", "Add-Content -LiteralPath '{target_path}' -Value 'rt-impact-toggle'"},
		},
		{
			Name: "detection_time", TechniqueIDs: []string{"T1005", "T1565.001"},
			Destructive: false, TargetKind: "canary_file",
			LinuxCommand:   []string{"sh", "-c", `printf 'rt-impact-detection-time' >> "$1"`, "rt-impact", "{target_path}"},
			WindowsCommand: []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", "Add-Content -LiteralPath '{target_path}' -Value 'rt-impact-detection-time'"},
		},
		{
			Name: "canary_encrypt_restore", TechniqueIDs: []string{"T1486"},
			Destructive: true, TargetKind: "canary_dataset",
			LinuxCommand:   []string{"sh", "-c", `printf 'rt-impact-encrypted' > "$1"`, "rt-impact", "{target_path}"},
			WindowsCommand: []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", "Set-Content -NoNewline -LiteralPath '{target_path}' -Value 'rt-impact-encrypted'"},
		},
		{
			Name: "canary_delete_restore", TechniqueIDs: []string{"T1485"},
			Destructive: true, TargetKind: "canary_file",
			LinuxCommand:   []string{"rm", "-f", "{target_path}"},
			WindowsCommand: []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", "Remove-Item -Force -LiteralPath '{target_path}'"},
		},
		{
			Name: "service_stop_restart", TechniqueIDs: []string{"T1489"},
			Destructive: true, TargetKind: "target_service",
			LinuxCommand:   []string{"sh", "-c", `printf 'rt-impact-service-stop' > "$1"`, "rt-impact", "{target_path}"},
			WindowsCommand: []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", "Set-Content -NoNewline -LiteralPath '{target_path}' -Value 'rt-impact-service-stop'"},
			RestoreCommand: []string{"sh", "-c", `printf 'rt-impact-service-start' >> "$1"`, "rt-impact", "{target_path}"},
		},
		{
			Name: "deface_marker", TechniqueIDs: []string{"T1491.001"},
			Destructive: true, TargetKind: "target_web_root",
			LinuxCommand:   []string{"sh", "-c", `printf 'rt-impact-deface-marker' > "$1"`, "rt-impact", "{target_path}"},
			WindowsCommand: []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", "Set-Content -NoNewline -LiteralPath '{target_path}' -Value 'rt-impact-deface-marker'"},
		},
	}
}

// LookupAction resolves one allowlisted impact action by name. Unknown names
// (including wiper/ransomware/DoS) are rejected.
func LookupAction(name string) (Action, bool) {
	name = strings.TrimSpace(name)
	for _, a := range Actions() {
		if a.Name == name {
			return a, true
		}
	}
	return Action{}, false
}

// CommandForPlatform returns the fixed argv template for the action on
// platform, or nil when unsupported.
func (a Action) CommandForPlatform(platform string) []string {
	switch platform {
	case "linux":
		return append([]string(nil), a.LinuxCommand...)
	case "windows":
		return append([]string(nil), a.WindowsCommand...)
	default:
		return nil
	}
}

// RenderCommand substitutes the validated target path placeholder in a fixed
// argv template. It rejects templates that would remain unresolved or
// contain NUL bytes.
func RenderCommand(template []string, targetPath string) ([]string, error) {
	if len(template) == 0 {
		return nil, ErrImpactCommandInvalid
	}
	out := make([]string, len(template))
	for i, arg := range template {
		rendered := strings.ReplaceAll(arg, TargetPathPlaceholder, targetPath)
		if strings.Contains(rendered, "{") && strings.Contains(rendered, "}") && strings.Contains(rendered, TargetPathPlaceholder) {
			return nil, ErrImpactCommandInvalid
		}
		if strings.ContainsRune(rendered, 0) {
			return nil, ErrImpactCommandInvalid
		}
		out[i] = rendered
	}
	return out, nil
}
