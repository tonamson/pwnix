package persistence

import (
	"fmt"
	"strings"
)

type MethodInfo struct {
	Method        Method
	Platform      string
	Technique     string
	FixedBinaries []string
}

var methodRegistry = map[Method]MethodInfo{
	MethodSystemdUser:        {Method: MethodSystemdUser, Platform: "linux", Technique: "T1543.002"},
	MethodSystemdSystem:      {Method: MethodSystemdSystem, Platform: "linux", Technique: "T1543.002"},
	MethodCronUser:           {Method: MethodCronUser, Platform: "linux", Technique: "T1053.003"},
	MethodCronSystem:         {Method: MethodCronSystem, Platform: "linux", Technique: "T1053.003"},
	MethodInitScript:         {Method: MethodInitScript, Platform: "linux", Technique: "T1543.002"},
	MethodWindowsScheduled:   {Method: MethodWindowsScheduled, Platform: "windows", Technique: "T1053.005"},
	MethodWindowsService:     {Method: MethodWindowsService, Platform: "windows", Technique: "T1543.002"},
	MethodWindowsWMI:         {Method: MethodWindowsWMI, Platform: "windows", Technique: "T1053.005"},
	MethodWindowsRegistryRun: {Method: MethodWindowsRegistryRun, Platform: "windows", Technique: "T1547.001"},
	MethodWindowsRegistrySvc: {Method: MethodWindowsRegistrySvc, Platform: "windows", Technique: "T1547.001"},
	MethodLaunchdAgent:       {Method: MethodLaunchdAgent, Platform: "darwin", Technique: "T1543.001"},
	MethodLaunchdDaemon:      {Method: MethodLaunchdDaemon, Platform: "darwin", Technique: "T1543.001"},
}

func MethodInfoFor(method Method) (MethodInfo, bool) {
	info, ok := methodRegistry[method]
	return info, ok
}

func MethodsForPlatform(platform string) []Method {
	out := []Method{}
	for method, info := range methodRegistry {
		if info.Platform == platform {
			out = append(out, method)
		}
	}
	// deterministic order
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func agentBinary(platform string) string {
	if platform == "windows" {
		return `C:\ProgramData\PwnixAgent\pwnix-implant.exe`
	}
	return "/usr/local/bin/pwnix-implant"
}

func windowsDataPath(name, suffix string) string {
	return `C:\ProgramData\PwnixAgent\` + name + suffix
}

// validateArgv enforces the fixed executable allowlist for generated commands.
func validateArgv(platform string, argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("%w: empty argv", ErrHostCommand)
	}
	for _, arg := range argv {
		if arg == "" || len(arg) > 2048 || strings.ContainsAny(arg, "\x00\r\n") {
			return fmt.Errorf("%w: invalid argv token", ErrHostCommand)
		}
	}
	switch platform {
	case "linux":
		exe := argv[0]
		if strings.HasPrefix(exe, "/etc/init.d/pwnix-") {
			if len(argv) != 2 || (argv[1] != "start" && argv[1] != "stop" && argv[1] != "status") {
				return fmt.Errorf("%w: init script verb is not allowlisted", ErrHostCommand)
			}
			break
		}
		if exe == "/usr/bin/rm" {
			if len(argv) != 3 || argv[1] != "-f" {
				return fmt.Errorf("%w: rm argv is not the fixed file-cleanup form", ErrHostCommand)
			}
			allowed := false
			for _, prefix := range []string{"/etc/cron.d/pwnix-", "/tmp/pwnix-cron-", "/etc/init.d/pwnix-", "/etc/systemd/system/", "/etc/systemd/user/", "/Library/LaunchAgents/", "/Library/LaunchDaemons/"} {
				if strings.HasPrefix(argv[2], prefix) && !strings.Contains(argv[2], "..") {
					allowed = true
				}
			}
			if !allowed {
				return fmt.Errorf("%w: rm path is not a fixed persistence path", ErrHostCommand)
			}
			break
		}
		switch exe {
		case "systemctl", "crontab", "update-rc.d", "/usr/bin/test":
		default:
			return fmt.Errorf("%w: linux executable %q is not allowlisted", ErrHostCommand, exe)
		}
	case "darwin":
		switch argv[0] {
		case "launchctl":
			ok := false
			if len(argv) == 3 && argv[1] == "list" && nameRE.MatchString(argv[2]) {
				ok = true
			} else if len(argv) == 4 && (argv[1] == "load" || argv[1] == "unload") && argv[2] == "-w" &&
				(strings.HasPrefix(argv[3], "/Library/LaunchAgents/") || strings.HasPrefix(argv[3], "/Library/LaunchDaemons/")) &&
				strings.HasSuffix(argv[3], ".plist") && !strings.Contains(argv[3], "..") {
				ok = true
			}
			if !ok {
				return fmt.Errorf("%w: launchctl invocation is not the fixed allowlist", ErrHostCommand)
			}
		case "/usr/local/bin/pwnix-implant":
		default:
			return fmt.Errorf("%w: darwin executable %q is not allowlisted", ErrHostCommand, argv[0])
		}
	case "windows":
		switch argv[0] {
		case "schtasks.exe", "sc.exe", "reg.exe", "powershell.exe":
		default:
			return fmt.Errorf("%w: windows executable %q is not allowlisted", ErrHostCommand, argv[0])
		}
		switch argv[0] {
		case "powershell.exe":
			if len(argv) != 9 || argv[1] != "-NoProfile" || argv[2] != "-NonInteractive" ||
				argv[3] != "-ExecutionPolicy" || argv[4] != "Bypass" || argv[5] != "-File" ||
				!strings.HasPrefix(argv[6], `C:\ProgramData\PwnixAgent\`) || argv[7] != "-Mode" ||
				(argv[8] != "install" && argv[8] != "verify" && argv[8] != "remove") {
				return fmt.Errorf("%w: powershell invocation is not the fixed script allowlist", ErrHostCommand)
			}
		case "schtasks.exe":
			if strings.Contains(strings.Join(argv, " "), "/XML") {
				if len(argv) != 7 || argv[1] != "/Create" || argv[2] != "/TN" || argv[4] != "/XML" ||
					!strings.HasPrefix(argv[5], `C:\ProgramData\PwnixAgent\`) || argv[6] != "/F" {
					return fmt.Errorf("%w: schtasks XML path is not the fixed agent directory", ErrHostCommand)
				}
			} else if len(argv) == 3 && argv[1] == "/Query" && argv[2] != "/TN" && false {
				return fmt.Errorf("%w: schtasks shape invalid", ErrHostCommand)
			} else {
				ok := (len(argv) == 4 && argv[1] == "/Query" && argv[2] == "/TN") ||
					(len(argv) == 5 && argv[1] == "/Delete" && argv[2] == "/TN" && argv[4] == "/F")
				if !ok {
					return fmt.Errorf("%w: schtasks invocation is not the fixed allowlist", ErrHostCommand)
				}
			}
		case "sc.exe":
			if len(argv) < 3 || (argv[1] != "create" && argv[1] != "query" && argv[1] != "stop" && argv[1] != "delete") {
				return fmt.Errorf("%w: sc.exe invocation is not the fixed allowlist", ErrHostCommand)
			}
		case "reg.exe":
			if len(argv) < 3 || argv[1] != "add" && argv[1] != "query" && argv[1] != "delete" {
				return fmt.Errorf("%w: reg.exe invocation is not the fixed allowlist", ErrHostCommand)
			}
			if !strings.HasPrefix(argv[2], `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`) &&
				!strings.HasPrefix(argv[2], `HKLM\SYSTEM\CurrentControlSet\Services\`) {
				return fmt.Errorf("%w: reg.exe key is not the fixed persistence key", ErrHostCommand)
			}
		}
	default:
		return fmt.Errorf("%w: unsupported platform %q", ErrHostCommand, platform)
	}
	// No shell metacharacter transport in any argument.
	for _, arg := range argv {
		if strings.Contains(arg, "&&") || strings.Contains(arg, "||") || strings.Contains(arg, ";") || strings.Contains(arg, "|") || strings.Contains(arg, "$(") || strings.Contains(arg, "`") {
			return fmt.Errorf("%w: shell metacharacter in argv", ErrHostCommand)
		}
	}
	return nil
}

func validateStep(step Step) error {
	if step.Phase != PhaseInstall && step.Phase != PhaseVerify && step.Phase != PhaseRemove {
		return fmt.Errorf("%w: invalid phase %q", ErrInvalidPlan, step.Phase)
	}
	if len(step.Argv) == 0 && len(step.Files) == 0 {
		return fmt.Errorf("%w: empty step", ErrInvalidPlan)
	}
	platform := "linux"
	// infer from file path or executable
	if step.Argv != nil {
		if strings.HasSuffix(step.Argv[0], ".exe") || step.Argv[0] == "powershell.exe" {
			platform = "windows"
		} else if step.Argv[0] == "launchctl" {
			platform = "darwin"
		}
	} else if len(step.Files) > 0 {
		p := step.Files[0].Path
		if strings.HasPrefix(p, `C:\`) {
			platform = "windows"
		} else if strings.HasPrefix(p, "/Library/Launch") || strings.HasPrefix(p, "/etc/systemd/") || strings.HasPrefix(p, "/etc/cron") || strings.HasPrefix(p, "/var/spool/cron") {
			platform = "linux"
		} else if strings.HasPrefix(p, "/Library/") {
			platform = "darwin"
		}
	}
	if len(step.Argv) > 0 {
		if err := validateArgv(platform, step.Argv); err != nil {
			return err
		}
	}
	for _, f := range step.Files {
		if f.Path == "" || len(f.Path) > 512 || strings.ContainsAny(f.Path, "\x00\r\n") || strings.Contains(f.Path, "..") {
			return fmt.Errorf("%w: invalid file path", ErrInvalidPlan)
		}
		if f.Remove {
			continue
		}
		if len(f.Content) > 64<<10 || f.Mode < 0 || f.Mode > 0777 {
			return fmt.Errorf("%w: invalid file write", ErrInvalidPlan)
		}
		if containsSecretMarker(f.Content) {
			return fmt.Errorf("%w: file content contains secret-like marker", ErrInvalidPlan)
		}
	}
	return nil
}

// ValidatePlan re-validates every fixed step allowlist before execution.
func ValidatePlan(plan Plan) error {
	if err := plan.Spec.Validate(); err != nil {
		return err
	}
	if len(plan.Steps) == 0 {
		return fmt.Errorf("%w: empty plan", ErrInvalidPlan)
	}
	seen := map[string]bool{}
	for _, step := range plan.Steps {
		if err := validateStepForPlatform(plan.Spec.Platform, step); err != nil {
			return err
		}
		seen[step.Phase] = true
	}
	for _, phase := range []string{PhaseInstall, PhaseVerify, PhaseRemove} {
		if !seen[phase] {
			return fmt.Errorf("%w: missing %s phase", ErrInvalidPlan, phase)
		}
	}
	return nil
}

func validateStepForPlatform(platform string, step Step) error {
	if err := validateStep(step); err != nil {
		return err
	}
	if len(step.Argv) > 0 {
		if err := validateArgv(platform, step.Argv); err != nil {
			return err
		}
	}
	return nil
}

// BuildPlan dispatches to the platform builder and re-validates the allowlist.
func BuildPlan(spec Spec) (Plan, error) {
	if err := spec.Validate(); err != nil {
		return Plan{}, err
	}
	var plan Plan
	var err error
	switch spec.Platform {
	case "linux":
		plan, err = buildLinuxPlan(spec)
	case "windows":
		plan, err = buildWindowsPlan(spec)
	case "darwin":
		plan, err = buildDarwinPlan(spec)
	default:
		err = fmt.Errorf("%w: unsupported platform", ErrInvalidSpec)
	}
	if err != nil {
		return Plan{}, err
	}
	if err := ValidatePlan(plan); err != nil {
		return Plan{}, err
	}
	return plan, nil
}

// RollbackArgv returns the first fixed remove argv used as the mandatory
// cleanup-action rollback spec.
func (p Plan) RollbackArgv() []string {
	for _, step := range p.Steps {
		if step.Phase == PhaseRemove && len(step.Argv) > 0 {
			return append([]string(nil), step.Argv...)
		}
	}
	return nil
}
