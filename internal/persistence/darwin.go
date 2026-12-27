package persistence

import (
	"fmt"
)

func darwinPlist(spec Spec, daemon bool) string {
	runAtLoad := "true"
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>-config</string>
    <string>%s</string>
  </array>
  <key>RunAtLoad</key><%s/>
  <key>KeepAlive</key><true/>
  <key>StartInterval</key><integer>%d</integer>
</dict>
</plist>
`, spec.Name, agentBinary("darwin"), spec.ConfigRef, runAtLoad, spec.IntervalSeconds)
}

func buildDarwinPlan(spec Spec) (Plan, error) {
	var path string
	switch spec.Method {
	case MethodLaunchdAgent:
		path = "/Library/LaunchAgents/" + spec.Name + ".plist"
	case MethodLaunchdDaemon:
		path = "/Library/LaunchDaemons/" + spec.Name + ".plist"
	default:
		return Plan{}, fmt.Errorf("%w: unsupported darwin method %q", ErrInvalidSpec, spec.Method)
	}
	plan := Plan{Spec: spec}
	plan.Steps = append(plan.Steps,
		Step{Phase: PhaseInstall, Description: "write launchd plist", Files: []FileOp{{Path: path, Content: darwinPlist(spec, spec.Method == MethodLaunchdDaemon), Mode: 0644}}},
		Step{Phase: PhaseInstall, Description: "load launchd plist", Argv: []string{"launchctl", "load", "-w", path}},
		Step{Phase: PhaseVerify, Description: "verify launchd label", Argv: []string{"launchctl", "list", spec.Name}},
		Step{Phase: PhaseRemove, Description: "unload launchd plist", Argv: []string{"launchctl", "unload", "-w", path}},
		Step{Phase: PhaseRemove, Description: "remove launchd plist", Files: []FileOp{{Path: path, Remove: true}}},
	)
	return plan, nil
}
