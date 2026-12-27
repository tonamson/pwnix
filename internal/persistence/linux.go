package persistence

import (
	"fmt"
)

func linuxSystemdUnit(spec Spec, user bool) string {
	wanted := "multi-user.target"
	execPrefix := ""
	if user {
		wanted = "default.target"
	}
	_ = execPrefix
	return fmt.Sprintf(`[Unit]
Description=Pwnix persistent agent %s
After=network-online.target

[Service]
Type=simple
ExecStart=%s -config %s
Restart=always
RestartSec=10

[Install]
WantedBy=%s
`, spec.Name, agentBinary("linux"), spec.ConfigRef, wanted)
}

func linuxSystemdPlan(spec Spec, user bool) (Plan, error) {
	dir := "/etc/systemd/system"
	ctl := []string{"systemctl"}
	unit := spec.Name + ".service"
	path := dir + "/" + unit
	if user {
		dir = "/etc/systemd/user"
		ctl = []string{"systemctl", "--user"}
		path = dir + "/" + unit
	}
	with := func(args ...string) []string {
		return append(append([]string(nil), ctl...), args...)
	}
	plan := Plan{Spec: spec}
	plan.Steps = append(plan.Steps,
		Step{Phase: PhaseInstall, Description: "write systemd unit", Files: []FileOp{{Path: path, Content: linuxSystemdUnit(spec, user), Mode: 0644}}},
		Step{Phase: PhaseInstall, Description: "systemd daemon-reload", Argv: with("daemon-reload")},
		Step{Phase: PhaseInstall, Description: "enable and start unit", Argv: with("enable", "--now", unit)},
		Step{Phase: PhaseVerify, Description: "verify enabled", Argv: with("is-enabled", unit)},
		Step{Phase: PhaseRemove, Description: "disable and stop unit", Argv: with("disable", "--now", unit)},
		Step{Phase: PhaseRemove, Description: "remove unit file", Files: []FileOp{{Path: path, Remove: true}}},
		Step{Phase: PhaseRemove, Description: "systemd daemon-reload", Argv: with("daemon-reload")},
	)
	return plan, nil
}

func linuxCronPlan(spec Spec, user bool) (Plan, error) {
	plan := Plan{Spec: spec}
	line := fmt.Sprintf("@reboot %s -config %s\n", agentBinary("linux"), spec.ConfigRef)
	if user {
		tmp := "/tmp/pwnix-cron-" + spec.Name + ".cron"
		plan.Steps = append(plan.Steps,
			Step{Phase: PhaseInstall, Description: "write user crontab source", Files: []FileOp{{Path: tmp, Content: line, Mode: 0600}}},
			Step{Phase: PhaseInstall, Description: "install user crontab", Argv: []string{"crontab", tmp}},
			Step{Phase: PhaseVerify, Description: "verify user crontab", Argv: []string{"crontab", "-l"}},
			Step{Phase: PhaseRemove, Description: "remove user crontab", Argv: []string{"crontab", "-r"}},
			Step{Phase: PhaseRemove, Description: "remove crontab source", Files: []FileOp{{Path: tmp, Remove: true}}},
		)
		return plan, nil
	}
	path := "/etc/cron.d/pwnix-" + spec.Name
	cronLine := fmt.Sprintf("@reboot root %s -config %s\n", agentBinary("linux"), spec.ConfigRef)
	plan.Steps = append(plan.Steps,
		Step{Phase: PhaseInstall, Description: "write system cron file", Files: []FileOp{{Path: path, Content: cronLine, Mode: 0644}}},
		Step{Phase: PhaseVerify, Description: "verify cron file", Argv: []string{"/usr/bin/test", "-f", path}},
		Step{Phase: PhaseRemove, Description: "remove cron file", Argv: []string{"/usr/bin/rm", "-f", path}, Files: []FileOp{{Path: path, Remove: true}}},
	)
	return plan, nil
}

func linuxInitPlan(spec Spec) (Plan, error) {
	scriptPath := "/etc/init.d/pwnix-" + spec.Name
	content := fmt.Sprintf(`#!/bin/sh
### BEGIN INIT INFO
# Provides:          pwnix-%[2]s
# Required-Start:    $network
# Required-Stop:     $network
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: Pwnix persistent agent %[2]s
### END INIT INFO
case "$1" in
  start)
    %[1]s -config %[3]s >/dev/null 2>&1 &
    ;;
  stop)
    pkill -f 'pwnix-implant -config %[3]s' >/dev/null 2>&1 || true
    ;;
  status)
    pgrep -f 'pwnix-implant -config %[3]s' >/dev/null 2>&1
    ;;
  *)
    echo "usage: $0 {start|stop|status}" >&2
    exit 2
    ;;
esac
`, agentBinary("linux"), spec.Name, spec.ConfigRef)
	plan := Plan{Spec: spec}
	plan.Steps = append(plan.Steps,
		Step{Phase: PhaseInstall, Description: "write init script", Files: []FileOp{{Path: scriptPath, Content: content, Mode: 0755}}},
		Step{Phase: PhaseInstall, Description: "register init script", Argv: []string{"update-rc.d", "pwnix-" + spec.Name, "defaults"}},
		Step{Phase: PhaseInstall, Description: "start init script", Argv: []string{scriptPath, "start"}},
		Step{Phase: PhaseVerify, Description: "verify init script executable", Argv: []string{"/usr/bin/test", "-x", scriptPath}},
		Step{Phase: PhaseRemove, Description: "stop init script", Argv: []string{scriptPath, "stop"}},
		Step{Phase: PhaseRemove, Description: "unregister init script", Argv: []string{"update-rc.d", "pwnix-" + spec.Name, "remove"}},
		Step{Phase: PhaseRemove, Description: "remove init script", Files: []FileOp{{Path: scriptPath, Remove: true}}},
	)
	return plan, nil
}

func buildLinuxPlan(spec Spec) (Plan, error) {
	switch spec.Method {
	case MethodSystemdUser:
		return linuxSystemdPlan(spec, true)
	case MethodSystemdSystem:
		return linuxSystemdPlan(spec, false)
	case MethodCronUser:
		return linuxCronPlan(spec, true)
	case MethodCronSystem:
		return linuxCronPlan(spec, false)
	case MethodInitScript:
		return linuxInitPlan(spec)
	default:
		return Plan{}, fmt.Errorf("%w: unsupported linux method %q", ErrInvalidSpec, spec.Method)
	}
}
