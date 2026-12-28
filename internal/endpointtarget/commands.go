package endpointtarget

import (
	"fmt"
	"sort"
	"strings"
)

// CommandMetadata describes one fixed remote command action.
type CommandMetadata struct {
	Action       string   `json:"action"`
	Command      string   `json:"command"`
	TechniqueIDs []string `json:"technique_ids"`
	RequiresPSPy bool     `json:"requires_pspy,omitempty"`
}

var wrapperBinary = "/opt/rt-endpoint/run_endpoint.sh"

var fixedCommands = map[string]CommandMetadata{
	"system_info":  {Action: "system_info", Command: "uname -a; id; hostname", TechniqueIDs: []string{"T1082"}},
	"users":        {Action: "users", Command: "getent passwd", TechniqueIDs: []string{"T1083"}},
	"suid":         {Action: "suid", Command: "find / -xdev -perm -4000 -type f 2>/dev/null", TechniqueIDs: []string{"T1083"}},
	"capabilities": {Action: "capabilities", Command: "getcap -r / 2>/dev/null", TechniqueIDs: []string{"T1083"}},
	"cron":         {Action: "cron", Command: "ls -la /etc/cron*; cat /etc/crontab", TechniqueIDs: []string{"T1083"}},
	"services":     {Action: "services", Command: "ps aux; systemctl list-units --type=service --no-pager", TechniqueIDs: []string{"T1057"}},
	"network":      {Action: "network", Command: "ss -tulpn", TechniqueIDs: []string{"T1049"}},
	"linpeas":      {Action: "linpeas", Command: "bash -s", TechniqueIDs: []string{"T1082", "T1057", "T1083", "T1049"}},
	"lsof":         {Action: "lsof", Command: "lsof -nP -i", TechniqueIDs: []string{"T1049"}},
	"pspy":         {Action: "pspy", Command: "timeout <duration> /tmp/pspy64 -pf -i 1000", TechniqueIDs: []string{"T1057"}, RequiresPSPy: true},
	// host_antiforensics actions: af.py is piped over SSH stdin (python3 -).
	"af_inventory": {Action: "af_inventory", Command: "python3 - inventory -m <marker> --hours 24", TechniqueIDs: []string{"T1070", "T1083"}},
	"af_scrub":     {Action: "af_scrub", Command: "python3 - scrub -m <marker> [--host <host>]", TechniqueIDs: []string{"T1070", "T1070.004"}},
	"af_journal":   {Action: "af_journal", Command: "python3 - journal -m <marker>", TechniqueIDs: []string{"T1070"}},
	"af_timestomp": {Action: "af_timestomp", Command: "python3 - timestomp <path> --ref <ref>", TechniqueIDs: []string{"T1070.006"}},
	"af_fixdir":    {Action: "af_fixdir", Command: "python3 - fixdir <path>", TechniqueIDs: []string{"T1070.006"}},
	"af_harden":    {Action: "af_harden", Command: "python3 - harden", TechniqueIDs: []string{"T1562", "T1562.002"}},
}

func CommandCatalog() []CommandMetadata {
	keys := make([]string, 0, len(fixedCommands))
	for k := range fixedCommands {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]CommandMetadata, 0, len(keys))
	for _, k := range keys {
		out = append(out, fixedCommands[k])
	}
	return out
}

func LookupCommand(action string) (CommandMetadata, bool) {
	cmd, ok := fixedCommands[action]
	return cmd, ok
}

// EndpointWrapperArgv returns the fixed argv passed to the in-image wrapper.
// Target host/port/user come only from preparer env, never argv.
func EndpointWrapperArgv(action string, durationS int) ([]string, error) {
	action = strings.TrimSpace(action)
	if action != "pspy" && action != "lsof" && action != "linpeas" {
		if _, ok := fixedCommands[action]; !ok {
			return nil, fmt.Errorf("endpointtarget: unsupported action %q", action)
		}
	}
	argv := []string{wrapperBinary, "--action", action, "--identity", "/work/creds/id_ed25519", "--known-hosts", "/work/input/known_hosts"}
	if action == "pspy" {
		if durationS < 5 || durationS > 30 {
			return nil, fmt.Errorf("endpointtarget: pspy duration_s must be 5..30")
		}
		argv = append(argv, "--duration", fmt.Sprintf("%d", durationS))
	}
	return argv, nil
}
