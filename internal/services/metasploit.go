package services

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/phase3"
)

// Curated lab exploit modules for the U3 Metasploit service. The M7 ephemeral
// scanner allowlist stays authoritative for module_check; exploit_run is
// limited to these documented modules and fixed option keys (no arbitrary
// console commands, payload drivers or listeners).
var curatedExploitModules = map[string]string{
	"exploit/multi/http/log4shell_header_injection": "Log4Shell HTTP Header Injection (lab)",
	"exploit/unix/ftp/vsftpd_234_backdoor":          "VSFTPD 2.3.4 Backdoor (lab)",
	"exploit/windows/smb/ms17_010_eternalblue":      "MS17-010 EternalBlue (lab)",
}

var curatedExploitPayloads = map[string]bool{
	"windows/x64/meterpreter/reverse_tcp": true,
	"windows/x64/shell/reverse_tcp":       true,
	"linux/x64/meterpreter/reverse_tcp":   true,
	"linux/x64/shell/reverse_tcp":         true,
}

var curatedExploitOptions = map[string]bool{
	"RPORT": true, "LHOST": true, "LPORT": true, "TARGETURI": true, "SSL": true,
	"THREADS": true, "TIMEOUT": true, "VERBOSE": true,
}

var msfQueryRe = regexp.MustCompile(`^[A-Za-z0-9 _./-]{1,128}$`)

func MetasploitExploitModules() []string {
	out := make([]string, 0, len(curatedExploitModules))
	for id := range curatedExploitModules {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func metasploitModuleEnum() string {
	all := append(phase3.MSFModuleIDs(), MetasploitExploitModules()...)
	sort.Strings(all)
	b, _ := json.Marshal(all)
	return string(b)
}

func newMetasploitProfile() domain.ServiceProfile {
	modules := metasploitModuleEnum()
	return domain.ServiceProfile{
		Name:               "metasploit",
		Kind:               domain.ServiceKindC2,
		Provider:           domain.SessionProviderDind,
		ImageRef:           phase3.ImageLabTools,
		Cmd:                []string{"/usr/local/bin/pwnix-msf", "--version"},
		Env:                map[string]string{"PWNIX_SERVICE": "metasploit"},
		HealthCheckJSON:    `{"kind":"process","command":"/usr/local/bin/pwnix-msf"}`,
		TTLMinutes:         60,
		LabOnly:            false,
		RequiresLabDefault: true,
		StepUpClass:        "c2_listener",
		LabProfile:         "lab-isolated",
		AllowedActions: []string{
			"start", "health", "rotate", "stop", "module_search", "module_info",
			"module_check", "exploit_run",
		},
		Actions: []domain.ServiceActionSpec{
			{Name: "start", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "health", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "rotate", Risk: "medium", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "stop", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"reason":{"type":"string","maxLength":256}}}`)},
			{Name: "module_search", Risk: "low", RequiresApproval: true, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"query":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9 _./-]{1,128}$"}},"required":["query"]}`)},
			{Name: "module_info", Risk: "low", RequiresApproval: true, InputSchema: json.RawMessage(fmt.Sprintf(`{"type":"object","additionalProperties":false,"properties":{"module":{"type":"string","enum":%s}},"required":["module"]}`, modules))},
			{Name: "module_check", Risk: "high", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(fmt.Sprintf(`{
  "type":"object","additionalProperties":false,
  "properties":{
    "module":{"type":"string","enum":%s},
    "target":{"type":"string","minLength":1,"maxLength":255},
    "options":{"type":"object","additionalProperties":true},
    "credential_ref":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}
  },"required":["module","target"]}`, modules))},
			{Name: "exploit_run", Risk: "critical", RequiresApproval: true, ApprovalClass: "destructive", InputSchema: json.RawMessage(fmt.Sprintf(`{
  "type":"object","additionalProperties":false,
  "properties":{
    "module":{"type":"string","enum":%s},
    "target":{"type":"string","minLength":1,"maxLength":255},
    "options":{"type":"object","additionalProperties":true},
    "payload":{"type":"string","enum":["windows/x64/meterpreter/reverse_tcp","windows/x64/shell/reverse_tcp","linux/x64/meterpreter/reverse_tcp","linux/x64/shell/reverse_tcp"]},
    "credential_ref":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},
    "run_as_job":{"type":"boolean"}
  },"required":["module","target"]}`, modules))},
		},
		RotationJSON: `{"kind":"token","rotate_seconds":3600}`,
		LicenseNote:  "Metasploit Framework upstream rapid7/metasploit-framework LICENSE (BSD-3-Clause; third-party components listed in upstream LICENSE)",
	}
}

func handleMetasploitAction(ctx context.Context, ac *actionContext) (map[string]any, error) {
	switch ac.action {
	case "start", "health":
		return map[string]any{"status": "running"}, nil
	case "rotate":
		ref, err := ac.m.rotateSessionToken(ctx, ac.session, ac.profile, ac.actionID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"rotated": true, "token_ref": ref}, nil
	case "stop":
		ac.stopAfter = true
		return map[string]any{"status": "stopping", "jobs_killed": true}, nil
	case "module_search":
		q, _ := ac.args["query"].(string)
		if !msfQueryRe.MatchString(q) {
			return nil, fmt.Errorf("services: metasploit query is invalid")
		}
		matches := []string{}
		for _, id := range phase3.MSFModuleIDs() {
			if strings.Contains(strings.ToLower(id), strings.ToLower(q)) {
				matches = append(matches, id)
			}
		}
		for _, id := range MetasploitExploitModules() {
			if strings.Contains(strings.ToLower(id), strings.ToLower(q)) {
				matches = append(matches, id)
			}
		}
		return map[string]any{"query": q, "modules": matches}, nil
	case "module_info":
		module, _ := ac.args["module"].(string)
		if err := validateServiceModule(module); err != nil {
			return nil, err
		}
		info := map[string]any{"module_id": module}
		if mod, ok := phase3.LookupMSFModule(module); ok {
			info["title"] = mod.Title
			options := make([]string, 0, len(mod.AllowedOptions))
			for k := range mod.AllowedOptions {
				options = append(options, k)
			}
			sort.Strings(options)
			info["options"] = options
		} else {
			info["title"] = curatedExploitModules[module]
		}
		return info, nil
	case "module_check", "exploit_run":
		return handleMetasploitRun(ctx, ac)
	default:
		return nil, fmt.Errorf("services: unsupported metasploit action %q", ac.action)
	}
}

func validateServiceModule(module string) error {
	if _, ok := phase3.LookupMSFModule(module); ok {
		return nil
	}
	if _, ok := curatedExploitModules[module]; ok {
		return nil
	}
	return fmt.Errorf("services: metasploit module %q is not in the curated allowlist", module)
}

func handleMetasploitRun(ctx context.Context, ac *actionContext) (map[string]any, error) {
	module, _ := ac.args["module"].(string)
	if err := validateServiceModule(module); err != nil {
		return nil, err
	}
	target, err := phase3.ValidateTarget(stringArgValue(ac.args, "target"))
	if err != nil {
		return nil, fmt.Errorf("services: metasploit target invalid: %w", err)
	}
	options := map[string]any{}
	if raw, ok := ac.args["options"]; ok && raw != nil {
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("services: metasploit options must be an object")
		}
		options = m
	}
	port := 80
	var optionEntries []string
	_, scanner := phase3.LookupMSFModule(module)
	if scanner {
		optionEntries, err = phase3.ValidateMSFOptions(module, options)
		if err != nil {
			return nil, err
		}
		if rawPort, ok := options["RPORT"]; ok {
			if p, perr := intFromAny(rawPort); perr == nil && p > 0 {
				port = int(p)
			}
		}
	} else {
		optionEntries, port, err = validateExploitOptions(options)
		if err != nil {
			return nil, err
		}
	}
	if ac.action == "exploit_run" {
		payload := ""
		if raw, ok := ac.args["payload"]; ok && raw != nil {
			payload, _ = raw.(string)
			if payload == "" || !curatedExploitPayloads[payload] {
				return nil, fmt.Errorf("services: metasploit payload %q is not in the curated lab allowlist", payload)
			}
		}
		_ = payload
	}
	// Target must be in engagement scope with an explicit allow rule; exclude wins.
	if err := validateTargetInScope(ctx, ac.m, ac.session.EngagementID, target, port); err != nil {
		return nil, err
	}
	// Credentialed actions resolve transient vault material. Hash-only material
	// fails closed when a password is required (never silently ignored).
	credRef := ac.credentialRef
	if credRef != "" {
		if err := ac.requireCredentialMaterial(ctx, credRef, true); err != nil {
			return nil, err
		}
	}
	argv := []string{"/usr/local/bin/pwnix-msf", "--module-id", module, "--target", target}
	for _, entry := range optionEntries {
		argv = append(argv, "--option", entry)
	}
	ac.execArgv = argv
	res, err := ac.exec(ctx, argv)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("services: metasploit %s exited %d", ac.action, res.ExitCode)
	}
	if ac.action == "exploit_run" {
		ac.recordTechnique("T1219", "Remote Access Software", "success")
		ac.recordTechnique("T1071", "Application Layer Protocol", "success")
	}
	return map[string]any{"module_id": module, "target": target, "exit_code": res.ExitCode, "status": "completed"}, nil
}

func validateExploitOptions(options map[string]any) ([]string, int, error) {
	if len(options) > 16 {
		return nil, 0, fmt.Errorf("services: metasploit options exceed 16 entries")
	}
	keys := make([]string, 0, len(options))
	for k := range options {
		if !curatedExploitOptions[k] {
			return nil, 0, fmt.Errorf("services: metasploit option %q is not allowlisted", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	port := 80
	for _, key := range keys {
		val := options[key]
		switch key {
		case "RPORT", "LPORT", "THREADS", "TIMEOUT":
			n, err := intFromAny(val)
			if err != nil {
				return nil, 0, fmt.Errorf("services: metasploit option %q must be an integer", key)
			}
			if key == "RPORT" || key == "LPORT" {
				if n < 1 || n > 65535 {
					return nil, 0, fmt.Errorf("services: metasploit option %q out of range", key)
				}
				if key == "RPORT" {
					port = int(n)
				}
			} else if n < 1 || n > 60 {
				return nil, 0, fmt.Errorf("services: metasploit option %q out of range", key)
			}
			out = append(out, fmt.Sprintf("%s=%d", key, n))
		case "SSL", "VERBOSE":
			b, ok := val.(bool)
			if !ok {
				return nil, 0, fmt.Errorf("services: metasploit option %q must be a boolean", key)
			}
			out = append(out, fmt.Sprintf("%s=%t", key, b))
		case "LHOST", "TARGETURI":
			s, ok := val.(string)
			if !ok || s == "" || len(s) > 256 || strings.ContainsAny(s, " \t\r\n;|&`$<>\"'\\") {
				return nil, 0, fmt.Errorf("services: metasploit option %q is invalid", key)
			}
			out = append(out, key+"="+s)
		}
	}
	return out, port, nil
}
