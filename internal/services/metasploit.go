package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/phase3"
)

// MetasploitExploitModules returns the curated lab exploit allowlist shared
// with the phase3 catalog.
func MetasploitExploitModules() []string { return phase3.MSFExploitModuleIDs() }

func metasploitModuleEnum() string {
	all := append(phase3.MSFModuleIDs(), phase3.MSFExploitModuleIDs()...)
	sort.Strings(all)
	b, _ := json.Marshal(all)
	return string(b)
}

func metasploitPayloadEnum() string {
	b, _ := json.Marshal(phase3.MSFExploitPayloadIDs())
	return string(b)
}

func metasploitOptionKeys() []string {
	keys := map[string]bool{}
	for _, id := range phase3.MSFModuleIDs() {
		if mod, ok := phase3.LookupMSFModule(id); ok {
			for k := range mod.AllowedOptions {
				keys[k] = true
			}
		}
	}
	for _, id := range phase3.MSFExploitModuleIDs() {
		if mod, ok := phase3.LookupMSFExploitModule(id); ok {
			for k := range mod.AllowedOptions {
				keys[k] = true
			}
		}
	}
	out := make([]string, 0, len(keys))
	for k := range keys {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func metasploitOptionsSchema() string {
	keys := metasploitOptionKeys()
	props := map[string]any{}
	for _, k := range keys {
		switch k {
		case "PORTS":
			props[k] = map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "pattern": `^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?){0,15}$`}
		case "SSL", "VERBOSE":
			props[k] = map[string]any{"type": "boolean"}
		case "RPORT", "LPORT":
			props[k] = map[string]any{"type": "integer", "minimum": 1, "maximum": 65535}
		case "THREADS":
			props[k] = map[string]any{"type": "integer", "minimum": 1, "maximum": 16}
		case "TIMEOUT":
			props[k] = map[string]any{"type": "integer", "minimum": 1, "maximum": 60}
		default:
			props[k] = map[string]any{"type": "string", "minLength": 1, "maxLength": 256}
		}
	}
	obj := map[string]any{"type": "object", "additionalProperties": false, "properties": props}
	b, _ := json.Marshal(obj)
	return string(b)
}

var msfQueryRe = regexp.MustCompile(`^[A-Za-z0-9 _./-]{1,128}$`)

func newMetasploitProfile() domain.ServiceProfile {
	modules := metasploitModuleEnum()
	payloads := metasploitPayloadEnum()
	optionsSchema := metasploitOptionsSchema()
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
			{Name: "module_search", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"query":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9 _./-]{1,128}$"}},"required":["query"]}`)},
			{Name: "module_info", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(fmt.Sprintf(`{"type":"object","additionalProperties":false,"properties":{"module":{"type":"string","enum":%s}},"required":["module"]}`, modules))},
			{Name: "module_check", Risk: "high", RequiresApproval: true, ApprovalClass: "credential_access", InputSchema: json.RawMessage(fmt.Sprintf(`{
  "type":"object","additionalProperties":false,
  "properties":{
    "module":{"type":"string","enum":%s},
    "target":{"type":"string","minLength":1,"maxLength":255},
    "options":%s,
    "credential_ref":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}
  },"required":["module","target"]}`, modules, optionsSchema))},
			{Name: "exploit_run", Risk: "critical", RequiresApproval: true, ApprovalClass: "destructive", InputSchema: json.RawMessage(fmt.Sprintf(`{
  "type":"object","additionalProperties":false,
  "properties":{
    "module":{"type":"string","enum":%s},
    "target":{"type":"string","minLength":1,"maxLength":255},
    "options":%s,
    "payload":{"type":"string","enum":%s},
    "credential_ref":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},
    "run_as_job":{"type":"boolean"}
  },"required":["module","target"]}`, modules, optionsSchema, payloads))},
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
		for _, id := range phase3.MSFExploitModuleIDs() {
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
		} else if mod, ok := phase3.LookupMSFExploitModule(module); ok {
			info["title"] = mod.Title
			options := make([]string, 0, len(mod.AllowedOptions))
			for k := range mod.AllowedOptions {
				options = append(options, k)
			}
			sort.Strings(options)
			info["options"] = options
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
	if _, ok := phase3.LookupMSFExploitModule(module); ok {
		return nil
	}
	return fmt.Errorf("services: metasploit module %q is not in the curated allowlist", module)
}

func msfModuleAllowsOption(module, option string) bool {
	if mod, ok := phase3.LookupMSFModule(module); ok {
		_, ok = mod.AllowedOptions[option]
		return ok
	}
	if mod, ok := phase3.LookupMSFExploitModule(module); ok {
		_, ok = mod.AllowedOptions[option]
		return ok
	}
	return false
}

// resolveMetasploitEffectiveTarget normalizes an http(s) URL target and
// resolves the effective target port/SSL against explicit RPORT/SSL options.
// Scheme/port/RPORT/SSL conflicts fail closed before scope validation or
// approval; the wrapper independently applies the same rules.
func resolveMetasploitEffectiveTarget(module, rawTarget string, options map[string]any) (string, int, error) {
	effectivePort := 80
	hasRPORT := false
	if rawRPORT, ok := options["RPORT"]; ok && rawRPORT != nil {
		n, err := intFromAny(rawRPORT)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, fmt.Errorf("services: metasploit RPORT must be between 1 and 65535")
		}
		effectivePort = int(n)
		hasRPORT = true
	}
	if strings.Contains(rawTarget, "://") {
		u, err := url.Parse(rawTarget)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return "", 0, fmt.Errorf("services: metasploit target URL is invalid")
		}
		if !msfModuleAllowsOption(module, "RPORT") {
			return "", 0, fmt.Errorf("services: metasploit target URL is unsupported for module %q", module)
		}
		schemePort := 80
		if u.Scheme == "https" {
			schemePort = 443
		}
		urlPort := schemePort
		if rawPort := u.Port(); rawPort != "" {
			n, perr := strconv.Atoi(rawPort)
			if perr != nil || n < 1 || n > 65535 {
				return "", 0, fmt.Errorf("services: metasploit target URL port is invalid")
			}
			urlPort = n
		}
		if hasRPORT && effectivePort != urlPort {
			return "", 0, fmt.Errorf("services: metasploit RPORT %d conflicts with target URL port %d", effectivePort, urlPort)
		}
		effectivePort = urlPort
		expectedSSL := u.Scheme == "https"
		if rawSSL, ok := options["SSL"]; ok && rawSSL != nil {
			b, ok := rawSSL.(bool)
			if !ok {
				return "", 0, fmt.Errorf("services: metasploit SSL option must be a boolean")
			}
			if b != expectedSSL {
				return "", 0, fmt.Errorf("services: metasploit SSL option conflicts with target URL scheme")
			}
		} else if !msfModuleAllowsOption(module, "SSL") && expectedSSL {
			return "", 0, fmt.Errorf("services: metasploit target URL scheme is unsupported for module %q", module)
		}
		return u.Hostname(), effectivePort, nil
	}
	if strings.ContainsAny(rawTarget, "/?#@") {
		return "", 0, fmt.Errorf("services: metasploit target must be a host, IP address or http(s) URL")
	}
	return rawTarget, effectivePort, nil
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
	var optionEntries []string
	_, scanner := phase3.LookupMSFModule(module)
	if scanner {
		optionEntries, err = phase3.ValidateMSFOptions(module, options)
		if err != nil {
			return nil, err
		}
	} else {
		optionEntries, _, err = phase3.ValidateMSFExploitOptions(module, options)
		if err != nil {
			return nil, err
		}
	}
	scopeHost, port, err := resolveMetasploitEffectiveTarget(module, target, options)
	if err != nil {
		return nil, err
	}
	payload := ""
	if raw, ok := ac.args["payload"]; ok && raw != nil {
		payload, _ = raw.(string)
		if err := phase3.ValidateMSFExploitPayload(payload); err != nil {
			return nil, fmt.Errorf("services: %w", err)
		}
	}
	// Target must be in engagement scope with an explicit allow rule; exclude wins.
	if err := validateTargetInScope(ctx, ac.m, ac.session.EngagementID, scopeHost, port); err != nil {
		return nil, err
	}
	// Credentialed actions resolve transient vault material. Hash-only material
	// fails closed when a password is required (never silently ignored).
	credRef := ac.credentialRef
	if credRef != "" {
		requirePassword := ac.action == "exploit_run"
		if err := ac.requireCredentialMaterial(ctx, credRef, requirePassword); err != nil {
			return nil, err
		}
	}
	argv := []string{"/usr/local/bin/pwnix-msf", "--module-id", module, "--target", target}
	if payload != "" {
		argv = append(argv, "--payload", payload)
	}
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
