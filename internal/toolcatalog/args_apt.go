package toolcatalog

import (
	"fmt"
	"regexp"
	"strings"
)

// APTSkippedManifests records APT/internals tools that are installed in the
// pinned rt-tools-apt:local image but cannot be exposed through a Task 9
// manifest without inventing unsupported flags or an unsafe execution mode.
// Each reason is verified against the pinned source/package noted in the
// reason and must stay in sync with the Task 13 docs/tool-packs capability
// table.
var APTSkippedManifests = map[string]string{
	"netexec_action":  "omitted: pinned NetExec 1.5.1 has no --json output option (nxc/cli.py output options are only --no-progress/--log/--verbose/--debug); the required strict netexec-json output cannot be verified and no text-parser fallback is allowed",
	"evil_winrm_exec": "omitted: pinned evil-winrm 4.1 has no non-interactive command flag (-x/--exec is not defined by its OptionParser) and only provides an interactive Readline PowerShell shell; safe non-interactive remote command execution cannot be enforced with the fixed argv contract",
}

const (
	aptImageRef = "rt-tools-apt:local"

	nmapBinary        = "/usr/bin/nmap"
	impacketSecrets   = "/usr/local/bin/impacket-secretsdump"
	impacketGetNP     = "/usr/local/bin/impacket-GetNPUsers"
	impacketGetSPN    = "/usr/local/bin/impacket-GetUserSPNs"
	impacketSMBClient = "/usr/local/bin/impacket-smbclient"
	impacketWMIExec   = "/usr/local/bin/impacket-wmiexec"
	bloodhoundBinary  = "/opt/venv/bin/bloodhound-python"
	certipyBinary     = "/opt/venv/bin/certipy"
	kerbruteBinary    = "/usr/local/bin/kerbrute"

	impacketLSInputPath = "/work/input/smbclient-ls.txt"
)

var (
	aptCredentialRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	aptNmapScripts          = map[string]bool{
		"http-title":        true,
		"http-headers":      true,
		"smb-os-discovery":  true,
		"smb-security-mode": true,
		"ldap-rootdse":      true,
		"ssl-cert":          true,
	}
	aptImpacketActions = map[string]bool{
		"secretsdump":  true,
		"GetNPUsers":   true,
		"GetUserSPNs":  true,
		"smbclient_ls": true,
		"wmiexec":      true,
	}
)

func init() {
	mustRegisterAPTBuilder("nmap_scan", buildNmapScanArgs)
	mustRegisterAPTBuilder("impacket_action", buildImpacketActionArgs)
	mustRegisterAPTBuilder("bloodhound_collect", buildBloodHoundCollectArgs)
	mustRegisterAPTBuilder("certipy_action", buildCertipyActionArgs)
	mustRegisterAPTBuilder("kerbrute_enum", buildKerbruteEnumArgs)
}

func mustRegisterAPTBuilder(name string, fn ArgBuilder) {
	if err := RegisterArgBuilder(name, fn); err != nil {
		panic(fmt.Sprintf("toolcatalog: register APT arg builder %s: %v", name, err))
	}
}

func aptRejectUnknownFields(obj map[string]any, allowed ...string) error {
	allow := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		allow[k] = true
	}
	for k := range obj {
		if !allow[k] {
			return fmt.Errorf("unknown field %q", k)
		}
	}
	return nil
}

func aptRequiredString(obj map[string]any, key string) (string, error) {
	raw, ok := obj[key]
	if !ok {
		return "", fmt.Errorf("%s is required", key)
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", key)
	}
	if s == "" || s != strings.TrimSpace(s) {
		return "", fmt.Errorf("%s must be a non-empty string without surrounding whitespace", key)
	}
	return s, nil
}

func aptOptionalString(obj map[string]any, key string) (string, bool, error) {
	raw, ok := obj[key]
	if !ok {
		return "", false, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", false, fmt.Errorf("%s must be a string", key)
	}
	if s == "" || s != strings.TrimSpace(s) {
		return "", false, fmt.Errorf("%s must be a non-empty string without surrounding whitespace", key)
	}
	return s, true, nil
}

func aptOptionalBool(obj map[string]any, key string, def bool) (bool, error) {
	raw, ok := obj[key]
	if !ok {
		return def, nil
	}
	v, ok := raw.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean", key)
	}
	return v, nil
}

func aptOptionalStringArray(obj map[string]any, key string, minItems, maxItems int) ([]string, bool, error) {
	raw, ok := obj[key]
	if !ok {
		return nil, false, nil
	}
	var values []string
	switch typed := raw.(type) {
	case []string:
		values = append(values, typed...)
	case []any:
		values = make([]string, 0, len(typed))
		for i, item := range typed {
			s, ok := item.(string)
			if !ok {
				return nil, false, fmt.Errorf("%s[%d] must be a string", key, i)
			}
			values = append(values, s)
		}
	default:
		return nil, false, fmt.Errorf("%s must be an array of strings", key)
	}
	if len(values) < minItems {
		return nil, false, fmt.Errorf("%s must contain at least %d item(s)", key, minItems)
	}
	if maxItems > 0 && len(values) > maxItems {
		return nil, false, fmt.Errorf("%s must contain at most %d items", key, maxItems)
	}
	return values, true, nil
}

func aptValidateCredentialRef(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || len(raw) > 128 || !aptCredentialRefPattern.MatchString(raw) {
		return "", fmt.Errorf("credential_ref must be a safe credential reference ID (1..128 characters)")
	}
	return raw, nil
}

func aptValidateHostOrIP(raw string) (string, error) {
	if ip, err := ValidateIP(raw); err == nil {
		return ip, nil
	}
	if host, err := ValidateHostname(raw); err == nil {
		return host, nil
	}
	return "", fmt.Errorf("target must be a valid IP address or DNS hostname")
}

func aptRequireBinary(m Manifest, want string) error {
	if m.Binary != want {
		return fmt.Errorf("manifest %s has unexpected binary %q", m.Name, m.Binary)
	}
	return nil
}

func buildNmapScanArgs(m Manifest, obj map[string]any) ([]string, error) {
	if err := aptRequireBinary(m, nmapBinary); err != nil {
		return nil, err
	}
	if err := aptRejectUnknownFields(obj, "targets", "ports", "service_detect", "scripts_ids"); err != nil {
		return nil, err
	}
	rawTargets, present, err := aptOptionalStringArray(obj, "targets", 1, 16)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, fmt.Errorf("targets is required")
	}
	targets := make([]string, 0, len(rawTargets))
	for i, raw := range rawTargets {
		target, err := ValidateIPOrCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("targets[%d]: %w", i, err)
		}
		targets = append(targets, target)
	}
	portsRaw, err := aptRequiredString(obj, "ports")
	if err != nil {
		return nil, err
	}
	ports, err := ValidatePortSpec(portsRaw)
	if err != nil {
		return nil, fmt.Errorf("ports: %w", err)
	}
	serviceDetect, err := aptOptionalBool(obj, "service_detect", false)
	if err != nil {
		return nil, err
	}
	scripts, hasScripts, err := aptOptionalStringArray(obj, "scripts_ids", 0, 4)
	if err != nil {
		return nil, err
	}
	seenScripts := make(map[string]bool, len(scripts))
	cleanedScripts := make([]string, 0, len(scripts))
	for i, s := range scripts {
		if !aptNmapScripts[s] {
			return nil, fmt.Errorf("scripts_ids[%d]: unsupported NSE script %q", i, s)
		}
		if seenScripts[s] {
			return nil, fmt.Errorf("scripts_ids contains duplicate script %q", s)
		}
		seenScripts[s] = true
		cleanedScripts = append(cleanedScripts, s)
	}

	argv := make([]string, 0, len(m.ArgvPrefix)+12+len(targets))
	argv = append(argv, m.ArgvPrefix...)
	if len(argv) < 1 || argv[0] != nmapBinary {
		return nil, fmt.Errorf("invalid nmap argv prefix")
	}
	argv = append(argv, "-p", ports, "-oX", "-")
	if serviceDetect {
		argv = append(argv, "-sV", "--version-light")
	}
	if hasScripts && len(cleanedScripts) > 0 {
		argv = append(argv, "--script", strings.Join(cleanedScripts, ","))
	}
	argv = append(argv, "--")
	argv = append(argv, targets...)
	return argv, nil
}

func buildImpacketActionArgs(m Manifest, obj map[string]any) ([]string, error) {
	if err := aptRequireBinary(m, impacketSecrets); err != nil {
		return nil, err
	}
	if err := aptRejectUnknownFields(obj, "action", "target", "credential_ref", "wordlist_id", "share", "command", "just_dc"); err != nil {
		return nil, err
	}
	action, err := aptRequiredString(obj, "action")
	if err != nil {
		return nil, err
	}
	if !aptImpacketActions[action] {
		return nil, fmt.Errorf("action %q is not allowlisted", action)
	}
	targetRaw, err := aptRequiredString(obj, "target")
	if err != nil {
		return nil, err
	}
	target, err := ValidateIP(targetRaw)
	if err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}
	credentialRef, hasCred, err := aptOptionalString(obj, "credential_ref")
	if err != nil {
		return nil, err
	}
	if hasCred {
		credentialRef, err = aptValidateCredentialRef(credentialRef)
		if err != nil {
			return nil, err
		}
	}
	wordlistID, hasWordlist, err := aptOptionalString(obj, "wordlist_id")
	if err != nil {
		return nil, err
	}
	if hasWordlist && wordlistID != "users-small" {
		return nil, fmt.Errorf("wordlist_id %q is not allowlisted", wordlistID)
	}
	share, hasShare, err := aptOptionalString(obj, "share")
	if err != nil {
		return nil, err
	}
	if hasShare {
		share, err = ValidateSafeName(share)
		if err != nil {
			return nil, fmt.Errorf("share: %w", err)
		}
	}
	command, hasCommand, err := aptOptionalString(obj, "command")
	if err != nil {
		return nil, err
	}
	if hasCommand {
		command, err = ValidateCommandString(command)
		if err != nil {
			return nil, fmt.Errorf("command: %w", err)
		}
	}
	justDC, err := aptOptionalBool(obj, "just_dc", false)
	if err != nil {
		return nil, err
	}
	_, justDCPresent := obj["just_dc"]
	if justDCPresent && action != "secretsdump" {
		return nil, fmt.Errorf("just_dc is only allowed for secretsdump")
	}

	credTarget := "{{RT_CRED_DOMAIN}}/{{RT_CRED_USER}}:{{RT_CRED_PASSWORD}}"
	switch action {
	case "secretsdump":
		if !hasCred {
			return nil, fmt.Errorf("credential_ref is required for secretsdump")
		}
		if hasWordlist {
			return nil, fmt.Errorf("wordlist_id is only allowed for GetNPUsers")
		}
		if hasCommand {
			return nil, fmt.Errorf("command is only allowed for wmiexec")
		}
		if hasShare {
			return nil, fmt.Errorf("share is only allowed for smbclient_ls")
		}
		argv := []string{impacketSecrets, "-dc-ip", target}
		if justDC {
			argv = append(argv, "-just-dc")
		}
		argv = append(argv, credTarget+"@"+target)
		return argv, nil
	case "GetNPUsers":
		if hasCommand || hasShare || justDCPresent {
			return nil, fmt.Errorf("only credential_ref or wordlist_id are allowed for GetNPUsers")
		}
		if hasCred == hasWordlist {
			return nil, fmt.Errorf("GetNPUsers requires exactly one of credential_ref or wordlist_id")
		}
		if hasWordlist {
			return []string{
				impacketGetNP, "-request", "-no-pass", "-dc-ip", target,
				"-usersfile", "/work/data/users-small", "{{RT_CRED_DOMAIN}}/",
			}, nil
		}
		return []string{
			impacketGetNP, "-request", "-dc-ip", target, credTarget,
		}, nil
	case "GetUserSPNs":
		if !hasCred {
			return nil, fmt.Errorf("credential_ref is required for GetUserSPNs")
		}
		if hasWordlist || hasCommand || hasShare {
			return nil, fmt.Errorf("only credential_ref is allowed for GetUserSPNs")
		}
		return []string{
			impacketGetSPN, "-request", "-dc-ip", target, credTarget,
		}, nil
	case "smbclient_ls":
		if !hasCred {
			return nil, fmt.Errorf("credential_ref is required for smbclient_ls")
		}
		if hasWordlist || hasCommand {
			return nil, fmt.Errorf("only credential_ref and optional share are allowed for smbclient_ls")
		}
		return []string{
			impacketSMBClient, "-inputfile", impacketLSInputPath,
			credTarget + "@" + target,
		}, nil
	case "wmiexec":
		if !hasCred {
			return nil, fmt.Errorf("credential_ref is required for wmiexec")
		}
		if !hasCommand {
			return nil, fmt.Errorf("command is required for wmiexec")
		}
		if hasWordlist || hasShare {
			return nil, fmt.Errorf("only credential_ref and command are allowed for wmiexec")
		}
		return []string{
			impacketWMIExec, credTarget + "@" + target, command,
		}, nil
	default:
		return nil, fmt.Errorf("action %q is not allowlisted", action)
	}
}

func buildBloodHoundCollectArgs(m Manifest, obj map[string]any) ([]string, error) {
	if err := aptRequireBinary(m, bloodhoundBinary); err != nil {
		return nil, err
	}
	if err := aptRejectUnknownFields(obj, "domain", "dc", "credential_ref", "collection", "zip"); err != nil {
		return nil, err
	}
	domainRaw, err := aptRequiredString(obj, "domain")
	if err != nil {
		return nil, err
	}
	domain, err := ValidateHostname(domainRaw)
	if err != nil {
		return nil, fmt.Errorf("domain: %w", err)
	}
	credentialRef, err := aptRequiredString(obj, "credential_ref")
	if err != nil {
		return nil, err
	}
	if _, err := aptValidateCredentialRef(credentialRef); err != nil {
		return nil, err
	}
	collection := "default"
	if raw, ok := obj["collection"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("collection must be a string")
		}
		switch s {
		case "default", "all":
			collection = s
		default:
			return nil, fmt.Errorf("collection must be default or all; got %q", s)
		}
	}
	zipOutput, err := aptOptionalBool(obj, "zip", false)
	if err != nil {
		return nil, err
	}
	dc, hasDC, err := aptOptionalString(obj, "dc")
	if err != nil {
		return nil, err
	}
	if hasDC {
		// Pinned BloodHound.py 1.9.0 rejects IP literals for -dc and requires
		// an FQDN/hostname for the domain controller override.
		dc, err = ValidateHostname(dc)
		if err != nil {
			return nil, fmt.Errorf("dc must be a DNS hostname: %w", err)
		}
	}
	collectionArg := "Default"
	if collection == "all" {
		collectionArg = "All"
	}
	argv := []string{
		m.Binary, "-d", domain,
		"-u", "{{RT_CRED_USER}}",
		"-p", "{{RT_CRED_PASSWORD}}",
		"-c", collectionArg,
		"-op", "/work/out/bh",
	}
	if hasDC {
		argv = append(argv, "-dc", dc)
	}
	if zipOutput {
		argv = append(argv, "--zip")
	}
	return argv, nil
}

func buildCertipyActionArgs(m Manifest, obj map[string]any) ([]string, error) {
	if err := aptRequireBinary(m, certipyBinary); err != nil {
		return nil, err
	}
	if err := aptRejectUnknownFields(obj, "action", "target", "credential_ref", "vulnerable_only"); err != nil {
		return nil, err
	}
	action, err := aptRequiredString(obj, "action")
	if err != nil {
		return nil, err
	}
	if action != "find" {
		return nil, fmt.Errorf("action %q is not allowlisted; Certipy action allowlist v1 is find only", action)
	}
	targetRaw, err := aptRequiredString(obj, "target")
	if err != nil {
		return nil, err
	}
	target, err := aptValidateHostOrIP(targetRaw)
	if err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}
	credentialRef, err := aptRequiredString(obj, "credential_ref")
	if err != nil {
		return nil, err
	}
	if _, err := aptValidateCredentialRef(credentialRef); err != nil {
		return nil, err
	}
	vulnerableOnly, err := aptOptionalBool(obj, "vulnerable_only", false)
	if err != nil {
		return nil, err
	}
	argv := []string{
		m.Binary, "find",
		"-target", target,
		"-u", "{{RT_CRED_USER}}@{{RT_CRED_DOMAIN}}",
		"-p", "{{RT_CRED_PASSWORD}}",
		"-stdout", "-json",
		"-output", "/work/out/certipy",
	}
	if vulnerableOnly {
		argv = append(argv, "-vulnerable")
	}
	return argv, nil
}

func buildKerbruteEnumArgs(m Manifest, obj map[string]any) ([]string, error) {
	if err := aptRequireBinary(m, kerbruteBinary); err != nil {
		return nil, err
	}
	if err := aptRejectUnknownFields(obj, "action", "domain", "dc", "wordlist_id"); err != nil {
		return nil, err
	}
	action, err := aptRequiredString(obj, "action")
	if err != nil {
		return nil, err
	}
	if action != "userenum" {
		return nil, fmt.Errorf("action %q is not allowlisted; Kerbrute action allowlist v1 is userenum only", action)
	}
	domainRaw, err := aptRequiredString(obj, "domain")
	if err != nil {
		return nil, err
	}
	domain, err := ValidateHostname(domainRaw)
	if err != nil {
		return nil, fmt.Errorf("domain: %w", err)
	}
	wordlistRaw, err := aptRequiredString(obj, "wordlist_id")
	if err != nil {
		return nil, err
	}
	if wordlistRaw != "users-small" {
		return nil, fmt.Errorf("wordlist_id %q is not allowlisted for kerbrute userenum", wordlistRaw)
	}
	dc, hasDC, err := aptOptionalString(obj, "dc")
	if err != nil {
		return nil, err
	}
	if hasDC {
		dc, err = aptValidateHostOrIP(dc)
		if err != nil {
			return nil, fmt.Errorf("dc: %w", err)
		}
	}
	argv := []string{m.Binary, "userenum", "--domain", domain}
	if hasDC {
		argv = append(argv, "--dc", dc)
	}
	argv = append(argv, "--threads", "1", "--delay", "1000", "/work/data/"+wordlistRaw)
	return argv, nil
}
