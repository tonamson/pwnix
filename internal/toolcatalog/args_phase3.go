package toolcatalog

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"pwnix/internal/phase3"
)

const (
	phase3ToolMetasploit = "metasploit_run"
	phase3ToolHashcat    = "hashcat_crack"
	phase3ToolAtomic     = "atomic_run"
	phase3ToolRubeus     = "rubeus_action"
	phase3ToolMimikatz   = "mimikatz_action"

	phase3MSFBinary        = "/usr/local/bin/pwnix-msf"
	phase3HashcatBinary    = "/usr/local/bin/rt-hashcat"
	phase3AtomicLinuxBin   = "/usr/local/bin/pwnix-atomic"
	phase3AtomicWineBin    = "/usr/local/bin/pwnix-atomic-wine"
	phase3RubeusBinary     = "/usr/local/bin/rt-rubeus"
	phase3MimikatzBinary   = "/usr/local/bin/rt-mimikatz"
	phase3HashInputPath    = "/work/input/hash.txt"
	phase3HashcatMaxOutput = 262144
)

var phase3HashArtifactPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

var phase3CredentialRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func init() {
	mustRegisterPhase3ArgBuilder(phase3ToolMetasploit, buildMetasploitArgs)
	mustRegisterPhase3ArgBuilder(phase3ToolHashcat, buildHashcatArgs)
	mustRegisterPhase3ArgBuilder(phase3ToolAtomic, buildAtomicArgs)
	mustRegisterPhase3ArgBuilder(phase3ToolRubeus, buildRubeusArgs)
	mustRegisterPhase3ArgBuilder(phase3ToolMimikatz, buildMimikatzArgs)
}

func mustRegisterPhase3ArgBuilder(name string, fn ArgBuilder) {
	if err := RegisterArgBuilder(name, fn); err != nil {
		panic(fmt.Sprintf("toolcatalog: register phase3 arg builder %s: %v", name, err))
	}
}

func validatePhase3ObjectFields(obj map[string]any, allowed ...string) error {
	set := make(map[string]bool, len(allowed))
	for _, field := range allowed {
		set[field] = true
	}
	for field := range obj {
		if !set[field] {
			return fmt.Errorf("unknown phase3 argument field %q", field)
		}
	}
	return nil
}

func requirePhase3ToolIdentity(m Manifest, wantName, wantBinary string) error {
	if m.Name != wantName {
		return fmt.Errorf("phase3 builder %s cannot build manifest %q", wantName, m.Name)
	}
	if m.Binary != wantBinary {
		return fmt.Errorf("phase3 manifest %s binary must be %s; got %q", wantName, wantBinary, m.Binary)
	}
	if len(m.ArgvPrefix) != 1 || m.ArgvPrefix[0] != wantBinary {
		return fmt.Errorf("phase3 manifest %s argv_prefix must be [%s]", wantName, wantBinary)
	}
	return nil
}

func validatePhase3Timeout(obj map[string]any, manifest Manifest) error {
	raw, ok := obj["timeout_s"]
	if !ok {
		return nil
	}
	timeout, err := JSONIntValue(raw)
	if err != nil {
		return fmt.Errorf("timeout_s %w", err)
	}
	if timeout < 1 || timeout > manifest.TimeoutMaxS {
		return fmt.Errorf("timeout_s must be between 1 and %d; got %d", manifest.TimeoutMaxS, timeout)
	}
	return nil
}

func phase3RequiredString(obj map[string]any, field string) (string, error) {
	raw, ok := obj[field]
	if !ok {
		return "", fmt.Errorf("%s is required", field)
	}
	s, ok := raw.(string)
	if !ok || s == "" || strings.TrimSpace(s) != s {
		return "", fmt.Errorf("%s must be a non-empty string without surrounding whitespace", field)
	}
	return s, nil
}

func buildMetasploitArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := requirePhase3ToolIdentity(m, phase3ToolMetasploit, phase3MSFBinary); err != nil {
		return nil, err
	}
	if err := validatePhase3ObjectFields(obj, "module_id", "target", "options", "timeout_s", "credential_ref"); err != nil {
		return nil, err
	}
	if err := phase3.RejectSecretArgs(obj); err != nil {
		return nil, err
	}
	if raw, ok := obj["credential_ref"]; ok {
		ref, ok := raw.(string)
		if !ok || !phase3CredentialRefPattern.MatchString(ref) || phase3.LooksLikeSecretValue(ref) {
			return nil, fmt.Errorf("%w: credential_ref must be an ID-only reference", phase3.ErrPlaintextCredentialRejected)
		}
	}
	moduleID, err := phase3RequiredString(obj, "module_id")
	if err != nil {
		return nil, err
	}
	if _, ok := phase3.LookupMSFModule(moduleID); !ok {
		return nil, fmt.Errorf("module_id %q is not in the curated Metasploit allowlist", moduleID)
	}
	targetRaw, err := phase3RequiredString(obj, "target")
	if err != nil {
		return nil, err
	}
	target, err := phase3.ValidateTarget(targetRaw)
	if err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}
	var options map[string]any
	if raw, ok := obj["options"]; ok {
		typed, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("options must be an object")
		}
		options = typed
	}
	optionEntries, err := phase3.ValidateMSFOptions(moduleID, options)
	if err != nil {
		return nil, err
	}
	if err := validatePhase3Timeout(obj, m); err != nil {
		return nil, err
	}
	argv := []string{m.Binary, "--module-id", moduleID, "--target", target}
	for _, entry := range optionEntries {
		argv = append(argv, "--option", entry)
	}
	return argv, nil
}

func buildHashcatArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := requirePhase3ToolIdentity(m, phase3ToolHashcat, phase3HashcatBinary); err != nil {
		return nil, err
	}
	if err := validatePhase3ObjectFields(obj, "hash_artifact_id", "mode", "wordlist_id", "mask", "timeout_s"); err != nil {
		return nil, err
	}
	if err := phase3.RejectSecretArgs(obj); err != nil {
		return nil, err
	}
	artifactID, err := phase3RequiredString(obj, "hash_artifact_id")
	if err != nil {
		return nil, err
	}
	if !phase3HashArtifactPattern.MatchString(artifactID) {
		return nil, fmt.Errorf("hash_artifact_id must be an ID-only reference")
	}
	modeID, err := phase3RequiredString(obj, "mode")
	if err != nil {
		return nil, err
	}
	mode, ok := phase3.LookupHashcatMode(modeID)
	if !ok {
		return nil, fmt.Errorf("mode %q is not in the curated hashcat mode allowlist", modeID)
	}
	_, hasWordlist := obj["wordlist_id"]
	_, hasMask := obj["mask"]
	if hasWordlist == hasMask {
		return nil, fmt.Errorf("exactly one of wordlist_id or mask is required")
	}
	argv := []string{m.Binary, "--mode", strconv.Itoa(mode.Mode), "--hash-file", phase3HashInputPath}
	if hasWordlist {
		wordlistID, err := phase3RequiredString(obj, "wordlist_id")
		if err != nil {
			return nil, err
		}
		wl, ok := phase3.LookupHashcatWordlist(wordlistID)
		if !ok {
			return nil, fmt.Errorf("wordlist_id %q is not in the curated hashcat wordlist allowlist", wordlistID)
		}
		argv = append(argv, "--wordlist", wl.Path)
	} else {
		maskRaw, err := phase3RequiredString(obj, "mask")
		if err != nil {
			return nil, err
		}
		mask, err := phase3.ValidateHashcatMask(maskRaw)
		if err != nil {
			return nil, err
		}
		argv = append(argv, "--mask", mask)
	}
	if err := validatePhase3Timeout(obj, m); err != nil {
		return nil, err
	}
	argv = append(argv, "--quiet", "--status-json")
	return argv, nil
}

func buildAtomicArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if m.Name != phase3ToolAtomic {
		return nil, fmt.Errorf("phase3 builder %s cannot build manifest %q", phase3ToolAtomic, m.Name)
	}
	if m.Binary != phase3AtomicLinuxBin || len(m.ArgvPrefix) != 1 || m.ArgvPrefix[0] != phase3AtomicLinuxBin {
		return nil, fmt.Errorf("phase3 manifest %s binary and argv_prefix must be %s", phase3ToolAtomic, phase3AtomicLinuxBin)
	}
	if err := validatePhase3ObjectFields(obj, "technique_id", "target_profile", "timeout_s"); err != nil {
		return nil, err
	}
	if err := phase3.RejectSecretArgs(obj); err != nil {
		return nil, err
	}
	techniqueID, err := phase3RequiredString(obj, "technique_id")
	if err != nil {
		return nil, err
	}
	if _, ok := phase3.LookupAtomicTechnique(techniqueID); !ok {
		return nil, fmt.Errorf("technique_id %q is not in the curated pinned Atomic allowlist", techniqueID)
	}
	profileRaw, err := phase3RequiredString(obj, "target_profile")
	if err != nil {
		return nil, err
	}
	profile, err := phase3.ValidateAtomicTargetProfile(profileRaw)
	if err != nil {
		return nil, err
	}
	if err := validatePhase3Timeout(obj, m); err != nil {
		return nil, err
	}
	binary := phase3AtomicLinuxBin
	if profile == "windows_wine" {
		binary = phase3AtomicWineBin
	}
	return []string{binary, "--technique-id", techniqueID, "--target-profile", profile}, nil
}

func buildRubeusArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := requirePhase3ToolIdentity(m, phase3ToolRubeus, phase3RubeusBinary); err != nil {
		return nil, err
	}
	if err := validatePhase3ObjectFields(obj, "action", "domain", "dc", "target", "username", "user", "service", "credential_ref", "winrm_credential_ref", "ticket_ref", "timeout_s"); err != nil {
		return nil, err
	}
	if err := phase3.RejectSecretArgs(obj); err != nil {
		return nil, err
	}
	action, err := phase3RequiredString(obj, "action")
	if err != nil {
		return nil, err
	}
	domain, err := phase3RequiredString(obj, "domain")
	if err != nil {
		return nil, err
	}
	dc := ""
	if raw, ok := obj["dc"]; ok {
		dc, _ = raw.(string)
	}
	if strings.TrimSpace(dc) == "" {
		if raw, ok := obj["target"]; ok {
			dc, _ = raw.(string)
		}
	}
	if strings.TrimSpace(dc) == "" {
		return nil, fmt.Errorf("dc is required")
	}
	if strings.TrimSpace(dc) != dc {
		return nil, fmt.Errorf("dc must not have surrounding whitespace")
	}
	credentialRef := ""
	if raw, ok := obj["credential_ref"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("credential_ref must be a string")
		}
		credentialRef = s
	}
	if raw, ok := obj["ticket_ref"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("ticket_ref must be a string")
		}
		if !phase3CredentialRefPattern.MatchString(s) || phase3.LooksLikeSecretValue(s) {
			return nil, fmt.Errorf("%w: ticket_ref must be an ID-only reference", phase3.ErrPlaintextCredentialRejected)
		}
		if credentialRef == "" && action == "ptt" {
			credentialRef = s
		}
	}
	for _, field := range []string{"username", "user", "service"} {
		if raw, ok := obj[field]; ok {
			s, ok := raw.(string)
			if !ok || s == "" || len(s) > 256 || strings.ContainsAny(s, " \t\r\n;|&$`\"'\\") {
				return nil, fmt.Errorf("%s is invalid", field)
			}
		}
	}
	argv, err := phase3.BuildRubeusArgv(action, domain, dc, credentialRef)
	if err != nil {
		return nil, err
	}
	if err := validatePhase3Timeout(obj, m); err != nil {
		return nil, err
	}
	return argv, nil
}

func buildMimikatzArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := requirePhase3ToolIdentity(m, phase3ToolMimikatz, phase3MimikatzBinary); err != nil {
		return nil, err
	}
	if err := validatePhase3ObjectFields(obj, "action", "target", "domain", "credential_ref", "winrm_credential_ref", "timeout_s"); err != nil {
		return nil, err
	}
	if err := phase3.RejectSecretArgs(obj); err != nil {
		return nil, err
	}
	action, err := phase3RequiredString(obj, "action")
	if err != nil {
		return nil, err
	}
	argv, err := phase3.BuildMimikatzArgv(action)
	if err != nil {
		return nil, err
	}
	if raw, ok := obj["target"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("target must be a string")
		}
		if _, err := phase3.ValidateTarget(s); err != nil {
			return nil, err
		}
		argv = append(argv, "--target", s)
	}
	if raw, ok := obj["domain"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("domain must be a string")
		}
		if _, err := phase3.ValidateDomain(s); err != nil {
			return nil, err
		}
		argv = append(argv, "--domain", s)
	}
	if raw, ok := obj["credential_ref"]; ok {
		ref, ok := raw.(string)
		if !ok || !phase3CredentialRefPattern.MatchString(ref) || phase3.LooksLikeSecretValue(ref) {
			return nil, fmt.Errorf("%w: credential_ref must be an ID-only reference", phase3.ErrPlaintextCredentialRejected)
		}
		argv = append(argv, "--credential-ref", ref, "--user", "{{PWNIX_CRED_USER}}", "--password", "{{PWNIX_CRED_PASSWORD}}")
	}
	if err := validatePhase3Timeout(obj, m); err != nil {
		return nil, err
	}
	return argv, nil
}
