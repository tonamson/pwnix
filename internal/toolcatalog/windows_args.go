package toolcatalog

import (
	"fmt"
	"strings"

	"pwnix/internal/phase3"
)

const (
	windowsToolSharpHound = "sharphound_collect"
	windowsSharpHoundBin  = "/usr/local/bin/rt-sharphound"
)

func init() {
	if err := RegisterArgBuilder(windowsToolSharpHound, buildSharpHoundArgs); err != nil {
		panic(fmt.Sprintf("toolcatalog: register windows arg builder %s: %v", windowsToolSharpHound, err))
	}
}

func buildSharpHoundArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if m.Name != windowsToolSharpHound {
		return nil, fmt.Errorf("windows builder %s cannot build manifest %q", windowsToolSharpHound, m.Name)
	}
	if m.Binary != windowsSharpHoundBin || len(m.ArgvPrefix) != 1 || m.ArgvPrefix[0] != windowsSharpHoundBin {
		return nil, fmt.Errorf("windows manifest %s binary and argv_prefix must be %s", windowsToolSharpHound, windowsSharpHoundBin)
	}
	if err := validatePhase3ObjectFields(obj, "domain", "dc", "credential_ref", "winrm_credential_ref", "collection", "zip", "timeout_s"); err != nil {
		return nil, err
	}
	if err := phase3.RejectSecretArgs(obj); err != nil {
		return nil, err
	}
	domainRaw, err := phase3RequiredString(obj, "domain")
	if err != nil {
		return nil, err
	}
	domain, err := phase3.ValidateDomain(domainRaw)
	if err != nil {
		return nil, err
	}
	argv := []string{windowsSharpHoundBin, "--domain", domain}
	if raw, ok := obj["dc"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("dc must be a string")
		}
		dc, derr := phase3.ValidateDC(s)
		if derr != nil {
			return nil, derr
		}
		argv = append(argv, "--dc", dc)
	}
	credentialRef, err := phase3RequiredString(obj, "credential_ref")
	if err != nil {
		return nil, err
	}
	if !phase3CredentialRefPattern.MatchString(credentialRef) || phase3.LooksLikeSecretValue(credentialRef) {
		return nil, fmt.Errorf("%w: credential_ref must be an ID-only reference", phase3.ErrPlaintextCredentialRejected)
	}
	argv = append(argv, "--credential-ref", credentialRef, "--user", "{{PWNIX_CRED_USER}}", "--password", "{{PWNIX_CRED_PASSWORD}}")
	collection := "Default"
	if raw, ok := obj["collection"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("collection must be a string")
		}
		switch s {
		case "Default", "All", "DCOnly", "Session", "ACL", "Group", "Trusts", "Container":
			collection = s
		default:
			return nil, fmt.Errorf("collection %q is not allowlisted", s)
		}
	}
	argv = append(argv, "--collection", collection)
	if raw, ok := obj["zip"]; ok {
		b, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("zip must be a boolean")
		}
		if b {
			argv = append(argv, "--zip")
		}
	}
	if err := validatePhase3Timeout(obj, m); err != nil {
		return nil, err
	}
	return argv, nil
}

func validateRubeusTargetString(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("target is required")
	}
	_, err := phase3.ValidateTarget(raw)
	return err
}
