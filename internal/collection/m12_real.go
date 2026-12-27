package collection

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

// RealCollectionPolicy is the operator-selected real-path collection policy
// for M12. ProfileAuthorized must be true; AllowedRoots are operator-selected
// absolute path prefixes; optional AllowedExtensions are lowercase allowlist
// filters (empty allows all regular files under the roots).
type RealCollectionPolicy struct {
	ProfileAuthorized bool
	AllowedRoots      []string
	AllowedExtensions []string
}

func normalizeRealCollectionExtension(ext string) (string, error) {
	ext = strings.ToLower(strings.TrimSpace(ext))
	if ext == "" || len(ext) > 32 || !strings.HasPrefix(ext, ".") || strings.ContainsAny(ext, "/\\ \t\r\n*?[]{}") {
		return "", fmt.Errorf("collection: invalid real extension %q", ext)
	}
	for _, r := range ext[1:] {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '+' || r == '-') {
			return "", fmt.Errorf("collection: invalid real extension %q", ext)
		}
	}
	return ext, nil
}

func cleanRealRoot(platform Platform, root string) (string, error) {
	root = strings.TrimSpace(root)
	if root == "" || len(root) > 1024 || strings.Contains(root, "..") || strings.ContainsAny(root, "\x00\r\n*?[]{}") {
		return "", errors.New("collection: invalid m12 allowed root")
	}
	if platform == PlatformLinux {
		if !strings.HasPrefix(root, "/") {
			return "", errors.New("collection: m12 linux allowed root must be absolute")
		}
		return path.Clean(root), nil
	}
	if !strings.HasPrefix(root, `C:\`) && !strings.HasPrefix(root, `c:\`) {
		return "", errors.New("collection: m12 windows allowed root must be absolute")
	}
	if strings.Contains(root, "/") {
		return "", errors.New("collection: m12 windows allowed root must use backslash separators")
	}
	return strings.TrimSuffix(root, `\`), nil
}

func (p RealCollectionPolicy) Validate() error {
	if !p.ProfileAuthorized {
		return errors.New("collection: m12 autonomous profile authorization is required for real paths")
	}
	if len(p.AllowedRoots) == 0 || len(p.AllowedRoots) > 64 {
		return errors.New("collection: m12 allowed_roots must be 1..64 operator-selected paths")
	}
	seen := map[string]bool{}
	for i, r := range p.AllowedRoots {
		clean := r
		// Validate lazily per platform below; structural checks here.
		if strings.TrimSpace(clean) == "" || len(clean) > 1024 || strings.Contains(clean, "..") || strings.ContainsAny(clean, "\x00\r\n*?[]{}") {
			return errors.New("collection: invalid m12 allowed root")
		}
		key := strings.ToLower(strings.TrimSuffix(clean, `\`))
		if seen[key] {
			return errors.New("collection: duplicate m12 allowed root")
		}
		seen[key] = true
		p.AllowedRoots[i] = clean
	}
	extSeen := map[string]bool{}
	for i, ext := range p.AllowedExtensions {
		norm, err := normalizeRealCollectionExtension(ext)
		if err != nil {
			return err
		}
		if extSeen[norm] {
			return fmt.Errorf("collection: duplicate m12 extension %q", norm)
		}
		extSeen[norm] = true
		p.AllowedExtensions[i] = norm
	}
	return nil
}

func realPathUnderRoot(platform Platform, p, root string) bool {
	if platform == PlatformWindows {
		lowP := strings.ToLower(p)
		lowRoot := strings.ToLower(root)
		if lowP == lowRoot {
			return false
		}
		return strings.HasPrefix(lowP, strings.TrimSuffix(lowRoot, `\`)+`\`)
	}
	return strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/") && len(p) > len(strings.TrimSuffix(root, "/"))+1
}

// ValidateRealRemotePath validates an operator-selected real path for M12.
// It preserves the absolute/control/traversal/glob rules and requires the path
// to be strictly under one operator-selected allowed root.
func ValidateRealRemotePath(platform Platform, p string, policy RealCollectionPolicy) (string, error) {
	if platform != PlatformLinux && platform != PlatformWindows {
		return "", fmt.Errorf("collection: unsupported platform %q", platform)
	}
	if err := policy.Validate(); err != nil {
		return "", err
	}
	if p == "" || len(p) > maxRemotePathBytes {
		return "", errors.New("collection: remote path is required and bounded")
	}
	for _, r := range p {
		if r == 0 || r == '\n' || r == '\r' || r < 0x20 || r == 0x7f {
			return "", errors.New("collection: remote path contains control characters")
		}
	}
	if strings.Contains(p, "..") || strings.ContainsAny(p, "*?[]{}") {
		return "", errors.New("collection: remote path contains traversal or glob characters")
	}
	if strings.HasSuffix(p, "/") || strings.HasSuffix(p, `\`) {
		return "", errors.New("collection: remote path must not end with a separator")
	}
	matchedRoot := ""
	for _, rawRoot := range policy.AllowedRoots {
		root, err := cleanRealRoot(platform, rawRoot)
		if err != nil {
			return "", err
		}
		if platform == PlatformWindows && strings.Contains(p, "/") {
			return "", errors.New("collection: windows remote path must use backslash separators")
		}
		if realPathUnderRoot(platform, p, root) {
			matchedRoot = root
			break
		}
	}
	if matchedRoot == "" {
		return "", errors.New("collection: remote path is outside operator-selected m12 allowed roots")
	}
	if len(policy.AllowedExtensions) > 0 {
		ext := strings.ToLower(path.Ext(p))
		allowed := false
		for _, e := range policy.AllowedExtensions {
			if ext == e {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", fmt.Errorf("collection: remote path extension %q is not in m12 allowed_extensions", ext)
		}
	}
	return p, nil
}

// FixedRealInspectCommand builds the same fixed stat argv as M9 after M12
// real-path validation (no shell interpolation).
func FixedRealInspectCommand(platform Platform, p string, policy RealCollectionPolicy) ([]string, error) {
	validated, err := ValidateRealRemotePath(platform, p, policy)
	if err != nil {
		return nil, err
	}
	switch platform {
	case PlatformLinux:
		return []string{"/usr/bin/stat", "-L", "-c", "%F %s", "--", validated}, nil
	case PlatformWindows:
		const script = `$i = Get-Item -LiteralPath $args[0]; if ($i.PSIsContainer) { 'directory' } elseif (($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { 'reparsepoint' } else { 'file ' + $i.Length }`
		return []string{"powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script, validated}, nil
	default:
		return nil, fmt.Errorf("collection: unsupported platform %q", platform)
	}
}

// collectionApprovalPayloadWithReal preserves the M9 approval map exactly when
// policy is nil; for M12 real paths it adds the profile authorization and
// allowed-root/extension bindings.
func collectionApprovalPayloadWithReal(req CollectRequest, validatedPath string, platform Platform, maxBytes int64, policy *RealCollectionPolicy) map[string]any {
	payload := collectionApprovalPayload(req, validatedPath, platform, maxBytes)
	if policy == nil {
		return payload
	}
	payload["m12_real_collection"] = true
	payload["m12_profile_authorized"] = true
	payload["m12_allowed_roots"] = append([]string(nil), policy.AllowedRoots...)
	payload["m12_allowed_extensions"] = append([]string(nil), policy.AllowedExtensions...)
	return payload
}
