package mobile

import (
	"errors"
	"fmt"
	"strings"
)

// AllowedAppDataPrefixes lists the only remote prefixes M10 may read on an
// assigned mobile device per platform.
var AllowedAppDataPrefixes = map[string][]string{
	"android": {"/data/data/", "/data/local/tmp/rt-mobile/", "/sdcard/Android/data/"},
	"ios":     {"/var/mobile/Containers/Data/Application/"},
}

// ValidateRemotePath validates a device remote path against the platform
// allowlist and, for /data/data/<pkg>/ paths, the operator-authorized packages.
func ValidateRemotePath(platform, p string, allowedPackages []string) (string, error) {
	platform = strings.TrimSpace(platform)
	prefixes, ok := AllowedAppDataPrefixes[platform]
	if !ok {
		return "", fmt.Errorf("mobile: unsupported platform %q", platform)
	}
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", errors.New("mobile: remote path must be absolute")
	}
	if len(p) > 1024 {
		return "", errors.New("mobile: remote path exceeds 1024 bytes")
	}
	if strings.HasSuffix(p, "/") {
		return "", errors.New("mobile: remote path must not have a trailing separator")
	}
	if strings.Contains(p, "\\") || strings.Contains(p, "..") || strings.Contains(p, "//") {
		return "", errors.New("mobile: remote path must not contain traversal or backslashes")
	}
	if strings.ContainsAny(p, "*?[]{}") {
		return "", errors.New("mobile: remote path must not contain glob metacharacters")
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return "", errors.New("mobile: remote path must not contain control characters")
		}
	}
	allowed := false
	for _, prefix := range prefixes {
		if strings.HasPrefix(p, prefix) {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", errors.New("mobile: remote path is outside the allowed prefixes")
	}
	if strings.HasPrefix(p, "/data/data/") {
		rest := strings.TrimPrefix(p, "/data/data/")
		pkg := rest
		if idx := strings.Index(rest, "/"); idx >= 0 {
			pkg = rest[:idx]
		}
		if pkg == "" {
			return "", errors.New("mobile: remote path must name a package")
		}
		found := false
		for _, allowedPkg := range allowedPackages {
			if allowedPkg == pkg {
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("mobile: package %q is not authorized", pkg)
		}
	}
	return p, nil
}
