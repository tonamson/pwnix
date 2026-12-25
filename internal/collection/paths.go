// Package collection implements M9 controlled session file collection with a
// strict remote-path allowlist, fixed inspect argv, approval binding,
// redaction, bounded staging and provenance.
package collection

import (
	"errors"
	"fmt"
	"strings"
)

// Platform is the session workload platform.
type Platform string

const (
	PlatformLinux   Platform = "linux"
	PlatformWindows Platform = "windows"
)

// AllowedPrefixes are the exact absolute remote path prefixes from the M9
// addendum §2.2.
var AllowedPrefixes = map[Platform][]string{
	PlatformLinux: {
		"/tmp/rt-collect/",
		"/var/tmp/rt-collect/",
		"/home/rt/collect/",
		"/var/log/rt-collect/",
	},
	PlatformWindows: {
		`C:\ProgramData\rt\collect\`,
		`C:\Windows\Temp\rt-collect\`,
	},
}

const maxRemotePathBytes = 1024

// ValidateRemotePath validates an absolute remote path against the platform
// allowlist: absolute, allowed prefix, no traversal, glob metacharacters, NUL or
// control/newline characters, trailing separator, or length > 1024 bytes.
func ValidateRemotePath(platform Platform, p string) (string, error) {
	if platform != PlatformLinux && platform != PlatformWindows {
		return "", fmt.Errorf("collection: unsupported platform %q", platform)
	}
	if p == "" {
		return "", errors.New("collection: remote path is required")
	}
	if len(p) > maxRemotePathBytes {
		return "", fmt.Errorf("collection: remote path exceeds %d bytes", maxRemotePathBytes)
	}
	for _, r := range p {
		if r == 0 || r == '\n' || r == '\r' || r < 0x20 || r == 0x7f {
			return "", errors.New("collection: remote path contains control characters")
		}
	}
	if strings.Contains(p, "..") {
		return "", errors.New("collection: remote path must not contain traversal sequences")
	}
	if strings.ContainsAny(p, "*?[]{}") {
		return "", errors.New("collection: remote path must not contain glob metacharacters")
	}
	if strings.HasSuffix(p, "/") || strings.HasSuffix(p, `\`) {
		return "", errors.New("collection: remote path must not end with a separator")
	}
	prefixes := AllowedPrefixes[platform]
	matched := false
	for _, prefix := range prefixes {
		if platform == PlatformWindows {
			if len(p) > len(prefix) && strings.EqualFold(p[:len(prefix)], prefix) {
				matched = true
				break
			}
		} else if strings.HasPrefix(p, prefix) && len(p) > len(prefix) {
			matched = true
			break
		}
	}
	if !matched {
		return "", fmt.Errorf("collection: remote path is outside the allowed %s collection prefixes", platform)
	}
	if platform == PlatformLinux {
		if !strings.HasPrefix(p, "/") {
			return "", errors.New("collection: linux remote path must be absolute")
		}
	} else {
		if !strings.HasPrefix(p, `C:\`) && !strings.HasPrefix(p, `c:\`) {
			return "", errors.New("collection: windows remote path must be an absolute drive path")
		}
		if strings.Contains(p, "/") {
			return "", errors.New("collection: windows remote path must use backslash separators")
		}
	}
	return p, nil
}

// FixedInspectCommand returns the fixed-argv inspect command (no shell
// interpolation) for a validated path. The result reports whether the path is
// a regular file (rejecting symlinks, reparse points, directories and
// oversized files).
func FixedInspectCommand(platform Platform, p string) ([]string, error) {
	path, err := ValidateRemotePath(platform, p)
	if err != nil {
		return nil, err
	}
	switch platform {
	case PlatformLinux:
		return []string{"/usr/bin/stat", "-L", "-c", "%F %s", "--", path}, nil
	case PlatformWindows:
		const script = `$i = Get-Item -LiteralPath $args[0]; if ($i.PSIsContainer) { 'directory' } elseif (($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { 'reparsepoint' } else { 'file ' + $i.Length }`
		return []string{"powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script, path}, nil
	default:
		return nil, fmt.Errorf("collection: unsupported platform %q", platform)
	}
}
