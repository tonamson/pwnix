package toolexec

import (
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/toolcatalog"
)

func isBrowserManifest(manifest toolcatalog.Manifest) bool {
	if strings.EqualFold(strings.TrimSpace(manifest.Image), "pwnix-tools-browser:local") {
		return true
	}
	name := strings.ToLower(manifest.Name)
	return strings.Contains(name, "browser") || strings.Contains(strings.ToLower(manifest.OutputParser), "browser")
}

// browserLabExempt permits explicitly isolated local/private lab browser runs
// (offline or isolated lab networks) to bypass the Internet egress browser
// hardening. Everything that can reach the Internet is hardened.
func browserLabExempt(req ExecuteRequest, manifest toolcatalog.Manifest) bool {
	if req.Engagement.Environment != domain.EnvironmentLab {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(manifest.NetworkMode)) {
	case "offline", "none", "lab_isolated":
		return true
	default:
		return false
	}
}
