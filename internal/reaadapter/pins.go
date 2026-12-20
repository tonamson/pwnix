// Package reaadapter owns the pinned REA 7.1.0 / Node 24.22.1 adapter,
// provider probes, bounded evidence import and isolated CLI/MCP execution.
package reaadapter

import (
	"regexp"
	"strings"

	"pwnix/internal/platform"
)

// Canonical REA runtime pins (V4 addendum section 5.2).
const (
	PinnedREAVersion      = "7.1.0"
	PinnedNodeVersion     = "24.22.1"
	PinnedImageRef        = "pwnix-tools-rea:local"
	PinnedNPMIntegrity    = "sha512-hUVnKHWF5V2E6S8qFzNsCb80Zy4agVynuv1+4ZzHV0Wt8vVZx2M3OESjrOKORLi5fPYysCnWhAoz4mh+obBkFg=="
	PinnedBaseImageRef    = "node:24.22.1-bookworm-slim@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c"
	PinnedBaseImageDigest = "sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c"
	// PinnedImageDigest is the reference Docker image ID recorded from the
	// verified 2026-12-20 local Docker build of docker/rea-tools.Dockerfile
	// (linux/arm64, with pinned procps and REA install). Docker image IDs are
	// build-specific (timestamp/arch), so sandbox runtime provenance is
	// verified through pinned Dockerfile checksum/base digest/config labels and
	// version probes rather than exact image-ID equality. ValidatePins still
	// rejects empty, malformed or mismatched pin records.
	PinnedImageDigest = "sha256:a975bd2ff84e04de6d1f18a714bf6d2b0d6530cebc9ec7eadf78afa4b7a2da02"
)

// Pins is the exact REA provider pin record. Empty, "latest", malformed or
// mismatched values fail closed.
type Pins struct {
	Version      string
	NPMIntegrity string
	NodeVersion  string
	ImageRef     string
	ImageDigest  string
}

// REAPins is the canonical pinned runtime record used by the adapter.
var REAPins = Pins{
	Version:      PinnedREAVersion,
	NPMIntegrity: PinnedNPMIntegrity,
	NodeVersion:  PinnedNodeVersion,
	ImageRef:     PinnedImageRef,
	ImageDigest:  PinnedImageDigest,
}

var (
	// sha512 SRI value: "sha512-" + base64.StdEncoding of a 64-byte digest
	// (86 base64 chars followed by "==").
	npmIntegrityPattern = regexp.MustCompile(`^sha512-[A-Za-z0-9+/]{86}==$`)
	imageDigestPattern  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ValidatePins enforces the exact pinned REA version, image ref, npm SRI
// integrity, Node runtime and recorded built image digest. REA/image/digest
// failures return rea_version_unverified, Node failures return
// rea_node_unsupported and npm integrity failures return rea_integrity_mismatch.
func ValidatePins(pins Pins) error {
	version := strings.TrimSpace(pins.Version)
	if version == "" || strings.EqualFold(version, "latest") || version != PinnedREAVersion {
		return platform.Errorf(platform.CodeREAVersionUnverified,
			"REA version %q is not the pinned %s", pins.Version, PinnedREAVersion)
	}
	imageRef := strings.TrimSpace(pins.ImageRef)
	if imageRef == "" || strings.EqualFold(imageRef, "latest") ||
		strings.HasSuffix(strings.ToLower(imageRef), ":latest") || imageRef != PinnedImageRef {
		return platform.Errorf(platform.CodeREAVersionUnverified,
			"REA image ref %q is not the pinned %s", pins.ImageRef, PinnedImageRef)
	}
	node := strings.TrimSpace(pins.NodeVersion)
	if node == "" || strings.EqualFold(node, "latest") || node != PinnedNodeVersion {
		return platform.Errorf(platform.CodeREANodeUnsupported,
			"Node version %q is not the pinned %s", pins.NodeVersion, PinnedNodeVersion)
	}
	integrity := strings.TrimSpace(pins.NPMIntegrity)
	if integrity == "" || strings.EqualFold(integrity, "latest") ||
		!npmIntegrityPattern.MatchString(integrity) || integrity != PinnedNPMIntegrity {
		return platform.Errorf(platform.CodeREAIntegrityMismatch,
			"rea-agents npm integrity is not the pinned sha512 SRI value")
	}
	digest := strings.TrimSpace(pins.ImageDigest)
	if digest == "" || strings.EqualFold(digest, "latest") ||
		!imageDigestPattern.MatchString(digest) || digest != PinnedImageDigest {
		return platform.Errorf(platform.CodeREAVersionUnverified,
			"REA image digest is not the recorded verified build digest")
	}
	return nil
}
