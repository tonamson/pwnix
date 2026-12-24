package ops

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

// BundleFile records one file copied into an offline/air-gapped bundle with the
// SHA256 the installer verifies before trusting it.
type BundleFile struct {
	Path   string
	SHA256 string
}

// BundleImage records one container image saved into the bundle, pinned by
// digest so the installer loads exactly what the builder saved.
type BundleImage struct {
	Ref    string
	Digest string
	Tag    string
}

// BundleManifest is the manifest written to bundle-manifest.json by
// scripts/offline-bundle.sh and verified by scripts/offline-install.sh. It
// never carries operator secrets: Validate rejects any secret artifact so a
// leaked key cannot ride along inside an air-gapped bundle.
type BundleManifest struct {
	Version     string
	Commit      string
	GeneratedAt string
	Images      []BundleImage
	Files       []BundleFile
}

// ErrSecretInBundle marks a manifest that lists an operator secret (master key,
// auth token, passphrase, .env, private key, ...). The bundle flow must exclude
// these and ship key escrow out of band.
var ErrSecretInBundle = errors.New("ops: offline bundle manifest must not include secret artifacts")

// ErrInvalidManifest marks a structurally invalid manifest (missing version,
// commit, or file checksum).
var ErrInvalidManifest = errors.New("ops: invalid offline bundle manifest")

// isSecretFile reports whether a bundle file path names a known operator
// secret, by base name. Matching is case-insensitive so MASTER.KEY is caught
// too.
func isSecretFile(p string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(p, "\\", "/")))
	switch base {
	case "master.key", "auth.token", "id_rsa", "id_ed25519", ".netrc", "credentials":
		return true
	}
	// .env, .env.local, .env.production, ...
	if strings.HasPrefix(base, ".env") {
		return true
	}
	for _, suf := range []string{".key", ".pem", ".passphrase", ".secret", ".p12", ".pfx"} {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	return false
}

// Validate enforces the bundle invariants: a version and commit are present,
// every file carries a checksum, every listed image is digest-pinned, and no
// secret artifact is included. A manifest listing master.key fails here.
func (m BundleManifest) Validate() error {
	if strings.TrimSpace(m.Version) == "" {
		return fmt.Errorf("%w: empty version", ErrInvalidManifest)
	}
	if strings.TrimSpace(m.Commit) == "" {
		return fmt.Errorf("%w: empty commit", ErrInvalidManifest)
	}
	for _, f := range m.Files {
		if strings.TrimSpace(f.Path) == "" {
			return fmt.Errorf("%w: file with empty path", ErrInvalidManifest)
		}
		if isSecretFile(f.Path) {
			return fmt.Errorf("%w: %s", ErrSecretInBundle, f.Path)
		}
		if strings.TrimSpace(f.SHA256) == "" {
			return fmt.Errorf("%w: %s has no sha256", ErrInvalidManifest, f.Path)
		}
	}
	for _, img := range m.Images {
		if strings.TrimSpace(img.Ref) == "" {
			return fmt.Errorf("%w: image with empty ref", ErrInvalidManifest)
		}
		if strings.TrimSpace(img.Digest) == "" {
			return fmt.Errorf("%w: image %s not digest-pinned", ErrInvalidManifest, img.Ref)
		}
	}
	return nil
}
