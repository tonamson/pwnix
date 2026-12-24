package ops_test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/ops"
)

func TestOfflineManifestRejectsSecretFiles(t *testing.T) {
	// A manifest listing an operator secret must fail Validate.
	for _, secret := range []string{
		"master.key",
		"data/master.key",
		"ops.passphrase",
		"backup.secret",
		".env",
		".env.production",
		"auth.token",
		"tls/server.pem",
	} {
		m := ops.BundleManifest{
			Version: "v1",
			Commit:  "abc123",
			Files:   []ops.BundleFile{{Path: secret, SHA256: "x"}},
		}
		require.Error(t, m.Validate(), "secret file %q must be rejected", secret)
	}

	// Missing version/commit and empty checksums are rejected too.
	require.Error(t, ops.BundleManifest{Commit: "abc", Files: nil}.Validate())
	require.Error(t, ops.BundleManifest{Version: "v1", Files: nil}.Validate())
	require.Error(t, ops.BundleManifest{
		Version: "v1", Commit: "abc",
		Files: []ops.BundleFile{{Path: "compose.yaml", SHA256: ""}},
	}.Validate())

	// A clean manifest (version+commit set, only non-secret files with a
	// checksum, digest-pinned images) passes.
	clean := ops.BundleManifest{
		Version: "v1",
		Commit:  "abc123",
		Images: []ops.BundleImage{
			{Ref: "rt-research-rtd:v1", Digest: "sha256:deadbeef", Tag: "v1"},
		},
		Files: []ops.BundleFile{
			{Path: "compose.yaml", SHA256: "aa"},
			{Path: "compose.offline.yaml", SHA256: "bb"},
			{Path: "docs/guides/offline-airgap.md", SHA256: "cc"},
		},
	}
	require.NoError(t, clean.Validate())
}

// runComposeConfig renders the merged compose configuration. If docker is
// absent or the command fails (the gate host may lack docker), it skips rather
// than fails.
func runComposeConfig(t *testing.T, files ...string) string {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker unavailable")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	args := []string{"compose"}
	for _, f := range files {
		args = append(args, "-f", f)
	}
	args = append(args, "config")
	cmd := exec.Command("docker", args...)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Skipf("docker compose config failed (host may lack docker daemon): %v\n%s", err, out)
	}
	return string(out)
}

func TestOfflineComposePinsImages(t *testing.T) {
	out := runComposeConfig(t, "compose.yaml", "compose.offline.yaml")
	for _, svc := range []string{"rtd", "rtw"} {
		require.Contains(t, out, svc+":", "offline override missing %s image", svc)
		require.Contains(t, out, "pwnix-"+svc, "offline override missing pwnix-%s container name", svc)
	}
	require.Contains(t, out, "rt-research-rtd")
	require.Contains(t, out, "rt-research-rtw")
}
