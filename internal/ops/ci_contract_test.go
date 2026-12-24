package ops

// NOTE: the M8 plan places this CI contract test in internal/recon
// (harness_ci_test.go). That package is created by M8 Task 1 (recon
// foundation), which is owned by the offensive implementer and does not exist
// yet. To deliver the defensive CI automation (.github/workflows/ci.yml +
// scripts/ci-docker.sh) now without creating offensive recon scaffolding, the
// contract test lives in internal/ops instead; relocate it to internal/recon
// once that package exists.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCIWorkflowContract(t *testing.T) {
	root := repoRoot(t)
	data, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml"))
	require.NoError(t, err, "ci.yml must exist")
	wf := string(data)

	for _, needle := range []string{
		"name: CI", "actions/checkout@v4", "bash scripts/ci-docker.sh",
		"permissions:", "contents: read", "cancel-in-progress", "ubuntu-latest",
		"timeout-minutes: 45",
	} {
		require.Contains(t, wf, needle, "ci.yml missing %q", needle)
	}
	// No host toolchain setup, no deploy, no secrets in the workflow.
	for _, forbidden := range []string{
		"setup-go", "setup-node", "actions/setup", "secrets.", "deploy", "docker push",
	} {
		require.NotContains(t, wf, forbidden, "ci.yml must not contain %q", forbidden)
	}
}

func TestCIScriptContract(t *testing.T) {
	rel := "scripts/ci-docker.sh"
	root := repoRoot(t)
	path := filepath.Join(root, filepath.FromSlash(rel))
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.NotZero(t, info.Mode().Perm()&0o111, "%s must be executable", rel)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	script := string(data)

	require.True(t, strings.HasPrefix(script, "#!/usr/bin/env bash\n"), "%s shebang", rel)
	for _, needle := range []string{
		"set -euo pipefail",
		"COMPOSE_PROJECT_NAME",
		"trap cleanup EXIT",
		"docker compose down --remove-orphans --volumes",
		"docker compose build gotool gotool-race rtw rtd",
		"docker compose run --rm -e GOFLAGS=-buildvcs=false gotool",
		"go test ./... -count=1 -timeout 25m",
		"./scripts/race-tests.sh",
		"npm ci",
		"npm test",
		"npm run build",
		"git -c safe.directory=/src checkout -- web/tsconfig.json web/next-env.d.ts",
		"./scripts/security-scan.sh",
	} {
		require.Contains(t, script, needle, "%s missing %q", rel, needle)
	}
	// No host toolchain, no bare git checkout (must be safe.directory-scoped).
	for _, forbidden := range []string{
		"\ngo build", "\nnpm ", "\nnode ", "git checkout ",
	} {
		require.NotContains(t, script, forbidden, "%s must not contain host-toolchain/bare %q", rel, forbidden)
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		out, err := exec.Command(bash, "-n", path).CombinedOutput()
		require.NoError(t, err, "bash -n %s: %s", rel, out)
	}
}
