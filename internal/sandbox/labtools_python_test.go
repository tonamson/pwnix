package sandbox

import (
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMSFWrapperPythonArgvContract runs the wrapper's Python argv/resource
// script tests inside the test container so the Go and wrapper flag contract
// (including --list-jobs/--kill-jobs teardown commands) stays synchronized.
func TestMSFWrapperPythonArgvContract(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available; wrapper argv tests run in gotool image")
	}
	root := filepath.Join("..", "..")
	wrapper, err := filepath.Abs(filepath.Join(root, "docker", "lab-tools", "pwnix-msf.py"))
	require.NoError(t, err)
	script, err := filepath.Abs(filepath.Join(root, "docker", "lab-tools", "test_pwnix_msf.py"))
	require.NoError(t, err)
	cmd := exec.Command(python, script, wrapper)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "pwnix-msf wrapper argv tests failed:\n%s", string(out))
	require.Contains(t, string(out), "OK")
}
