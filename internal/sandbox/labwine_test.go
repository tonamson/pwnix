package sandbox

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/phase3"
)

func TestLabWineImageSyncPinsAndRegistration(t *testing.T) {
	repoDockerfile := string(m7RepoFile(t, "docker/lab-wine-runner.Dockerfile"))
	require.Equal(t, repoDockerfile, labWineDockerfile,
		"docker/lab-wine-runner.Dockerfile and internal/sandbox/labwine.go must stay in sync")
	instructions := dockerfileInstructions(labWineDockerfile)
	require.Equal(t, "python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2", labWineBaseImageRef)
	require.Contains(t, instructions, "FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2")
	for _, want := range []string{
		"/usr/local/bin/rt-winrm-helper",
		"/opt/rt-windows-tools",
		"fetch-tools.py",
		"requirements.txt",
		"windows-tools/staged",
		"USER 65532:65532",
		"org.opencontainers.image.title=\"pwnix-lab-wine\"",
		"pywinrm",
	} {
		require.Contains(t, instructions, want)
	}
	require.NotContains(t, strings.ToLower(instructions), ":latest")
	require.NotContains(t, instructions, "windows.qcow2")
	labAssertNoPlaceholdersOrSecrets(t, labWineDockerfile, instructions)

	spec, ok := LookupToolImage(phase3.ImageLabWine)
	require.True(t, ok, "pwnix-lab-wine:local must be registered")
	require.Equal(t, phase3.ImageLabWine, spec.ImageRef)
	require.Equal(t, labWineBaseImageRef, spec.BaseImageRef)
	require.Equal(t, labWineDockerfile, spec.Dockerfile)
	require.NotEmpty(t, spec.Checksum)
	for name, repoRel := range map[string]string{
		"windows-tools/rt-winrm-helper":  "docker/windows-tools/rt-winrm-helper",
		"windows-tools/requirements.txt": "docker/windows-tools/requirements.txt",
		"windows-tools/fetch-tools.py":   "docker/windows-tools/fetch-tools.py",
		"windows-tools/staged/README.md": "docker/windows-tools/staged/README.md",
	} {
		require.Equal(t, string(m7RepoFile(t, repoRel)), string(spec.BuildFiles[name]), "embedded %s must match repo", name)
	}
	require.Equal(t, strings.Count(string(spec.BuildFiles["windows-tools/requirements.txt"]), "=="), 13)
	require.Contains(t, string(spec.BuildFiles["windows-tools/requirements.txt"]), "pywinrm==0.5.0")
	require.Contains(t, string(spec.BuildFiles["windows-tools/rt-winrm-helper"]), "winrm.Session")
	require.NotContains(t, string(spec.BuildFiles["windows-tools/rt-winrm-helper"]), "requires the verified pwnix-lab-wine image")
	require.Contains(t, string(spec.BuildFiles["windows-tools/fetch-tools.py"]), "aaeb69f93cfbbcb481b50157531d1f8a38fb13723262d49fe3a945361ba5a8b1")
	_, skipped := LabImageSkipFor(phase3.ImageLabWine)
	require.False(t, skipped, "lab-wine must not be listed as skipped")
}
