package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func TestLoadLabConfigDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_LAB_RECONCILE_SECONDS", "")
	t.Setenv("PWNIX_LAB_WINE_IMAGE", "")
	t.Setenv("PWNIX_LAB_QEMU_IMAGE", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 60*time.Second, cfg.LabReconcileInterval)
	require.Equal(t, "pwnix-lab-wine:local", cfg.LabWineImage)
	require.Equal(t, "", cfg.LabQEMUImage)
}

func TestLoadLabConfigEnvOverridesAndValidation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))

	t.Setenv("PWNIX_LAB_RECONCILE_SECONDS", "15")
	t.Setenv("PWNIX_LAB_WINE_IMAGE", "pwnix-lab-wine-dev:local")
	t.Setenv("PWNIX_LAB_QEMU_IMAGE", "pwnix-lab-qemu:local")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 15*time.Second, cfg.LabReconcileInterval)
	require.Equal(t, "pwnix-lab-wine-dev:local", cfg.LabWineImage)
	require.Equal(t, "pwnix-lab-qemu:local", cfg.LabQEMUImage)

	// Zero reconcile interval is allowed (disables periodic scheduling).
	t.Setenv("PWNIX_LAB_RECONCILE_SECONDS", "0")
	cfg, err = Load()
	require.NoError(t, err)
	require.Zero(t, cfg.LabReconcileInterval)

	for _, tc := range []struct {
		key string
		val string
	}{
		{"PWNIX_LAB_RECONCILE_SECONDS", "-1"},
		{"PWNIX_LAB_RECONCILE_SECONDS", "abc"},
		{"PWNIX_LAB_WINE_IMAGE", "docker.io/pwnix-lab-wine:local"},
		{"PWNIX_LAB_WINE_IMAGE", "pwnix-lab-wine"},
		{"PWNIX_LAB_WINE_IMAGE", "pwnix-lab-wine:local:extra"},
		{"PWNIX_LAB_WINE_IMAGE", "pwnix-lab-wine:local..x"},
		{"PWNIX_LAB_WINE_IMAGE", "PWNIX_LAB-wine:local"},
		{"PWNIX_LAB_WINE_IMAGE", "rt-Lab-wine:local"},
		{"PWNIX_LAB_WINE_IMAGE", "pwnix-lab-wine:bad/tag"},
		{"PWNIX_LAB_QEMU_IMAGE", "http://pwnix-lab-qemu:local"},
		{"PWNIX_LAB_QEMU_IMAGE", "pwnix-lab-qemu:local:extra"},
		{"PWNIX_LAB_QEMU_IMAGE", "pwnix-lab-qemu"},
	} {
		t.Run(tc.key+"="+tc.val, func(t *testing.T) {
			t.Setenv("PWNIX_LAB_RECONCILE_SECONDS", "60")
			t.Setenv("PWNIX_LAB_WINE_IMAGE", "")
			t.Setenv("PWNIX_LAB_QEMU_IMAGE", "")
			t.Setenv(tc.key, tc.val)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
		})
	}
}

// labComposeService returns one service map from the repo compose file.
func labComposeService(t *testing.T, doc map[string]any, name string) map[string]any {
	t.Helper()
	services, ok := doc["services"].(map[string]any)
	require.True(t, ok, "compose must define services")
	raw, ok := services[name]
	require.True(t, ok, "compose must define service %q", name)
	svc, ok := raw.(map[string]any)
	require.True(t, ok, "service %q must be a map", name)
	return svc
}

// labComposeNetworkNames normalizes list/map network syntax to names.
func labComposeNetworkNames(t *testing.T, svc map[string]any) []string {
	t.Helper()
	switch nets := svc["networks"].(type) {
	case nil:
		return nil
	case []any:
		out := make([]string, 0, len(nets))
		for _, n := range nets {
			s, ok := n.(string)
			require.True(t, ok, "network entry must be a string")
			out = append(out, s)
		}
		return out
	case map[string]any:
		out := make([]string, 0, len(nets))
		for n := range nets {
			out = append(out, n)
		}
		return out
	default:
		t.Fatalf("unsupported networks value %T", nets)
		return nil
	}
}

func labComposeStrings(t *testing.T, svc map[string]any, key string) []string {
	t.Helper()
	raw, ok := svc[key]
	if !ok {
		return nil
	}
	list, ok := raw.([]any)
	require.True(t, ok, "%s must be a list", key)
	out := make([]string, 0, len(list))
	for _, v := range list {
		s, ok := v.(string)
		require.True(t, ok, "%s entry must be a string", key)
		out = append(out, s)
	}
	return out
}

func TestLabConfigComposeAPTAndWindowsProfileContract(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "compose.yaml"))
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(data, &doc))

	samba := labComposeService(t, doc, "samba-ad")
	member := labComposeService(t, doc, "member")
	windows := labComposeService(t, doc, "qemu-windows")

	require.Equal(t, []string{"lab-apt"}, labComposeStrings(t, samba, "profiles"))
	require.Equal(t, []string{"lab-apt"}, labComposeStrings(t, member, "profiles"))
	require.Equal(t, []string{"qemu-windows"}, labComposeStrings(t, windows, "profiles"))

	for _, svc := range []map[string]any{samba, member, windows} {
		nets := labComposeNetworkNames(t, svc)
		require.NotContains(t, nets, "control")
		require.NotContains(t, nets, "dind-net")
	}
	require.Equal(t, []string{"lab-apt-net"}, labComposeNetworkNames(t, member))
	require.Equal(t, []string{"lab-apt-net"}, labComposeNetworkNames(t, samba))
	require.Equal(t, "none", windows["network_mode"], "qemu-windows must not get a Docker network")
	_, hasPorts := windows["ports"]
	require.False(t, hasPorts, "qemu-windows must not publish ports")

	env, ok := samba["environment"].(map[string]any)
	require.True(t, ok, "samba-ad environment must be a map")
	require.Equal(t, "${PWNIX_SAMBA_SEED_FIXTURES:-${RT_SAMBA_SEED_FIXTURES:-0}}", env["PWNIX_SAMBA_SEED_FIXTURES"],
		"fixture seeding must be opt-in with an explicit 0 default")
	require.Equal(t, "${PWNIX_SAMBA_USER_PASSWORD:-${RT_SAMBA_USER_PASSWORD:-}}", env["PWNIX_SAMBA_USER_PASSWORD"],
		"fixture user password must have no baked-in default")
	require.Equal(t, "${PWNIX_SAMBA_ADMIN_PASSWORD:-${RT_SAMBA_ADMIN_PASSWORD:-}}", env["PWNIX_SAMBA_ADMIN_PASSWORD"],
		"admin password must have no baked-in default")
	memberDF, err := os.ReadFile(filepath.Join("..", "..", "docker", "lab-apt-member.Dockerfile"))
	require.NoError(t, err)
	require.Contains(t, string(memberDF), "FROM alpine:3.22@sha256:",
		"lab member base image must be digest-pinned")
	require.Equal(t, "${PWNIX_SAMBA_REALM:-${RT_SAMBA_REALM:-LAB.RT}}", env["PWNIX_SAMBA_REALM"])
	require.Equal(t, "${PWNIX_SAMBA_DOMAIN:-${RT_SAMBA_DOMAIN:-LAB}}", env["PWNIX_SAMBA_DOMAIN"])

	// Lab env flags are script-side; the daemon must ignore them safely.
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(t.TempDir(), "data"))
	t.Setenv("PWNIX_SAMBA_SEED_FIXTURES", "1")
	t.Setenv("PWNIX_LAB_GOAD_DIR", "/operator/goad-checkout")
	t.Setenv("PWNIX_LAB_APT_LIVE", "1")
	cfg, err := Load()
	require.NoError(t, err)
	require.NotNil(t, cfg)
}

func TestLabConfigValidationHelpersGateAndKeepIsolation(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "scripts", name))
		require.NoError(t, err)
		return string(data)
	}

	validate := read("lab-apt-validate.sh")
	goad := read("pwnix-lab-goad.sh")
	windows := read("pwnix-lab-windows.sh")
	smoke := read("lab-apt-smoke.sh")

	for name, body := range map[string]string{
		"lab-apt-validate.sh":  validate,
		"pwnix-lab-goad.sh":    goad,
		"pwnix-lab-windows.sh": windows,
		"lab-apt-smoke.sh":     smoke,
	} {
		require.True(t, strings.HasPrefix(body, "#!/usr/bin/env bash"), "%s must be a bash script", name)
		require.NotRegexp(t, regexp.MustCompile(`(?m)^\s*docker compose down\b`), body,
			"%s must never run a global compose down", name)
	}

	require.Contains(t, validate, "PWNIX_LAB_APT_LIVE")
	require.Contains(t, validate, "PWNIX_LAB_APT_PLAYBOOKS")
	require.Contains(t, validate, "PWNIX_SAMBA_SEED_FIXTURES=1")
	require.Contains(t, validate, "TestLabAPTPlaybookE2ELive")
	require.Contains(t, validate, "PWNIX_LAB_APT_ATTACH_DIND")
	require.Contains(t, validate, "PWNIX_LAB_APT_REAL_DIND")
	require.Contains(t, validate, "PWNIX_LAB_APT_LIVE and PWNIX_LAB_APT_PLAYBOOKS not set")

	require.Contains(t, goad, "PWNIX_LAB_GOAD_DIR")
	require.Contains(t, goad, "PWNIX_LAB_GOAD_LIVE")
	require.NotContains(t, goad, "profiles: [")

	require.Contains(t, windows, "windows.qcow2.sha256")
	require.Contains(t, windows, "PWNIX_LAB_WINDOWS_LIVE")
	require.NotContains(t, windows, "up -d --wait")
	require.Contains(t, windows, "network_mode: none")

	require.Contains(t, smoke, "PWNIX_SAMBA_SEED_FIXTURES")
	require.Contains(t, smoke, "kinit")

	entrypoint, err := os.ReadFile(filepath.Join("..", "..", "docker", "lab-samba-ad-entrypoint.sh"))
	require.NoError(t, err)
	require.Contains(t, string(entrypoint), "sed 's/^[[:space:]]*//'",
		"SPN idempotency must trim Samba's leading whitespace")
}
