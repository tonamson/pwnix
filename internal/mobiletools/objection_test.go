package mobiletools

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
)

func TestObjectionCatalog(t *testing.T) {
	require.Equal(t, []string{
		"env_info", "activity_list", "ssl_pinning_bypass", "root_detection_bypass",
	}, ObjectionActions())

	license, note := ObjectionLicenseInfo()
	require.Equal(t, "GPL-3.0", license)
	require.Contains(t, note, "GPL-3.0")
	require.Contains(t, strings.ToLower(note), "internal-only")
	require.Contains(t, strings.ToLower(note), "objection")
	require.Contains(t, strings.ToLower(note), "no arbitrary command")

	base := map[string]any{"device_id": "dev-1", "serial": "SERIAL", "package_id": "com.example.app"}
	for _, action := range ObjectionActions() {
		argv, err := ResolveObjectionAction(action, base)
		require.NoError(t, err, action)
		require.Equal(t, []string{
			ObjectionBinary, "--action", action, "--serial", "SERIAL", "--package", "com.example.app",
		}, argv, action)
		joined := strings.Join(argv, " ")
		require.NotContains(t, joined, ";")
		require.NotContains(t, joined, "sh -c")
	}

	// Only fixed actions are allowed; arbitrary commands/flags/args fail closed.
	for name, tc := range map[string]struct {
		action string
		args   map[string]any
	}{
		"unknown action":  {action: "shell", args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "command": "id"}},
		"empty action":    {action: "", args: base},
		"command arg":     {action: "env_info", args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "command": "id"}},
		"eval arg":        {action: "env_info", args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "eval": "1+1"}},
		"arbitrary flag":  {action: "env_info", args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "flags": []string{"--x"}}},
		"bad serial":      {action: "env_info", args: map[string]any{"serial": "SERIAL;rm -rf /", "package_id": "com.example.app"}},
		"bad package":     {action: "env_info", args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app;id"}},
		"missing package": {action: "env_info", args: map[string]any{"serial": "SERIAL"}},
		"bad device id":   {action: "env_info", args: map[string]any{"device_id": "dev;id", "serial": "SERIAL", "package_id": "com.example.app"}},
	} {
		_, err := ResolveObjectionAction(tc.action, tc.args)
		require.Error(t, err, name)
		require.Equal(t, platform.CodeFridaScriptDenied, platform.Code(err), name)
	}
}
