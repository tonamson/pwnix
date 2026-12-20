package mobiletools

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
)

func TestUIFlowValidation(t *testing.T) {
	want := []UIFlow{UILoginSmoke, UIIAPPurchase, UIWebViewXSS, UIDeeplinkAdmin}
	require.Equal(t, []UIFlow{
		"login-smoke", "iap-purchase-smoke", "webview-stored-xss", "deeplink-admin",
	}, want)
	require.Equal(t, want, UIFlows())

	base := map[string]any{"device_id": "dev-1", "serial": "SERIAL", "package_id": "com.example.app"}
	for _, flow := range want {
		args := map[string]any{"device_id": "dev-1", "serial": "SERIAL", "package_id": "com.example.app"}
		expected := []string{
			UIFlowBinary, "--flow", string(flow), "--serial", "SERIAL", "--package", "com.example.app",
		}
		if flow == UIIAPPurchase {
			args["sku"] = "coins_100"
			expected = append(expected, "--sku", "coins_100")
		}
		argv, err := ResolveUIFlow(flow, args)
		require.NoError(t, err, flow)
		require.Equal(t, expected, argv, flow)
		require.NotContains(t, strings.Join(argv, " "), ";")
	}

	// Allowlisted optional inputs are validated and passed as separate argv
	// elements, never concatenated into a script or shell command.
	argv, err := ResolveUIFlow(UIIAPPurchase, map[string]any{
		"serial": "SERIAL", "package_id": "com.example.app", "sku": "coins_100",
	})
	require.NoError(t, err)
	require.Equal(t, []string{
		UIFlowBinary, "--flow", "iap-purchase-smoke", "--serial", "SERIAL", "--package", "com.example.app",
		"--sku", "coins_100",
	}, argv)

	argv, err = ResolveUIFlow(UIDeeplinkAdmin, map[string]any{
		"serial": "SERIAL", "package_id": "com.example.app",
		"deeplink": "exampleapp://admin/users?id=1",
	})
	require.NoError(t, err)
	require.Contains(t, argv, "exampleapp://admin/users?id=1")

	// Unknown flows and arbitrary script/command/JS args fail closed.
	for name, tc := range map[string]struct {
		flow UIFlow
		args map[string]any
	}{
		"unknown flow":      {flow: "arbitrary-script", args: base},
		"empty flow":        {flow: "", args: base},
		"js arg":            {flow: UILoginSmoke, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "js": "alert(1)"}},
		"script arg":        {flow: UILoginSmoke, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "script": "console.log(1)"}},
		"shell cmd":         {flow: UILoginSmoke, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "cmd": "rm -rf /"}},
		"command arg":       {flow: UILoginSmoke, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "command": "id"}},
		"bad serial":        {flow: UILoginSmoke, args: map[string]any{"serial": "SERIAL;id", "package_id": "com.example.app"}},
		"bad package":       {flow: UILoginSmoke, args: map[string]any{"serial": "SERIAL", "package_id": "com.example;id"}},
		"sku wrong flow":    {flow: UILoginSmoke, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "sku": "coins;id"}},
		"deeplink shell":    {flow: UIDeeplinkAdmin, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "deeplink": "exampleapp://admin;rm -rf /"}},
		"deeplink bad":      {flow: UIDeeplinkAdmin, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "deeplink": "javascript:alert(1)"}},
		"deeplink on login": {flow: UILoginSmoke, args: map[string]any{"serial": "SERIAL", "package_id": "com.example.app", "deeplink": "exampleapp://x"}},
		"missing package":   {flow: UILoginSmoke, args: map[string]any{"serial": "SERIAL"}},
	} {
		_, err := ResolveUIFlow(tc.flow, tc.args)
		require.Error(t, err, name)
		require.Equal(t, platform.CodeFridaScriptDenied, platform.Code(err), name)
	}
}
