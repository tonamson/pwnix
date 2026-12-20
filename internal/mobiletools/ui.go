package mobiletools

import (
	"regexp"
	"strings"
)

// UIFlow identifies a fixed Android UI automation flow. Flows are allowlisted
// IDs only; arbitrary scripts, JavaScript and shell commands are denied.
type UIFlow string

const (
	UILoginSmoke    UIFlow = "login-smoke"
	UIIAPPurchase   UIFlow = "iap-purchase-smoke"
	UIWebViewXSS    UIFlow = "webview-stored-xss"
	UIDeeplinkAdmin UIFlow = "deeplink-admin"

	// UIFlowBinary is the fixed wrapper baked into the lazy
	// pwnix-mobile-lab:local image (Node/Appium/Maestro live only there).
	UIFlowBinary = "/opt/rt-mobile/bin/pwnix-ui-flow"
)

var (
	uiFlowOrder = []UIFlow{
		UILoginSmoke,
		UIIAPPurchase,
		UIWebViewXSS,
		UIDeeplinkAdmin,
	}
	uiFlowSet = map[UIFlow]bool{
		UILoginSmoke:    true,
		UIIAPPurchase:   true,
		UIWebViewXSS:    true,
		UIDeeplinkAdmin: true,
	}
	uiSKUPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	uiDeepLinkPattern = regexp.MustCompile(`^[a-z][a-z0-9+.-]{0,31}://[A-Za-z0-9._~/?=&%-]{1,512}$`)
)

// UIFlows returns the fixed allowlisted UI flow IDs in stable order.
func UIFlows() []UIFlow {
	out := make([]UIFlow, len(uiFlowOrder))
	copy(out, uiFlowOrder)
	return out
}

// ResolveUIFlow builds fixed argv for an allowlisted UI flow with validated
// allowlisted inputs only. It accepts optional sku (iap-purchase-smoke) and
// deeplink (deeplink-admin); every other field, script or command is denied.
func ResolveUIFlow(flow UIFlow, args map[string]any) ([]string, error) {
	if !uiFlowSet[flow] {
		return nil, denied("UI flow %q is not allowlisted", flow)
	}
	if args == nil {
		args = map[string]any{}
	}
	if err := rejectUnknownArgs(args, map[string]bool{
		"device_id": true, "serial": true, "package_id": true, "sku": true, "deeplink": true,
	}); err != nil {
		return nil, err
	}
	if _, present := args["device_id"]; present {
		value, err := requireStringArg(args, "device_id")
		if err != nil {
			return nil, err
		}
		if _, err := validateAndroidDeviceID(value); err != nil {
			return nil, err
		}
	}
	serial, err := requireStringArg(args, "serial")
	if err != nil {
		return nil, err
	}
	if serial, err = validateAndroidSerial(serial); err != nil {
		return nil, err
	}
	pkg, err := packageArg(args)
	if err != nil {
		return nil, err
	}
	argv := []string{UIFlowBinary, "--flow", string(flow), "--serial", serial, "--package", pkg}

	skuRaw, skuPresent := args["sku"]
	if flow == UIIAPPurchase && !skuPresent {
		return nil, denied("sku is required for flow %s", UIIAPPurchase)
	}
	if skuPresent {
		if flow != UIIAPPurchase {
			return nil, denied("sku is only allowlisted for flow %s", UIIAPPurchase)
		}
		sku, ok := skuRaw.(string)
		if !ok || !uiSKUPattern.MatchString(sku) || strings.Contains(sku, "..") {
			return nil, denied("sku is not an allowlisted test SKU")
		}
		argv = append(argv, "--sku", sku)
	}
	if raw, ok := args["deeplink"]; ok {
		if flow != UIDeeplinkAdmin {
			return nil, denied("deeplink is only allowlisted for flow %s", UIDeeplinkAdmin)
		}
		link, ok := raw.(string)
		if !ok || len(link) > 512 || !uiDeepLinkPattern.MatchString(link) || strings.Contains(link, "..") {
			return nil, denied("deeplink is not an allowlisted app deeplink URI")
		}
		argv = append(argv, "--deeplink", link)
	}
	return argv, nil
}
