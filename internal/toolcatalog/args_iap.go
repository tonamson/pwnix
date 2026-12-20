package toolcatalog

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	iapServerReplayTool = "iap_server_replay"
	iapLabBinary        = "/usr/local/bin/pwnix-lab-iap"
	// IAPLabEndpoint is the fixed internal lab-iap service endpoint used by the
	// iap_server_replay tool on the isolated lab network.
	IAPLabEndpoint        = "http://lab-iap:8080"
	iapReplayActionBuy    = "purchase"
	iapReplayActionVerify = "receipt_verify"
	iapMaxQuantityAbs     = 1000
	iapMaxPriceAbs        = int64(1_000_000_000)
)

func init() {
	if err := RegisterArgBuilder(iapServerReplayTool, buildIAPServerReplayArgs); err != nil {
		panic(fmt.Sprintf("toolcatalog: register iap arg builder: %v", err))
	}
}

func validateIAPReplayArgsFields(obj map[string]any) error {
	allowed := map[string]bool{
		"fixture_id": true, "account_id": true, "sku": true, "action": true,
		"artifact_id": true, "scope_ref": true,
		"quantity": true, "price_cents": true, "receipt": true,
	}
	for field := range obj {
		if !allowed[field] {
			return fmt.Errorf("unknown argument field %q", field)
		}
	}
	return nil
}

func requiredIAPStringArg(obj map[string]any, field string) (string, error) {
	raw, ok := obj[field]
	if !ok {
		return "", fmt.Errorf("%s is required", field)
	}
	value, ok := raw.(string)
	if !ok || strings.TrimSpace(value) == "" || value != strings.TrimSpace(value) ||
		strings.ContainsAny(value, "\x00\r\n\t ") {
		return "", fmt.Errorf("%s must be a non-empty token without whitespace or control characters", field)
	}
	return value, nil
}

func buildIAPServerReplayArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if m.Name != iapServerReplayTool {
		return nil, fmt.Errorf("iap arg builder cannot build manifest %q", m.Name)
	}
	if m.Binary != iapLabBinary {
		return nil, fmt.Errorf("iap manifest %s binary must be %s; got %q", iapServerReplayTool, iapLabBinary, m.Binary)
	}
	if len(m.ArgvPrefix) == 0 || m.ArgvPrefix[0] != m.Binary {
		return nil, fmt.Errorf("iap manifest %s argv_prefix must start with %s", iapServerReplayTool, iapLabBinary)
	}
	if err := validateIAPReplayArgsFields(obj); err != nil {
		return nil, err
	}
	fixtureID, err := requiredIAPStringArg(obj, "fixture_id")
	if err != nil {
		return nil, err
	}
	accountID, err := requiredIAPStringArg(obj, "account_id")
	if err != nil {
		return nil, err
	}
	sku, err := requiredIAPStringArg(obj, "sku")
	if err != nil {
		return nil, err
	}
	action, err := requiredIAPStringArg(obj, "action")
	if err != nil {
		return nil, err
	}
	artifactID, err := requiredIAPStringArg(obj, "artifact_id")
	if err != nil {
		return nil, err
	}
	scopeRef, err := requiredIAPStringArg(obj, "scope_ref")
	if err != nil {
		return nil, err
	}
	if action != iapReplayActionBuy && action != iapReplayActionVerify {
		return nil, fmt.Errorf("action must be %s or %s; got %q", iapReplayActionBuy, iapReplayActionVerify, action)
	}
	argv := []string{
		m.Binary, "replay",
		"--fixture-id", fixtureID,
		"--account-id", accountID,
		"--sku", sku,
		"--action", action,
		"--artifact-id", artifactID,
		"--scope-ref", scopeRef,
	}
	if rawQty, exists := obj["quantity"]; exists {
		quantity, err := JSONIntValue(rawQty)
		if err != nil {
			return nil, fmt.Errorf("quantity %w", err)
		}
		if quantity < -iapMaxQuantityAbs || quantity > iapMaxQuantityAbs {
			return nil, fmt.Errorf("quantity must be between %d and %d; got %d", -iapMaxQuantityAbs, iapMaxQuantityAbs, quantity)
		}
		argv = append(argv, "--quantity", strconv.Itoa(quantity))
	}
	if rawPrice, exists := obj["price_cents"]; exists {
		price, err := JSONIntValue(rawPrice)
		if err != nil {
			return nil, fmt.Errorf("price_cents %w", err)
		}
		if int64(price) < -iapMaxPriceAbs || int64(price) > iapMaxPriceAbs {
			return nil, fmt.Errorf("price_cents must be between %d and %d; got %d", -iapMaxPriceAbs, iapMaxPriceAbs, price)
		}
		argv = append(argv, "--price-cents", strconv.FormatInt(int64(price), 10))
	}
	if rawReceipt, exists := obj["receipt"]; exists {
		receipt, ok := rawReceipt.(string)
		if !ok || receipt == "" || len(receipt) > maxIAPReceiptLen ||
			strings.ContainsAny(receipt, "\x00\r\n\t ") || strings.HasPrefix(receipt, "-") {
			return nil, fmt.Errorf("receipt is invalid")
		}
		argv = append(argv, "--receipt", receipt)
	}
	if action == iapReplayActionVerify {
		if _, exists := obj["receipt"]; !exists {
			return nil, fmt.Errorf("receipt is required for receipt_verify")
		}
	}
	return argv, nil
}

const maxIAPReceiptLen = 4096
