package toolexec

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const (
	iapParserName          = "iap-replay-json"
	iapReplayMaxEvidence   = 64
	iapReplayMaxStringRune = 256
)

var (
	iapReplaySHA256Pattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	iapReplayIDPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

// IAPReplayNormalizedOutput is the bounded normalized output for the
// iap-replay-json parser. Raw receipt tokens and raw ledger JSON are never
// copied into the model-facing summary; proof hashes, IDs and evidence IDs are.
type IAPReplayNormalizedOutput struct {
	Parser      string   `json:"parser"`
	FixtureID   string   `json:"fixture_id,omitempty"`
	AccountID   string   `json:"account_id,omitempty"`
	SKU         string   `json:"sku,omitempty"`
	Action      string   `json:"action,omitempty"`
	OrderID     string   `json:"order_id,omitempty"`
	ReceiptID   string   `json:"receipt_id,omitempty"`
	SHA256      string   `json:"sha256,omitempty"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	Summary     string   `json:"summary,omitempty"`
	Truncated   bool     `json:"truncated,omitempty"`
	Malformed   bool     `json:"malformed,omitempty"`
	Snippet     string   `json:"snippet,omitempty"`
}

func init() {
	if err := RegisterParser(iapParserName, parseIAPReplayStdout); err != nil {
		panic(fmt.Sprintf("toolexec: register iap replay parser: %v", err))
	}
}

func iapSafeID(raw any) string {
	s, ok := raw.(string)
	if !ok {
		return ""
	}
	s = strings.TrimSpace(s)
	if !iapReplayIDPattern.MatchString(s) {
		return ""
	}
	return s
}

func parseIAPReplayStdout(input []byte, maxBytes int) (string, bool) {
	value, ok := decodeDesktopJSON(input)
	if !ok {
		if maxBytes <= 0 {
			maxBytes = parsedOutputDefaultMaxBytes
		}
		return desktopFallbackOutput(iapParserName, input, maxBytes), true
	}
	obj, ok := value.(map[string]any)
	if !ok {
		if maxBytes <= 0 {
			maxBytes = parsedOutputDefaultMaxBytes
		}
		return desktopFallbackOutput(iapParserName, input, maxBytes), true
	}
	out := IAPReplayNormalizedOutput{
		Parser:    iapParserName,
		FixtureID: iapSafeID(obj["fixture_id"]),
		AccountID: iapSafeID(obj["account_id"]),
		SKU:       iapSafeID(obj["sku"]),
		Action:    iapSafeID(obj["action"]),
		OrderID:   iapSafeID(obj["order_id"]),
		ReceiptID: iapSafeID(obj["receipt_id"]),
	}
	if rawSHA, ok := obj["sha256"].(string); ok && iapReplaySHA256Pattern.MatchString(rawSHA) {
		out.SHA256 = rawSHA
	}
	if rawEvidence, exists := obj["evidence_ids"]; exists {
		items, ok := rawEvidence.([]any)
		if !ok {
			if maxBytes <= 0 {
				maxBytes = parsedOutputDefaultMaxBytes
			}
			return desktopFallbackOutput(iapParserName, input, maxBytes), true
		}
		evidence := make([]string, 0, len(items))
		for _, item := range items {
			id := iapSafeID(item)
			if id == "" {
				continue
			}
			evidence = append(evidence, id)
		}
		out.EvidenceIDs = cleanStringList(evidence, iapReplayMaxEvidence, iapReplayMaxStringRune)
	}
	if rawSummary, ok := obj["summary"].(string); ok {
		out.Summary = cleanParsedText(rawSummary, iapReplayMaxStringRune)
	}
	return encodeDesktopOutput(iapParserName, out, maxBytes), true
}

// ValidateIAPReplayOutput checks that raw stdout is a well-formed proof object
// carrying a server-side SHA-256 proof hash, order/receipt identifiers and at
// least one target evidence ID.
func ValidateIAPReplayOutput(stdout []byte) error {
	var raw struct {
		FixtureID   string          `json:"fixture_id"`
		AccountID   string          `json:"account_id"`
		SKU         string          `json:"sku"`
		Action      string          `json:"action"`
		OrderID     string          `json:"order_id"`
		ReceiptID   string          `json:"receipt_id"`
		SHA256      string          `json:"sha256"`
		EvidenceIDs []string        `json:"evidence_ids"`
		Before      json.RawMessage `json:"before"`
		After       json.RawMessage `json:"after"`
	}
	if err := json.Unmarshal(stdout, &raw); err != nil {
		return fmt.Errorf("iap replay output is not valid JSON")
	}
	if !iapReplaySHA256Pattern.MatchString(raw.SHA256) {
		return fmt.Errorf("iap replay output missing sha256 proof hash")
	}
	if raw.OrderID == "" {
		return fmt.Errorf("iap replay output missing server-side order id")
	}
	if raw.Action == "receipt_verify" && raw.ReceiptID == "" {
		return fmt.Errorf("iap replay output missing server-side receipt id")
	}
	if len(raw.EvidenceIDs) == 0 {
		return fmt.Errorf("iap replay output missing target evidence ids")
	}
	if len(raw.Before) == 0 || len(raw.After) == 0 {
		return fmt.Errorf("iap replay output missing before/after server state")
	}
	return nil
}
