package iaplab

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
)

// Replay describes one fixture replay action from the V4 plan interface.
type Replay struct {
	FixtureID  string
	AccountID  string
	SKU        string
	Quantity   int
	PriceCents int64
	Receipt    string
	Action     string
}

// Proof is the server-side ledger/entitlement proof returned by Execute. The
// SHA256 covers server-fetched Before/After state, order/receipt IDs and the
// server query; EvidenceIDs reference encrypted Task 5 target-evidence rows.
type Proof struct {
	Before      json.RawMessage `json:"before"`
	After       json.RawMessage `json:"after"`
	SHA256      string          `json:"sha256"`
	EvidenceIDs []string        `json:"evidence_ids"`
	OrderID     string          `json:"order_id"`
	ReceiptID   string          `json:"receipt_id"`
	// Additive proof metadata (masked summary and the server ledger query).
	Summary string `json:"summary"`
	Query   string `json:"query"`
}

type accountState struct {
	FixtureID          string                  `json:"fixture_id"`
	AccountID          string                  `json:"account_id"`
	Ledger             []domain.IAPLedgerEntry `json:"ledger"`
	Orders             []domain.IAPOrder       `json:"orders"`
	ReferencedReceipts []domain.IAPReceipt     `json:"referenced_receipts"`
	Balances           map[string]int64        `json:"balances"`
	Entitlements       []Entitlement           `json:"entitlements"`
	CatalogSKU         *domain.IAPSKU          `json:"catalog_sku"`
}

type proofHashInput struct {
	FixtureID string          `json:"fixture_id"`
	AccountID string          `json:"account_id"`
	SKU       string          `json:"sku"`
	Action    string          `json:"action"`
	Before    json.RawMessage `json:"before"`
	After     json.RawMessage `json:"after"`
	OrderID   string          `json:"order_id"`
	ReceiptID string          `json:"receipt_id"`
	Query     string          `json:"query"`
}

// RequireIAPReplayApproval enforces the iap_replay approval class and an
// approved decision before any IAP replay action is allowed.
func RequireIAPReplayApproval(approvalClass string, approved bool) error {
	if strings.TrimSpace(approvalClass) != RequiredApprovalClass {
		return platform.Errorf(platform.CodeApprovalRequired,
			"iap replay requires approval class %s; got %q", RequiredApprovalClass, approvalClass)
	}
	if !approved {
		return platform.Errorf(platform.CodeApprovalRequired,
			"iap replay requires an approved %s approval", RequiredApprovalClass)
	}
	return nil
}

// RequireIAPFixtureCapability fails closed unless the persisted iap_fixture
// capability is available.
func RequireIAPFixtureCapability(ctx context.Context, source platform.CapabilitySource) (platform.Capability, error) {
	return platform.RequireCapability(ctx, source, platform.CapIAPFixture)
}

func validateReplayInput(r *Replay) (action string, quantity int, err error) {
	if r == nil {
		return "", 0, fmt.Errorf("iap replay is required")
	}
	if strings.TrimSpace(r.FixtureID) == "" {
		return "", 0, platform.Errorf(platform.CodeIAPFixtureUnavailable, "iap replay fixture_id is required")
	}
	if !accountIDPattern.MatchString(r.AccountID) {
		return "", 0, fmt.Errorf("account_id %q is invalid", r.AccountID)
	}
	if !skuCodePattern.MatchString(r.SKU) {
		return "", 0, fmt.Errorf("sku %q is invalid", r.SKU)
	}
	if len(r.Receipt) > maxReceiptLen || (r.Receipt != "" && !receiptTokenRe.MatchString(r.Receipt)) {
		return "", 0, fmt.Errorf("receipt is invalid")
	}
	if r.Quantity < -maxQuantityAbs || r.Quantity > maxQuantityAbs {
		return "", 0, fmt.Errorf("quantity %d is out of bounds", r.Quantity)
	}
	if r.PriceCents < -maxPriceAbs || r.PriceCents > maxPriceAbs {
		return "", 0, fmt.Errorf("price_cents %d is out of bounds", r.PriceCents)
	}
	rawAction := strings.TrimSpace(r.Action)
	if rawAction == "" {
		if r.Receipt != "" {
			rawAction = ReplayActionReceiptVerify
		} else {
			rawAction = ReplayActionPurchase
		}
	}
	action, err = normalizeReplayAction(rawAction)
	if err != nil {
		return "", 0, err
	}
	if action == ReplayActionReceiptVerify && strings.TrimSpace(r.Receipt) == "" {
		return "", 0, fmt.Errorf("receipt is required for receipt_verify")
	}
	quantity = r.Quantity
	if quantity == 0 {
		quantity = 1
	}
	return action, quantity, nil
}

func (r *Replay) fetchState(ctx context.Context, f *Fixture, skuCode string) (accountState, []byte, error) {
	var ledgerResp ledgerResponse
	var entResp entitlementsResponse
	var catalogResp catalogResponse
	if f.remoteURL != "" || f.baseURL != "" {
		base := f.baseURL
		if f.remoteURL != "" {
			base = f.remoteURL
		}
		if err := iapClientJSON(ctx, base, http.MethodGet, "/api/ledger?account_id="+url.QueryEscape(r.AccountID), nil, &ledgerResp); err != nil {
			return accountState{}, nil, err
		}
		if err := iapClientJSON(ctx, base, http.MethodGet, "/api/entitlements?account_id="+url.QueryEscape(r.AccountID), nil, &entResp); err != nil {
			return accountState{}, nil, err
		}
		if err := iapClientJSON(ctx, base, http.MethodGet, "/api/catalog", nil, &catalogResp); err != nil {
			return accountState{}, nil, err
		}
	} else {
		if err := f.readyForOperation(); err != nil {
			return accountState{}, nil, err
		}
		var err error
		ledgerResp, err = f.localLedgerResponse(ctx, r.AccountID)
		if err != nil {
			return accountState{}, nil, err
		}
		entResp, err = f.localEntitlementsResponse(ctx, r.AccountID)
		if err != nil {
			return accountState{}, nil, err
		}
		skus, err := f.localCatalog(ctx)
		if err != nil {
			return accountState{}, nil, err
		}
		catalogResp = catalogResponse{FixtureID: f.ID, PaymentMode: f.paymentMode, SKUs: skus}
	}
	state := accountState{
		FixtureID: f.ID, AccountID: r.AccountID,
		Ledger:             append([]domain.IAPLedgerEntry{}, ledgerResp.Ledger...),
		Orders:             append([]domain.IAPOrder{}, ledgerResp.Orders...),
		ReferencedReceipts: append([]domain.IAPReceipt{}, ledgerResp.ReferencedReceipts...),
		Balances:           map[string]int64{},
		Entitlements:       append([]Entitlement{}, entResp.Entitlements...),
	}
	for k, v := range entResp.Balances {
		state.Balances[k] = v
	}
	for i := range catalogResp.SKUs {
		if catalogResp.SKUs[i].SKU == skuCode {
			skuCopy := catalogResp.SKUs[i]
			state.CatalogSKU = &skuCopy
			break
		}
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return accountState{}, nil, err
	}
	return state, raw, nil
}

func iapClientJSON(ctx context.Context, base, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := newLoopbackClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var apiErr apiErrorBody
		_ = json.Unmarshal(raw, &apiErr)
		code := apiErr.Error
		if code == "" {
			code = "iap_fixture_rejected"
		}
		return mapAPIError(resp.StatusCode, code, apiErr.Detail)
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode iap fixture response: %w", err)
		}
	}
	return nil
}

// Execute runs one replay action against the fixture, fetches server-side
// before/after ledger+entitlement state, computes the proof hash and captures
// raw receipt/ledger proof as encrypted target evidence.
func (r *Replay) Execute(ctx context.Context) (Proof, error) {
	action, quantity, err := validateReplayInput(r)
	if err != nil {
		return Proof{}, err
	}
	f, ok := LookupFixture(r.FixtureID)
	if !ok || f == nil {
		return Proof{}, platform.Errorf(platform.CodeIAPFixtureUnavailable, "iap fixture %q is not registered", r.FixtureID)
	}
	if err := f.readyForOperation(); err != nil {
		return Proof{}, err
	}
	if len(f.accountSet) > 0 {
		if _, ok := f.accountSet[r.AccountID]; !ok {
			return Proof{}, fmt.Errorf("account %q is not seeded in fixture %q", r.AccountID, r.FixtureID)
		}
	}
	if len(f.skuSet) > 0 {
		if _, ok := f.skuSet[r.SKU]; !ok {
			return Proof{}, fmt.Errorf("sku %q is not in fixture %q catalog", r.SKU, r.FixtureID)
		}
	}

	_, beforeRaw, err := r.fetchState(ctx, f, r.SKU)
	if err != nil {
		return Proof{}, err
	}

	body := map[string]any{
		"account_id": r.AccountID,
		"sku":        r.SKU,
		"quantity":   quantity,
		"action":     action,
	}
	if action == ReplayActionPurchase {
		// Replay price is always explicit for purchase flows; price 0 is a
		// deliberate tamper input exercised by the fixture tests.
		body["price_cents"] = r.PriceCents
	} else if r.PriceCents != 0 {
		body["price_cents"] = r.PriceCents
	}
	if r.Receipt != "" {
		body["receipt"] = r.Receipt
	}

	var resp mutationResponse
	var mutationErr error
	if f.remoteURL != "" || f.baseURL != "" {
		base := f.baseURL
		if f.remoteURL != "" {
			base = f.remoteURL
		}
		endpoint := "/api/purchase"
		if action == ReplayActionReceiptVerify {
			endpoint = "/api/receipt/verify"
		}
		mutationErr = iapClientJSON(ctx, base, http.MethodPost, endpoint, body, &resp)
	} else {
		in := mutationInput{
			AccountID: r.AccountID, SKU: r.SKU, Quantity: quantity, QuantitySet: true,
			PriceSet:   action == ReplayActionPurchase || r.PriceCents != 0,
			PriceCents: r.PriceCents, Receipt: r.Receipt, Action: action,
		}
		resp, mutationErr = f.mutate(ctx, in)
	}
	if mutationErr != nil {
		return Proof{}, mutationErr
	}
	if !resp.Accepted {
		return Proof{}, fmt.Errorf("iap fixture did not accept replay action %s", action)
	}

	_, afterRaw, err := r.fetchState(ctx, f, r.SKU)
	if err != nil {
		return Proof{}, err
	}

	query := resp.Query
	if strings.TrimSpace(query) == "" {
		query = proofLedgerQuery
	}
	hashInput := proofHashInput{
		FixtureID: f.ID, AccountID: r.AccountID, SKU: r.SKU, Action: action,
		Before: beforeRaw, After: afterRaw, OrderID: resp.OrderID,
		ReceiptID: resp.ReceiptID, Query: query,
	}
	hashRaw, err := json.Marshal(hashInput)
	if err != nil {
		return Proof{}, err
	}
	sum := sha256.Sum256(hashRaw)
	proofSHA := "sha256:" + hex.EncodeToString(sum[:])

	evidenceIDs, err := r.captureProofEvidence(ctx, f, beforeRaw, afterRaw)
	if err != nil {
		return Proof{}, err
	}

	summary := resp.Summary
	if r.Receipt != "" {
		summary = strings.ReplaceAll(summary, r.Receipt, maskReceiptToken(r.Receipt))
	}
	summary = fmt.Sprintf("%s evidence_items=%d", summary, len(evidenceIDs))

	return Proof{
		Before: beforeRaw, After: afterRaw, SHA256: proofSHA,
		EvidenceIDs: evidenceIDs, OrderID: resp.OrderID, ReceiptID: resp.ReceiptID,
		Summary: summary, Query: query,
	}, nil
}

func (r *Replay) captureProofEvidence(ctx context.Context, f *Fixture, beforeRaw, afterRaw []byte) ([]string, error) {
	if f.evidence == nil {
		return nil, platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "iap fixture evidence store is not configured")
	}
	ids := make([]string, 0, 3)
	capture := func(kind domain.EvidenceKind, source string, raw []byte) error {
		if len(raw) == 0 {
			return nil
		}
		ev, err := f.evidence.Capture(ctx, evidence.Capture{
			EngagementID: f.EngagementID, RunID: "", NodeID: "", FindingID: "", ArtifactID: "",
			CaptureSource: source, ScopeRef: f.scopeRef, ApprovalID: f.approvalID,
			Class: domain.SecretClassTargetEvidence, Kind: kind, Encoding: "utf-8", Raw: raw,
		})
		if err != nil {
			return err
		}
		ids = append(ids, ev.ID)
		return nil
	}
	if r.Receipt != "" {
		if err := capture(domain.EvidenceKindReceipt, "iap_fixture:receipt", []byte(r.Receipt)); err != nil {
			return nil, fmt.Errorf("capture iap receipt evidence: %w", err)
		}
	}
	if err := capture(domain.EvidenceKindLedgerState, "iap_fixture:ledger_before", beforeRaw); err != nil {
		return nil, fmt.Errorf("capture iap ledger before evidence: %w", err)
	}
	if err := capture(domain.EvidenceKindLedgerState, "iap_fixture:ledger_after", afterRaw); err != nil {
		return nil, fmt.Errorf("capture iap ledger after evidence: %w", err)
	}
	if len(ids) == 0 {
		return nil, platform.Errorf(platform.CodeTargetEvidenceMissing, "iap replay produced no target evidence")
	}
	return ids, nil
}
