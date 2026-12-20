package iaplab

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

// Replay describes one fixture replay action from the V4 plan interface.
// ApprovalID/ScopeRef/CapabilitySource/EvidenceBinder are additive fail-closed
// binding overrides; when empty the fixture's provisioned/injected defaults
// are used.
type Replay struct {
	FixtureID  string
	AccountID  string
	SKU        string
	Quantity   int
	PriceCents int64
	Receipt    string
	Action     string

	ApprovalID       string
	ScopeRef         string
	CapabilitySource platform.CapabilitySource
	EvidenceBinder   evidence.CaptureBinder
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

// proposedIAPReplayClass parses an approval ProposedActionJSON and returns the
// workflow class only when it is a real iap_replay approval proposal.
func proposedIAPReplayClass(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return "", false
	}
	var proposed map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&proposed); err != nil || proposed == nil {
		return "", false
	}
	class := ""
	for _, field := range []string{"tool", "action", "approval_class", "approvalClass", "action_class", "actionClass"} {
		rawVal, exists := proposed[field]
		if !exists {
			continue
		}
		value, ok := rawVal.(string)
		if !ok || strings.TrimSpace(value) == "" {
			return "", false
		}
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "iap_replay":
			if class == "" || class == RequiredApprovalClass {
				class = RequiredApprovalClass
			} else {
				return "", false
			}
		case "iap_server_replay":
			if class == "" || class == RequiredApprovalClass {
				class = RequiredApprovalClass
			} else {
				return "", false
			}
		case "purchase", "receipt_verify", "grant":
			if class == "" {
				// Action alone is ambiguous until an iap_replay identifier is seen.
				class = "pending_action"
			} else if class != RequiredApprovalClass {
				return "", false
			}
		default:
			return "", false
		}
	}
	if class != RequiredApprovalClass {
		return "", false
	}
	return class, true
}

func validateIAPReplayApproval(ctx context.Context, st *store.Store, engagementID, approvalID string, now time.Time) error {
	if st == nil {
		return platform.Errorf(platform.CodeApprovalRequired, "iap replay approval store is unavailable")
	}
	if strings.TrimSpace(approvalID) == "" {
		return platform.Errorf(platform.CodeApprovalRequired, "iap replay approval_id is required")
	}
	apr, err := st.GetApproval(ctx, approvalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeApprovalRequired, "iap replay approval %q is not registered", approvalID)
		}
		return err
	}
	if apr.EngagementID != engagementID {
		return platform.Errorf(platform.CodeApprovalRequired, "iap replay approval %q belongs to another engagement", approvalID)
	}
	if apr.Status != domain.ApprovalApproved {
		return platform.Errorf(platform.CodeApprovalRequired, "iap replay approval %q is %s (approved required)", approvalID, apr.Status)
	}
	if !apr.ExpiresAt.IsZero() && !now.UTC().Before(apr.ExpiresAt.UTC()) {
		return platform.Errorf(platform.CodeApprovalRequired, "iap replay approval %q is expired", approvalID)
	}
	class, ok := proposedIAPReplayClass(apr.ProposedActionJSON)
	if !ok {
		return platform.Errorf(platform.CodeApprovalRequired,
			"approval %q is not a bound iap_replay approval", approvalID)
	}
	return RequireIAPReplayApproval(class, true)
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
	base := f.baseURL
	if f.remoteURL != "" {
		base = f.remoteURL
	}
	if base != "" {
		if err := iapDoJSON(ctx, base, http.MethodGet, "/api/ledger?account_id="+url.QueryEscape(r.AccountID), nil, &ledgerResp); err != nil {
			return accountState{}, nil, err
		}
		if err := iapDoJSON(ctx, base, http.MethodGet, "/api/entitlements?account_id="+url.QueryEscape(r.AccountID), nil, &entResp); err != nil {
			return accountState{}, nil, err
		}
		if err := iapDoJSON(ctx, base, http.MethodGet, "/api/catalog", nil, &catalogResp); err != nil {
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

// Execute runs one replay action against the fixture after enforcing real
// iap_replay approval, available iap_fixture capability and real evidence
// scope/approval/artifact binding, fetches server-side before/after
// ledger+entitlement state, computes the proof hash and captures raw
// receipt/ledger proof as encrypted target evidence.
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

	approvalID := strings.TrimSpace(r.ApprovalID)
	if approvalID == "" {
		approvalID = f.approvalID
	}
	records := f.bindingStore()
	if err := validateIAPReplayApproval(ctx, records, f.EngagementID, approvalID, f.now()); err != nil {
		return Proof{}, err
	}
	capSource := r.CapabilitySource
	if capSource == nil {
		capSource = f.capabilitySource
	}
	if capSource == nil {
		capSource = records
	}
	if _, err := RequireIAPFixtureCapability(ctx, capSource); err != nil {
		return Proof{}, err
	}
	scopeRef := strings.TrimSpace(r.ScopeRef)
	if scopeRef == "" {
		scopeRef = f.scopeRef
	}
	binder := r.EvidenceBinder
	if binder == nil {
		binder = f.evidenceBinder
	}
	if f.evidence == nil || f.evidence.Sealer == nil || strings.TrimSpace(f.evidence.Dir) == "" {
		return Proof{}, platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "iap fixture evidence store is not configured")
	}
	if binder == nil {
		return Proof{}, platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "iap replay evidence binder is not configured")
	}
	preflightCapture := evidence.Capture{
		EngagementID: f.EngagementID, RunID: f.runID, NodeID: f.nodeID,
		ArtifactID: f.artifactID, CaptureSource: "iap_fixture:preflight",
		ScopeRef: scopeRef, ApprovalID: approvalID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindLedgerState,
		Encoding: "utf-8", Raw: []byte("iap-replay-binding-preflight"),
	}
	if err := binder.ValidateCaptureBinding(ctx, preflightCapture); err != nil {
		return Proof{}, err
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
		body["price_cents"] = r.PriceCents
	} else if r.PriceCents != 0 {
		body["price_cents"] = r.PriceCents
	}
	if r.Receipt != "" {
		body["receipt"] = r.Receipt
	}

	var resp mutationResponse
	var mutationErr error
	base := f.baseURL
	if f.remoteURL != "" {
		base = f.remoteURL
	}
	if base != "" {
		endpoint := "/api/purchase"
		if action == ReplayActionReceiptVerify {
			endpoint = "/api/receipt/verify"
		}
		mutationErr = iapDoJSON(ctx, base, http.MethodPost, endpoint, body, &resp)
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

	evidenceIDs, err := r.captureProofEvidence(ctx, f, beforeRaw, afterRaw, approvalID, scopeRef, binder)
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

func (r *Replay) captureProofEvidence(ctx context.Context, f *Fixture, beforeRaw, afterRaw []byte, approvalID, scopeRef string, binder evidence.CaptureBinder) ([]string, error) {
	if f.evidence == nil {
		return nil, platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "iap fixture evidence store is not configured")
	}
	ids := make([]string, 0, 3)
	capture := func(kind domain.EvidenceKind, source string, raw []byte) error {
		if len(raw) == 0 {
			return nil
		}
		c := evidence.Capture{
			EngagementID: f.EngagementID, RunID: f.runID, NodeID: f.nodeID,
			ArtifactID:    f.artifactID,
			CaptureSource: source, ScopeRef: scopeRef, ApprovalID: approvalID,
			Class: domain.SecretClassTargetEvidence, Kind: kind, Encoding: "utf-8", Raw: raw,
		}
		if err := binder.ValidateCaptureBinding(ctx, c); err != nil {
			return err
		}
		ev, err := f.evidence.Capture(ctx, c)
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

// ExecuteHTTPReplay performs the proof-only remote replay transport used by
// the host toolexec executor's trusted host-side iap_server_replay path (and
// optional standalone proof-only CLI) when Task 5 evidence capture and U1
// approval/capability/scope validation are performed by the host. It never
// opens or writes a local evidence store and returns a Proof with empty
// EvidenceIDs for host-side encrypted evidence capture.
func ExecuteHTTPReplay(ctx context.Context, endpoint string, r Replay) (Proof, error) {
	action, quantity, err := validateReplayInput(&r)
	if err != nil {
		return Proof{}, err
	}
	base, err := validateFixtureBaseURL(endpoint)
	if err != nil {
		return Proof{}, err
	}
	var health struct {
		Status    string `json:"status"`
		FixtureID string `json:"fixture_id"`
	}
	if err := iapDoJSON(ctx, base, http.MethodGet, "/healthz", nil, &health); err != nil {
		return Proof{}, err
	}
	if health.Status != "ok" || health.FixtureID != r.FixtureID {
		return Proof{}, fmt.Errorf("iap fixture health fixture_id %q does not match requested %q", health.FixtureID, r.FixtureID)
	}
	beforeRaw, err := fetchRemoteProofState(ctx, base, r.FixtureID, r.AccountID, r.SKU)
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
		body["price_cents"] = r.PriceCents
	} else if r.PriceCents != 0 {
		body["price_cents"] = r.PriceCents
	}
	if r.Receipt != "" {
		body["receipt"] = r.Receipt
	}
	endpointPath := "/api/purchase"
	if action == ReplayActionReceiptVerify {
		endpointPath = "/api/receipt/verify"
	}
	var resp mutationResponse
	if err := iapDoJSON(ctx, base, http.MethodPost, endpointPath, body, &resp); err != nil {
		return Proof{}, err
	}
	if !resp.Accepted {
		return Proof{}, fmt.Errorf("iap fixture did not accept replay action %s", action)
	}
	afterRaw, err := fetchRemoteProofState(ctx, base, r.FixtureID, r.AccountID, r.SKU)
	if err != nil {
		return Proof{}, err
	}
	query := resp.Query
	if strings.TrimSpace(query) == "" {
		query = proofLedgerQuery
	}
	hashInput := proofHashInput{
		FixtureID: r.FixtureID, AccountID: r.AccountID, SKU: r.SKU, Action: action,
		Before: beforeRaw, After: afterRaw, OrderID: resp.OrderID,
		ReceiptID: resp.ReceiptID, Query: query,
	}
	hashRaw, err := json.Marshal(hashInput)
	if err != nil {
		return Proof{}, err
	}
	sum := sha256.Sum256(hashRaw)
	proofSHA := "sha256:" + hex.EncodeToString(sum[:])
	summary := resp.Summary
	if r.Receipt != "" {
		summary = strings.ReplaceAll(summary, r.Receipt, maskReceiptToken(r.Receipt))
	}
	return Proof{
		Before: beforeRaw, After: afterRaw, SHA256: proofSHA,
		EvidenceIDs: []string{}, OrderID: resp.OrderID, ReceiptID: resp.ReceiptID,
		Summary: summary, Query: query,
	}, nil
}

func fetchRemoteProofState(ctx context.Context, base, fixtureID, accountID, skuCode string) ([]byte, error) {
	var ledgerResp ledgerResponse
	var entResp entitlementsResponse
	var catalogResp catalogResponse
	if err := iapDoJSON(ctx, base, http.MethodGet, "/api/ledger?account_id="+url.QueryEscape(accountID), nil, &ledgerResp); err != nil {
		return nil, err
	}
	if err := iapDoJSON(ctx, base, http.MethodGet, "/api/entitlements?account_id="+url.QueryEscape(accountID), nil, &entResp); err != nil {
		return nil, err
	}
	if err := iapDoJSON(ctx, base, http.MethodGet, "/api/catalog", nil, &catalogResp); err != nil {
		return nil, err
	}
	state := accountState{
		FixtureID: fixtureID, AccountID: accountID,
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
	return json.Marshal(state)
}

// RemoteCatalog fetches the fixture catalog from the isolated lab endpoint.
func RemoteCatalog(ctx context.Context, endpoint string) ([]domain.IAPSKU, error) {
	base, err := validateFixtureBaseURL(endpoint)
	if err != nil {
		return nil, err
	}
	var resp catalogResponse
	if err := iapDoJSON(ctx, base, http.MethodGet, "/api/catalog", nil, &resp); err != nil {
		return nil, err
	}
	if resp.SKUs == nil {
		resp.SKUs = []domain.IAPSKU{}
	}
	return resp.SKUs, nil
}
