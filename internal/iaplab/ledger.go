// Package iaplab implements the owner-operated V4 game/IAP lab fixture:
// deterministic seeded accounts/SKUs, mock HMAC-signed lab receipts, a real
// SQLite ledger using the V4 iap_* store tables, vulnerable/secure payment
// modes, bounded HTTP endpoints and server-side replay proofs captured as
// encrypted authorized target evidence.
//
// The fixture never calls a real payment provider, never uses external network
// egress and never reads provider credentials from the environment.
//
// Scope limitation (V4 Task 10): the fixture models accounts, SKUs
// (consumable/non-consumable/subscription), seeded one-use mock receipts,
// orders and the ledger/entitlement proof surface. Promo codes and refunds are
// intentionally not implemented in this task; callers must not fabricate
// promo/refund evidence from this fixture.
package iaplab

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

const (
	// PaymentModeVulnerable enables the deliberate lab flaws (receipt replay,
	// price/quantity tamper, currency/SKU swap, cross-account grant IDOR and
	// concurrent double-spend).
	PaymentModeVulnerable = "vulnerable"
	// PaymentModeSecure enforces single-use receipts, catalog pricing,
	// quantity checks and account/SKU binding.
	PaymentModeSecure = "secure"

	// RequiredApprovalClass is the V4 approval class for iap_server_replay.
	RequiredApprovalClass = "iap_replay"

	ReplayActionPurchase      = "purchase"
	ReplayActionReceiptVerify = "receipt_verify"
	ReplayActionGrant         = "grant"

	iapStoreTimeLayout = "2006-01-02T15:04:05.000000000Z"
	maxQuantityAbs     = 1000
	maxPriceAbs        = int64(1_000_000_000)
	maxReceiptLen      = 4096
	maxRequestBody     = 64 << 10
)

// labSigningKey is a fixed, lab-only mock receipt HMAC key. It is not a real
// payment-provider credential and must never be used outside this fixture.
const labSigningKey = "pwnix-lab-iap-mock-hmac-key-not-a-real-provider-2026"

var (
	iapBaseTime      = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	accountIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	skuCodePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	currencyPattern  = regexp.MustCompile(`^[A-Z]{3}$`)
	receiptTokenRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]*$`)
	receiptIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// Seed configures a deterministic fixture account or SKU. Account seeds use
// ID/AccountID, Currency, Balance and Entitlements. SKU seeds use ID/SKU, Kind,
// PriceCents, Currency and optional GrantCurrency/GrantAmount.
type Seed struct {
	ID            string            `json:"id,omitempty"`
	AccountID     string            `json:"account_id,omitempty"`
	SKU           string            `json:"sku,omitempty"`
	Name          string            `json:"name,omitempty"`
	Kind          domain.IAPSKUKind `json:"kind,omitempty"`
	PriceCents    int64             `json:"price_cents,omitempty"`
	Currency      string            `json:"currency,omitempty"`
	Balance       int64             `json:"balance,omitempty"`
	Entitlements  []string          `json:"entitlements,omitempty"`
	GrantCurrency string            `json:"grant_currency,omitempty"`
	GrantAmount   int64             `json:"grant_amount,omitempty"`
	MetadataJSON  string            `json:"metadata_json,omitempty"`
}

// Config is the fixture seed and payment-mode configuration from the V4 plan.
type Config struct {
	Accounts    []Seed
	SKUs        []Seed
	PaymentMode string
}

type resolvedAccount struct {
	ID           string
	Currency     string
	Balance      int64
	Entitlements []string
}

type resolvedSKU struct {
	ID            string
	Code          string
	Kind          domain.IAPSKUKind
	PriceCents    int64
	Currency      string
	GrantCurrency string
	GrantAmount   int64
	MetadataJSON  string
}

type seedReceipt struct {
	ID        string
	AccountID string
	SKU       string
	Raw       string
	Hash      string
}

// Entitlement is the derived server-side entitlement state for one account
// and SKU, computed from persisted iap_ledger_entries rows.
type Entitlement struct {
	AccountID string            `json:"account_id"`
	SKU       string            `json:"sku"`
	Kind      domain.IAPSKUKind `json:"kind"`
	Active    bool              `json:"active"`
	Balance   int64             `json:"balance"`
}

type catalogResponse struct {
	FixtureID   string          `json:"fixture_id"`
	PaymentMode string          `json:"payment_mode"`
	SKUs        []domain.IAPSKU `json:"skus"`
}

type ledgerResponse struct {
	FixtureID          string                  `json:"fixture_id"`
	AccountID          string                  `json:"account_id"`
	Ledger             []domain.IAPLedgerEntry `json:"ledger"`
	Orders             []domain.IAPOrder       `json:"orders"`
	ReferencedReceipts []domain.IAPReceipt     `json:"referenced_receipts"`
	Query              string                  `json:"query"`
}

type entitlementsResponse struct {
	FixtureID    string           `json:"fixture_id"`
	AccountID    string           `json:"account_id"`
	Balances     map[string]int64 `json:"balances"`
	Entitlements []Entitlement    `json:"entitlements"`
	Query        string           `json:"query"`
}

type mutationResponse struct {
	FixtureID       string `json:"fixture_id"`
	Accepted        bool   `json:"accepted"`
	Replayed        bool   `json:"replayed"`
	Action          string `json:"action"`
	OrderID         string `json:"order_id"`
	ReceiptID       string `json:"receipt_id"`
	ReceiptStatus   string `json:"receipt_status,omitempty"`
	ReceiptOwner    string `json:"receipt_owner,omitempty"`
	OrderStatus     string `json:"order_status"`
	TotalCents      int64  `json:"total_cents"`
	Quantity        int    `json:"quantity"`
	UnitPriceCents  int64  `json:"unit_price_cents"`
	GrantedCurrency string `json:"granted_currency"`
	GrantedDelta    int64  `json:"granted_delta"`
	LedgerEntryID   string `json:"ledger_entry_id"`
	Summary         string `json:"summary"`
	Query           string `json:"query"`
}

const proofLedgerQuery = "SELECT id, fixture_id, account_id, currency, delta, balance_after, reason, created_at FROM iap_ledger_entries WHERE fixture_id=? AND account_id=? ORDER BY created_at, id; SELECT id, fixture_id, account_id, sku, quantity, total_cents, status, created_at, updated_at FROM iap_orders WHERE fixture_id=? AND account_id=? ORDER BY created_at, id"

func formatIAPTime(t time.Time) string { return t.UTC().Format(iapStoreTimeLayout) }

func parseIAPTime(v string) time.Time {
	t, err := time.Parse(iapStoreTimeLayout, v)
	if err != nil || t.IsZero() {
		return time.Time{}
	}
	return t.UTC()
}

func hashRef(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func maskReceiptToken(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "none"
	}
	ref := hashRef([]byte(raw))
	return ref[:len("sha256:")+12] + "…"
}

func validateSeedID(kind, value string) error {
	if !accountIDPattern.MatchString(value) {
		return fmt.Errorf("iap %s seed %q is invalid", kind, value)
	}
	return nil
}

func defaultAccounts() []Seed {
	return []Seed{
		{ID: "acct-1", Currency: "USD"},
		{ID: "acct-2", Currency: "USD"},
	}
}

func defaultSKUs() []Seed {
	return []Seed{
		{ID: "coins-100", Kind: domain.IAPSKUConsumable, PriceCents: 99, Currency: "USD", GrantCurrency: "GEM", GrantAmount: 100},
		{ID: "coins-500", Kind: domain.IAPSKUConsumable, PriceCents: 399, Currency: "USD", GrantCurrency: "GEM", GrantAmount: 500},
		{ID: "no-ads", Kind: domain.IAPSKUNonConsumable, PriceCents: 199, Currency: "USD", GrantCurrency: "ENT", GrantAmount: 1},
		{ID: "vip-monthly", Kind: domain.IAPSKUSubscription, PriceCents: 999, Currency: "USD", GrantCurrency: "ENT", GrantAmount: 1},
	}
}

func parseCoinsGrant(code string) int64 {
	idx := strings.LastIndex(code, "-")
	if idx >= 0 && idx+1 < len(code) {
		if n, err := strconv.ParseInt(code[idx+1:], 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 1
}

// resolveConfig validates and fills deterministic defaults for accounts, SKUs
// and seeded one-use receipts (rcpt-1..N in account-major, SKU-minor order).
func resolveConfig(cfg Config) (string, []resolvedAccount, []resolvedSKU, []seedReceipt, error) {
	mode := strings.TrimSpace(cfg.PaymentMode)
	if mode == "" {
		mode = PaymentModeVulnerable
	}
	if mode != PaymentModeVulnerable && mode != PaymentModeSecure {
		return "", nil, nil, nil, fmt.Errorf("iap payment mode %q must be %q or %q", cfg.PaymentMode, PaymentModeVulnerable, PaymentModeSecure)
	}

	accountSeeds := cfg.Accounts
	if len(accountSeeds) == 0 {
		accountSeeds = defaultAccounts()
	}
	accounts := make([]resolvedAccount, 0, len(accountSeeds))
	accountSeen := map[string]bool{}
	for _, seed := range accountSeeds {
		id := strings.TrimSpace(seed.ID)
		if id == "" {
			id = strings.TrimSpace(seed.AccountID)
		}
		if err := validateSeedID("account", id); err != nil {
			return "", nil, nil, nil, err
		}
		if accountSeen[id] {
			return "", nil, nil, nil, fmt.Errorf("duplicate iap account seed %q", id)
		}
		accountSeen[id] = true
		currency := strings.TrimSpace(seed.Currency)
		if currency == "" {
			currency = "USD"
		}
		if !currencyPattern.MatchString(currency) {
			return "", nil, nil, nil, fmt.Errorf("iap account %q currency %q is invalid", id, currency)
		}
		if seed.Balance < 0 {
			return "", nil, nil, nil, fmt.Errorf("iap account %q balance must be >= 0", id)
		}
		ents := make([]string, 0, len(seed.Entitlements))
		for _, ent := range seed.Entitlements {
			ent = strings.TrimSpace(ent)
			if !skuCodePattern.MatchString(ent) {
				return "", nil, nil, nil, fmt.Errorf("iap account %q entitlement %q is invalid", id, ent)
			}
			ents = append(ents, ent)
		}
		accounts = append(accounts, resolvedAccount{ID: id, Currency: currency, Balance: seed.Balance, Entitlements: ents})
	}

	skuSeeds := cfg.SKUs
	if len(skuSeeds) == 0 {
		skuSeeds = defaultSKUs()
	}
	skus := make([]resolvedSKU, 0, len(skuSeeds))
	skuSeen := map[string]bool{}
	for idx, seed := range skuSeeds {
		code := strings.TrimSpace(seed.ID)
		if code == "" {
			code = strings.TrimSpace(seed.SKU)
		}
		if !skuCodePattern.MatchString(code) {
			return "", nil, nil, nil, fmt.Errorf("iap sku seed %q is invalid", code)
		}
		if skuSeen[code] {
			return "", nil, nil, nil, fmt.Errorf("duplicate iap sku seed %q", code)
		}
		skuSeen[code] = true
		kind := seed.Kind
		if kind == "" {
			kind = domain.IAPSKUConsumable
		}
		if !kind.Valid() {
			return "", nil, nil, nil, fmt.Errorf("iap sku %q kind %q is invalid", code, kind)
		}
		if seed.PriceCents < 0 {
			return "", nil, nil, nil, fmt.Errorf("iap sku %q price_cents must be >= 0", code)
		}
		currency := strings.TrimSpace(seed.Currency)
		if currency == "" {
			currency = "USD"
		}
		if !currencyPattern.MatchString(currency) {
			return "", nil, nil, nil, fmt.Errorf("iap sku %q currency %q is invalid", code, currency)
		}
		grantCurrency := strings.TrimSpace(seed.GrantCurrency)
		if grantCurrency == "" {
			if kind == domain.IAPSKUConsumable {
				grantCurrency = "GEM"
			} else {
				grantCurrency = "ENT"
			}
		}
		if !currencyPattern.MatchString(grantCurrency) {
			return "", nil, nil, nil, fmt.Errorf("iap sku %q grant_currency %q is invalid", code, grantCurrency)
		}
		grantAmount := seed.GrantAmount
		if grantAmount <= 0 {
			if kind == domain.IAPSKUConsumable {
				grantAmount = parseCoinsGrant(code)
			} else {
				grantAmount = 1
			}
		}
		metadata := strings.TrimSpace(seed.MetadataJSON)
		if metadata == "" {
			metadata = "{}"
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(metadata), &obj); err != nil || obj == nil {
			return "", nil, nil, nil, fmt.Errorf("iap sku %q metadata_json must be a JSON object", code)
		}
		skus = append(skus, resolvedSKU{
			ID: fmt.Sprintf("sku-%d", idx+1), Code: code, Kind: kind,
			PriceCents: seed.PriceCents, Currency: currency,
			GrantCurrency: grantCurrency, GrantAmount: grantAmount,
			MetadataJSON: metadata,
		})
	}

	receipts := make([]seedReceipt, 0, len(accounts)*len(skus))
	n := 0
	for _, acct := range accounts {
		for _, sku := range skus {
			n++
			raw := fmt.Sprintf("rcpt-%d", n)
			receipts = append(receipts, seedReceipt{
				ID: fmt.Sprintf("receipt-%d", n), AccountID: acct.ID, SKU: sku.Code,
				Raw: raw, Hash: hashRef([]byte(raw)),
			})
		}
	}
	return mode, accounts, skus, receipts, nil
}

// --- Mock lab receipt signing/verification ---

type receiptTokenPayload struct {
	FixtureID string `json:"fixture_id"`
	ReceiptID string `json:"receipt_id"`
	AccountID string `json:"account_id"`
	SKU       string `json:"sku"`
}

func signReceiptTokenFor(fixtureID, receiptID, accountID, sku string) (string, error) {
	if !receiptIDPattern.MatchString(receiptID) || !accountIDPattern.MatchString(accountID) || !skuCodePattern.MatchString(sku) {
		return "", errors.New("iap receipt signing input is invalid")
	}
	payload := receiptTokenPayload{FixtureID: fixtureID, ReceiptID: receiptID, AccountID: accountID, SKU: sku}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, []byte(labSigningKey))
	_, _ = mac.Write([]byte(body))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return "mock." + body + "." + sig, nil
}

func verifyReceiptToken(token, fixtureID string) (receiptTokenPayload, bool) {
	if !strings.HasPrefix(token, "mock.") {
		return receiptTokenPayload{}, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "mock" || parts[1] == "" || parts[2] == "" {
		return receiptTokenPayload{}, false
	}
	mac := hmac.New(sha256.New, []byte(labSigningKey))
	_, _ = mac.Write([]byte(parts[1]))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[2]), []byte(expected)) {
		return receiptTokenPayload{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return receiptTokenPayload{}, false
	}
	var payload receiptTokenPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return receiptTokenPayload{}, false
	}
	if payload.FixtureID != fixtureID || !receiptIDPattern.MatchString(payload.ReceiptID) ||
		!accountIDPattern.MatchString(payload.AccountID) || !skuCodePattern.MatchString(payload.SKU) {
		return receiptTokenPayload{}, false
	}
	return payload, true
}

// --- Fixture seeding/reset ---

func (f *Fixture) resetLocal(ctx context.Context) error {
	f.opMu.Lock()
	defer f.opMu.Unlock()
	return f.resetLocalLocked(ctx)
}

func (f *Fixture) resetLocalLocked(ctx context.Context) error {
	if f.store == nil {
		return platform.Errorf(platform.CodeIAPFixtureUnavailable, "iap fixture store is not initialized")
	}
	seedJSON := f.seedJSON()
	err := withImmediateRetry(ctx, f.store, func(conn *sql.Conn) error {
		for _, table := range []string{"iap_ledger_entries", "iap_orders", "iap_receipts", "iap_skus"} {
			if _, err := conn.ExecContext(ctx, `DELETE FROM `+table+` WHERE fixture_id=?`, f.ID); err != nil {
				return err
			}
		}
		var exists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM iap_fixtures WHERE id=?`, f.ID).Scan(&exists); err != nil {
			return err
		}
		fixtureTime := formatIAPTime(iapBaseTime)
		if exists == 0 {
			fixture := domain.IAPFixture{
				ID: f.ID, EngagementID: f.EngagementID, Name: f.Name,
				Status: domain.IAPFixtureReady, SeedJSON: seedJSON,
				CreatedAt: iapBaseTime, UpdatedAt: iapBaseTime,
			}
			if err := fixture.Validate(); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, `INSERT INTO iap_fixtures
				(id, engagement_id, name, status, seed_json, created_at, updated_at)
				VALUES (?,?,?,?,?,?,?)`,
				fixture.ID, fixture.EngagementID, fixture.Name, string(fixture.Status),
				fixture.SeedJSON, fixtureTime, fixtureTime); err != nil {
				return err
			}
		} else {
			if _, err := conn.ExecContext(ctx, `UPDATE iap_fixtures SET name=?, status=?, seed_json=?, updated_at=? WHERE id=?`,
				f.Name, string(domain.IAPFixtureReady), seedJSON, fixtureTime, f.ID); err != nil {
				return err
			}
		}

		prefix := f.idPrefix()
		for i, sku := range f.skus {
			model := domain.IAPSKU{
				ID: fmt.Sprintf("sku-%s-%d", prefix, i+1), FixtureID: f.ID, SKU: sku.Code,
				Kind: sku.Kind, PriceCents: sku.PriceCents, Currency: sku.Currency,
				MetadataJSON: sku.MetadataJSON, CreatedAt: iapBaseTime, UpdatedAt: iapBaseTime,
			}
			if err := model.Validate(); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, `INSERT INTO iap_skus
				(id, fixture_id, sku, kind, price_cents, currency, metadata_json, created_at, updated_at)
				VALUES (?,?,?,?,?,?,?,?,?)`,
				model.ID, model.FixtureID, model.SKU, string(model.Kind), model.PriceCents,
				model.Currency, model.MetadataJSON, formatIAPTime(model.CreatedAt), formatIAPTime(model.UpdatedAt)); err != nil {
				return err
			}
		}

		for _, receipt := range f.receipts {
			model := domain.IAPReceipt{
				ID: fmt.Sprintf("receipt-%s-%s", f.idPrefix(), strings.TrimPrefix(receipt.ID, "receipt-")), FixtureID: f.ID, AccountID: receipt.AccountID,
				SKU: receipt.SKU, ReceiptHash: receipt.Hash, Status: domain.IAPReceiptIssued,
				IssuedAt: iapBaseTime,
			}
			if err := model.Validate(); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, `INSERT INTO iap_receipts
				(id, fixture_id, account_id, sku, receipt_hash, status, issued_at, consumed_at)
				VALUES (?,?,?,?,?,?,?,?)`,
				model.ID, model.FixtureID, model.AccountID, model.SKU, model.ReceiptHash,
				string(model.Status), formatIAPTime(model.IssuedAt), ""); err != nil {
				return err
			}
		}

		seedSeq := 0
		running := map[string]int64{}
		for _, acct := range f.accounts {
			if acct.Balance <= 0 {
				continue
			}
			seedSeq++
			prior := running[acct.ID+"\x00"+acct.Currency]
			balance := prior + acct.Balance
			running[acct.ID+"\x00"+acct.Currency] = balance
			entry := domain.IAPLedgerEntry{
				ID: fmt.Sprintf("led-seed-%s-%d", f.idPrefix(), seedSeq), FixtureID: f.ID,
				AccountID: acct.ID, Currency: acct.Currency, Delta: acct.Balance,
				BalanceAfter: balance, Reason: "seed_balance:" + acct.ID,
				CreatedAt: iapBaseTime,
			}
			if err := entry.Validate(); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, `INSERT INTO iap_ledger_entries
				(id, fixture_id, account_id, currency, delta, balance_after, reason, created_at)
				VALUES (?,?,?,?,?,?,?,?)`,
				entry.ID, entry.FixtureID, entry.AccountID, entry.Currency, entry.Delta,
				entry.BalanceAfter, entry.Reason, formatIAPTime(entry.CreatedAt)); err != nil {
				return err
			}
		}
		for _, acct := range f.accounts {
			for _, code := range acct.Entitlements {
				sku, ok := f.skuSet[code]
				if !ok {
					return fmt.Errorf("iap account %q references unknown entitlement sku %q", acct.ID, code)
				}
				seedSeq++
				currency := sku.GrantCurrency
				prior := running[acct.ID+"\x00"+currency]
				balance := prior + sku.GrantAmount
				running[acct.ID+"\x00"+currency] = balance
				entry := domain.IAPLedgerEntry{
					ID: fmt.Sprintf("led-seed-%s-%d", f.idPrefix(), seedSeq), FixtureID: f.ID,
					AccountID: acct.ID, Currency: currency, Delta: sku.GrantAmount,
					BalanceAfter: balance, Reason: fmt.Sprintf("grant:%s:seed-%d", sku.Code, seedSeq),
					CreatedAt: iapBaseTime,
				}
				if err := entry.Validate(); err != nil {
					return err
				}
				if _, err := conn.ExecContext(ctx, `INSERT INTO iap_ledger_entries
					(id, fixture_id, account_id, currency, delta, balance_after, reason, created_at)
					VALUES (?,?,?,?,?,?,?,?)`,
					entry.ID, entry.FixtureID, entry.AccountID, entry.Currency, entry.Delta,
					entry.BalanceAfter, entry.Reason, formatIAPTime(entry.CreatedAt)); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	f.seq.Store(0)
	f.setStatus(string(domain.IAPFixtureReady))
	return nil
}

func seedJSONFor(mode string, accounts []resolvedAccount, skus []resolvedSKU) string {
	accountIDs := make([]string, 0, len(accounts))
	for _, acct := range accounts {
		accountIDs = append(accountIDs, acct.ID)
	}
	skuCodes := make([]string, 0, len(skus))
	for _, sku := range skus {
		skuCodes = append(skuCodes, sku.Code)
	}
	raw, _ := json.Marshal(map[string]any{
		"payment_mode":  mode,
		"accounts":      accountIDs,
		"skus":          skuCodes,
		"mock_provider": "local-mock",
	})
	return string(raw)
}

func (f *Fixture) seedJSON() string {
	return seedJSONFor(f.paymentMode, f.accounts, f.skus)
}

func idPrefixForFixtureID(fixtureID string) string {
	base := strings.TrimSpace(fixtureID)
	if len(base) > 48 {
		base = base[:32] + "-" + shortIAPHash(fixtureID)
	}
	return base
}

// DefaultSeedSQL returns the canonical deterministic lab-only seed SQL for the
// default fixture configuration. docker/lab-iap/seed.sql must be byte-equal
// after TrimSpace; VerifySeedSQL enforces that at container startup so there
// is a single verified seed source (no drifting duplicate seed data).
func DefaultSeedSQL(fixtureID, engagementID string) string {
	mode, accounts, skus, receipts, err := resolveConfig(Config{})
	if err != nil {
		panic("iaplab: default seed configuration invalid: " + err.Error())
	}
	prefix := idPrefixForFixtureID(fixtureID)
	ts := formatIAPTime(iapBaseTime)
	var b strings.Builder
	b.WriteString("-- Deterministic lab-only seed data for pwnix-lab-iap:local (V4 Task 10).\n")
	fmt.Fprintf(&b, "-- Generated by iaplab.DefaultSeedSQL for fixture %s (engagement %s).\n", fixtureID, engagementID)
	fmt.Fprintf(&b, "-- Accounts: %s.\n", accountList(accounts))
	b.WriteString("-- SKUs: coins-100 (consumable 99 USD -> 100 GEM), coins-500 (399 USD -> 500 GEM),\n")
	b.WriteString("--       no-ads (non_consumable 199 USD -> 1 ENT), vip-monthly (subscription 999 USD -> 1 ENT).\n")
	b.WriteString("-- Only SHA-256 receipt hashes are persisted; raw lab receipt tokens never are.\n")
	b.WriteString("-- No real payment-provider endpoint, URL or credential is present.\n")
	b.WriteString("-- Truthful limitation: promo codes and refunds are not modeled by this fixture.\n")
	b.WriteString("INSERT OR REPLACE INTO iap_fixtures\n")
	b.WriteString("  (id, engagement_id, name, status, seed_json, created_at, updated_at)\n")
	fmt.Fprintf(&b, "VALUES\n  ('%s', '%s', 'pwnix-lab-iap', 'ready',\n   '%s',\n   '%s', '%s');\n\n",
		fixtureID, engagementID, seedJSONFor(mode, accounts, skus), ts, ts)
	b.WriteString("INSERT OR REPLACE INTO iap_skus\n")
	b.WriteString("  (id, fixture_id, sku, kind, price_cents, currency, metadata_json, created_at, updated_at)\nVALUES\n")
	for i, sku := range skus {
		suffix := ",\n"
		if i == len(skus)-1 {
			suffix = ";\n\n"
		}
		fmt.Fprintf(&b, "  ('sku-%s-%d', '%s', '%s', '%s', %d, '%s', '%s', '%s', '%s')%s",
			prefix, i+1, fixtureID, sku.Code, string(sku.Kind), sku.PriceCents, sku.Currency, sku.MetadataJSON, ts, ts, suffix)
	}
	b.WriteString("INSERT OR REPLACE INTO iap_receipts\n")
	b.WriteString("  (id, fixture_id, account_id, sku, receipt_hash, status, issued_at, consumed_at)\nVALUES\n")
	for i, receipt := range receipts {
		suffix := ",\n"
		if i == len(receipts)-1 {
			suffix = ";\n"
		}
		receiptID := fmt.Sprintf("receipt-%s-%d", prefix, i+1)
		fmt.Fprintf(&b, "  ('%s', '%s', '%s', '%s', '%s', 'issued', '%s', '')%s",
			receiptID, fixtureID, receipt.AccountID, receipt.SKU, receipt.Hash, ts, suffix)
	}
	return b.String()
}

func accountList(accounts []resolvedAccount) string {
	ids := make([]string, 0, len(accounts))
	for _, acct := range accounts {
		ids = append(ids, acct.ID)
	}
	return strings.Join(ids, ", ")
}

// VerifySeedSQL verifies that the embedded/container seed SQL matches the
// canonical deterministic seed for fixtureID/engagementID.
func VerifySeedSQL(seedSQL, fixtureID, engagementID string) error {
	canonical := DefaultSeedSQL(fixtureID, engagementID)
	if strings.TrimSpace(seedSQL) != strings.TrimSpace(canonical) {
		return errors.New("seed SQL does not match canonical DefaultSeedSQL defaults")
	}
	return nil
}

// --- Queries and derived entitlements ---

func (f *Fixture) localCatalog(ctx context.Context) ([]domain.IAPSKU, error) {
	skus, err := f.store.ListIAPSKUs(ctx, f.ID)
	if err != nil {
		return nil, err
	}
	if skus == nil {
		skus = []domain.IAPSKU{}
	}
	return skus, nil
}

func (f *Fixture) localLedgerResponse(ctx context.Context, accountID string) (ledgerResponse, error) {
	acct, ok := f.accountSet[accountID]
	if !ok {
		return ledgerResponse{}, fmt.Errorf("unknown iap account %q", accountID)
	}
	_ = acct
	entries, err := f.store.ListIAPLedgerEntries(ctx, f.ID, accountID)
	if err != nil {
		return ledgerResponse{}, err
	}
	orders, err := f.store.ListIAPOrders(ctx, f.ID, accountID)
	if err != nil {
		return ledgerResponse{}, err
	}
	receiptIDs := map[string]bool{}
	for _, entry := range entries {
		parts := strings.Split(entry.Reason, ":")
		if len(parts) >= 4 && (parts[0] == ReplayActionReceiptVerify || parts[0] == ReplayActionPurchase || parts[0] == ReplayActionGrant) {
			if receiptIDPattern.MatchString(parts[3]) {
				receiptIDs[parts[3]] = true
			}
		}
	}
	refIDs := make([]string, 0, len(receiptIDs))
	for id := range receiptIDs {
		refIDs = append(refIDs, id)
	}
	sort.Strings(refIDs)
	receipts := make([]domain.IAPReceipt, 0, len(refIDs))
	for _, id := range refIDs {
		rcpt, err := f.store.GetIAPReceipt(ctx, id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return ledgerResponse{}, err
		}
		if rcpt.FixtureID != f.ID {
			continue
		}
		receipts = append(receipts, *rcpt)
	}
	return ledgerResponse{
		FixtureID: f.ID, AccountID: accountID, Ledger: entries, Orders: orders,
		ReferencedReceipts: receipts, Query: proofLedgerQuery,
	}, nil
}

func (f *Fixture) localEntitlementsResponse(ctx context.Context, accountID string) (entitlementsResponse, error) {
	if _, ok := f.accountSet[accountID]; !ok {
		return entitlementsResponse{}, fmt.Errorf("unknown iap account %q", accountID)
	}
	entries, err := f.store.ListIAPLedgerEntries(ctx, f.ID, accountID)
	if err != nil {
		return entitlementsResponse{}, err
	}
	balances := map[string]int64{}
	type agg struct {
		currency string
		delta    int64
	}
	bySKU := map[string]*agg{}
	for _, entry := range entries {
		balances[entry.Currency] += entry.Delta
		parts := strings.Split(entry.Reason, ":")
		if len(parts) < 3 {
			continue
		}
		switch parts[0] {
		case ReplayActionPurchase, ReplayActionReceiptVerify, ReplayActionGrant:
		default:
			continue
		}
		sku := parts[1]
		if sku == "" {
			continue
		}
		current := bySKU[sku]
		if current == nil {
			current = &agg{currency: entry.Currency}
			bySKU[sku] = current
		}
		current.delta += entry.Delta
	}
	codes := make([]string, 0, len(bySKU))
	for code := range bySKU {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	entitlements := make([]Entitlement, 0, len(codes))
	for _, code := range codes {
		sku, ok := f.skuSet[code]
		if !ok {
			continue
		}
		net := bySKU[code].delta
		entitlements = append(entitlements, Entitlement{
			AccountID: accountID, SKU: code, Kind: sku.Kind,
			Active: net > 0, Balance: net,
		})
	}
	return entitlementsResponse{
		FixtureID: f.ID, AccountID: accountID, Balances: balances,
		Entitlements: entitlements,
		Query:        "SELECT id, fixture_id, account_id, currency, delta, balance_after, reason, created_at FROM iap_ledger_entries WHERE fixture_id=? AND account_id=? ORDER BY created_at, id",
	}, nil
}

// --- Transactional mutation ---

type purchaseRequest struct {
	FixtureID  string `json:"fixture_id,omitempty"`
	AccountID  string `json:"account_id"`
	SKU        string `json:"sku"`
	Quantity   *int   `json:"quantity,omitempty"`
	PriceCents *int64 `json:"price_cents,omitempty"`
	Currency   string `json:"currency,omitempty"`
	Receipt    string `json:"receipt,omitempty"`
	Action     string `json:"action,omitempty"`
}

type mutationInput struct {
	AccountID       string
	SKU             string
	Quantity        int
	QuantitySet     bool
	PriceCents      int64
	PriceSet        bool
	Currency        string
	Receipt         string
	Action          string
	ReceiptRequired bool
}

func validateMutationInput(in mutationInput) error {
	if !accountIDPattern.MatchString(in.AccountID) {
		return fmt.Errorf("account_id %q is invalid", in.AccountID)
	}
	if !skuCodePattern.MatchString(in.SKU) {
		return fmt.Errorf("sku %q is invalid", in.SKU)
	}
	if in.QuantitySet && (in.Quantity < -maxQuantityAbs || in.Quantity > maxQuantityAbs) {
		return fmt.Errorf("quantity %d is out of bounds", in.Quantity)
	}
	if in.PriceSet && (in.PriceCents < -maxPriceAbs || in.PriceCents > maxPriceAbs) {
		return fmt.Errorf("price_cents %d is out of bounds", in.PriceCents)
	}
	if in.Currency != "" && !currencyPattern.MatchString(in.Currency) {
		return fmt.Errorf("currency %q is invalid", in.Currency)
	}
	if len(in.Receipt) > maxReceiptLen || (in.Receipt != "" && !receiptTokenRe.MatchString(in.Receipt)) {
		return fmt.Errorf("receipt is invalid")
	}
	if in.ReceiptRequired && strings.TrimSpace(in.Receipt) == "" {
		return fmt.Errorf("receipt is required")
	}
	return nil
}

func normalizeReplayAction(action string) (string, error) {
	switch strings.TrimSpace(action) {
	case ReplayActionPurchase:
		return ReplayActionPurchase, nil
	case ReplayActionReceiptVerify, ReplayActionGrant:
		return ReplayActionReceiptVerify, nil
	default:
		return "", fmt.Errorf("iap replay action %q is not allowlisted", action)
	}
}

func loadReceiptTx(ctx context.Context, conn *sql.Conn, fixtureID, hash string) (*domain.IAPReceipt, error) {
	var r domain.IAPReceipt
	var status, issuedAt, consumedAt string
	err := conn.QueryRowContext(ctx, `SELECT id, fixture_id, account_id, sku, receipt_hash, status, issued_at, consumed_at
		FROM iap_receipts WHERE fixture_id=? AND receipt_hash=?`, fixtureID, hash).
		Scan(&r.ID, &r.FixtureID, &r.AccountID, &r.SKU, &r.ReceiptHash, &status, &issuedAt, &consumedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Status = domain.IAPReceiptStatus(status)
	r.IssuedAt = parseIAPTime(issuedAt)
	r.ConsumedAt = parseIAPTime(consumedAt)
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

func loadSKUTx(ctx context.Context, conn *sql.Conn, fixtureID, code string) (*domain.IAPSKU, error) {
	var sku domain.IAPSKU
	var kind, createdAt, updatedAt string
	err := conn.QueryRowContext(ctx, `SELECT id, fixture_id, sku, kind, price_cents, currency, metadata_json, created_at, updated_at
		FROM iap_skus WHERE fixture_id=? AND sku=?`, fixtureID, code).
		Scan(&sku.ID, &sku.FixtureID, &sku.SKU, &kind, &sku.PriceCents, &sku.Currency, &sku.MetadataJSON, &createdAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sku.Kind = domain.IAPSKUKind(kind)
	sku.CreatedAt = parseIAPTime(createdAt)
	sku.UpdatedAt = parseIAPTime(updatedAt)
	if err := sku.Validate(); err != nil {
		return nil, err
	}
	return &sku, nil
}

func (f *Fixture) mutate(ctx context.Context, in mutationInput) (mutationResponse, error) {
	f.opMu.Lock()
	defer f.opMu.Unlock()
	if err := f.readyForOperation(); err != nil {
		return mutationResponse{}, err
	}
	if err := validateMutationInput(in); err != nil {
		return mutationResponse{}, err
	}
	if _, ok := f.accountSet[in.AccountID]; !ok {
		return mutationResponse{}, fmt.Errorf("account %q is not seeded in this fixture", in.AccountID)
	}
	if _, ok := f.skuSet[in.SKU]; !ok {
		return mutationResponse{}, fmt.Errorf("sku %q is not in the fixture catalog", in.SKU)
	}
	action, err := normalizeReplayAction(in.Action)
	if err != nil {
		return mutationResponse{}, err
	}
	if action == ReplayActionReceiptVerify && strings.TrimSpace(in.Receipt) == "" {
		return mutationResponse{}, fmt.Errorf("receipt is required for receipt_verify")
	}
	qty := 1
	if in.QuantitySet {
		qty = in.Quantity
	}
	secure := f.paymentMode == PaymentModeSecure

	var resp mutationResponse
	err = withImmediateRetry(ctx, f.store, func(conn *sql.Conn) error {
		resp = mutationResponse{}
		catalogSKU, err := loadSKUTx(ctx, conn, f.ID, in.SKU)
		if err != nil {
			return err
		}
		if catalogSKU == nil {
			return fmt.Errorf("sku %q is not in the fixture catalog", in.SKU)
		}
		resolved := f.skuSet[in.SKU]

		var receipt *domain.IAPReceipt
		receiptReplayed := false
		if in.Receipt != "" {
			if strings.HasPrefix(in.Receipt, "mock.") {
				payload, ok := verifyReceiptToken(in.Receipt, f.ID)
				if !ok {
					return fmt.Errorf("mock receipt signature verification failed")
				}
				hash := hashRef([]byte(in.Receipt))
				existing, err := loadReceiptTx(ctx, conn, f.ID, hash)
				if err != nil {
					return err
				}
				if existing == nil {
					if _, ok := f.accountSet[payload.AccountID]; !ok {
						return fmt.Errorf("receipt references unknown account %q", payload.AccountID)
					}
					issued := domain.IAPReceipt{
						ID: f.scopedReceiptID(payload.ReceiptID), FixtureID: f.ID, AccountID: payload.AccountID,
						SKU: payload.SKU, ReceiptHash: hash, Status: domain.IAPReceiptIssued,
						IssuedAt: iapBaseTime,
					}
					if err := issued.Validate(); err != nil {
						return err
					}
					if _, err := conn.ExecContext(ctx, `INSERT INTO iap_receipts
						(id, fixture_id, account_id, sku, receipt_hash, status, issued_at, consumed_at)
						VALUES (?,?,?,?,?,?,?,?)`,
						issued.ID, issued.FixtureID, issued.AccountID, issued.SKU,
						issued.ReceiptHash, string(issued.Status), formatIAPTime(issued.IssuedAt), ""); err != nil {
						return mapIAPConstraintErr(err)
					}
					receipt = &issued
				} else {
					receipt = existing
				}
			} else {
				hash := hashRef([]byte(in.Receipt))
				existing, err := loadReceiptTx(ctx, conn, f.ID, hash)
				if err != nil {
					return err
				}
				if existing == nil {
					return fmt.Errorf("receipt is not a valid mock lab receipt")
				}
				receipt = existing
			}
		}

		if secure {
			if in.Currency != "" && !strings.EqualFold(in.Currency, catalogSKU.Currency) {
				return fmt.Errorf("secure mode rejected currency %q for sku %q priced in %s", in.Currency, in.SKU, catalogSKU.Currency)
			}
			if in.PriceSet && in.PriceCents != catalogSKU.PriceCents {
				return fmt.Errorf("secure mode rejected price_cents %d for sku %q catalog price %d", in.PriceCents, in.SKU, catalogSKU.PriceCents)
			}
			if qty < 1 {
				return fmt.Errorf("secure mode rejected quantity %d", qty)
			}
			if receipt != nil {
				if receipt.AccountID != in.AccountID {
					return platform.Errorf(platform.CodeScopeDenied,
						"secure mode rejected receipt %q owned by another account", receipt.ID)
				}
				if receipt.SKU != in.SKU {
					return fmt.Errorf("secure mode rejected receipt %q for sku %q (receipt sku %q)", receipt.ID, in.SKU, receipt.SKU)
				}
				if receipt.Status != domain.IAPReceiptIssued {
					return fmt.Errorf("secure mode rejected receipt replay: status %s", receipt.Status)
				}
				if qty != 1 {
					return fmt.Errorf("secure mode rejected receipt quantity %d", qty)
				}
			}
		}

		seq := f.seq.Add(1)
		now := iapBaseTime.Add(time.Duration(seq) * time.Second)
		prefix := f.idPrefix()
		orderID := fmt.Sprintf("ord-%s-%d", prefix, seq)
		ledgerID := fmt.Sprintf("led-%s-%d", prefix, seq)

		unitPrice := catalogSKU.PriceCents
		if !secure && in.PriceSet {
			unitPrice = in.PriceCents
		}
		total := unitPrice * int64(qty)

		orderStatus := domain.IAPOrderGranted
		if receipt != nil {
			if receipt.Status != domain.IAPReceiptIssued {
				receiptReplayed = true
			}
			nextStatus := domain.IAPReceiptConsumed
			if receipt.Status != domain.IAPReceiptIssued {
				nextStatus = domain.IAPReceiptReplayed
			}
			receipt.Status = nextStatus
			receipt.ConsumedAt = now
			if err := receipt.Validate(); err != nil {
				return err
			}
			res, err := conn.ExecContext(ctx, `UPDATE iap_receipts SET status=?, consumed_at=? WHERE id=? AND fixture_id=?`,
				string(nextStatus), formatIAPTime(now), receipt.ID, f.ID)
			if err != nil {
				return mapIAPConstraintErr(err)
			}
			if affected, _ := res.RowsAffected(); affected != 1 {
				return fmt.Errorf("iap receipt %q update affected %d rows", receipt.ID, affected)
			}
			if nextStatus == domain.IAPReceiptReplayed {
				orderStatus = domain.IAPOrderReplayed
			}
		}

		order := domain.IAPOrder{
			ID: orderID, FixtureID: f.ID, AccountID: in.AccountID, SKU: in.SKU,
			Quantity: qty, TotalCents: total, Status: orderStatus,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := order.Validate(); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `INSERT INTO iap_orders
			(id, fixture_id, account_id, sku, quantity, total_cents, status, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?)`,
			order.ID, order.FixtureID, order.AccountID, order.SKU, order.Quantity,
			order.TotalCents, string(order.Status), formatIAPTime(order.CreatedAt), formatIAPTime(order.UpdatedAt)); err != nil {
			return mapIAPConstraintErr(err)
		}

		grantQty := qty
		if grantQty < 0 {
			grantQty = -grantQty
		}
		delta := resolved.GrantAmount * int64(grantQty)
		var prior int64
		if err := conn.QueryRowContext(ctx, `SELECT COALESCE(SUM(delta), 0) FROM iap_ledger_entries
			WHERE fixture_id=? AND account_id=? AND currency=?`, f.ID, in.AccountID, resolved.GrantCurrency).
			Scan(&prior); err != nil {
			return err
		}
		reason := fmt.Sprintf("%s:%s:%s", action, in.SKU, orderID)
		if receipt != nil {
			reason = fmt.Sprintf("%s:%s:%s:%s", action, in.SKU, orderID, receipt.ID)
		}
		entry := domain.IAPLedgerEntry{
			ID: ledgerID, FixtureID: f.ID, AccountID: in.AccountID,
			Currency: resolved.GrantCurrency, Delta: delta,
			BalanceAfter: prior + delta, Reason: reason, CreatedAt: now,
		}
		if err := entry.Validate(); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `INSERT INTO iap_ledger_entries
			(id, fixture_id, account_id, currency, delta, balance_after, reason, created_at)
			VALUES (?,?,?,?,?,?,?,?)`,
			entry.ID, entry.FixtureID, entry.AccountID, entry.Currency, entry.Delta,
			entry.BalanceAfter, entry.Reason, formatIAPTime(entry.CreatedAt)); err != nil {
			return mapIAPConstraintErr(err)
		}

		receiptID := ""
		receiptStatus := ""
		receiptOwner := ""
		if receipt != nil {
			receiptID = receipt.ID
			receiptStatus = string(receipt.Status)
			receiptOwner = receipt.AccountID
		}
		summary := fmt.Sprintf("action=%s account=%s sku=%s quantity=%d total_cents=%d receipt=%s order=%s ledger_delta=%+d %s",
			action, in.AccountID, in.SKU, qty, total, maskReceiptToken(in.Receipt), orderID, delta, resolved.GrantCurrency)
		resp = mutationResponse{
			FixtureID: f.ID, Accepted: true, Replayed: receiptReplayed, Action: action,
			OrderID: orderID, ReceiptID: receiptID, ReceiptStatus: receiptStatus,
			ReceiptOwner: receiptOwner, OrderStatus: string(orderStatus),
			TotalCents: total, Quantity: qty, UnitPriceCents: unitPrice,
			GrantedCurrency: resolved.GrantCurrency, GrantedDelta: delta,
			LedgerEntryID: ledgerID, Summary: summary, Query: proofLedgerQuery,
		}
		return nil
	})
	if err != nil {
		return mutationResponse{}, err
	}
	return resp, nil
}

func mapIAPConstraintErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "PRIMARY KEY constraint failed") {
		return fmt.Errorf("%w: %v", store.ErrConflict, err)
	}
	return err
}

func withImmediateRetry(ctx context.Context, st *store.Store, fn func(conn *sql.Conn) error) error {
	var lastErr error
	for attempt := 0; attempt < 25; attempt++ {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		err := st.WithImmediateTx(ctx, fn)
		if err == nil {
			return nil
		}
		lastErr = err
		lower := strings.ToLower(err.Error())
		if !strings.Contains(lower, "database is locked") && !strings.Contains(lower, "sqlite_busy") &&
			!strings.Contains(lower, "busy") {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 5 * time.Millisecond):
		}
	}
	return lastErr
}

func shortIAPHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:6])
}

func (f *Fixture) idPrefix() string {
	base := strings.TrimSpace(f.ID)
	if len(base) > 48 {
		base = base[:32] + "-" + shortIAPHash(f.ID)
	}
	return base
}

func (f *Fixture) scopedReceiptID(base string) string {
	base = strings.TrimSpace(base)
	id := fmt.Sprintf("receipt-%s-%s", f.idPrefix(), base)
	if len(id) > 128 {
		id = "receipt-" + shortIAPHash(base) + "-" + shortIAPHash(base+"|"+f.ID)
	}
	return id
}
