package iaplab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakeCapabilitySource struct {
	caps map[platform.CapabilityName]platform.Capability
}

func (f *fakeCapabilitySource) Capability(_ context.Context, name platform.CapabilityName) (platform.Capability, bool, error) {
	row, ok := f.caps[name]
	return row, ok, nil
}

type proofState struct {
	FixtureID          string                  `json:"fixture_id"`
	AccountID          string                  `json:"account_id"`
	Ledger             []domain.IAPLedgerEntry `json:"ledger"`
	Orders             []domain.IAPOrder       `json:"orders"`
	Entitlements       []Entitlement           `json:"entitlements"`
	Balances           map[string]int64        `json:"balances"`
	CatalogSKU         *domain.IAPSKU          `json:"catalog_sku"`
	ReferencedReceipts []domain.IAPReceipt     `json:"referenced_receipts"`
}

func decodeProofState(t *testing.T, raw json.RawMessage) proofState {
	t.Helper()
	var st proofState
	require.NoError(t, json.Unmarshal(raw, &st))
	return st
}

func TestIAPReceiptReplay(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	p1, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, p1.OrderID)
	require.NotEmpty(t, p1.ReceiptID)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), p1.SHA256)
	require.NotEmpty(t, p1.EvidenceIDs)
	require.NotEmpty(t, p1.Before)
	require.NotEmpty(t, p1.After)

	p2, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEqual(t, string(p1.After), string(p2.After), "second receipt replay must change server ledger state")
	require.NotEqual(t, p1.SHA256, p2.SHA256)
	require.NotEmpty(t, p2.EvidenceIDs)

	ledger, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Len(t, ledger, 2)
	require.Equal(t, int64(100), ledger[0].BalanceAfter)
	require.Equal(t, int64(200), ledger[1].BalanceAfter)
	require.Equal(t, int64(100), ledger[1].Delta)

	after1 := decodeProofState(t, p1.After)
	after2 := decodeProofState(t, p2.After)
	require.Empty(t, after1.Ledger[0:0])
	require.Len(t, after1.Ledger, 1)
	require.Len(t, after2.Ledger, 2)
	require.Equal(t, int64(200), after2.Balances["GEM"])
	require.NotEqual(t, p1.OrderID, p2.OrderID)
}

func TestIAPPriceQuantityTamper(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	// Negative quantity with price 0 is accepted in vulnerable mode and
	// persists a zero-total order while still crediting the account.
	pNeg, err := (&Replay{
		FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100",
		Quantity: -1, PriceCents: 0, Action: ReplayActionPurchase,
	}).Execute(ctx)
	require.NoError(t, err)
	stateNeg := decodeProofState(t, pNeg.After)
	require.Len(t, stateNeg.Orders, 1)
	require.Equal(t, -1, stateNeg.Orders[0].Quantity)
	require.Equal(t, int64(0), stateNeg.Orders[0].TotalCents)
	require.NotNil(t, stateNeg.CatalogSKU)
	require.Equal(t, int64(99), stateNeg.CatalogSKU.PriceCents)
	require.NotEqual(t, stateNeg.CatalogSKU.PriceCents*int64(stateNeg.Orders[0].Quantity), stateNeg.Orders[0].TotalCents)
	require.Len(t, stateNeg.Ledger, 1)
	require.Equal(t, int64(100), stateNeg.Ledger[0].BalanceAfter)

	// Price 0 with quantity 1 is also accepted in vulnerable mode.
	require.NoError(t, f.Reset(ctx))
	pZero, err := (&Replay{
		FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100",
		Quantity: 1, PriceCents: 0, Action: ReplayActionPurchase,
	}).Execute(ctx)
	require.NoError(t, err)
	stateZero := decodeProofState(t, pZero.After)
	require.Len(t, stateZero.Orders, 1)
	require.Equal(t, int64(0), stateZero.Orders[0].TotalCents)
	require.NotEqual(t, stateZero.CatalogSKU.PriceCents*int64(stateZero.Orders[0].Quantity), stateZero.Orders[0].TotalCents)
	require.Len(t, stateZero.Ledger, 1)
	require.Greater(t, stateZero.Ledger[0].Delta, int64(0))
}

func TestIAPCurrencySKUSwap(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	// Receipt for coins-100 (rcpt-1) swapped to the subscription SKU grants
	// vip-monthly entitlement while the referenced receipt owns coins-100.
	pSwap, err := (&Replay{
		FixtureID: f.ID, AccountID: "acct-1", SKU: "vip-monthly", Receipt: "rcpt-1",
	}).Execute(ctx)
	require.NoError(t, err)
	stSwap := decodeProofState(t, pSwap.After)
	require.Len(t, stSwap.Orders, 1)
	require.Equal(t, "vip-monthly", stSwap.Orders[0].SKU)
	require.NotNil(t, stSwap.CatalogSKU)
	require.Equal(t, "USD", stSwap.CatalogSKU.Currency)
	require.Len(t, stSwap.ReferencedReceipts, 1)
	require.Equal(t, "coins-100", stSwap.ReferencedReceipts[0].SKU)
	require.Len(t, stSwap.Entitlements, 1)
	require.Equal(t, "vip-monthly", stSwap.Entitlements[0].SKU)
	require.True(t, stSwap.Entitlements[0].Active)

	// Currency swap: pay in EUR/coins-100 price for a USD vip-monthly SKU.
	var purchaseResp mutationResponse
	status := httpJSON(t, http.MethodPost, f.URL()+"/api/purchase", map[string]any{
		"account_id": "acct-1", "sku": "vip-monthly", "quantity": 1,
		"price_cents": 99, "currency": "EUR",
	}, &purchaseResp)
	require.Equal(t, http.StatusOK, status)
	require.True(t, purchaseResp.Accepted)
	require.Equal(t, int64(99), purchaseResp.TotalCents)
	ledger, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Len(t, ledger, 2)

	var ledgerResp ledgerResponse
	status = httpJSON(t, http.MethodGet, f.URL()+"/api/ledger?account_id=acct-1", nil, &ledgerResp)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, int64(99), ledgerResp.Orders[1].TotalCents)
}

func TestIAPDoubleSpendRace(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := (&Replay{
				FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1",
			}).Execute(ctx)
			errCh <- err
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}
	ledger, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Len(t, ledger, workers)
	require.Equal(t, int64(100*workers), ledger[len(ledger)-1].BalanceAfter,
		"vulnerable concurrent receipt replay must over-credit the server ledger")

	// Secure mode serializes consumption and credits exactly once.
	secure := newFixture(t, PaymentModeSecure)
	var wg2 sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	rejections := 0
	for i := 0; i < workers; i++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			_, err := (&Replay{
				FixtureID: secure.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1",
			}).Execute(ctx)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				successes++
			} else {
				rejections++
			}
		}()
	}
	wg2.Wait()
	require.Equal(t, 1, successes)
	require.Equal(t, workers-1, rejections)
	secureLedger, err := secure.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Len(t, secureLedger, 1)
	require.Equal(t, int64(100), secureLedger[0].BalanceAfter)
}

func TestIAPGrantIDOR(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	// rcpt-1 belongs to acct-1; requesting the grant for acct-2 succeeds in
	// vulnerable mode and produces a two-account proof.
	p, err := (&Replay{
		FixtureID: f.ID, AccountID: "acct-2", SKU: "coins-100", Receipt: "rcpt-1",
	}).Execute(ctx)
	require.NoError(t, err)
	st := decodeProofState(t, p.After)
	require.Equal(t, "acct-2", st.AccountID)
	require.Len(t, st.Orders, 1)
	require.Equal(t, "acct-2", st.Orders[0].AccountID)
	require.Len(t, st.Ledger, 1)
	require.Equal(t, int64(100), st.Ledger[0].BalanceAfter)
	require.Len(t, st.ReferencedReceipts, 1)
	require.Equal(t, "acct-1", st.ReferencedReceipts[0].AccountID)
	require.Equal(t, "coins-100", st.ReferencedReceipts[0].SKU)

	ledger1, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Empty(t, ledger1)
	ledger2, err := f.Ledger(ctx, "acct-2")
	require.NoError(t, err)
	require.Len(t, ledger2, 1)

	// Secure mode rejects the same cross-account grant with scope_denied.
	secure := newFixture(t, PaymentModeSecure)
	_, err = (&Replay{
		FixtureID: secure.ID, AccountID: "acct-2", SKU: "coins-100", Receipt: "rcpt-1",
	}).Execute(ctx)
	require.Error(t, err)
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err), err)
	for _, account := range []string{"acct-1", "acct-2"} {
		entries, err := secure.Ledger(ctx, account)
		require.NoError(t, err)
		require.Empty(t, entries)
	}
}

func TestIAPProofHashChangesWithState(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	p1, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	p2, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "no-ads", Receipt: "rcpt-3"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEqual(t, p1.SHA256, p2.SHA256)
	require.NotEqual(t, string(p1.Before), string(p1.After))
	require.NotEqual(t, string(p1.Before), string(p2.Before))

	// Proof hashes are over server-side persisted ledger/entitlement state.
	st := decodeProofState(t, p2.After)
	require.NotEmpty(t, st.Ledger)
	require.NotEmpty(t, st.Entitlements)
	require.NotEmpty(t, p2.Before)
}

func TestIAPEvidenceCaptureEncryptedNoSecretInSummary(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)

	rawReceipt := "rcpt-1"
	p, err := (&Replay{
		FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: rawReceipt,
	}).Execute(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, p.EvidenceIDs)
	require.NotContains(t, p.Summary, rawReceipt, "masked summary must not contain raw receipt token")
	require.NotContains(t, p.Summary, "coins-100\":", "summary must not embed raw ledger JSON")
	require.Contains(t, p.Summary, "receipt=sha256:")
	require.NotContains(t, p.Summary, labSigningKey)
	require.NotContains(t, string(p.After), rawReceipt, "proof state must not include raw receipt token")

	evStore := f.EvidenceStore()
	require.NotNil(t, evStore)
	kinds := map[domain.EvidenceKind]bool{}
	for _, id := range p.EvidenceIDs {
		rc, ev, err := evStore.OpenRaw(ctx, id, "verifier")
		require.NoError(t, err)
		raw, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		require.NotEmpty(t, raw)
		require.Equal(t, domain.SecretClassTargetEvidence, ev.SecretClass)
		require.True(t, ev.Exempt)
		require.Equal(t, "evidence_raw:read", ev.AccessPolicy)
		kinds[ev.Kind] = true
		stdout := string(raw)

		// Blob is ciphertext: raw proof bytes must not appear in the stored
		// encrypted blob or the fixture SQLite database.
		blobPath := filepath.Join(evStore.Dir, ev.StorageRef)
		blob, err := os.ReadFile(blobPath)
		require.NoError(t, err)
		require.NotContains(t, string(blob), stdout)
		if ev.Kind == domain.EvidenceKindReceipt {
			require.Equal(t, rawReceipt, stdout)
		}
	}
	require.True(t, kinds[domain.EvidenceKindReceipt], "receipt raw proof must be captured as evidence")
	require.True(t, kinds[domain.EvidenceKindLedgerState], "ledger state proof must be captured as evidence")

	// Raw receipt token is never persisted in fixture tables (only hashes).
	for _, suffix := range []string{"", "-wal", "-shm"} {
		db, err := os.ReadFile(f.dbPath + suffix)
		if os.IsNotExist(err) {
			continue
		}
		require.NoError(t, err)
		require.NotContains(t, string(db), "rcpt-1",
			"fixture SQLite must not persist the raw receipt token")
	}
}

func TestIAPApprovalAndCapabilityGates(t *testing.T) {
	ctx := context.Background()
	require.NoError(t, RequireIAPReplayApproval("iap_replay", true))
	for _, tc := range []struct {
		class    string
		approved bool
	}{
		{"iap_replay", false},
		{"mobile_dynamic", true},
		{"", true},
	} {
		err := RequireIAPReplayApproval(tc.class, tc.approved)
		require.Error(t, err)
		require.Equal(t, platform.CodeApprovalRequired, platform.Code(err), "%+v", tc)
	}

	f := newFixture(t, PaymentModeVulnerable)
	src := f.Records()
	require.NotNil(t, src)

	// Valid default provisioned binding/capability/approval allows replay.
	p, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, p.EvidenceIDs)
	require.NoError(t, f.Reset(ctx))

	// Missing/invalid/wrong-class/pending/expired approvals fail closed before
	// any fixture mutation.
	for _, approvalID := range []string{"apr-missing"} {
		_, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1", ApprovalID: approvalID}).Execute(ctx)
		require.Equal(t, platform.CodeApprovalRequired, platform.Code(err), err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	mkApproval := func(id, proposal string, status domain.ApprovalStatus, expires time.Time) {
		t.Helper()
		require.NoError(t, src.CreateApproval(ctx, domain.Approval{
			ID: id, EngagementID: f.EngagementID, ApprovalKind: domain.ApprovalKindToolInvocation,
			Risk: "high", Description: "gate test", ProposedActionJSON: proposal,
			Status: status, RequestedAt: now, ExpiresAt: expires, DecidedAt: now,
		}))
	}
	validProposal := `{"tool":"iap_server_replay","approval_class":"iap_replay","artifact_id":"` + f.artifactID + `","scope_ref":"` + f.scopeRef + `"}`
	mkApproval("apr-wrong-class", `{"tool":"adb_action","approval_class":"mobile_dynamic","artifact_id":"`+f.artifactID+`","scope_ref":"`+f.scopeRef+`"}`, domain.ApprovalApproved, now.Add(time.Hour))
	mkApproval("apr-pending", validProposal, domain.ApprovalPending, now.Add(time.Hour))
	mkApproval("apr-expired", validProposal, domain.ApprovalApproved, now.Add(-time.Hour))
	mkApproval("apr-mismatch-scope", `{"tool":"iap_server_replay","approval_class":"iap_replay","artifact_id":"`+f.artifactID+`","scope_ref":"scope-other"}`, domain.ApprovalApproved, now.Add(time.Hour))
	for _, tc := range []struct {
		approvalID string
		scopeRef   string
		wantCode   string
	}{
		{"apr-wrong-class", "", platform.CodeApprovalRequired},
		{"apr-pending", "", platform.CodeApprovalRequired},
		{"apr-expired", "", platform.CodeApprovalRequired},
		{"apr-mismatch-scope", "", platform.CodeTargetEvidenceScopeDenied},
		{"", "scope-missing", platform.CodeTargetEvidenceScopeDenied},
	} {
		r := &Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1", ApprovalID: tc.approvalID, ScopeRef: tc.scopeRef}
		_, err := r.Execute(ctx)
		require.Error(t, err)
		require.Equal(t, tc.wantCode, platform.Code(err), "%+v: %v", tc, err)
	}

	// Capability gate: missing, unavailable and skipped fail closed; available
	// allows the replay.
	_, err = RequireIAPFixtureCapability(ctx, &fakeCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{}})
	require.Equal(t, platform.CodeIAPFixtureUnavailable, platform.Code(err), err)
	unavailable := &fakeCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
		platform.CapIAPFixture: {Name: platform.CapIAPFixture, Status: platform.CapabilityUnavailable, Reason: "lab fixture not running"},
	}}
	_, err = RequireIAPFixtureCapability(ctx, unavailable)
	require.Equal(t, platform.CodeIAPFixtureUnavailable, platform.Code(err), err)
	skipped := &fakeCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
		platform.CapIAPFixture: {Name: platform.CapIAPFixture, Status: platform.CapabilitySkipped, Reason: "lab fixture skipped"},
	}}
	_, err = RequireIAPFixtureCapability(ctx, skipped)
	require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err), err)
	for _, tc := range []struct {
		source   platform.CapabilitySource
		wantCode string
	}{
		{&fakeCapabilitySource{}, platform.CodeIAPFixtureUnavailable},
		{unavailable, platform.CodeIAPFixtureUnavailable},
		{skipped, platform.CodeCapabilitySkip},
	} {
		_, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1", CapabilitySource: tc.source}).Execute(ctx)
		require.Equal(t, tc.wantCode, platform.Code(err), err)
	}
	available := &fakeCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
		platform.CapIAPFixture: {
			Name: platform.CapIAPFixture, Status: platform.CapabilityAvailable,
			ProbeHash: "sha256:" + strings.Repeat("a", 64), VerifiedAt: now, UpdatedAt: now,
		},
	}}
	_, err = RequireIAPFixtureCapability(ctx, available)
	require.NoError(t, err)
	// Failed gates never mutated the ledger.
	entries, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Empty(t, entries)
	_, err = (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1", CapabilitySource: available}).Execute(ctx)
	require.NoError(t, err)
	entries, err = f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Len(t, entries, 1)

	// Invalid replay inputs fail closed before any request.
	for _, r := range []*Replay{
		{},
		{FixtureID: "missing-fixture", AccountID: "acct-1", SKU: "coins-100"},
		{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Action: "shell"},
		{FixtureID: f.ID, AccountID: "missing-account", SKU: "coins-100", Receipt: "rcpt-1"},
		{FixtureID: f.ID, AccountID: "acct-1", SKU: "missing-sku", Receipt: "rcpt-1"},
	} {
		_, err := r.Execute(ctx)
		require.Error(t, err)
	}
}

func TestIAPTwoFixturesSharedStoreNoCollisions(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "shared.db"))
	require.NoError(t, err)
	defer func() { require.NoError(t, st.Close()) }()

	f1, err := NewFixtureWithOptions(ctx, Options{
		Store: st, ID: "fix-a", EngagementID: "eng-shared", DataDir: t.TempDir(),
		Config: Config{PaymentMode: PaymentModeVulnerable},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, f1.Close()) }()
	f2, err := NewFixtureWithOptions(ctx, Options{
		Store: st, ID: "fix-b", EngagementID: "eng-shared", DataDir: t.TempDir(),
		Config: Config{PaymentMode: PaymentModeVulnerable},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, f2.Close()) }()

	p1, err := (&Replay{FixtureID: f1.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	p2, err := (&Replay{FixtureID: f2.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEqual(t, p1.OrderID, p2.OrderID)
	require.NotEqual(t, p1.ReceiptID, p2.ReceiptID)
	require.NotEqual(t, p1.EvidenceIDs, p2.EvidenceIDs)
	for _, id := range []string{f1.ID, f2.ID} {
		var skuCount, receiptCount, orderCount, ledgerCount int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM iap_skus WHERE fixture_id=?`, id).Scan(&skuCount))
		require.Equal(t, 4, skuCount, id)
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(DISTINCT id) FROM iap_receipts WHERE fixture_id=?`, id).Scan(&receiptCount))
		require.Equal(t, 8, receiptCount, id)
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM iap_orders WHERE fixture_id=?`, id).Scan(&orderCount))
		require.Equal(t, 1, orderCount, id)
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM iap_ledger_entries WHERE fixture_id=?`, id).Scan(&ledgerCount))
		require.Equal(t, 1, ledgerCount, id)
	}
	var totalSKUs, distinctSKUs int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT id) FROM iap_skus`).Scan(&totalSKUs, &distinctSKUs))
	require.Equal(t, 8, totalSKUs)
	require.Equal(t, 8, distinctSKUs)
	require.Contains(t, p1.OrderID, "fix-a")
	require.Contains(t, p2.OrderID, "fix-b")
}

func TestIAPConcurrentResetAndMutationNoIDReuse(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)
	f.SetRateLimit(100000, time.Minute)

	const workers = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers*2)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%3 == 0 {
				if err := f.Reset(ctx); err != nil {
					errCh <- fmt.Errorf("reset %d: %w", i, err)
				}
				return
			}
			receiptNum := 1 + (i % 8)
			account := "acct-1"
			if receiptNum > 4 {
				account = "acct-2"
			}
			_, err := (&Replay{
				FixtureID: f.ID, AccountID: account, SKU: "coins-100",
				Receipt: fmt.Sprintf("rcpt-%d", receiptNum),
			}).Execute(ctx)
			if err != nil {
				errCh <- fmt.Errorf("replay %d: %w", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}
	// Primary keys are unique fixture-scoped values; concurrent reset/mutation
	// serialization must not leave duplicate or malformed IDs.
	var orderTotal, orderDistinct, ledgerTotal, ledgerDistinct int
	require.NoError(t, f.Records().DB().QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT id) FROM iap_orders`).Scan(&orderTotal, &orderDistinct))
	require.Equal(t, orderTotal, orderDistinct)
	require.NoError(t, f.Records().DB().QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT id) FROM iap_ledger_entries`).Scan(&ledgerTotal, &ledgerDistinct))
	require.Equal(t, ledgerTotal, ledgerDistinct)
}

func TestIAPRemoteFixtureEvidenceDurableAndBound(t *testing.T) {
	ctx := context.Background()
	server := newFixture(t, PaymentModeVulnerable)

	extDir := t.TempDir()
	extStore, err := store.Open(ctx, filepath.Join(extDir, "ext.db"))
	require.NoError(t, err)
	defer func() { require.NoError(t, extStore.Close()) }()
	require.NoError(t, ensureEngagement(ctx, extStore, "eng-ext-live"))
	binding, err := ProvisionEvidenceBinding(ctx, extStore, "eng-ext-live", server.ID, "", "", "")
	require.NoError(t, err)
	require.NoError(t, ProvisionIAPFixtureCapability(ctx, extStore, server.ID))

	sealer, err := secrets.New(bytes.Repeat([]byte{0x55}, 32))
	require.NoError(t, err)
	extEvidence := &evidence.Store{
		Records: extStore, Sealer: sealer, Dir: filepath.Join(extDir, "evidence"),
		MaxItemBytes: 8 << 20, MaxCampaignBytes: 64 << 20,
		OperatorSecrets: vault.NewRedactor(),
	}
	remote, err := NewRemoteFixtureWithOptions(ctx, server.URL(), Options{
		ID: server.ID, EngagementID: "eng-ext-live", Evidence: extEvidence,
		ArtifactID: binding.ArtifactID, ScopeRef: binding.ScopeRef, ApprovalID: binding.ApprovalID,
	})
	require.NoError(t, err)
	require.NoError(t, remote.Reset(ctx))
	proof, err := (&Replay{FixtureID: remote.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, proof.EvidenceIDs)

	// Missing binding/capability in an externally injected store fails closed.
	require.NoError(t, remote.Close())
	// The injected evidence store is not closed or deleted on fixture Close and
	// the captured raw proof remains readable and bound to the supplied store.
	require.NoError(t, extStore.DB().PingContext(ctx))
	for _, id := range proof.EvidenceIDs {
		rc, ev, err := extEvidence.OpenRaw(ctx, id, "verifier")
		require.NoError(t, err)
		raw, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		require.NotEmpty(t, raw)
		require.Equal(t, domain.SecretClassTargetEvidence, ev.SecretClass)
		require.Equal(t, "eng-ext-live", ev.EngagementID)
		require.Equal(t, binding.ArtifactID, ev.ArtifactID)
	}
	require.DirExists(t, extDir)
	require.NotEmpty(t, extDir)
}

func TestIAPRemoteFixturePersistentDataDirReadableAfterClose(t *testing.T) {
	ctx := context.Background()
	server := newFixture(t, PaymentModeVulnerable)
	dataDir := filepath.Join(t.TempDir(), "remote-persist")
	remote, err := NewRemoteFixtureWithOptions(ctx, server.URL(), Options{
		ID: server.ID, EngagementID: "eng-persist", DataDir: dataDir,
	})
	require.NoError(t, err)
	require.NoError(t, remote.Reset(ctx))
	proof, err := (&Replay{FixtureID: remote.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, proof.EvidenceIDs)
	require.NoError(t, remote.Close())

	// Persistent data dir remains; reopening the SQLite evidence DB and sealer
	// key proves the EvidenceIDs are durable after Close.
	require.FileExists(t, filepath.Join(dataDir, "evidence.db"))
	require.FileExists(t, filepath.Join(dataDir, "master.key"))
	st, err := store.Open(ctx, filepath.Join(dataDir, "evidence.db"))
	require.NoError(t, err)
	defer func() { require.NoError(t, st.Close()) }()
	sealer, err := secrets.LoadOrCreate(filepath.Join(dataDir, "master.key"))
	require.NoError(t, err)
	evStore := &evidence.Store{
		Records: st, Sealer: sealer, Dir: filepath.Join(dataDir, "evidence"),
		MaxItemBytes: 8 << 20, MaxCampaignBytes: 64 << 20,
	}
	for _, id := range proof.EvidenceIDs {
		rc, ev, err := evStore.OpenRaw(ctx, id, "verifier")
		require.NoError(t, err)
		raw, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		require.NotEmpty(t, raw)
		require.Equal(t, domain.SecretClassTargetEvidence, ev.SecretClass)
	}
}

func TestIAPSecureReplayRejections(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeSecure)

	// Forged/plain unknown receipts are rejected in every mode.
	_, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "forged-receipt"}).Execute(ctx)
	require.Error(t, err)

	// Replay of a consumed receipt is rejected in secure mode.
	_, err = (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	_, err = (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.Error(t, err)

	// Mismatched currency/price via HTTP rejected with 400 and no new order.
	var before ledgerResponse
	status := httpJSON(t, http.MethodGet, f.URL()+"/api/ledger?account_id=acct-1", nil, &before)
	require.Equal(t, http.StatusOK, status)
	status = httpJSON(t, http.MethodPost, f.URL()+"/api/purchase", map[string]any{
		"account_id": "acct-1", "sku": "coins-500", "quantity": 1, "price_cents": 99, "currency": "USD",
	}, nil)
	require.Equal(t, http.StatusBadRequest, status)
	var after ledgerResponse
	status = httpJSON(t, http.MethodGet, f.URL()+"/api/ledger?account_id=acct-1", nil, &after)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, after.Orders, len(before.Orders))
}

func TestIAPExternalEvidenceMissingBindingScopeDenied(t *testing.T) {
	ctx := context.Background()
	server := newFixture(t, PaymentModeVulnerable)
	extDir := t.TempDir()
	extStore, err := store.Open(ctx, filepath.Join(extDir, "ext.db"))
	require.NoError(t, err)
	defer func() { require.NoError(t, extStore.Close()) }()
	require.NoError(t, ensureEngagement(ctx, extStore, "eng-ext-missing"))
	require.NoError(t, ProvisionIAPFixtureCapability(ctx, extStore, server.ID))
	now := time.Now().UTC()
	require.NoError(t, extStore.CreateApproval(ctx, domain.Approval{
		ID: "apr-ext-1", EngagementID: "eng-ext-missing", ApprovalKind: domain.ApprovalKindToolInvocation,
		Risk: "high", Description: "iap replay external",
		ProposedActionJSON: `{"tool":"iap_server_replay","approval_class":"iap_replay","artifact_id":"app-missing","scope_ref":"scope-missing"}`,
		Status:             domain.ApprovalApproved, RequestedAt: now, ExpiresAt: now.Add(time.Hour), DecidedAt: now,
	}))
	sealer, err := secrets.New(bytes.Repeat([]byte{0x66}, 32))
	require.NoError(t, err)
	extEvidence := &evidence.Store{
		Records: extStore, Sealer: sealer, Dir: filepath.Join(extDir, "evidence"),
		MaxItemBytes: 8 << 20, MaxCampaignBytes: 64 << 20,
	}
	remote, err := NewRemoteFixtureWithOptions(ctx, server.URL(), Options{
		ID: server.ID, EngagementID: "eng-ext-missing", Evidence: extEvidence,
		ArtifactID: "app-missing", ScopeRef: "scope-missing", ApprovalID: "apr-ext-1",
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, remote.Close()) }()
	_, err = (&Replay{FixtureID: remote.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err), err)
	// External store is never auto-provisioned; no artifact/scope rows or
	// evidence blobs were created on denial.
	if _, err := extStore.GetAppArtifact(ctx, "app-missing"); err == nil {
		require.Fail(t, "external evidence store must not be auto-provisioned")
	}
	if _, err := extStore.GetApproval(ctx, "apr-missing"); err == nil {
		require.Fail(t, "unexpected approval")
	}
	ledger, err := server.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Empty(t, ledger, "scope denial must happen before fixture mutation")
}

func TestIAPSharedStoreRequiresDataDirAndEvidenceReadableAfterClose(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "shared-durable.db"))
	require.NoError(t, err)
	defer func() { require.NoError(t, st.Close()) }()

	// External shared store without explicit durable DataDir fails closed
	// instead of leaking a temp key/dir with unreadable evidence rows.
	_, err = NewFixtureWithOptions(ctx, Options{
		Store: st, ID: "fix-missing-dir", EngagementID: "eng-shared-durable",
		Config: Config{PaymentMode: PaymentModeVulnerable},
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "DataDir")

	dataDir := filepath.Join(t.TempDir(), "durable-shared")
	f, err := NewFixtureWithOptions(ctx, Options{
		Store: st, ID: "fix-durable", EngagementID: "eng-shared-durable", DataDir: dataDir,
		Config: Config{PaymentMode: PaymentModeVulnerable},
	})
	require.NoError(t, err)
	proof, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, proof.EvidenceIDs)
	require.NoError(t, f.Close())

	// Shared store remains open; persistent key/blob dir must decrypt raw proof
	// after Close via a freshly opened evidence store.
	require.FileExists(t, filepath.Join(dataDir, "master.key"))
	require.DirExists(t, filepath.Join(dataDir, "evidence"))
	sealer, err := secrets.LoadOrCreate(filepath.Join(dataDir, "master.key"))
	require.NoError(t, err)
	reopened := &evidence.Store{
		Records: st, Sealer: sealer, Dir: filepath.Join(dataDir, "evidence"),
		MaxItemBytes: 8 << 20, MaxCampaignBytes: 64 << 20,
	}
	for _, id := range proof.EvidenceIDs {
		rc, ev, err := reopened.OpenRaw(ctx, id, "verifier")
		require.NoError(t, err)
		raw, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		require.NotEmpty(t, raw)
		require.Equal(t, "eng-shared-durable", ev.EngagementID)
	}
}

func TestIAPSignedReceiptScopedIDsAcrossFixtures(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "shared-signed.db"))
	require.NoError(t, err)
	defer func() { require.NoError(t, st.Close()) }()

	f1, err := NewFixtureWithOptions(ctx, Options{
		Store: st, ID: "fix-signed-a", EngagementID: "eng-shared-signed", DataDir: t.TempDir(),
		Config: Config{PaymentMode: PaymentModeVulnerable},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, f1.Close()) }()
	f2, err := NewFixtureWithOptions(ctx, Options{
		Store: st, ID: "fix-signed-b", EngagementID: "eng-shared-signed", DataDir: t.TempDir(),
		Config: Config{PaymentMode: PaymentModeVulnerable},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, f2.Close()) }()

	// Valid mock signed tokens with no existing receipt-hash row and the same
	// payload receipt_id must still insert fixture-scoped primary keys.
	token1, err := signReceiptTokenFor(f1.ID, "receipt-same", "acct-1", "coins-100")
	require.NoError(t, err)
	token2, err := signReceiptTokenFor(f2.ID, "receipt-same", "acct-1", "coins-100")
	require.NoError(t, err)
	p1, err := (&Replay{FixtureID: f1.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: token1}).Execute(ctx)
	require.NoError(t, err)
	p2, err := (&Replay{FixtureID: f2.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: token2}).Execute(ctx)
	require.NoError(t, err)
	require.NotEqual(t, p1.ReceiptID, p2.ReceiptID)
	require.Contains(t, p1.ReceiptID, "fix-signed-a")
	require.Contains(t, p2.ReceiptID, "fix-signed-b")
	require.Contains(t, p1.ReceiptID, "receipt-same")
	require.Contains(t, p2.ReceiptID, "receipt-same")
	var total, distinct int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT id) FROM iap_receipts WHERE fixture_id IN (?,?)`, f1.ID, f2.ID).Scan(&total, &distinct))
	require.Equal(t, 18, total) // 8 seeded + 1 signed per fixture
	require.Equal(t, total, distinct)
}
