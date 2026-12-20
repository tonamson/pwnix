package iaplab

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/toolcatalog"
)

func newFixture(t *testing.T, paymentMode string) *Fixture {
	t.Helper()
	f, err := NewFixture(context.Background(), Config{PaymentMode: paymentMode})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, f.Close())
	})
	return f
}

func httpJSON(t *testing.T, method, url string, body any, out any) int {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		reader = strings.NewReader(string(raw))
	}
	req, err := http.NewRequest(method, url, reader)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	if out != nil && len(raw) > 0 {
		require.NoError(t, json.Unmarshal(raw, out), "body=%s", string(raw))
	}
	return resp.StatusCode
}

func TestIAPResetDeterministic(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)
	require.Equal(t, "ready", f.Status)

	catalogBefore, err := f.Catalog(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, catalogBefore)
	ledgerBefore, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Empty(t, ledgerBefore)
	entBefore, err := f.Entitlements(ctx, "acct-1")
	require.NoError(t, err)
	require.Empty(t, entBefore)

	p1, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, p1.EvidenceIDs)
	ledgerAfterFirst, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Len(t, ledgerAfterFirst, 1)

	require.NoError(t, f.Reset(ctx))
	catalogReset, err := f.Catalog(ctx)
	require.NoError(t, err)
	require.Equal(t, catalogBefore, catalogReset)
	ledgerReset, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Empty(t, ledgerReset)
	entReset, err := f.Entitlements(ctx, "acct-1")
	require.NoError(t, err)
	require.Empty(t, entReset)

	// Repeating the exact sequence after a deterministic reset produces the
	// same server-side state and proof hash.
	p2, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.Equal(t, p1.SHA256, p2.SHA256)
	require.Equal(t, p1.After, p2.After)
	ledgerAfterSecond, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Equal(t, ledgerAfterFirst, ledgerAfterSecond)

	// HTTP reset endpoint is deterministic too.
	var resetResp map[string]any
	status := httpJSON(t, http.MethodPost, f.URL()+"/api/reset", map[string]any{}, &resetResp)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "reset", resetResp["status"])
	ledgerAfterHTTPReset, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Empty(t, ledgerAfterHTTPReset)
}

func TestIAPNoRealProvider(t *testing.T) {
	require.NotContains(t, strings.Join(os.Environ(), " "), "STRIPE_SECRET")
	require.NotContains(t, strings.Join(os.Environ(), " "), "APPLE_SHARED_SECRET")

	f := newFixture(t, PaymentModeVulnerable)
	env := f.Environment()
	require.Equal(t, PaymentModeVulnerable, env["PWNIX_IAP_PAYMENT_MODE"])
	require.Equal(t, "local-mock", env["PWNIX_IAP_MOCK_PROVIDER"])
	for key, value := range env {
		upperKey := strings.ToUpper(key)
		require.NotContains(t, upperKey, "STRIPE")
		require.NotContains(t, upperKey, "APPLE")
		require.NotContains(t, upperKey, "GOOGLE")
		require.NotContains(t, upperKey, "PAYPAL")
		require.NotContains(t, upperKey, "SECRET")
		require.NotContains(t, upperKey, "API_KEY")
		require.NotContains(t, upperKey, "TOKEN")
		lowerValue := strings.ToLower(value)
		require.NotContains(t, lowerValue, "stripe.com")
		require.NotContains(t, lowerValue, "apple.com")
		require.NotContains(t, lowerValue, "google.com")
		require.NotContains(t, lowerValue, "itunes")
		require.NotContains(t, lowerValue, "sk_live")
		require.NotContains(t, lowerValue, "sk_test")
	}

	// Health/catalog responses must not reference live provider endpoints or
	// real payment-provider keys.
	for _, path := range []string{"/healthz", "/api/catalog"} {
		resp, err := http.Get(f.URL() + path)
		require.NoError(t, err)
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		body := strings.ToLower(string(raw))
		for _, forbidden := range []string{
			"stripe_secret", "apple_shared_secret", "sk_live_", "sk_test_",
			"api.stripe.com", "buy.itunes.apple.com", "androidpublisher.googleapis.com",
			"play.google.com", "paypal.com",
		} {
			require.NotContains(t, body, forbidden, path)
		}
	}

	// Fixture assets must never embed live provider URLs or keys.
	for _, path := range []string{
		filepath.Join("..", "..", "docker", "lab-iap", "Dockerfile"),
		filepath.Join("..", "..", "docker", "lab-iap", "main.go"),
		filepath.Join("..", "..", "docker", "lab-iap", "seed.sql"),
		filepath.Join("..", "..", "compose.yaml"),
	} {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		lower := strings.ToLower(string(raw))
		for _, forbidden := range []string{
			"stripe_secret", "apple_shared_secret", "sk_live_", "sk_test_",
			"api.stripe.com", "buy.itunes.apple.com", "androidpublisher.googleapis.com",
			"pwnix_iap_stripe", "pwnix_iap_apple", "pwnix_iap_google",
		} {
			require.NotContains(t, lower, forbidden, path)
		}
	}
}

func TestIAPFixtureBaseURLValidation(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:18090",
		"http://localhost:18090/",
		"http://lab-iap:8080",
		"http://172.18.0.5:8080",
		"http://10.20.30.40:18090",
		"http://192.168.50.6:18090",
	} {
		_, err := validateFixtureBaseURL(raw)
		require.NoError(t, err, raw)
	}
	for _, raw := range []string{
		"", "http://lab-iap", "http://lab-iap:8080/path",
		"http://lab-iap:8080?x=1", "http://user:pass@lab-iap:8080", "http://8.8.8.8:8080",
		"http://203.0.113.9:8080",
	} {
		_, err := validateFixtureBaseURL(raw)
		require.Error(t, err, raw)
	}
}

func TestIAPHTTPEndpoints(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)
	require.True(t, strings.HasPrefix(f.URL(), "http://127.0.0.1:"), "fixture must bind loopback only: %s", f.URL())

	var health map[string]any
	status := httpJSON(t, http.MethodGet, f.URL()+"/healthz", nil, &health)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "ok", health["status"])
	require.Equal(t, f.ID, health["fixture_id"])
	require.Equal(t, PaymentModeVulnerable, health["payment_mode"])

	var catalog catalogResponse
	status = httpJSON(t, http.MethodGet, f.URL()+"/api/catalog", nil, &catalog)
	require.Equal(t, http.StatusOK, status)
	require.NotEmpty(t, catalog.SKUs)
	codes := make([]string, 0, len(catalog.SKUs))
	for _, sku := range catalog.SKUs {
		require.NoError(t, sku.Validate())
		codes = append(codes, sku.SKU)
	}
	require.ElementsMatch(t, []string{"coins-100", "coins-500", "no-ads", "vip-monthly"}, codes)

	var ledgerResp ledgerResponse
	status = httpJSON(t, http.MethodGet, f.URL()+"/api/ledger?account_id=acct-1", nil, &ledgerResp)
	require.Equal(t, http.StatusOK, status)
	require.Empty(t, ledgerResp.Ledger)
	require.Empty(t, ledgerResp.Orders)

	var entResp entitlementsResponse
	status = httpJSON(t, http.MethodGet, f.URL()+"/api/entitlements?account_id=acct-1", nil, &entResp)
	require.Equal(t, http.StatusOK, status)
	require.Empty(t, entResp.Entitlements)
	require.Empty(t, entResp.Balances)

	status = httpJSON(t, http.MethodGet, f.URL()+"/api/ledger?account_id=missing-account", nil, nil)
	require.Equal(t, http.StatusBadRequest, status)

	status = httpJSON(t, http.MethodPost, f.URL()+"/api/purchase", map[string]any{
		"account_id": "acct-1", "sku": "no-ads", "quantity": 1, "price_cents": 199, "currency": "USD",
	}, nil)
	require.Equal(t, http.StatusOK, status)

	var ledgerAfter ledgerResponse
	status = httpJSON(t, http.MethodGet, f.URL()+"/api/ledger?account_id=acct-1", nil, &ledgerAfter)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, ledgerAfter.Ledger, 1)
	require.Equal(t, int64(1), ledgerAfter.Ledger[0].BalanceAfter)
	require.Equal(t, "ENT", ledgerAfter.Ledger[0].Currency)

	var entAfter entitlementsResponse
	status = httpJSON(t, http.MethodGet, f.URL()+"/api/entitlements?account_id=acct-1", nil, &entAfter)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, entAfter.Entitlements, 1)
	require.Equal(t, "no-ads", entAfter.Entitlements[0].SKU)
	require.True(t, entAfter.Entitlements[0].Active)

	// Healthz is read-only and method-constrained.
	status = httpJSON(t, http.MethodPost, f.URL()+"/healthz", map[string]any{}, nil)
	require.Equal(t, http.StatusMethodNotAllowed, status)

	// Unknown fields and malformed bodies fail closed.
	resp, err := http.Post(f.URL()+"/api/purchase", "application/json", strings.NewReader(`{"account_id":"acct-1","unexpected":true}`))
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Ledger method returns the persisted server-side rows.
	entries, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "no-ads", entitlementsSkuForTest(t, entAfter.Entitlements))
}

func entitlementsSkuForTest(t *testing.T, in []Entitlement) string {
	t.Helper()
	require.Len(t, in, 1)
	return in[0].SKU
}

func TestIAPSecureModeRejects(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeSecure)

	// First receipt use succeeds, replay is rejected and does not double-credit.
	p1, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, p1.OrderID)
	_, err = (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.Error(t, err)
	ledger, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Len(t, ledger, 1)
	require.Equal(t, int64(100), ledger[0].BalanceAfter)

	// Negative quantity and zero/incorrect price are rejected.
	for _, r := range []*Replay{
		{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Quantity: -1, PriceCents: 0, Action: ReplayActionPurchase},
		{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Quantity: 1, PriceCents: 0, Action: ReplayActionPurchase},
		{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Quantity: 1, PriceCents: 1, Action: ReplayActionPurchase},
	} {
		_, err = r.Execute(ctx)
		require.Error(t, err)
	}

	// Currency mismatch and SKU/receipt swap are rejected over HTTP.
	status := httpJSON(t, http.MethodPost, f.URL()+"/api/purchase", map[string]any{
		"account_id": "acct-1", "sku": "vip-monthly", "quantity": 1, "price_cents": 99, "currency": "EUR",
	}, nil)
	require.Equal(t, http.StatusBadRequest, status)
	status = httpJSON(t, http.MethodPost, f.URL()+"/api/receipt/verify", map[string]any{
		"account_id": "acct-1", "sku": "vip-monthly", "receipt": "rcpt-2",
	}, nil)
	require.Equal(t, http.StatusBadRequest, status)

	// Cross-account receipt IDOR is rejected with scope_denied.
	_, err = (&Replay{FixtureID: f.ID, AccountID: "acct-2", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.Error(t, err)
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err), err)
	ledger2, err := f.Ledger(ctx, "acct-2")
	require.NoError(t, err)
	require.Empty(t, ledger2)

	// Valid catalog purchase succeeds once in secure mode.
	status = httpJSON(t, http.MethodPost, f.URL()+"/api/purchase", map[string]any{
		"account_id": "acct-1", "sku": "no-ads", "quantity": 1, "price_cents": 199, "currency": "USD",
	}, nil)
	require.Equal(t, http.StatusOK, status)
}

func TestIAPMockReceiptSigningVerification(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeSecure)

	token, err := f.SignReceipt(ctx, "acct-1", "coins-500", "receipt-signed-1")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(token, "mock."), token)

	// Tampered signature is rejected in both modes.
	tampered := token + "x"
	status := httpJSON(t, http.MethodPost, f.URL()+"/api/receipt/verify", map[string]any{
		"account_id": "acct-1", "sku": "coins-500", "receipt": tampered,
	}, nil)
	require.Equal(t, http.StatusBadRequest, status)

	// Valid signed token is accepted once; replay rejected in secure mode.
	p, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-500", Receipt: token}).Execute(ctx)
	require.NoError(t, err)
	require.Contains(t, p.ReceiptID, "receipt-signed-1")
	_, err = (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-500", Receipt: token}).Execute(ctx)
	require.Error(t, err)
}

func TestIAPRateBound(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, PaymentModeVulnerable)
	f.SetRateLimit(3, time.Minute)

	for i := 0; i < 3; i++ {
		status := httpJSON(t, http.MethodGet, f.URL()+"/api/catalog", nil, nil)
		require.Equal(t, http.StatusOK, status, "request %d", i)
	}
	var errResp map[string]any
	status := httpJSON(t, http.MethodGet, f.URL()+"/api/catalog", nil, &errResp)
	require.Equal(t, http.StatusTooManyRequests, status)
	require.Equal(t, platform.CodeRateCapExceeded, errResp["error"])

	_, err := (&Replay{FixtureID: f.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.Equal(t, platform.CodeRateCapExceeded, platform.Code(err), err)

	// /api/reset is itself rate-limited and cannot bypass the bounded window.
	status = httpJSON(t, http.MethodPost, f.URL()+"/api/reset", map[string]any{}, &errResp)
	require.Equal(t, http.StatusTooManyRequests, status)
	require.Equal(t, platform.CodeRateCapExceeded, errResp["error"])
	ledger, err := f.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.Empty(t, ledger)

	// A new explicit window (operator/test action) allows reset again.
	f.SetRateLimit(10, time.Minute)
	status = httpJSON(t, http.MethodPost, f.URL()+"/api/reset", map[string]any{}, nil)
	require.Equal(t, http.StatusOK, status)
	status = httpJSON(t, http.MethodGet, f.URL()+"/api/catalog", nil, nil)
	require.Equal(t, http.StatusOK, status)
}

func TestIAPManifestSchemaLazyChecksum(t *testing.T) {
	m, ok := toolcatalog.Get("iap_server_replay")
	require.True(t, ok, "iap_server_replay manifest must exist")
	require.NoError(t, toolcatalog.Validate(m))
	require.Equal(t, "iap_server_replay", m.Name)
	require.Equal(t, "game_iap", m.Pack)
	require.Equal(t, "active", m.Class)
	require.Equal(t, "pwnix-lab-iap:local", m.Image)
	require.NotContains(t, strings.ToLower(m.Image), "latest")
	require.Equal(t, "high", m.Risk)
	require.Equal(t, "lab_isolated", m.NetworkMode)
	require.Equal(t, "iap_replay", m.ApprovalClass)
	require.True(t, m.RequiresApproval)
	require.True(t, m.LabOnly)
	require.Equal(t, "lab-game-iap", m.LabProfile)
	require.ElementsMatch(t, []string{"exploit", "verifier"}, m.AllowedRoles)
	require.ElementsMatch(t, []string{"iap_fixture"}, m.RequiresCapabilities)
	require.Equal(t, map[string]string{
		"purchase":       "iap_replay",
		"receipt_verify": "iap_replay",
	}, m.ActionClasses)
	require.NotNil(t, m.SandboxLimits)
	_, err := toolcatalog.EffectiveSandboxLimits(m)
	require.NoError(t, err)
	require.NotEmpty(t, m.License)
	require.NotEmpty(t, m.LicenseNote)
	require.Equal(t, "1", m.Version)
	require.NotEmpty(t, m.OutputParser)
	require.NotEmpty(t, m.Binary)
	require.Equal(t, m.Binary, m.ArgvPrefix[0])
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), m.Checksum)

	dockerfile, err := os.ReadFile(filepath.Join("..", "..", "docker", "lab-iap", "Dockerfile"))
	require.NoError(t, err)
	sum := sha256.Sum256(dockerfile)
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), m.Checksum,
		"manifest checksum must match docker/lab-iap/Dockerfile")

	for _, action := range []string{"purchase", "receipt_verify"} {
		args := map[string]any{"fixture_id": "fix-1", "account_id": "acct-1", "sku": "coins-100", "action": action}
		if action == "receipt_verify" {
			args["receipt"] = "rcpt-1"
		}
		ep, err := toolcatalog.ActionPolicyForManifest(m, args)
		require.NoError(t, err, action)
		require.Equal(t, "iap_replay", ep.ApprovalClass, action)
		require.Equal(t, "iap_replay", ep.ActionClass, action)
		require.True(t, ep.RequiresApproval, action)
		require.True(t, ep.LabOnly, action)
		require.Equal(t, "lab-game-iap", ep.LabProfile, action)
	}

	// The fixture image is intentionally not preloaded by the catalog and is
	// lab-only; the manifest never pulls/builds at package init or load.
	require.NotContains(t, strings.ToLower(m.LicenseNote), "latest")
	require.True(t, strings.Contains(strings.ToLower(m.LicenseNote), "lab-only") ||
		strings.Contains(strings.ToLower(m.Description), "lab-only"))

	// Source tree keeps the lab fixture out of default compose profiles.
	composePath := filepath.Join("..", "..", "compose.yaml")
	raw, err := os.ReadFile(composePath)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &doc))
	services, ok := doc["services"].(map[string]any)
	require.True(t, ok)
	rawSvc, ok := services["lab-iap"]
	require.True(t, ok, "compose.yaml must define lab-iap under lab-v4-iap profile")
	svc, ok := rawSvc.(map[string]any)
	require.True(t, ok)
	require.Equal(t, []string{"lab-v4-iap"}, yamlStringList(svc["profiles"]))
	require.NotContains(t, svc, "privileged")
	require.NotEqual(t, true, svc["privileged"])
	require.NotContains(t, svc, "volumes", "lab-iap must not mount host paths")
	require.NotContains(t, svc, "devices")
	require.NotEqual(t, "host", svc["network_mode"])
	netNames := yamlStringList(svc["networks"])
	require.Contains(t, netNames, "lab-v4-iap")
	require.Contains(t, netNames, "lab-v4-iap-loopback")
	require.NotContains(t, netNames, "control")
	require.NotContains(t, netNames, "dind-net")
	require.Equal(t, true, svc["read_only"])
	require.Equal(t, []string{"ALL"}, yamlStringList(svc["cap_drop"]))
	portsRaw, hasPorts := svc["ports"]
	require.True(t, hasPorts, "lab-iap must publish the default loopback live-test port")
	ports, ok := portsRaw.([]any)
	require.True(t, ok)
	require.NotEmpty(t, ports)
	for _, p := range ports {
		portText, ok := p.(string)
		require.True(t, ok)
		require.True(t, strings.HasPrefix(portText, "127.0.0.1:"), "lab-iap port must bind loopback only: %v", p)
		require.NotContains(t, portText, "0.0.0.0")
		require.Contains(t, portText, "18090")
		require.True(t, strings.HasSuffix(portText, ":8080"), portText)
	}
	// The plan's gotool live command reaches lab-iap over the shared internal
	// lab network; gotool remains non-privileged and never joins the loopback
	// publish network.
	gotoolRaw, ok := services["gotool"].(map[string]any)
	require.True(t, ok)
	require.NotEqual(t, true, gotoolRaw["privileged"], "gotool must not be privileged")
	gotoolNets := yamlStringList(gotoolRaw["networks"])
	require.Contains(t, gotoolNets, "lab-v4-iap")
	require.NotContains(t, gotoolNets, "lab-v4-iap-loopback")
	require.NotContains(t, gotoolNets, "dind-net")
	dindRaw, ok := services["dind"].(map[string]any)
	require.True(t, ok)
	require.NotContains(t, yamlStringList(dindRaw["networks"]), "lab-v4-iap",
		"inner dind tool containers must not rely on unreachable lab-v4-iap routing")
	require.NotContains(t, yamlStringList(dindRaw["networks"]), "lab-v4-iap-loopback")
	// Host-side replay runs in the trusted rtw worker, which shares the
	// internal lab-v4-iap network with lab-iap; rtw must remain unprivileged
	// and never join the loopback publish network.
	rtwRaw, ok := services["rtw"].(map[string]any)
	require.True(t, ok)
	require.NotEqual(t, true, rtwRaw["privileged"], "rtw must not be privileged")
	require.NotEqual(t, "host", rtwRaw["network_mode"])
	rtwNets := yamlStringList(rtwRaw["networks"])
	require.Contains(t, rtwNets, "control")
	require.Contains(t, rtwNets, "dind-net")
	require.Contains(t, rtwNets, "lab-v4-iap")
	require.NotContains(t, rtwNets, "lab-v4-iap-loopback")
	rtwEnv, _ := rtwRaw["environment"].(map[string]any)
	require.Equal(t, "${PWNIX_IAP_ENDPOINT:-http://lab-iap:8080}", rtwEnv["PWNIX_IAP_ENDPOINT"])
	networks, ok := doc["networks"].(map[string]any)
	require.True(t, ok)
	rawNet, ok := networks["lab-v4-iap"].(map[string]any)
	require.True(t, ok, "lab-v4-iap network must be defined")
	require.Equal(t, true, rawNet["internal"], "lab-v4-iap network must be internal-only")
	rawLoopback, ok := networks["lab-v4-iap-loopback"].(map[string]any)
	require.True(t, ok, "lab-v4-iap-loopback publish network must be defined")
	driverOpts, _ := rawLoopback["driver_opts"].(map[string]any)
	require.Equal(t, "false", driverOpts["com.docker.network.bridge.enable_ip_masquerade"],
		"loopback publish network must disable NAT masquerade egress")

	// Dockerfile and seed assets honor the same isolation contract.
	var dfInstructions strings.Builder
	for _, line := range strings.Split(string(dockerfile), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		dfInstructions.WriteString(strings.ToLower(line))
		dfInstructions.WriteByte('\n')
	}
	lowerDF := dfInstructions.String()
	require.NotContains(t, lowerDF, "privileged")
	require.NotContains(t, lowerDF, "host.docker.internal")
	require.NotContains(t, lowerDF, "/var/run/docker.sock")
	require.NotContains(t, lowerDF, "--network host")
	require.Regexp(t, regexp.MustCompile(`(?m)^USER\s+65532:65532$`), string(dockerfile))

	seed, err := os.ReadFile(filepath.Join("..", "..", "docker", "lab-iap", "seed.sql"))
	require.NoError(t, err)
	for _, want := range []string{"coins-100", "coins-500", "no-ads", "vip-monthly", "acct-1", "acct-2"} {
		require.Contains(t, string(seed), want)
	}
	require.NoError(t, VerifySeedSQL(string(seed), "iap-lab-1", "eng-iap-lab"),
		"docker/lab-iap/seed.sql must match canonical DefaultSeedSQL")
	require.Equal(t, strings.TrimSpace(DefaultSeedSQL("iap-lab-1", "eng-iap-lab")), strings.TrimSpace(string(seed)))
	require.Error(t, VerifySeedSQL(string(seed)+"\n-- drift", "iap-lab-1", "eng-iap-lab"))

	// Promo/refund limitation is documented truthfully in both code and manifest.
	require.Contains(t, strings.ToLower(m.LicenseNote), "promo")
	require.Contains(t, strings.ToLower(m.LicenseNote), "refund")
	require.Contains(t, strings.ToLower(m.Description), "promo")
}

func yamlStringList(raw any) []string {
	switch v := raw.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		return out
	case []string:
		return append([]string(nil), v...)
	default:
		return nil
	}
}

func TestIAPLive(t *testing.T) {
	if os.Getenv("PWNIX_V4_IAP_LIVE") != "1" {
		t.Skip("PWNIX_V4_IAP_LIVE=1 is not set; live lab-iap fixture was not requested")
	}
	var candidates []string
	if explicit := strings.TrimSpace(os.Getenv("PWNIX_V4_IAP_URL")); explicit != "" {
		candidates = []string{explicit}
	} else {
		// Inside the plan's gotool container the fixture is reached over the
		// shared internal lab-v4-iap network as http://lab-iap:8080; on the
		// host it is published on loopback 127.0.0.1:18090.
		candidates = []string{"http://lab-iap:8080", "http://127.0.0.1:18090"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var (
		baseURL   string
		healthRaw []byte
	)
	var attempts []string
	for _, candidate := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(candidate, "/")+"/healthz", nil)
		if err != nil {
			attempts = append(attempts, candidate+": invalid URL")
			continue
		}
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			attempts = append(attempts, candidate+": "+err.Error())
			continue
		}
		raw, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			attempts = append(attempts, fmt.Sprintf("%s: status=%d err=%v", candidate, resp.StatusCode, readErr))
			continue
		}
		var health map[string]any
		if err := json.Unmarshal(raw, &health); err != nil || health["status"] != "ok" {
			attempts = append(attempts, candidate+": health response not ok")
			continue
		}
		baseURL = strings.TrimRight(candidate, "/")
		healthRaw = raw
		break
	}
	if baseURL == "" {
		t.Skipf("PWNIX_V4_IAP_LIVE=1 but no live lab-iap fixture is reachable (%s)", strings.Join(attempts, "; "))
	}

	remote, err := NewRemoteFixture(ctx, baseURL, "eng-iap-live")
	if err != nil {
		t.Skipf("PWNIX_V4_IAP_LIVE=1 but remote fixture setup failed at %s: %v", baseURL, err)
	}
	defer func() { require.NoError(t, remote.Close()) }()

	require.NoError(t, remote.Reset(ctx))
	catalog, err := remote.Catalog(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, catalog)
	p, err := (&Replay{FixtureID: remote.ID, AccountID: "acct-1", SKU: "coins-100", Receipt: "rcpt-1"}).Execute(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, p.OrderID)
	require.NotEmpty(t, p.ReceiptID)
	require.NotEmpty(t, p.EvidenceIDs)
	entries, err := remote.Ledger(ctx, "acct-1")
	require.NoError(t, err)
	require.NotEmpty(t, entries)

	var proofFields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(`{"before":`+string(p.Before)+`,"after":`+string(p.After)+`}`), &proofFields))
	require.NotEmpty(t, proofFields)

	// Verify the fixture never exposes live payment provider configuration.
	require.NotContains(t, strings.ToLower(string(healthRaw)), "stripe")
	require.NotContains(t, strings.ToLower(string(healthRaw)), "apple")
}

func TestIAPComposeNoPrivilegedAndDockerfileIsolation(t *testing.T) {
	composePath := filepath.Join("..", "..", "compose.yaml")
	raw, err := os.ReadFile(composePath)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &doc))
	services, ok := doc["services"].(map[string]any)
	require.True(t, ok)
	for name, rawSvc := range services {
		svc, ok := rawSvc.(map[string]any)
		require.True(t, ok, name)
		if svc["privileged"] == true {
			require.Equal(t, "dind", name, "only dind may be privileged")
		}
	}
	svc, ok := services["lab-iap"].(map[string]any)
	require.True(t, ok)
	envRaw, _ := svc["environment"].(map[string]any)
	for key := range envRaw {
		upper := strings.ToUpper(key)
		require.NotContains(t, upper, "STRIPE")
		require.NotContains(t, upper, "APPLE")
		require.NotContains(t, upper, "GOOGLE")
		require.NotContains(t, upper, "SECRET")
		require.NotContains(t, upper, "API_KEY")
	}
}

var _ = domain.IAPLedgerEntry{}
