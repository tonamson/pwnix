package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/partnerwiring"
	"pwnix/internal/policy"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const (
	cryptoAPIOperatorSecret = "CRYPTO_API_OPERATOR_SECRET_SENTINEL_58e21c"
	cryptoAPIRawKey         = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	cryptoAPIFromAddress    = "0x4c0883a69102937d6231471b5dbb6204fe512961"
	cryptoAPIToAddress      = "0x00000000000000000000000000000000000000aa"
	cryptoAPISecondTo       = "0x00000000000000000000000000000000000000bb"
	cryptoAPIMainnetConfirm = "I understand irreversible mainnet transfer"
)

var cryptoAPITestNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

type fakeCryptoAPIAdapter struct {
	mu             sync.Mutex
	chain          impactproof.Chain
	snapshot       impactproof.WalletSnapshot
	inspectErr     error
	planSweepErr   error
	signErr        error
	signRaw        []byte
	inspectCalls   int
	planCalls      int
	signCalls      int
	broadcastCalls int
}

func (f *fakeCryptoAPIAdapter) Chain() impactproof.Chain {
	if f.chain != "" {
		return f.chain
	}
	return impactproof.ChainEVM
}

func (f *fakeCryptoAPIAdapter) Networks() []impactproof.Network {
	return []impactproof.Network{
		impactproof.NetworkLabLocal, impactproof.NetworkTestnet, impactproof.NetworkMainnet,
	}
}

func (f *fakeCryptoAPIAdapter) ValidateAddress(address string) error {
	if !regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`).MatchString(strings.TrimSpace(address)) {
		return errors.New("invalid evm address")
	}
	if strings.EqualFold(address, "0x0000000000000000000000000000000000000000") {
		return errors.New("zero evm address")
	}
	return nil
}

func (f *fakeCryptoAPIAdapter) DeriveAddress(impactproof.KeyMaterial) (string, error) {
	return f.snapshot.Address, nil
}

func (f *fakeCryptoAPIAdapter) Inspect(_ context.Context, req impactproof.InspectRequest) (impactproof.WalletSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inspectCalls++
	if f.inspectErr != nil {
		return impactproof.WalletSnapshot{}, f.inspectErr
	}
	snap := f.snapshot
	if snap.Chain == "" {
		snap.Chain = req.Chain
	}
	if snap.Network == "" {
		snap.Network = req.Network
	}
	if snap.Address == "" {
		snap.Address = req.Address
	}
	return snap, nil
}

func (f *fakeCryptoAPIAdapter) Capabilities() []impactproof.Capability {
	return []impactproof.Capability{{Name: "rpc", Status: "available"}}
}

func (f *fakeCryptoAPIAdapter) PlanSweep(_ context.Context, req impactproof.SweepRequest) (impactproof.SweepPlan, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.planCalls++
	if f.planSweepErr != nil {
		return impactproof.SweepPlan{}, f.planSweepErr
	}
	nativeBefore := req.Snapshot.NativeAtomic
	if nativeBefore == "" {
		nativeBefore = "0"
	}
	items := []impactproof.PlanItem{{
		AssetKind: impactproof.AssetNative, Symbol: "ETH", Decimals: 18,
		AmountAtomic: "900000000000000000", BalanceBeforeAtomic: nativeBefore, Transferable: true,
	}}
	for _, tok := range req.Snapshot.Tokens {
		if tok.BalanceAtomic == "0" {
			items = append(items, impactproof.PlanItem{
				AssetKind: tok.AssetKind, AssetID: tok.AssetID, Symbol: tok.Symbol,
				Decimals: tok.Decimals, AmountAtomic: "0", BalanceBeforeAtomic: tok.BalanceAtomic,
				Transferable: false, SkipReason: "zero_balance",
			})
		}
	}
	return impactproof.SweepPlan{
		ID: req.PlanID, ProofRunID: req.Intent.ProofRunID,
		Chain: req.Intent.Chain, Network: req.Intent.Network,
		FromAddress: req.Intent.FromAddress, ToAddress: req.Destination,
		Items: items, FeePolicy: req.FeePolicy, DryRun: req.DryRun,
	}, nil
}

func (f *fakeCryptoAPIAdapter) Sign(_ context.Context, plan impactproof.SweepPlan, _ impactproof.KeyMaterial) (impactproof.SignedTransaction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signCalls++
	if f.signErr != nil {
		return impactproof.SignedTransaction{}, f.signErr
	}
	raw := append([]byte(nil), f.signRaw...)
	if len(raw) == 0 {
		raw = []byte("signed-dry-run-raw-" + plan.ID)
	}
	return impactproof.SignedTransaction{
		Raw: raw, Hash: "0x" + strings.Repeat("ab", 32),
		NonceOrBlockhash: "0", FeeAtomic: "0", IntentHash: plan.IntentHash,
	}, nil
}

func (f *fakeCryptoAPIAdapter) Broadcast(context.Context, impactproof.SignedTransaction) (impactproof.TxHash, error) {
	f.mu.Lock()
	f.broadcastCalls++
	f.mu.Unlock()
	return "", errors.New("fake broadcaster not configured")
}

func (f *fakeCryptoAPIAdapter) Receipt(context.Context, impactproof.TxHash) (impactproof.TxReceipt, error) {
	return impactproof.TxReceipt{}, errors.New("fake receipt not configured")
}

type cryptoAPIEnv struct {
	t          *testing.T
	ctx        context.Context
	now        time.Time
	nowFn      func() time.Time
	dir        string
	st         *store.Store
	art        *artifacts.Store
	sealer     *secrets.Sealer
	redactor   *vault.Redactor
	ev         *evidence.Service
	approvals  *approval.Service
	adapter    *fakeCryptoAPIAdapter
	impact     *impactproof.Service
	eng        *engine.Engine
	auth       *Auth
	token      string
	readToken  string
	writeToken string
	noPermTkn  string
	rawToken   string
	evidenceRd string
	ts         *httptest.Server
	engRow     domain.Engagement
	dest       domain.CryptoDestination
	finding    domain.CryptoWalletFinding
	capture    domain.EvidenceCapture
	rawKey     string
}

func newCryptoAPIServer(t *testing.T) *cryptoAPIEnv {
	t.Helper()
	ctx := context.Background()
	now := cryptoAPITestNow
	nowFn := func() time.Time { return now }
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x55}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	redactor.AddSecret(cryptoAPIOperatorSecret)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	registry := evidence.NewRegistry(st, redactor)
	registry.Artifacts = art
	registry.Sealer = sealer
	registry.Redactor = redactor
	registry.Now = nowFn
	ev := &evidence.Service{
		Store: st, Artifacts: art, Sealer: sealer, Verify: verifySvc,
		Redactor: redactor, Registry: registry, Now: nowFn,
	}

	engRow := domain.Engagement{
		ID: "eng-crypto-api", Name: "Crypto API", Client: "owner",
		ContractRef: "CTR-CRYPTO-API", AuthorizedBy: "owner",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab,
		ValidFrom:   now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, engRow))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-crypto-api", EngagementID: engRow.ID, Type: domain.ScopeDomain,
		Value: "target.example", Note: "authorized target", CreatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engRow.ID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{policy.PackCrypto}, CapsJSON: "{}", UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertCryptoProofConfig(ctx, domain.CryptoProofConfig{
		EngagementID: engRow.ID, FingerprintSalt: bytes.Repeat([]byte{0x33}, 32),
		DefaultNetwork: domain.NetworkLabLocal, MainnetEnabled: false,
		TokenAllowlistJSON: "[]", CapsJSON: "{}", UpdatedBy: "operator", UpdatedAt: now,
	}))
	dest := domain.CryptoDestination{
		ID: "dst-crypto-api", EngagementID: engRow.ID, Chain: domain.ChainEVM,
		Address: cryptoAPIToAddress, Label: "custody", RegisteredBy: "operator", CreatedAt: now,
	}
	require.NoError(t, st.CreateCryptoDestination(ctx, dest))

	rawKeySum := sha256.Sum256([]byte(cryptoAPIRawKey))
	rawKeyFingerprint := hex.EncodeToString(rawKeySum[:])
	capture, err := ev.Capture(ctx, evidence.CaptureRequest{
		EngagementID: engRow.ID, RunID: "run-crypto-api", Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: string(domain.KeyFormatEVMPrivateKey),
		Chain: string(domain.ChainEVM), Address: cryptoAPIFromAddress,
		Source: "test.config", SourceRef: "https://target.example/findings/key-1",
		Data: []byte(cryptoAPIRawKey), ProvenanceJSON: json.RawMessage(`{"test":"crypto-api"}`),
		RequestExemptionScopes: []string{domain.EvidenceScopeVerifier},
		CapturedBy:             "operator", KeyFingerprint: rawKeyFingerprint,
	})
	require.NoError(t, err)
	finding := domain.CryptoWalletFinding{
		ID: "find-crypto-api-1", EngagementID: engRow.ID, EvidenceID: capture.ID,
		SourceKind: domain.SourceLab, SourceRef: "https://target.example/findings/key-1",
		Format: domain.KeyFormatEVMPrivateKey, Chain: domain.ChainEVM,
		Address: cryptoAPIFromAddress, KeyFingerprint: rawKeyFingerprint,
		RawSHA256: capture.PlaintextSHA256, MaskedPreview: capture.MaskedPreview,
		Confidence: 1, Validated: true, ProvenanceJSON: `{"test":"crypto-api"}`, CreatedAt: now,
	}
	require.NoError(t, finding.Validate())
	require.NoError(t, st.UpsertCryptoWalletFinding(ctx, finding))
	loadedFinding, err := st.GetCryptoWalletFinding(ctx, finding.ID)
	require.NoError(t, err)
	finding = *loadedFinding

	adapter := &fakeCryptoAPIAdapter{
		chain: impactproof.ChainEVM,
		snapshot: impactproof.WalletSnapshot{
			Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
			Address: cryptoAPIFromAddress, NativeAtomic: "1000000000000000000",
			Tokens: []impactproof.TokenBalance{{
				AssetKind: impactproof.AssetERC20, AssetID: cryptoAPISecondTo,
				Symbol: "TST", Decimals: 6, BalanceAtomic: "0",
			}},
			BlockHeight: "100", CapturedAt: now,
			RawResponseSHA256: "sha256:" + strings.Repeat("a", 64),
			RPCRef:            "vault:lab-evm-exec",
		},
	}
	executor := &impactproof.Executor{
		Store: st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{
			impactproof.ChainEVM: adapter,
		},
		Evidence: ev, Now: nowFn,
	}
	approvals := &approval.Service{Store: st, Now: nowFn}
	impactSvc := &impactproof.Service{
		Store: st, Executor: executor, Approvals: approvals, Evidence: ev,
		Now: nowFn, Actor: "operator",
		KeyProvider: func(context.Context, domain.CryptoProofRun, impactproof.SweepPlan) (impactproof.KeyMaterial, error) {
			return impactproof.KeyMaterial{Format: "evm_private_key", Bytes: []byte("test-key-bytes")}, nil
		},
	}
	impactSvc.PartnerFlags = &partnerwiring.PartnerFlagSource{Store: st, EvidenceV5: ev, Now: nowFn}
	q := queue.NewSQLite(st.DB(), queue.WithClock(nowFn))
	runEngine := engine.New(engine.Config{
		Store: st, Queue: q, Now: nowFn, WorkerID: "crypto-api-test",
	})

	token := "crypto-api-primary-token-0123456789abcdef"
	auth := NewAuth(token)
	readToken := "crypto-api-scoped-read-token-0123456789abcdef"
	require.NoError(t, auth.AddScopedTokenFor(readToken, "scoped-reader", "crypto:read"))
	writeToken := "crypto-api-scoped-write-token-0123456789abcdef"
	require.NoError(t, auth.AddScopedTokenFor(writeToken, "scoped-writer", PermissionCryptoWrite))
	noPermTkn := "crypto-api-scoped-no-perm-token-0123456789"
	require.NoError(t, auth.AddScopedTokenFor(noPermTkn, "scoped-none"))
	rawToken := "crypto-api-scoped-raw-token-0123456789abcdef"
	require.NoError(t, auth.AddScopedTokenFor(rawToken, "scoped-raw", PermissionEvidenceRawRead))
	evidenceRd := "crypto-api-scoped-evidence-read-token-012345"
	require.NoError(t, auth.AddScopedTokenFor(evidenceRd, "scoped-evidence", "evidence:read"))

	deps := Deps{
		Store: st, Sealer: sealer, Auth: auth, Artifacts: art, Engine: runEngine, Now: nowFn,
		Vault:  &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn},
		Verify: verifySvc, Approvals: approvals,
		Caps:         &policy.CapTracker{Store: st, Now: nowFn},
		Evidence:     ev,
		ImpactProof:  impactSvc,
		CryptoEngine: runEngine,
		Partner:      PartnerServices{ImpactProofV5: impactSvc},
		CryptoSettings: &CryptoSettings{
			DefaultNetwork: domain.NetworkLabLocal,
			MainnetEnabled: false,
			Caps:           policy.DefaultCryptoCaps(),
		},
	}
	srv := New(deps)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &cryptoAPIEnv{
		t: t, ctx: ctx, now: now, nowFn: nowFn, dir: dir,
		st: st, art: art, sealer: sealer, redactor: redactor, ev: ev,
		approvals: approvals, adapter: adapter, impact: impactSvc,
		eng: runEngine, auth: auth, token: token, readToken: readToken, writeToken: writeToken,
		noPermTkn: noPermTkn, rawToken: rawToken, evidenceRd: evidenceRd,
		ts: ts, engRow: engRow, dest: dest, finding: finding, capture: capture,
		rawKey: cryptoAPIRawKey,
	}
}

func (e *cryptoAPIEnv) do(method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, method, e.ts.URL+path, e.token, body)
}

func (e *cryptoAPIEnv) doToken(token, method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, method, e.ts.URL+path, token, body)
}

func (e *cryptoAPIEnv) doRaw(method, path, token, raw string) (*http.Response, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.ts.URL+path, bytes.NewReader([]byte(raw)))
	require.NoError(e.t, err)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	return resp, data
}

func (e *cryptoAPIEnv) seedEvidenceCapture(raw []byte, scopes ...string) domain.EvidenceCapture {
	e.t.Helper()
	cap, err := e.ev.Capture(e.ctx, evidence.CaptureRequest{
		EngagementID: e.engRow.ID, RunID: "run-evidence-seed",
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindPrivateKey,
		Format: string(domain.KeyFormatEVMPrivateKey), Chain: string(domain.ChainEVM),
		Address: cryptoAPIFromAddress, Source: "test.config",
		SourceRef: "https://target.example/evidence/" + fmt.Sprintf("%d", time.Now().UnixNano()),
		Data:      raw, ProvenanceJSON: json.RawMessage(`{"test":"evidence-seed"}`),
		RequestExemptionScopes: scopes, CapturedBy: "operator",
	})
	require.NoError(e.t, err)
	return cap
}

func (e *cryptoAPIEnv) grantExemption(captureID, scope string) {
	e.t.Helper()
	_, err := e.ev.GrantExemption(e.ctx, captureID, scope, "operator", "api test exemption", time.Time{})
	require.NoError(e.t, err)
}

func (e *cryptoAPIEnv) seedProofRun(id string, network domain.Network, status domain.CryptoProofStatus) domain.CryptoProofRun {
	e.t.Helper()
	proof := domain.CryptoProofRun{
		ID: id, EngagementID: e.engRow.ID, Kind: domain.ProofLabSweep,
		Status: status, Chain: domain.ChainEVM, Network: network,
		SourceKind: domain.SourceLab, SourceRef: "lab-1",
		KeyFindingID: e.finding.ID, WalletAddress: cryptoAPIFromAddress,
		DestinationID: e.dest.ID, DestinationAddress: e.dest.Address,
		CreatedBy: "operator", CreatedAt: e.now, UpdatedAt: e.now,
	}
	if status == domain.ProofApproved || status == domain.ProofExecuting ||
		status == domain.ProofBroadcast || status == domain.ProofVerified {
		proof.IntentHash = "sha256:" + strings.Repeat("a", 64)
		proof.PlanHash = "sha256:" + strings.Repeat("b", 64)
		proof.ApprovedBy = "operator"
		proof.LabProofRunID = "lab-proof-1"
	}
	if status == domain.ProofVerified {
		proof.VerifierStatus = "independent_rpc"
	}
	require.NoError(e.t, e.st.CreateCryptoProofRun(e.ctx, proof))
	return proof
}

func (e *cryptoAPIEnv) createProofViaAPI() map[string]any {
	e.t.Helper()
	resp, data := e.do(http.MethodPost, "/api/v1/engagements/"+e.engRow.ID+"/crypto-proofs", map[string]any{
		"kind": "lab_sweep", "chain": "evm", "source_kind": "lab",
		"source_ref": "lab-1", "key_finding_id": e.finding.ID,
		"destination_id": e.dest.ID,
	})
	require.Equal(e.t, http.StatusCreated, resp.StatusCode, string(data))
	return mustJSONBody(e.t, data)
}

func (e *cryptoAPIEnv) previewProofViaAPI(proofID string) map[string]any {
	e.t.Helper()
	resp, data := e.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/preview", nil)
	require.Equal(e.t, http.StatusOK, resp.StatusCode, string(data))
	return mustJSONBody(e.t, data)
}

func (e *cryptoAPIEnv) approvedLabProofViaAPI() (proofID, planID, toolID, toolHash, intentHash string) {
	e.t.Helper()
	created := e.createProofViaAPI()
	proofID = fmt.Sprint(created["proof_id"])
	require.NotEmpty(e.t, proofID)
	preview := e.previewProofViaAPI(proofID)
	planID = fmt.Sprint(preview["plan_id"])
	intentHash = fmt.Sprint(preview["intent_hash"])
	require.NotEmpty(e.t, planID)
	require.NotEmpty(e.t, intentHash)

	resp, data := e.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/approvals", map[string]any{})
	require.Equal(e.t, http.StatusCreated, resp.StatusCode, string(data))
	approvalResp := mustJSONBody(e.t, data)
	toolID = fmt.Sprint(approvalResp["tool_approval_id"])
	toolHash = fmt.Sprint(approvalResp["tool_hash"])
	require.NotEmpty(e.t, toolID)
	require.NotEmpty(e.t, toolHash)
	require.Equal(e.t, intentHash, approvalResp["intent_hash"])

	resp, data = e.do(http.MethodPost, "/api/v1/approvals/"+toolID+"/approve", map[string]any{"reason": "owner approved"})
	require.Equal(e.t, http.StatusOK, resp.StatusCode, string(data))

	resp, data = e.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/approve", map[string]any{
		"tool_approval_id": toolID, "tool_hash": toolHash, "intent_hash": intentHash,
	})
	require.Equal(e.t, http.StatusOK, resp.StatusCode, string(data))
	approved := mustJSONBody(e.t, data)
	require.Equal(e.t, "approved", approved["status"])
	return proofID, planID, toolID, toolHash, intentHash
}

func TestCryptoAPIRequestPreviewApproveExecute(t *testing.T) {
	env := newCryptoAPIServer(t)

	created := env.createProofViaAPI()
	proofID := fmt.Sprint(created["proof_id"])
	require.Equal(t, "requested", created["status"])
	require.Equal(t, env.engRow.ID, created["engagement_id"])

	// Preview is read-only planning: inspect + plan, never sign.
	preview := env.previewProofViaAPI(proofID)
	require.Equal(t, "previewed", preview["status"])
	planID := fmt.Sprint(preview["plan_id"])
	intentHash := fmt.Sprint(preview["intent_hash"])
	planHash := fmt.Sprint(preview["plan_hash"])
	require.NotEmpty(t, planID)
	require.True(t, strings.HasPrefix(intentHash, "sha256:"))
	require.True(t, strings.HasPrefix(planHash, "sha256:"))
	assets, ok := preview["assets"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, assets)
	findings, ok := preview["findings"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, findings)
	_, hasSkips := preview["skips"]
	require.True(t, hasSkips)
	_, hasFees := preview["fees"]
	require.True(t, hasFees)
	require.False(t, strings.Contains(fmt.Sprint(preview), cryptoAPIRawKey), "preview must not return raw key material")
	require.Equal(t, 1, env.adapter.inspectCalls)
	require.Equal(t, 1, env.adapter.planCalls)
	require.Equal(t, 0, env.adapter.signCalls)

	resp, data := env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/approvals", map[string]any{})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	approvalResp := mustJSONBody(t, data)
	toolID := fmt.Sprint(approvalResp["tool_approval_id"])
	toolHash := fmt.Sprint(approvalResp["tool_hash"])
	require.NotEmpty(t, toolID)
	require.NotEmpty(t, toolHash)
	require.Equal(t, intentHash, approvalResp["intent_hash"])
	approvalIDs, ok := approvalResp["approval_ids"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, toolID, approvalIDs["tool_invocation"])
	hashes, ok := approvalResp["hashes"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, toolHash, hashes["tool_invocation"])
	_, hasImpact := approvalIDs["impact_confirmation"]
	require.False(t, hasImpact, "lab approval requires only tool_invocation")

	// Execute before final operator approval is rejected.
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/execute", map[string]any{
		"plan_id": planID, "intent_hash": intentHash,
		"tool_approval_id": toolID, "tool_hash": toolHash,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+toolID+"/approve", map[string]any{"reason": "owner approved"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Tampered hash is rejected before consuming the approval.
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/approve", map[string]any{
		"tool_approval_id": toolID, "tool_hash": "sha256:" + strings.Repeat("f", 64), "intent_hash": intentHash,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/approve", map[string]any{
		"tool_approval_id": toolID, "tool_hash": toolHash, "intent_hash": intentHash,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	approved := mustJSONBody(t, data)
	require.Equal(t, "approved", approved["status"])
	require.Equal(t, "operator", approved["approved_by"])

	// Replay of the consumed approval fails closed with 409.
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/approve", map[string]any{
		"tool_approval_id": toolID, "tool_hash": toolHash, "intent_hash": intentHash,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	executeBody := map[string]any{
		"plan_id": planID, "intent_hash": intentHash,
		"tool_approval_id": toolID, "tool_hash": toolHash,
	}
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/execute", executeBody)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	first := mustJSONBody(t, data)
	jobID := fmt.Sprint(first["job_id"])
	require.NotEmpty(t, jobID)
	require.Equal(t, "execute", first["action"])

	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/execute", executeBody)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	second := mustJSONBody(t, data)
	require.Equal(t, jobID, fmt.Sprint(second["job_id"]), "execute must be idempotent")
	require.Equal(t, 1, env.st.JobCountByKind(env.ctx, engine.JobKindCryptoProof))

	// A changed intent hash is rejected.
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/execute", map[string]any{
		"plan_id": planID, "intent_hash": "sha256:" + strings.Repeat("c", 64),
		"tool_approval_id": toolID, "tool_hash": toolHash,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	// Read endpoints remain masked and complete.
	for _, path := range []string{
		"/api/v1/crypto-proofs/" + proofID,
		"/api/v1/crypto-proofs/" + proofID + "/findings",
		"/api/v1/crypto-proofs/" + proofID + "/plans",
		"/api/v1/crypto-proofs/" + proofID + "/transfers",
		"/api/v1/crypto-proofs/" + proofID + "/status",
		"/api/v1/engagements/" + env.engRow.ID + "/crypto-proofs",
	} {
		resp, data = env.do(http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, path+": "+string(data))
		require.NotContains(t, string(data), cryptoAPIRawKey, path)
	}
}

func TestRawEvidenceRequiresScopeAndAudits(t *testing.T) {
	env := newCryptoAPIServer(t)
	raw := []byte("secret-key-raw-evidence-0123456789abcdef")
	cap := env.seedEvidenceCapture(raw)

	resp, data := env.do(http.MethodGet, "/api/v1/evidence/"+cap.ID+"/raw", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.NotContains(t, string(data), string(raw))
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	logs, err := env.st.ListEvidenceAccessLogs(env.ctx, cap.ID)
	require.NoError(t, err)
	denied := 0
	for _, row := range logs {
		if row.Action == domain.EvidenceAccessRawRead && !row.Allowed {
			denied++
		}
	}
	require.GreaterOrEqual(t, denied, 1, "denied raw read must be audited")

	env.grantExemption(cap.ID, domain.EvidenceScopeUI)
	resp, data = env.do(http.MethodGet, "/api/v1/evidence/"+cap.ID+"/raw?purpose=ui_reveal", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, string(raw), string(data))
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	require.Equal(t, "application/octet-stream", resp.Header.Get("Content-Type"))
	logs, err = env.st.ListEvidenceAccessLogs(env.ctx, cap.ID)
	require.NoError(t, err)
	allowed := 0
	for _, row := range logs {
		if row.Action == domain.EvidenceAccessRawRead && row.Allowed &&
			row.Purpose == string(evidence.PurposeUIReveal) {
			allowed++
		}
	}
	require.Equal(t, 1, allowed)
	for _, row := range logs {
		require.NotContains(t, row.Reason, string(raw))
	}

	// Missing purpose and unknown purpose fail closed and are audited denied.
	resp, data = env.do(http.MethodGet, "/api/v1/evidence/"+cap.ID+"/raw", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodGet, "/api/v1/evidence/"+cap.ID+"/raw?purpose=bogus", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.NotContains(t, string(data), string(raw))

	// Scoped token without evidence_raw:read remains forbidden even with an
	// active exemption.
	resp, data = env.doToken(env.noPermTkn, http.MethodGet, "/api/v1/evidence/"+cap.ID+"/raw?purpose=ui_reveal", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.NotContains(t, string(data), string(raw))

	// Scoped evidence_raw:read token is allowed only with the matching scope.
	resp, data = env.doToken(env.rawToken, http.MethodGet, "/api/v1/evidence/"+cap.ID+"/raw?purpose=ui_reveal", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, string(raw), string(data))

	resp, data = env.do(http.MethodGet, "/api/v1/evidence/ev_missing/raw", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.NotContains(t, string(data), string(raw))
}

func TestCryptoAPIAuthOwnershipAndStrictJSON(t *testing.T) {
	env := newCryptoAPIServer(t)

	resp, data := env.doToken("", http.MethodGet, "/api/v1/crypto-proofs/missing", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	resp, data = env.doToken("", http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-proofs", map[string]any{})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))

	resp, data = env.doToken(env.noPermTkn, http.MethodGet, "/api/v1/crypto-proofs/missing", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	resp, data = env.doToken(env.readToken, http.MethodGet, "/api/v1/crypto-proofs/missing", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.doToken(env.readToken, http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-proofs", map[string]any{
		"kind": "lab_sweep", "chain": "evm", "source_kind": "lab",
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))

	// Scoped evidence:read token may list engagement evidence metadata but is
	// denied crypto proof/settings/config routes (default deny).
	resp, data = env.doToken(env.evidenceRd, http.MethodGet, "/api/v1/engagements/"+env.engRow.ID+"/evidence", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), cryptoAPIRawKey)
	for _, path := range []string{
		"/api/v1/crypto-proofs/missing",
		"/api/v1/settings/crypto",
		"/api/v1/engagements/" + env.engRow.ID + "/crypto-config",
		"/api/v1/crypto/capabilities?engagement_id=" + env.engRow.ID,
	} {
		resp, data = env.doToken(env.evidenceRd, http.MethodGet, path, nil)
		require.Equal(t, http.StatusForbidden, resp.StatusCode, path+": "+string(data))
	}

	// crypto:read token may read settings/config/capabilities but cannot write;
	// crypto:write token may update settings without the confirm phrase when
	// disabling mainnet.
	for _, path := range []string{
		"/api/v1/settings/crypto",
		"/api/v1/engagements/" + env.engRow.ID + "/crypto-config",
		"/api/v1/engagements/" + env.engRow.ID + "/crypto-destinations",
		"/api/v1/crypto/capabilities?engagement_id=" + env.engRow.ID,
	} {
		resp, data = env.doToken(env.readToken, http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, path+": "+string(data))
	}
	resp, data = env.doToken(env.readToken, http.MethodPut, "/api/v1/settings/crypto", map[string]any{"mainnet_enabled": false})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	resp, data = env.doToken(env.readToken, http.MethodPut, "/api/v1/engagements/"+env.engRow.ID+"/crypto-config", map[string]any{"default_network": "lab_local"})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	resp, data = env.doToken(env.writeToken, http.MethodPut, "/api/v1/settings/crypto", map[string]any{"mainnet_enabled": false})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.doToken(env.writeToken, http.MethodPut, "/api/v1/engagements/"+env.engRow.ID+"/crypto-config", map[string]any{"default_network": "lab_local"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Strict JSON: unknown/actor fields and malformed bodies are rejected.
	resp, data = env.doRaw(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-proofs", env.token,
		`{"kind":"lab_sweep","chain":"evm","source_kind":"lab","actor":"forged"}`)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.doRaw(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-proofs", env.token, `{"kind":`)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/eng-missing/crypto-proofs", map[string]any{
		"kind": "lab_sweep", "chain": "evm", "source_kind": "lab",
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Invalid enum values and missing required fields return 400.
	for _, body := range []map[string]any{
		{"kind": "bogus", "chain": "evm", "source_kind": "lab"},
		{"kind": "lab_sweep", "chain": "cosmos", "source_kind": "lab"},
		{"kind": "lab_sweep", "chain": "evm", "source_kind": "bogus"},
		{"kind": "lab_sweep", "chain": "evm"},
	} {
		resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-proofs", body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	}

	// Cross-engagement finding/destination references fail closed.
	otherEng := domain.Engagement{
		ID: "eng-crypto-api-other", Name: "Other", Client: "owner",
		ContractRef: "CTR-OTHER", AuthorizedBy: "owner",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab,
		ValidFrom:   env.now.Add(-time.Hour), ValidTo: env.now.Add(24 * time.Hour),
		CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateEngagement(env.ctx, otherEng))
	otherRaw := []byte("other-key-material-0123456789abcdef")
	otherSum := sha256.Sum256(otherRaw)
	otherFP := hex.EncodeToString(otherSum[:])
	otherCap, err := env.ev.Capture(env.ctx, evidence.CaptureRequest{
		EngagementID: otherEng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: string(domain.KeyFormatEVMPrivateKey),
		Chain: string(domain.ChainEVM), Address: cryptoAPIFromAddress,
		Source: "other", SourceRef: "https://target.example/other",
		Data: otherRaw, KeyFingerprint: otherFP,
		ProvenanceJSON: json.RawMessage(`{}`), CapturedBy: "operator",
	})
	require.NoError(t, err)
	otherFinding := domain.CryptoWalletFinding{
		ID: "find-other-1", EngagementID: otherEng.ID, EvidenceID: otherCap.ID,
		SourceKind: domain.SourceLab, SourceRef: "https://target.example/other",
		Format: domain.KeyFormatEVMPrivateKey, Chain: domain.ChainEVM,
		Address: cryptoAPIFromAddress, KeyFingerprint: otherFP,
		RawSHA256: otherCap.PlaintextSHA256, MaskedPreview: otherCap.MaskedPreview,
		Confidence: 1, Validated: true, ProvenanceJSON: `{}`, CreatedAt: env.now,
	}
	require.NoError(t, env.st.UpsertCryptoWalletFinding(env.ctx, otherFinding))
	otherDest := domain.CryptoDestination{
		ID: "dst-other-1", EngagementID: otherEng.ID, Chain: domain.ChainEVM,
		Address: cryptoAPISecondTo, Label: "other", RegisteredBy: "operator", CreatedAt: env.now,
	}
	require.NoError(t, env.st.CreateCryptoDestination(env.ctx, otherDest))

	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-proofs", map[string]any{
		"kind": "lab_sweep", "chain": "evm", "source_kind": "lab", "destination_id": otherDest.ID,
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-proofs", map[string]any{
		"kind": "lab_sweep", "chain": "evm", "source_kind": "lab", "key_finding_id": otherFinding.ID,
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))

	// Empty list for the other engagement; primary list scoped by engagement.
	created := env.createProofViaAPI()
	proofID := fmt.Sprint(created["proof_id"])
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+otherEng.ID+"/crypto-proofs", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	otherList := mustJSONBody(t, data)["data"].([]any)
	require.Empty(t, otherList)
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+env.engRow.ID+"/crypto-proofs", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotEmpty(t, mustJSONBody(t, data)["data"].([]any))

	// Unknown fields on approve/execute/waiver and missing proofs.
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/v1/crypto-proofs/" + proofID + "/approve", `{"tool_approval_id":"a","tool_hash":"h","intent_hash":"i","actor":"x"}`},
		{"/api/v1/crypto-proofs/" + proofID + "/execute", `{"action":"execute","actor":"x"}`},
		{"/api/v1/crypto-proofs/" + proofID + "/waiver", `{"reason":"owner waived this proof","actor":"x"}`},
	} {
		resp, data = env.doRaw(http.MethodPost, tc.path, env.token, tc.body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, tc.path+": "+string(data))
	}
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/api/v1/crypto-proofs/missing/preview", nil},
		{http.MethodPost, "/api/v1/crypto-proofs/missing/approvals", map[string]any{}},
		{http.MethodPost, "/api/v1/crypto-proofs/missing/approve", map[string]any{"tool_approval_id": "a", "tool_hash": "h", "intent_hash": "i"}},
		{http.MethodPost, "/api/v1/crypto-proofs/missing/execute", map[string]any{}},
		{http.MethodPost, "/api/v1/crypto-proofs/missing/verify", map[string]any{}},
		{http.MethodPost, "/api/v1/crypto-proofs/missing/waiver", map[string]any{"reason": "owner waived missing proof"}},
		{http.MethodGet, "/api/v1/crypto-proofs/missing", nil},
		{http.MethodGet, "/api/v1/crypto-proofs/missing/findings", nil},
		{http.MethodGet, "/api/v1/crypto-proofs/missing/plans", nil},
		{http.MethodGet, "/api/v1/crypto-proofs/missing/transfers", nil},
		{http.MethodGet, "/api/v1/crypto-proofs/missing/status", nil},
	} {
		resp, data = env.do(tc.method, tc.path, tc.body)
		require.Equal(t, http.StatusNotFound, resp.StatusCode, tc.path+": "+string(data))
	}
}

func TestCryptoAPISignOnlyPreviewNoBroadcast(t *testing.T) {
	env := newCryptoAPIServer(t)

	created := env.createProofViaAPI()
	proofID := fmt.Sprint(created["proof_id"])
	resp, data := env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/preview/sign", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Contains(t, string(data), "crypto_proof_not_ready")

	preview := env.previewProofViaAPI(proofID)
	planID := fmt.Sprint(preview["plan_id"])
	require.NotEmpty(t, planID)
	require.Equal(t, 0, env.adapter.broadcastCalls)

	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/preview/sign", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	signed := mustJSONBody(t, data)
	require.Equal(t, true, signed["sign_only"])
	require.Equal(t, true, signed["dry_run"])
	transferState := signed["transfer_state"].(map[string]any)
	require.Equal(t, "signed", transferState["status"])
	require.Equal(t, "dry_run", transferState["skip_reason"])
	require.Empty(t, transferState["tx_hash"])
	transferID := fmt.Sprint(signed["transfer_id"])
	require.NotEmpty(t, transferID)
	require.Equal(t, 1, env.adapter.signCalls)
	require.Equal(t, 0, env.adapter.broadcastCalls, "sign-only preview must never broadcast")

	stored, err := env.st.GetCryptoTransfer(env.ctx, transferID)
	require.NoError(t, err)
	require.Equal(t, domain.TransferSigned, stored.Status)
	require.Equal(t, "dry_run", stored.SkipReason)
	require.Empty(t, stored.TxHash)
	require.NotEmpty(t, stored.EvidenceID)
	require.NotEmpty(t, stored.SignedTxSHA256)

	// Repeated sign-only preview is idempotent and uses the existing dry-run.
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/preview", map[string]any{"sign_only": true})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	again := mustJSONBody(t, data)
	require.Equal(t, transferID, fmt.Sprint(again["transfer_id"]))
	require.Equal(t, 1, env.adapter.signCalls)
	require.Equal(t, 0, env.adapter.broadcastCalls)

	// Once approved, normal preview is rejected before any RPC/plan creation.
	approvedID, _, _, _, _ := env.approvedLabProofViaAPI()
	plansBefore, err := env.st.ListCryptoSweepPlansByProofRun(env.ctx, approvedID)
	require.NoError(t, err)
	inspectBefore := env.adapter.inspectCalls
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+approvedID+"/preview", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Contains(t, string(data), "crypto_proof_not_editable")
	plansAfter, err := env.st.ListCryptoSweepPlansByProofRun(env.ctx, approvedID)
	require.NoError(t, err)
	require.Len(t, plansAfter, len(plansBefore), "rejected preview must not create an orphan plan")
	require.Equal(t, inspectBefore, env.adapter.inspectCalls, "rejected preview must not issue RPC inspection")
}

func TestMainnetExecuteRequiresTwoApprovals(t *testing.T) {
	env := newCryptoAPIServer(t)

	// Mainnet is rejected on proof creation while disabled.
	resp, data := env.do(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-proofs", map[string]any{
		"kind": "live_sweep", "chain": "evm", "network": "mainnet", "source_kind": "lab",
		"destination_id": env.dest.ID,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Contains(t, string(data), "crypto_mainnet_disabled")

	cfg, err := env.st.GetCryptoProofConfig(env.ctx, env.engRow.ID)
	require.NoError(t, err)
	cfg.MainnetEnabled = true
	cfg.UpdatedAt = env.now
	require.NoError(t, env.st.UpsertCryptoProofConfig(env.ctx, *cfg))

	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-proofs", map[string]any{
		"kind": "live_sweep", "chain": "evm", "network": "mainnet", "source_kind": "lab",
		"destination_id": env.dest.ID,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))

	proofID := "proof-mainnet-two-key"
	intent := "sha256:" + strings.Repeat("a", 64)
	planHash := "sha256:" + strings.Repeat("b", 64)
	toolHashA := "sha256:" + strings.Repeat("d", 64)
	impactHashA := "sha256:" + strings.Repeat("e", 64)
	proof := domain.CryptoProofRun{
		ID: proofID, EngagementID: env.engRow.ID, Kind: domain.ProofLiveSweep,
		Status: domain.ProofApproved, Chain: domain.ChainEVM, Network: domain.NetworkMainnet,
		SourceKind: domain.SourceLab, SourceRef: "lab-1",
		KeyFindingID: env.finding.ID, WalletAddress: cryptoAPIFromAddress,
		DestinationID: env.dest.ID, DestinationAddress: env.dest.Address,
		LabProofRunID: "lab-proof-1", IntentHash: intent, PlanHash: planHash,
		ResultJSON: "{}",
		CreatedBy:  "operator", ApprovedBy: "operator", CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateCryptoProofRun(env.ctx, proof))
	seedConsumed := func(id string, kind domain.ApprovalKind, hash string) {
		t.Helper()
		_, rerr := env.approvals.Request(env.ctx, approval.RequestInput{
			ID: id, EngagementID: env.engRow.ID, ApprovalKind: kind,
			Description: "mainnet api approval", Risk: "critical",
			ProposedActionJSON: "{}", InvocationHash: hash,
		})
		require.NoError(t, rerr)
		_, derr := env.approvals.Decide(env.ctx, id, domain.ApprovalApproved, "owner approved")
		require.NoError(t, derr)
		_, cerr := env.approvals.Consume(env.ctx, id, hash, "operator", "crypto_proof:"+id)
		require.NoError(t, cerr)
	}
	seedApprovedOnly := func(id string, kind domain.ApprovalKind, hash string) {
		t.Helper()
		_, rerr := env.approvals.Request(env.ctx, approval.RequestInput{
			ID: id, EngagementID: env.engRow.ID, ApprovalKind: kind,
			Description: "unconsumed approval", Risk: "critical",
			ProposedActionJSON: "{}", InvocationHash: hash,
		})
		require.NoError(t, rerr)
		_, derr := env.approvals.Decide(env.ctx, id, domain.ApprovalApproved, "owner approved")
		require.NoError(t, derr)
	}
	setResult := func(toolID, toolHash, impactID, impactHash string) {
		t.Helper()
		obj := map[string]any{
			"approval_tool_id": toolID, "tool_approval_hash": toolHash,
		}
		if impactID != "" || impactHash != "" {
			obj["approval_confirmation_id"] = impactID
			obj["impact_approval_hash"] = impactHash
		}
		data, merr := json.Marshal(obj)
		require.NoError(t, merr)
		proof.ResultJSON = string(data)
		proof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, proof))
	}
	execute := func() (*http.Response, []byte) {
		t.Helper()
		return env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/execute", map[string]any{
			"intent_hash": intent,
		})
	}

	// A real consumed tool_invocation approval without impact_confirmation is
	// rejected for live mainnet.
	seedConsumed("appr-tool-only", domain.ApprovalKindToolInvocation, toolHashA)
	setResult("appr-tool-only", toolHashA, "", "")
	resp, data = execute()
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Contains(t, string(data), "crypto_impact_confirmation_required")

	// Fabricated approval IDs not present in the DB fail closed.
	setResult("appr-missing-tool", toolHashA, "appr-missing-impact", impactHashA)
	resp, data = execute()
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Contains(t, string(data), "crypto_tool_approval_required")

	// Same approval id used for both kinds fails closed after the tool record
	// validates.
	setResult("appr-tool-only", toolHashA, "appr-tool-only", toolHashA)
	resp, data = execute()
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Contains(t, string(data), "crypto_approval_mismatch")

	// Approved-but-unconsumed impact approval fails closed.
	seedApprovedOnly("appr-impact-unconsumed", domain.ApprovalKindImpactConfirmation, impactHashA)
	setResult("appr-tool-only", toolHashA, "appr-impact-unconsumed", impactHashA)
	resp, data = execute()
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "approval_consumed")

	// Unconsumed tool approval fails closed too.
	seedApprovedOnly("appr-tool-unconsumed", domain.ApprovalKindToolInvocation, toolHashA)
	setResult("appr-tool-unconsumed", toolHashA, "", "")
	resp, data = execute()
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	// Distinct, approved and consumed impact_confirmation + tool_invocation
	// approvals allow execute; replay of execute is idempotent.
	toolHashB := "sha256:" + strings.Repeat("f", 64)
	impactHashB := "sha256:" + strings.Repeat("1", 64)
	seedConsumed("appr-tool-mainnet", domain.ApprovalKindToolInvocation, toolHashB)
	seedConsumed("appr-impact-mainnet", domain.ApprovalKindImpactConfirmation, impactHashB)
	setResult("appr-tool-mainnet", toolHashB, "appr-impact-mainnet", impactHashB)
	resp, data = execute()
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	firstJob := fmt.Sprint(mustJSONBody(t, data)["job_id"])
	require.NotEmpty(t, firstJob)
	resp, data = execute()
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, firstJob, fmt.Sprint(mustJSONBody(t, data)["job_id"]))
	require.Equal(t, 1, env.st.JobCountByKind(env.ctx, engine.JobKindCryptoProof))
}

func TestSettingsMainnetConfirmationAndNoSecrets(t *testing.T) {
	env := newCryptoAPIServer(t)

	resp, data := env.do(http.MethodGet, "/api/v1/settings/crypto", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	settings := mustJSONBody(t, data)
	require.Equal(t, "lab_local", settings["default_network"])
	require.Equal(t, false, settings["mainnet_enabled"])
	require.NotNil(t, settings["caps"])
	require.NotContains(t, string(data), cryptoAPIOperatorSecret)

	resp, data = env.do(http.MethodPut, "/api/v1/settings/crypto", map[string]any{"mainnet_enabled": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Contains(t, string(data), "crypto_mainnet_confirmation_required")

	resp, data = env.do(http.MethodPut, "/api/v1/settings/crypto", map[string]any{
		"mainnet_enabled": true, "confirm_mainnet": "wrong phrase",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	resp, data = env.doRaw(http.MethodPut, "/api/v1/settings/crypto", env.token,
		`{"mainnet_enabled":true,"confirm_mainnet":"`+cryptoAPIMainnetConfirm+`","secret":"`+cryptoAPIOperatorSecret+`"}`)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	resp, data = env.do(http.MethodPut, "/api/v1/settings/crypto", map[string]any{
		"mainnet_enabled": true, "confirm_mainnet": cryptoAPIMainnetConfirm,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := mustJSONBody(t, data)
	require.Equal(t, true, updated["mainnet_enabled"])
	require.NotContains(t, string(data), cryptoAPIOperatorSecret)

	resp, data = env.do(http.MethodGet, "/api/v1/settings/crypto", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, true, mustJSONBody(t, data)["mainnet_enabled"])

	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: "crypto_settings_updated", Limit: 50})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	foundConfirm := false
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, cryptoAPIOperatorSecret)
		if strings.Contains(ev.PayloadJSON, `"mainnet_enabled":true`) {
			foundConfirm = true
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			require.Equal(t, "operator", payload["actor"])
			require.Equal(t, true, payload["mainnet_confirmed"])
		}
	}
	require.True(t, foundConfirm, "mainnet enablement must be audited")

	// Enabling mainnet synchronizes existing engagement config flags.
	cfgRow, err := env.st.GetCryptoProofConfig(env.ctx, env.engRow.ID)
	require.NoError(t, err)
	require.True(t, cfgRow.MainnetEnabled)

	// RPC reference values are masked in crypto-config responses and audits.
	resp, data = env.do(http.MethodPut, "/api/v1/engagements/"+env.engRow.ID+"/crypto-config", map[string]any{
		"rpc_endpoints": []map[string]any{{
			"chain": "evm", "network": "lab_local", "kind": "execution",
			"url_ref": "vault:RAW_RPC_REF_SENTINEL_9a7b",
		}},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "RAW_RPC_REF_SENTINEL_9a7b")
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+env.engRow.ID+"/crypto-config", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "RAW_RPC_REF_SENTINEL_9a7b")
	require.NotContains(t, string(data), cryptoAPIOperatorSecret)
	events, err = env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: "crypto_config_updated", Limit: 50})
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "RAW_RPC_REF_SENTINEL_9a7b")
	}
}

func TestDestinationCRUDValidation(t *testing.T) {
	env := newCryptoAPIServer(t)

	resp, data := env.do(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-destinations", map[string]any{
		"chain": "evm", "address": cryptoAPISecondTo, "label": "second custody",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := mustJSONBody(t, data)
	destID := fmt.Sprint(created["id"])
	require.NotEmpty(t, destID)
	require.Equal(t, "operator", created["registered_by"], "actor must be derived server-side")
	require.Equal(t, cryptoAPISecondTo, created["address"])

	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+env.engRow.ID+"/crypto-destinations", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	rows := mustJSONBody(t, data)["data"].([]any)
	require.GreaterOrEqual(t, len(rows), 2)

	// Validation and strict JSON.
	for _, body := range []map[string]any{
		{"chain": "cosmos", "address": cryptoAPISecondTo},
		{"chain": "evm", "address": "not-an-address"},
		{"chain": "evm", "address": "0x0000000000000000000000000000000000000000"},
		{"chain": "solana", "address": "0OIl"},
		{"chain": "solana", "address": "short"},
		{"chain": "bitcoin", "address": "not-a-bitcoin-address"},
		{"chain": "evm", "address": cryptoAPISecondTo, "registered_by": "spoofed"},
	} {
		resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-destinations", body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	}
	// Real Solana base58 pubkey and Bitcoin addresses pass chain-specific
	// validation.
	for _, valid := range []map[string]any{
		{"chain": "solana", "address": "11111111111111111111111111111111", "label": "sol custody"},
		{"chain": "bitcoin", "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "label": "btc custody"},
	} {
		resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-destinations", valid)
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	}
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-destinations", map[string]any{
		"chain": "evm", "address": cryptoAPISecondTo, "label": "duplicate",
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	// Cross-engagement deletion is rejected.
	otherEng := domain.Engagement{
		ID: "eng-crypto-dest-other", Name: "Other", Client: "owner",
		ContractRef: "CTR-OTHER", AuthorizedBy: "owner",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab,
		ValidFrom:   env.now.Add(-time.Hour), ValidTo: env.now.Add(24 * time.Hour),
		CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateEngagement(env.ctx, otherEng))
	other := domain.CryptoDestination{
		ID: "dst-other", EngagementID: otherEng.ID, Chain: domain.ChainEVM,
		Address: "0x00000000000000000000000000000000000000cc",
		Label:   "other", RegisteredBy: "operator", CreatedAt: env.now,
	}
	require.NoError(t, env.st.CreateCryptoDestination(env.ctx, other))
	resp, data = env.do(http.MethodDelete, "/api/v1/engagements/"+env.engRow.ID+"/crypto-destinations/"+other.ID, nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodDelete, "/api/v1/engagements/"+env.engRow.ID+"/crypto-destinations/missing", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Delete by path and by collection query both revoke.
	resp, data = env.do(http.MethodDelete, "/api/v1/engagements/"+env.engRow.ID+"/crypto-destinations/"+destID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	revoked := mustJSONBody(t, data)
	require.NotEmpty(t, revoked["revoked_at"])
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+env.engRow.ID+"/crypto-destinations", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	for _, row := range mustJSONBody(t, data)["data"].([]any) {
		require.NotEqual(t, destID, row.(map[string]any)["id"])
	}

	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-destinations", map[string]any{
		"chain": "evm", "address": cryptoAPISecondTo, "label": "third",
	})
	// The duplicate address was revoked above, so re-registering succeeds.
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	secondID := fmt.Sprint(mustJSONBody(t, data)["id"])
	resp, data = env.do(http.MethodDelete, "/api/v1/engagements/"+env.engRow.ID+"/crypto-destinations?destination_id="+secondID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Destination cap enforcement.
	resp, data = env.do(http.MethodPut, "/api/v1/engagements/"+env.engRow.ID+"/crypto-config", map[string]any{
		"caps": map[string]any{"max_destinations_per_engagement": 1},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+env.engRow.ID+"/crypto-destinations", map[string]any{
		"chain": "evm", "address": "0x00000000000000000000000000000000000000dd", "label": "over cap",
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Contains(t, string(data), "crypto_caps_exceeded")
}

func TestCapabilitiesEndpoint(t *testing.T) {
	env := newCryptoAPIServer(t)
	now := env.now
	for _, c := range []domain.CryptoCapability{
		{ID: "cap1", EngagementID: env.engRow.ID, Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
			Capability: "rpc", Status: domain.CapabilityAvailable, Reason: "", DetailJSON: "{}", CheckedAt: now},
		{ID: "cap2", EngagementID: env.engRow.ID, Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
			Capability: "signer", Status: domain.CapabilityUnavailable, Reason: "capability_unavailable:signer_unavailable", DetailJSON: "{}", CheckedAt: now},
		{ID: "cap3", EngagementID: env.engRow.ID, Chain: domain.ChainSolana, Network: domain.NetworkLabLocal,
			Capability: "token2022", Status: domain.CapabilitySkipped, Reason: "skipped:token2022_unsupported", DetailJSON: "{}", CheckedAt: now},
	} {
		require.NoError(t, env.st.UpsertCryptoCapability(env.ctx, c))
	}

	resp, data := env.do(http.MethodGet, "/api/v1/crypto/capabilities?engagement_id="+env.engRow.ID+"&chain=evm&network=lab_local", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	out := mustJSONBody(t, data)
	rows := out["data"].([]any)
	require.Len(t, rows, 2)
	skipped := out["skipped"].([]any)
	require.Len(t, skipped, 1)
	require.NotEmpty(t, out["registry"])

	resp, data = env.do(http.MethodGet, "/api/v1/crypto/capabilities?engagement_id="+env.engRow.ID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Len(t, mustJSONBody(t, data)["data"].([]any), 3)

	resp, data = env.do(http.MethodGet, "/api/v1/crypto/capabilities", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodGet, "/api/v1/crypto/capabilities?engagement_id="+env.engRow.ID+"&chain=cosmos", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodGet, "/api/v1/crypto/capabilities?engagement_id="+env.engRow.ID+"&network=bogus", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodGet, "/api/v1/crypto/capabilities?engagement_id=missing", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.NotContains(t, string(data), cryptoAPIOperatorSecret)
}

func TestEvidenceListMasksRaw(t *testing.T) {
	env := newCryptoAPIServer(t)
	raw := "CRYPTO_RAW_TARGET_EVIDENCE_SENTINEL_e41c9b7a6d5f"
	cap := env.seedEvidenceCapture([]byte(raw))

	resp, data := env.do(http.MethodGet, "/api/v1/engagements/"+env.engRow.ID+"/evidence", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), raw)
	list := mustJSONBody(t, data)
	rows := list["data"].([]any)
	require.NotEmpty(t, rows)
	found := false
	for _, item := range rows {
		row := item.(map[string]any)
		if row["id"] == cap.ID {
			found = true
			require.NotEmpty(t, row["masked_preview"])
			require.Equal(t, true, row["raw_available"])
		}
	}
	require.True(t, found)

	resp, data = env.do(http.MethodGet, "/api/v1/evidence/"+cap.ID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), raw)
	meta := mustJSONBody(t, data)
	require.Equal(t, cap.ID, meta["id"])
	require.NotEmpty(t, meta["masked_preview"])
	require.Equal(t, true, meta["raw_available"])

	resp, data = env.do(http.MethodGet, "/api/v1/evidence/"+cap.ID+"/raw", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.NotContains(t, string(data), raw)

	resp, data = env.do(http.MethodGet, "/api/v1/engagements/eng-missing/evidence", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestAPIErrorNoSecrets(t *testing.T) {
	env := newCryptoAPIServer(t)

	// Adapter error containing target raw evidence and operator secret is
	// mapped to a static envelope without echoing internal details.
	env.adapter.inspectErr = errors.New("leaked " + cryptoAPIRawKey + " and " + cryptoAPIOperatorSecret)
	created := env.createProofViaAPI()
	proofID := fmt.Sprint(created["proof_id"])
	resp, data := env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/preview", nil)
	require.GreaterOrEqual(t, resp.StatusCode, 400)
	require.NotContains(t, string(data), cryptoAPIRawKey)
	require.NotContains(t, string(data), cryptoAPIOperatorSecret)
	require.NotContains(t, string(data), "leaked")
	env.adapter.inspectErr = nil

	// Raw evidence denials never echo raw bytes.
	rawCap := env.seedEvidenceCapture([]byte("RAW_TARGET_ERROR_SENTINEL_7b6a5c4d"))
	resp, data = env.do(http.MethodGet, "/api/v1/evidence/"+rawCap.ID+"/raw?purpose=ui_reveal", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "RAW_TARGET_ERROR_SENTINEL_7b6a5c4d")

	// Waiver validation and unknown fields never echo input secrets.
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/waiver", map[string]any{
		"reason": cryptoAPIOperatorSecret,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), cryptoAPIOperatorSecret)
	resp, data = env.doRaw(http.MethodPost, "/api/v1/crypto-proofs/"+proofID+"/waiver", env.token,
		`{"reason":"valid waiver reason","unknown":"`+cryptoAPIOperatorSecret+`"}`)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), cryptoAPIOperatorSecret)

	// Proof views redact operator secrets even if a stored result contains one.
	proof := env.seedProofRun("proof-secret-view", domain.NetworkLabLocal, domain.ProofRequested)
	proof.ResultJSON = `{"note":"` + cryptoAPIOperatorSecret + `","ok":"visible"}`
	proof.UpdatedAt = env.now
	require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, proof))
	resp, data = env.do(http.MethodGet, "/api/v1/crypto-proofs/"+proof.ID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), cryptoAPIOperatorSecret)

	// Settings errors are static and do not echo unmatched payloads.
	resp, data = env.doRaw(http.MethodPut, "/api/v1/settings/crypto", env.token,
		`{"caps":{"bogus_field":"`+cryptoAPIOperatorSecret+`"}}`)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), cryptoAPIOperatorSecret)
}

func TestCryptoAPIWaiverAndVerifyEnqueue(t *testing.T) {
	env := newCryptoAPIServer(t)

	// Verify requires broadcast/verified status and is idempotently enqueued.
	resp, data := env.do(http.MethodPost, "/api/v1/crypto-proofs/proof-not-broadcast/verify", map[string]any{})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	notBroadcast := env.seedProofRun("proof-not-broadcast", domain.NetworkLabLocal, domain.ProofPreviewed)
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+notBroadcast.ID+"/verify", map[string]any{})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	proof := env.seedProofRun("proof-broadcast", domain.NetworkLabLocal, domain.ProofBroadcast)
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proof.ID+"/verify", map[string]any{})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	firstJob := fmt.Sprint(mustJSONBody(t, data)["job_id"])
	require.NotEmpty(t, firstJob)
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+proof.ID+"/verify", map[string]any{})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, firstJob, fmt.Sprint(mustJSONBody(t, data)["job_id"]))
	require.Equal(t, 1, env.st.JobCountByKind(env.ctx, engine.JobKindCryptoProof))

	// Waiver validates reason length and marks waived without faking verify.
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+notBroadcast.ID+"/waiver", map[string]any{"reason": "too short"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+notBroadcast.ID+"/waiver", map[string]any{
		"reason": "owner waived proof due to unavailable lab capability",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	waived := mustJSONBody(t, data)
	require.Equal(t, "waived", waived["status"])
	require.Empty(t, waived["verifier_status"])
	require.NotEqual(t, "verified", waived["status"])
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: "crypto_sweep_skipped", Limit: 50})
	require.NoError(t, err)
	require.NotEmpty(t, events)

	// Verified proof cannot be waived.
	verified := env.seedProofRun("proof-verified", domain.NetworkLabLocal, domain.ProofVerified)
	resp, data = env.do(http.MethodPost, "/api/v1/crypto-proofs/"+verified.ID+"/waiver", map[string]any{
		"reason": "trying to waive a verified proof",
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
}

func TestCryptoConfigValidationAndPersistence(t *testing.T) {
	env := newCryptoAPIServer(t)

	resp, data := env.do(http.MethodGet, "/api/v1/engagements/"+env.engRow.ID+"/crypto-config", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	cfg := mustJSONBody(t, data)
	require.Equal(t, "lab_local", cfg["default_network"])
	require.Equal(t, false, cfg["mainnet_enabled"])
	_, hasSalt := cfg["fingerprint_salt"]
	require.False(t, hasSalt, "fingerprint salt must never be returned")

	resp, data = env.do(http.MethodPut, "/api/v1/engagements/"+env.engRow.ID+"/crypto-config", map[string]any{
		"default_network": "testnet",
		"token_allowlist": []string{"0x00000000000000000000000000000000000000bb"},
		"caps":            map[string]any{"max_transfers_per_plan": 5},
		"rpc_endpoints": []map[string]any{{
			"chain": "evm", "network": "testnet", "kind": "execution",
			"url_ref": "vault:testnet-evm-exec", "expected_chain_id": "11155111",
		}},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "vault:testnet-evm-exec")
	updated := mustJSONBody(t, data)
	require.Equal(t, "testnet", updated["default_network"])
	caps := updated["caps"].(map[string]any)
	require.Equal(t, float64(5), caps["max_transfers_per_plan"])
	require.Len(t, updated["rpc_endpoints"].([]any), 1)

	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+env.engRow.ID+"/crypto-config", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "vault:testnet-evm-exec")
	reloaded := mustJSONBody(t, data)
	require.Equal(t, "testnet", reloaded["default_network"])
	require.Equal(t, float64(5), reloaded["caps"].(map[string]any)["max_transfers_per_plan"])

	for _, tc := range []struct {
		body   map[string]any
		status int
	}{
		{map[string]any{"default_network": "mainnet"}, http.StatusBadRequest},
		{map[string]any{"default_network": "bogus"}, http.StatusBadRequest},
		{map[string]any{"caps": map[string]any{"max_transfers_per_plan": -1}}, http.StatusBadRequest},
		{map[string]any{"token_allowlist": []string{""}}, http.StatusBadRequest},
		{map[string]any{"rpc_endpoints": []map[string]any{{"chain": "evm", "network": "lab_local", "kind": "execution", "url_ref": "http://127.0.0.1:8545"}}}, http.StatusBadRequest},
		{map[string]any{"rpc_endpoints": []map[string]any{{"chain": "evm", "network": "lab_local", "kind": "bogus", "url_ref": "vault:x"}}}, http.StatusBadRequest},
		{map[string]any{"rpc_endpoints": []map[string]any{{"chain": "evm", "network": "mainnet", "kind": "execution", "url_ref": "vault:x"}}}, http.StatusConflict},
		{map[string]any{"mainnet_enabled": true}, http.StatusBadRequest},
	} {
		resp, data = env.do(http.MethodPut, "/api/v1/engagements/"+env.engRow.ID+"/crypto-config", tc.body)
		require.Equal(t, tc.status, resp.StatusCode, fmt.Sprintf("body=%v response=%s", tc.body, data))
	}
	resp, data = env.do(http.MethodPut, "/api/v1/engagements/missing/crypto-config", map[string]any{"default_network": "lab_local"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}
