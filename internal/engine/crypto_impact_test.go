package engine

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/campaign"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/platform"
	"pwnix/internal/platformapp"
	"pwnix/internal/policy"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const (
	cryptoTestRawKey    = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	cryptoTestWallet    = "0x4c0883a69102937d6231471b5dbb6204fe512961"
	cryptoTestDest      = "0x00000000000000000000000000000000000000aa"
	cryptoTestArtifact  = "artifact-key-1"
	cryptoTestRedaction = "[REDACTED]"
)

var cryptoTestNow = time.Date(2026, 12, 21, 11, 0, 0, 0, time.UTC)

func newCryptoEngine(t *testing.T) (*Engine, *store.Store, domain.Engagement) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := cryptoTestNow
	eng := domain.Engagement{
		ID: "eng-crypto-1", Name: "Crypto Impact", Client: "owner",
		ContractRef: "CTR-CRYPTO-1", AuthorizedBy: "owner",
		Status:    domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-crypto-1", EngagementID: eng.ID, Type: domain.ScopeDomain,
		Value: "target.example", Note: "owner authorized scope", CreatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: eng.ID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{policy.PackCrypto},
		CapsJSON:          "{}", UpdatedAt: now,
	}))
	q := queue.NewSQLite(st.DB(), queue.WithClock(func() time.Time { return now }))
	red := vault.NewRedactor()
	red.AddSecret(cryptoTestRawKey)
	e := New(Config{
		Store: st, Queue: q, Now: func() time.Time { return now },
		WorkerID: "crypto-test-worker", Redactor: red,
	})
	return e, st, eng
}

func bindCryptoProofNode(t *testing.T, st *store.Store, proof *domain.CryptoProofRun, role string) *domain.Node {
	t.Helper()
	ctx := context.Background()
	run := domain.Run{
		ID: "run-" + uuid.NewString(), EngagementID: proof.EngagementID,
		Goal: "crypto proof", Origin: domain.OriginSupervisor, Status: domain.RunRunning,
		ModelRoutingJSON: "{}", CreatedAt: cryptoTestNow,
	}
	require.NoError(t, st.CreateRun(ctx, run))
	node := domain.Node{
		ID: "node-" + uuid.NewString(), RunID: run.ID, Type: domain.NodeAgent,
		AgentRole: role, Status: domain.NodeRunning, Title: "crypto worker",
		CreatedAt: cryptoTestNow, UpdatedAt: cryptoTestNow,
	}
	require.NoError(t, st.CreateNode(ctx, node))
	proof.RunID = run.ID
	proof.NodeID = node.ID
	proof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, *proof))
	return &node
}

func setCryptoProofNodeRole(t *testing.T, st *store.Store, proof *domain.CryptoProofRun, role string) {
	t.Helper()
	ctx := context.Background()
	node, err := st.GetNode(ctx, proof.NodeID)
	require.NoError(t, err)
	node.AgentRole = role
	node.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateNode(ctx, *node))
}

func seedProofRun(t *testing.T, st *store.Store, engagementID string, network impactproof.Network, status domain.CryptoProofStatus) domain.CryptoProofRun {
	t.Helper()
	now := cryptoTestNow
	proof := domain.CryptoProofRun{
		ID: "proof-" + uuid.NewString(), EngagementID: engagementID,
		Kind: domain.ProofLabSweep, Status: status,
		Chain: domain.ChainEVM, Network: domain.Network(network),
		SourceKind: domain.SourceAppArtifact, SourceRef: cryptoTestArtifact,
		CreatedBy: "operator", CreatedAt: now, UpdatedAt: now,
	}
	sum := sha256.Sum256([]byte(proof.ID))
	hash := "sha256:" + hex.EncodeToString(sum[:])
	switch status {
	case domain.ProofApproved, domain.ProofExecuting, domain.ProofBroadcast:
		proof.IntentHash = hash
		proof.PlanHash = hash
	case domain.ProofVerified:
		proof.IntentHash = hash
		proof.PlanHash = hash
		proof.VerifierStatus = "independent_rpc"
		proof.WalletAddress = cryptoTestWallet
	}
	if domain.Network(network) == domain.NetworkMainnet &&
		(status == domain.ProofApproved || status == domain.ProofExecuting || status == domain.ProofBroadcast || status == domain.ProofVerified) {
		proof.DestinationAddress = cryptoTestDest
		proof.LabProofRunID = "lab-proof-1"
		proof.ApprovedBy = "operator"
	}
	require.NoError(t, st.CreateCryptoProofRun(context.Background(), proof))
	return proof
}

func newCryptoEvidence(t *testing.T, st *store.Store) (*evidence.Service, *artifacts.Store) {
	t.Helper()
	dir := t.TempDir()
	nowFn := func() time.Time { return cryptoTestNow }
	sealer, err := secrets.New(bytes.Repeat([]byte{0x64}, 32))
	require.NoError(t, err)
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	red := vault.NewRedactor()
	reg := evidence.NewRegistry(st, red)
	reg.Artifacts = artStore
	reg.Sealer = sealer
	reg.Now = nowFn
	svc := &evidence.Service{
		Store: st, Artifacts: artStore, Sealer: sealer, Verify: verifySvc,
		Redactor: red, Registry: reg, Now: nowFn,
	}
	return svc, artStore
}

type recordingMetrics struct {
	mu    sync.Mutex
	calls []string
}

func (m *recordingMetrics) record(name string, labels ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, name+"|"+strings.Join(labels, "|"))
}

func (m *recordingMetrics) CryptoProofRun(status, chain, network string) {
	m.record("CryptoProofRun", status, chain, network)
}
func (m *recordingMetrics) CryptoFinding(format, chain string) {
	m.record("CryptoFinding", format, chain)
}
func (m *recordingMetrics) CryptoSweep(status, assetKind string) {
	m.record("CryptoSweep", status, assetKind)
}
func (m *recordingMetrics) EvidenceCapture(class, kind string) {
	m.record("EvidenceCapture", class, kind)
}
func (m *recordingMetrics) MainnetBlocked(reason string) {
	m.record("MainnetBlocked", reason)
}
func (m *recordingMetrics) VerifierFailure() { m.record("VerifierFailure") }
func (m *recordingMetrics) CapabilitySkip(capability string) {
	m.record("CapabilitySkip", capability)
}

func (m *recordingMetrics) snapshot() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.calls...)
}

func (m *recordingMetrics) hasPrefix(prefix string) bool {
	for _, call := range m.snapshot() {
		if strings.HasPrefix(call, prefix) {
			return true
		}
	}
	return false
}

type recordingCoverageSink struct {
	mu     sync.Mutex
	keys   []impactproof.KeyEvidence
	sweeps []impactproof.SweepEvidence
	skips  []impactproof.SkipEvidence
}

func (s *recordingCoverageSink) RecordKeyEvidence(_ context.Context, in impactproof.KeyEvidence) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, in)
	return nil
}

func (s *recordingCoverageSink) RecordSweepEvidence(_ context.Context, in impactproof.SweepEvidence) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweeps = append(s.sweeps, in)
	return nil
}

func (s *recordingCoverageSink) RecordSkip(_ context.Context, in impactproof.SkipEvidence) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.skips = append(s.skips, in)
	return nil
}

type fakeCryptoArtifactSource struct {
	refs    []cryptoproof.ArtifactRef
	data    map[string][]byte
	listErr error
	openErr error
}

func (f *fakeCryptoArtifactSource) List(context.Context, string) ([]cryptoproof.ArtifactRef, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return append([]cryptoproof.ArtifactRef(nil), f.refs...), nil
}

func (f *fakeCryptoArtifactSource) Open(_ context.Context, artifactID string) ([]byte, error) {
	if f.openErr != nil {
		return nil, f.openErr
	}
	data, ok := f.data[artifactID]
	if !ok {
		return nil, store.ErrNotFound
	}
	return append([]byte(nil), data...), nil
}

func sha256HexBytesForTest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type fakeCryptoAdapter struct {
	mu             sync.Mutex
	chain          impactproof.Chain
	snapshot       impactproof.WalletSnapshot
	inspectErr     error
	planItems      []impactproof.PlanItem
	verifyResult   impactproof.OnChainVerification
	verifyErr      error
	verifierMode   string
	inspectCalls   int
	planCalls      int
	signCalls      int
	broadcastCalls int
	signedByHash   map[string]impactproof.DecodedTransaction
}

func (f *fakeCryptoAdapter) Chain() impactproof.Chain { return f.chain }
func (f *fakeCryptoAdapter) Networks() []impactproof.Network {
	return []impactproof.Network{impactproof.NetworkLabLocal, impactproof.NetworkTestnet, impactproof.NetworkMainnet}
}
func (f *fakeCryptoAdapter) ValidateAddress(string) error { return nil }
func (f *fakeCryptoAdapter) DeriveAddress(impactproof.KeyMaterial) (string, error) {
	return cryptoTestWallet, nil
}
func (f *fakeCryptoAdapter) Capabilities() []impactproof.Capability {
	return []impactproof.Capability{{Name: "rpc", Status: "available"}}
}
func (f *fakeCryptoAdapter) Inspect(_ context.Context, req impactproof.InspectRequest) (impactproof.WalletSnapshot, error) {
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
	if snap.BlockHeight == "" {
		snap.BlockHeight = "100"
	}
	if snap.CapturedAt.IsZero() {
		snap.CapturedAt = cryptoTestNow
	}
	if snap.RawResponseSHA256 == "" {
		snap.RawResponseSHA256 = sha256HexBytesForTest([]byte("snapshot-" + req.Address))
	}
	if snap.RPCRef == "" {
		snap.RPCRef = "lab"
	}
	if snap.NativeAtomic == "" {
		snap.NativeAtomic = "0"
	}
	return snap, nil
}
func (f *fakeCryptoAdapter) PlanSweep(_ context.Context, req impactproof.SweepRequest) (impactproof.SweepPlan, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.planCalls++
	items := append([]impactproof.PlanItem(nil), f.planItems...)
	if len(items) == 0 && f.snapshot.NativeAtomic != "" && f.snapshot.NativeAtomic != "0" {
		items = []impactproof.PlanItem{{
			AssetKind: impactproof.AssetNative, Symbol: "ETH", Decimals: 18,
			AmountAtomic: f.snapshot.NativeAtomic, BalanceBeforeAtomic: f.snapshot.NativeAtomic,
			Transferable: true,
		}}
	}
	return impactproof.SweepPlan{
		ID: req.PlanID, ProofRunID: req.Intent.ProofRunID,
		Chain: req.Intent.Chain, Network: req.Intent.Network,
		FromAddress: req.Intent.FromAddress, ToAddress: req.Intent.ToAddress,
		Items: items, FeePolicy: req.FeePolicy, DryRun: req.DryRun,
	}, nil
}
func (f *fakeCryptoAdapter) Sign(_ context.Context, plan impactproof.SweepPlan, _ impactproof.KeyMaterial) (impactproof.SignedTransaction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signCalls++
	var item impactproof.PlanItem
	for _, it := range plan.Items {
		if it.Transferable {
			item = it
			break
		}
	}
	raw := []byte("signed:" + plan.IntentHash + ":" + item.AssetID)
	sum := sha256.Sum256(raw)
	hash := "0x" + hex.EncodeToString(sum[:])
	nonce := "1"
	method := "native_transfer"
	switch item.AssetKind {
	case impactproof.AssetERC20:
		method = "erc20_transfer"
	case impactproof.AssetSPL:
		method = "spl_transfer_checked"
		nonce = "blockhash-1"
	case impactproof.AssetBTCUTXO:
		method = "utxo_spend"
		nonce = ""
	}
	if f.signedByHash == nil {
		f.signedByHash = map[string]impactproof.DecodedTransaction{}
	}
	f.signedByHash[hash] = impactproof.DecodedTransaction{
		Chain: plan.Chain, Hash: hash, From: plan.FromAddress,
		To: plan.ToAddress, Destination: plan.ToAddress,
		AssetKind: item.AssetKind, AssetID: item.AssetID,
		AmountAtomic: item.AmountAtomic, FeeAtomic: "1",
		NonceOrBlockhash: nonce, Method: method,
	}
	return impactproof.SignedTransaction{
		Raw: raw, Hash: hash, NonceOrBlockhash: nonce, FeeAtomic: "1", IntentHash: plan.IntentHash,
	}, nil
}
func (f *fakeCryptoAdapter) Broadcast(_ context.Context, signed impactproof.SignedTransaction) (impactproof.TxHash, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.broadcastCalls++
	sum := sha256.Sum256(signed.Raw)
	hash := "0x" + hex.EncodeToString(sum[:])
	if _, ok := f.signedByHash[hash]; !ok {
		return "", impactproof.ErrIntentMismatch
	}
	return impactproof.TxHash(hash), nil
}
func (f *fakeCryptoAdapter) Receipt(_ context.Context, hash impactproof.TxHash) (impactproof.TxReceipt, error) {
	return impactproof.TxReceipt{
		TxHash: hash, BlockNumber: 1, BlockHash: "0xblock", Confirmations: 1,
		Status: "success", FeeAtomic: "1",
		RawResponseSHA256: sha256HexBytesForTest([]byte("receipt-" + string(hash))),
	}, nil
}
func (f *fakeCryptoAdapter) DecodeRawTransaction(_ context.Context, _ impactproof.Network, raw []byte) (impactproof.DecodedTransaction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sum := sha256.Sum256(raw)
	hash := "0x" + hex.EncodeToString(sum[:])
	decoded, ok := f.signedByHash[hash]
	if !ok {
		return impactproof.DecodedTransaction{}, errors.New("fake adapter: unknown raw transaction")
	}
	return decoded, nil
}
func (f *fakeCryptoAdapter) VerifyTransaction(_ context.Context, req impactproof.VerifyTransactionRequest) (impactproof.OnChainVerification, error) {
	if f.verifyErr != nil {
		return impactproof.OnChainVerification{}, f.verifyErr
	}
	res := f.verifyResult
	if res.Receipt.TxHash == "" {
		res.Receipt = impactproof.TxReceipt{
			TxHash: impactproof.TxHash(req.TxHash), BlockNumber: 2, BlockHash: "0xblock2",
			Confirmations: 2, Status: "success", FeeAtomic: "1",
			RawResponseSHA256: sha256HexBytesForTest([]byte("verify-" + req.TxHash)),
		}
	}
	if res.RawResponseSHA256 == "" {
		res.RawResponseSHA256 = res.Receipt.RawResponseSHA256
	}
	return res, nil
}
func (f *fakeCryptoAdapter) VerifierMode(context.Context, impactproof.Network) string {
	if f.verifierMode != "" {
		return f.verifierMode
	}
	return impactproof.VerificationModeIndependentRPC
}

func seedCryptoDestination(t *testing.T, st *store.Store, engagementID string) domain.CryptoDestination {
	t.Helper()
	dst := domain.CryptoDestination{
		ID: "dst-1", EngagementID: engagementID, Chain: domain.ChainEVM,
		Address: cryptoTestDest, Label: "test custody", RegisteredBy: "operator",
		CreatedAt: cryptoTestNow,
	}
	require.NoError(t, st.CreateCryptoDestination(context.Background(), dst))
	return dst
}

func makeCryptoZip(t *testing.T, keyLine string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	hdr := &zip.FileHeader{Name: "config/app.env", Method: zip.Deflate}
	hdr.Modified = cryptoTestNow
	w, err := zw.CreateHeader(hdr)
	require.NoError(t, err)
	_, err = w.Write([]byte(keyLine))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func drainCryptoJobs(t *testing.T, e *Engine) []error {
	t.Helper()
	ctx := context.Background()
	q, ok := e.Queue.(*queue.SQLiteQueue)
	require.True(t, ok)
	var errs []error
	for i := 0; i < 50; i++ {
		job, err := q.Claim(ctx, "crypto-test-drain", time.Minute)
		require.NoError(t, err)
		if job == nil {
			return errs
		}
		herr := e.HandleJob(ctx, *job)
		if herr != nil {
			require.NoError(t, q.Fail(ctx, job.ID, job.LeaseOwner, herr.Error()))
			errs = append(errs, herr)
		} else {
			require.NoError(t, q.Complete(ctx, job.ID, job.LeaseOwner))
			errs = append(errs, nil)
		}
	}
	t.Fatal("crypto job drain did not terminate")
	return nil
}

func TestCryptoProofJobLifecycleAndIdempotency(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	id1, err := e.EnqueueCryptoProof(ctx, proof.ID, "discover", false)
	require.NoError(t, err)
	id2, err := e.EnqueueCryptoProof(ctx, proof.ID, "discover", false)
	require.NoError(t, err)
	require.Equal(t, id1, id2)
	require.True(t, st.HasJob(ctx, id1))
	require.Equal(t, 1, st.JobCountByKind(ctx, JobKindCryptoProof))

	// A different dry_run flag is a different idempotency key.
	id3, err := e.EnqueueCryptoProof(ctx, proof.ID, "discover", true)
	require.NoError(t, err)
	require.NotEqual(t, id1, id3)
	require.Equal(t, 2, st.JobCountByKind(ctx, JobKindCryptoProof))

	// Fail closed on unknown actions and missing proofs before enqueueing.
	_, err = e.EnqueueCryptoProof(ctx, proof.ID, "bogus_action", false)
	require.Error(t, err)
	_, err = e.EnqueueCryptoProof(ctx, "missing-proof", "discover", false)
	require.Error(t, err)
	require.Equal(t, 2, st.JobCountByKind(ctx, JobKindCryptoProof))
}

func TestCryptoProofJobActionsAndDryRun(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	ev, _ := newCryptoEvidence(t, st)
	proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	proof.SourceRef = cryptoTestArtifact
	proof.SourceKind = domain.SourceConfig
	dst := seedCryptoDestination(t, st, eng.ID)
	proof.DestinationID = dst.ID
	proof.DestinationAddress = dst.Address
	proof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, proof))
	bindCryptoProofNode(t, st, &proof, agents.RoleExploit)

	adapter := &fakeCryptoAdapter{
		chain: impactproof.ChainEVM,
		snapshot: impactproof.WalletSnapshot{
			Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
			NativeAtomic: "1000",
		},
	}
	sink := &recordingCoverageSink{}
	metrics := &recordingMetrics{}
	scanner := &cryptoproof.Scanner{
		Evidence: ev, Now: e.Now,
		ArtifactSource: &fakeCryptoArtifactSource{
			refs: []cryptoproof.ArtifactRef{{
				ID: cryptoTestArtifact, SourceKind: string(domain.SourceAppArtifact),
				SourceRef: cryptoTestArtifact, Path: "config/app.env",
			}},
			data: map[string][]byte{
				cryptoTestArtifact: []byte("EVM_PRIVATE_KEY=" + cryptoTestRawKey + "\n"),
			},
		},
	}
	exec := &impactproof.Executor{
		Store: st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter},
		Evidence: ev, Now: e.Now, ReceiptPollAttempts: 1, ReceiptPollInterval: time.Millisecond,
	}
	e.CryptoScanner = scanner
	e.CryptoExecutor = exec
	e.CryptoProof = &impactproof.Service{
		Store: st, Executor: exec, Evidence: ev, Now: e.Now, Actor: "operator",
		KeyProvider: func(context.Context, domain.CryptoProofRun, impactproof.SweepPlan) (impactproof.KeyMaterial, error) {
			return impactproof.KeyMaterial{Format: "evm_private_key", Bytes: []byte("test-key-bytes")}, nil
		},
	}
	e.CoverageSink = sink
	e.Metrics = metrics

	// discover: scans the source artifact, captures evidence, records metrics.
	_, err := e.EnqueueCryptoProof(ctx, proof.ID, "discover", false)
	require.NoError(t, err)
	errs := drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])
	updated, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.NotEmpty(t, updated.KeyFindingID)
	require.NotEmpty(t, updated.WalletAddress)
	require.NotEqual(t, cryptoTestWallet, updated.WalletAddress)
	require.True(t, metrics.hasPrefix("CryptoFinding|evm_private_key|evm"))
	require.True(t, metrics.hasPrefix("EvidenceCapture|target_evidence|private_key"))

	// inspect: uses injected inspector and records a wallet_inspected event.
	_, err = e.EnqueueCryptoProof(ctx, proof.ID, "inspect", false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])
	require.Equal(t, 1, adapter.inspectCalls)

	// plan: creates persisted plan + hashes on the proof.
	_, err = e.EnqueueCryptoProof(ctx, proof.ID, "plan", false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])
	planned, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.NotEmpty(t, planned.IntentHash)
	require.NotEmpty(t, planned.PlanHash)
	require.Equal(t, domain.ProofPlanned, planned.Status)

	// sign with DryRun=true signs and captures evidence but never broadcasts.
	adapter.broadcastCalls = 0
	_, err = e.EnqueueCryptoProof(ctx, proof.ID, "sign", true)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])
	require.Equal(t, 1, adapter.signCalls)
	require.Equal(t, 0, adapter.broadcastCalls)
	plans, err := st.ListCryptoSweepPlansByProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.NotEmpty(t, plans)
	transfers, err := st.ListCryptoTransfersByPlan(ctx, plans[len(plans)-1].ID)
	require.NoError(t, err)
	require.NotEmpty(t, transfers)
	foundDryRun := false
	for _, tr := range transfers {
		if tr.Status == domain.TransferSigned && tr.SkipReason == "dry_run" {
			foundDryRun = true
		}
	}
	require.True(t, foundDryRun, "dry-run sign must mark the transfer dry_run")
	require.Equal(t, 0, adapter.broadcastCalls)

	// Non-dry-run sign requires approved proof + consumed approvals; an
	// approved proof without consumed approvals must fail closed with no
	// additional signing/broadcast.
	previewed, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	previewed.Status = domain.ProofApproved
	previewed.ApprovedBy = "operator"
	previewed.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, *previewed))
	signCallsBefore := adapter.signCalls
	_, err = e.EnqueueCryptoProof(ctx, proof.ID, CryptoActionSign, false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.Equal(t, signCallsBefore, adapter.signCalls, "unauthorized sign must not call signer")
	require.Equal(t, 0, adapter.broadcastCalls)

	// Requested proof signing is rejected (no signer call, no broadcast).
	reqProof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	reqProof.SourceKind = domain.SourceConfig
	reqProof.SourceRef = cryptoTestArtifact
	reqProof.WalletAddress = cryptoTestWallet
	reqProof.DestinationID = dst.ID
	reqProof.DestinationAddress = dst.Address
	reqProof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, reqProof))
	bindCryptoProofNode(t, st, &reqProof, agents.RoleExploit)
	_, err = e.EnqueueCryptoProof(ctx, reqProof.ID, CryptoActionSign, false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.Equal(t, signCallsBefore, adapter.signCalls)
	require.Equal(t, 0, adapter.broadcastCalls)
	_, err = e.EnqueueCryptoProof(ctx, reqProof.ID, CryptoActionSign, true)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.Equal(t, signCallsBefore, adapter.signCalls)
	require.Equal(t, 0, adapter.broadcastCalls)

	// Mainnet sign fails closed while mainnet is disabled.
	mainnetProof := seedProofRun(t, st, eng.ID, impactproof.NetworkMainnet, domain.ProofRequested)
	mainnetProof.SourceKind = domain.SourceConfig
	mainnetProof.SourceRef = cryptoTestArtifact
	mainnetProof.WalletAddress = cryptoTestWallet
	mainnetProof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, mainnetProof))
	bindCryptoProofNode(t, st, &mainnetProof, agents.RoleExploit)
	_, err = e.EnqueueCryptoProof(ctx, mainnetProof.ID, CryptoActionSign, false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.ErrorIs(t, errs[0], impactproof.ErrMainnetDisabled)
	require.Equal(t, signCallsBefore, adapter.signCalls)
	require.Equal(t, 0, adapter.broadcastCalls)
}

func TestCryptoMetricsEmitted(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	ev, _ := newCryptoEvidence(t, st)
	metrics := &recordingMetrics{}
	sink := &recordingCoverageSink{}
	e.Metrics = metrics
	e.CoverageSink = sink

	proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	proof.SourceRef = cryptoTestArtifact
	proof.SourceKind = domain.SourceConfig
	proof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, proof))
	bindCryptoProofNode(t, st, &proof, agents.RoleExploit)
	e.CryptoScanner = &cryptoproof.Scanner{
		Evidence: ev, Now: e.Now,
		ArtifactSource: &fakeCryptoArtifactSource{
			refs: []cryptoproof.ArtifactRef{{
				ID: cryptoTestArtifact, SourceKind: string(domain.SourceAppArtifact),
				SourceRef: cryptoTestArtifact, Path: "config/app.env",
			}},
			data: map[string][]byte{
				cryptoTestArtifact: []byte("EVM_PRIVATE_KEY=" + cryptoTestRawKey + "\nFLAG=flag{v5_metric_test}\n"),
			},
		},
	}
	_, err := e.EnqueueCryptoProof(ctx, proof.ID, "discover", false)
	require.NoError(t, err)
	errs := drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])

	// REA provider unavailable maps to a capability skip (never synthetic evidence).
	reaProof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	reaProof.SourceRef = "rea-artifact-1"
	reaProof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, reaProof))
	bindCryptoProofNode(t, st, &reaProof, agents.RoleExploit)
	e.CryptoScanner = &cryptoproof.Scanner{
		Evidence: ev, Now: e.Now,
		ArtifactSource: &fakeCryptoArtifactSource{listErr: platform.NewError(platform.CodeREAProviderUnavailable, "REA provider unavailable")},
	}
	_, err = e.EnqueueCryptoProof(ctx, reaProof.ID, "discover", false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])
	skippedProof, err := st.GetCryptoProofRun(ctx, reaProof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofSkipped, skippedProof.Status)
	require.Contains(t, skippedProof.SkipReason, "rea_provider_unavailable")
	captures, err := st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	_ = captures

	// Verifier failure on a broadcast-stage proof emits VerifierFailure +
	// CryptoSweep and never marks the coverage sink verified.
	broadcastProof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofBroadcast)
	bindCryptoProofNode(t, st, &broadcastProof, agents.RoleVerifier)
	exec := &impactproof.Executor{
		Store: st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: &fakeCryptoAdapter{chain: impactproof.ChainEVM}},
		Evidence: &evidence.Service{Store: st}, Now: e.Now,
	}
	e.CryptoExecutor = exec
	_, err = e.EnqueueCryptoProof(ctx, broadcastProof.ID, "verify", false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])

	// Mainnet is disabled by default: execute fails closed and emits the
	// MainnetBlocked metric through the real job path.
	mainnetProof := seedProofRun(t, st, eng.ID, impactproof.NetworkMainnet, domain.ProofRequested)
	bindCryptoProofNode(t, st, &mainnetProof, agents.RoleExploit)
	_, err = e.EnqueueCryptoProof(ctx, mainnetProof.ID, CryptoActionExecute, false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.ErrorIs(t, errs[0], impactproof.ErrMainnetDisabled)
	blockedProof, err := st.GetCryptoProofRun(ctx, mainnetProof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofFailed, blockedProof.Status)
	require.Contains(t, blockedProof.SkipReason, "mainnet_disabled")

	calls := metrics.snapshot()
	require.True(t, metrics.hasPrefix("CryptoProofRun|"), calls)
	require.True(t, metrics.hasPrefix("CryptoFinding|"), calls)
	require.True(t, metrics.hasPrefix("CryptoSweep|failed|"), calls)
	require.True(t, metrics.hasPrefix("EvidenceCapture|"), calls)
	require.True(t, metrics.hasPrefix("MainnetBlocked|"), calls)
	require.True(t, metrics.hasPrefix("VerifierFailure"), calls)
	require.True(t, metrics.hasPrefix("CapabilitySkip|rea_provider"), calls)
	for _, call := range calls {
		require.NotContains(t, call, cryptoTestRawKey)
		require.NotContains(t, call, cryptoTestWallet)
		require.NotContains(t, call, "flag{v5_metric_test}")
	}
}

func TestLabReplayRoleRejectedForLive(t *testing.T) {
	for _, network := range []impactproof.Network{impactproof.NetworkMainnet, impactproof.NetworkTestnet} {
		err := CryptoProofRoleGate(agents.RoleLabReplay, network, CryptoActionExecute, true)
		require.Error(t, err, network)
		var pe *RolePolicyError
		require.ErrorAs(t, err, &pe)
		require.Equal(t, RolePolicyCodeLiveTargetNotAllowed, pe.Code)
	}
	// Empty and unknown roles are rejected fail-closed.
	for _, role := range []string{"", "   ", "unknown_role"} {
		err := CryptoProofRoleGate(role, impactproof.NetworkLabLocal, CryptoActionDiscover, true)
		require.Error(t, err, role)
		var pe *RolePolicyError
		require.ErrorAs(t, err, &pe)
		require.Equal(t, RolePolicyCodeInvalidWorkerRole, pe.Code)
	}
	// lab_replay requires verified lab context even on lab_local.
	err := CryptoProofRoleGate(agents.RoleLabReplay, impactproof.NetworkLabLocal, CryptoActionDiscover, false)
	require.Error(t, err)
	var labErr *RolePolicyError
	require.ErrorAs(t, err, &labErr)
	require.Equal(t, RolePolicyCodeLabContextRequired, labErr.Code)
	// LLM/supervisor roles cannot execute or verify crypto proofs either.
	for _, role := range []string{agents.RoleSupervisor, agents.RoleAssistant, agents.RolePlanner} {
		for _, action := range []string{CryptoActionExecute, CryptoActionVerify} {
			err := CryptoProofRoleGate(role, impactproof.NetworkLabLocal, action, true)
			require.Error(t, err, role+" "+action)
		}
	}
	// Non-verifier worker role cannot run verify; lab_replay cannot verify.
	err = CryptoProofRoleGate(agents.RoleExploit, impactproof.NetworkLabLocal, CryptoActionVerify, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), RolePolicyCodeToolNotAllowedForRole)
	err = CryptoProofRoleGate(agents.RoleLabReplay, impactproof.NetworkLabLocal, CryptoActionVerify, true)
	require.Error(t, err)
	require.Contains(t, err.Error(), RolePolicyCodeToolNotAllowedForRole)
	// rea_analyst requires explicit REA provider context.
	err = CryptoProofRoleGateWithContext(agents.RoleREAAnalyst, impactproof.NetworkLabLocal, CryptoActionDiscover, false, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), RolePolicyCodeREAProviderUnavailable)
	require.NoError(t, CryptoProofRoleGateWithContext(agents.RoleREAAnalyst, impactproof.NetworkLabLocal, CryptoActionDiscover, false, true))
}

func TestLabReplayAllowedForLab(t *testing.T) {
	require.NoError(t, CryptoProofRoleGate(agents.RoleLabReplay, impactproof.NetworkLabLocal, CryptoActionDiscover, true))
	require.NoError(t, CryptoProofRoleGate(agents.RoleLabReplay, impactproof.NetworkLabLocal, CryptoActionExecute, true))
	require.NoError(t, CryptoProofRoleGate(agents.RoleExploit, impactproof.NetworkLabLocal, CryptoActionPlan, false))
	require.NoError(t, CryptoProofRoleGate(agents.RoleVerifier, impactproof.NetworkLabLocal, CryptoActionVerify, false))

	// Prove the gate is wired into crypto_proof job dispatch using a lab_replay
	// node bound to a mainnet proof (rejected) and a lab_local proof with lab
	// context (allowed).
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	proof := seedProofRun(t, st, eng.ID, impactproof.NetworkMainnet, domain.ProofRequested)
	run := domain.Run{
		ID: "run-lab-gate", EngagementID: eng.ID, Goal: "gate", Origin: domain.OriginSupervisor,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: cryptoTestNow,
	}
	require.NoError(t, st.CreateRun(ctx, run))
	node := domain.Node{
		ID: "node-lab-gate", RunID: run.ID, Type: domain.NodeAgent, AgentRole: agents.RoleLabReplay,
		Status: domain.NodeRunning, Title: "lab replay", CreatedAt: cryptoTestNow, UpdatedAt: cryptoTestNow,
	}
	require.NoError(t, st.CreateNode(ctx, node))
	proof.NodeID = node.ID
	proof.RunID = run.ID
	proof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, proof))
	_, err := e.EnqueueCryptoProof(ctx, proof.ID, CryptoActionCleanup, false)
	require.NoError(t, err)
	errs := drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.Contains(t, errs[0].Error(), RolePolicyCodeLiveTargetNotAllowed)

	// lab_local with verified lab context is allowed.
	labProof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	labRun := domain.Run{
		ID: "run-lab-allowed", EngagementID: eng.ID, Goal: "lab", Origin: domain.OriginSupervisor,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: cryptoTestNow,
	}
	require.NoError(t, st.CreateRun(ctx, labRun))
	labNode := domain.Node{
		ID: "node-lab-allowed", RunID: labRun.ID, Type: domain.NodeAgent, AgentRole: agents.RoleLabReplay,
		Status: domain.NodeRunning, Title: "lab replay", CreatedAt: cryptoTestNow, UpdatedAt: cryptoTestNow,
	}
	require.NoError(t, st.CreateNode(ctx, labNode))
	labProof.NodeID = labNode.ID
	labProof.RunID = labRun.ID
	labProof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, labProof))
	e.WorkerRoleContexts = fakeWorkerRoleContextProvider{ctx: WorkerRoleContext{HasLabContext: true}}
	_, err = e.EnqueueCryptoProof(ctx, labProof.ID, CryptoActionCleanup, false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])

	// Missing worker node binding fails closed.
	unbound := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	_, err = e.EnqueueCryptoProof(ctx, unbound.ID, CryptoActionCleanup, false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.Contains(t, errs[0].Error(), "worker node")

	// Persisted isolated campaign lab record is also accepted as verified lab
	// context for lab_replay when no worker context provider is configured.
	persistedProof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	persistedRun := domain.Run{
		ID: "run-lab-persisted", EngagementID: eng.ID, Goal: "lab", Origin: domain.OriginSupervisor,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: cryptoTestNow,
	}
	require.NoError(t, st.CreateRun(ctx, persistedRun))
	persistedNode := domain.Node{
		ID: "node-lab-persisted", RunID: persistedRun.ID, Type: domain.NodeAgent, AgentRole: agents.RoleLabReplay,
		Status: domain.NodeRunning, Title: "lab replay", CreatedAt: cryptoTestNow, UpdatedAt: cryptoTestNow,
	}
	require.NoError(t, st.CreateNode(ctx, persistedNode))
	persistedProof.NodeID = persistedNode.ID
	persistedProof.RunID = persistedRun.ID
	persistedProof.SourceKind = domain.SourceLab
	persistedProof.SourceRef = "lab-persisted-1"
	persistedProof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, persistedProof))
	lab := domain.CampaignLab{
		ID: "lab-persisted-1", EngagementID: eng.ID, Status: domain.LabReady,
		SpecJSON:            `{"source_artifact_id":"art-1","kind":"source_build","service_name":"app","port":8080}`,
		CredentialsRefsJSON: "[]", EvidenceRefsJSON: "[]",
		RuntimeRefsJSON: fmt.Sprintf(`{"internal_network":true,"external_egress":false,"environment":"lab","network":"pwnix-lab-isolated","labels":{"lab.isolation":"internal"},"run_id":%q}`, persistedRun.ID),
		CreatedAt:       cryptoTestNow, UpdatedAt: cryptoTestNow,
	}
	require.NoError(t, st.CreateCampaignLab(ctx, lab))
	e.WorkerRoleContexts = nil
	_, err = e.EnqueueCryptoProof(ctx, persistedProof.ID, CryptoActionInspect, false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])
	gotPersisted, err := st.GetCryptoProofRun(ctx, persistedProof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofSkipped, gotPersisted.Status)
}

func TestV4ArtifactSourceIntegration(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	ev, artStore := newCryptoEvidence(t, st)
	artSvc := &platformapp.ArtifactService{Store: st, Artifacts: artStore}
	zipData := makeCryptoZip(t, "EVM_PRIVATE_KEY="+cryptoTestRawKey+"\nFLAG=flag{v5_v4_source}\n")
	app, err := artSvc.Ingest(ctx, eng.ID, "sample.zip", string(domain.AppTargetDesktopElectron), bytes.NewReader(zipData), "authorized synthetic V5 Task 10 fixture")
	require.NoError(t, err)
	require.Equal(t, domain.AppArtifactValidated, app.Status)

	proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	proof.SourceKind = domain.SourceAppArtifact
	proof.SourceRef = app.ID
	proof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, proof))
	bindCryptoProofNode(t, st, &proof, agents.RoleExploit)

	src := cryptoproof.NewV4ArtifactSource(st, artStore, artSvc)
	metrics := &recordingMetrics{}
	sink := &recordingCoverageSink{}
	e.Metrics = metrics
	e.CoverageSink = sink
	e.CryptoScanner = &cryptoproof.Scanner{Evidence: ev, Now: e.Now, ArtifactSource: src}
	_, err = e.EnqueueCryptoProof(ctx, proof.ID, "discover", false)
	require.NoError(t, err)
	errs := drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])

	findings, err := st.ListCryptoWalletFindings(ctx, eng.ID)
	require.NoError(t, err)
	require.NotEmpty(t, findings)
	foundKey, foundFlag := false, false
	for _, f := range findings {
		require.Equal(t, domain.SourceAppArtifact, f.SourceKind)
		require.Equal(t, app.ID, f.ArtifactID)
		require.NotEmpty(t, f.EvidenceID)
		if f.Format == domain.KeyFormatEVMPrivateKey && f.Validated {
			foundKey = true
		}
		if f.Format == domain.KeyFormatCTFFlag {
			foundFlag = true
		}
	}
	require.True(t, foundKey)
	require.True(t, foundFlag)
	captures, err := st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, captures, len(findings))
	for _, cap := range captures {
		require.NotContains(t, cap.MaskedPreview, "4c0883a69102937d")
		require.Equal(t, domain.SecretClassTargetEvidence, cap.Class)
	}
	require.NotEmpty(t, sink.keys, "discover must dispatch key evidence to the coverage sink")
	require.True(t, metrics.hasPrefix("CryptoFinding|evm_private_key|evm"))
	require.True(t, metrics.hasPrefix("EvidenceCapture|target_evidence|private_key"))

	// Same-engagement V4 validation still applies: a foreign artifact is not
	// resolved by the source adapter.
	eng2 := domain.Engagement{
		ID: "eng-crypto-other", Name: "Other", Client: "owner",
		ContractRef: "CTR-2", AuthorizedBy: "owner", Status: domain.EngagementActive,
		ValidFrom: cryptoTestNow.Add(-time.Hour), ValidTo: cryptoTestNow.Add(24 * time.Hour),
		CreatedAt: cryptoTestNow, UpdatedAt: cryptoTestNow,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng2))
	appOther, err := artSvc.Ingest(ctx, eng2.ID, "other.zip", string(domain.AppTargetDesktopElectron), bytes.NewReader(zipData), "authorized synthetic V5 Task 10 fixture")
	require.NoError(t, err)
	_, err = src.OpenForEngagement(ctx, eng.ID, appOther.ID)
	require.Error(t, err)
}

func TestSweepNotVerifiedOnVerifierFailure(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	metrics := &recordingMetrics{}
	sink := &recordingCoverageSink{}
	e.Metrics = metrics
	e.CoverageSink = sink
	proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofBroadcast)
	bindCryptoProofNode(t, st, &proof, agents.RoleVerifier)
	adapter := &fakeCryptoAdapter{chain: impactproof.ChainEVM}
	e.CryptoExecutor = &impactproof.Executor{
		Store: st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter},
		Evidence: &evidence.Service{Store: st}, Now: e.Now,
	}
	_, err := e.EnqueueCryptoProof(ctx, proof.ID, "verify", false)
	require.NoError(t, err)
	errs := drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.True(t, metrics.hasPrefix("VerifierFailure"))
	require.True(t, metrics.hasPrefix("CryptoSweep|failed|"))
	for _, sweep := range sink.sweeps {
		require.False(t, sweep.Verified)
		require.NotEqual(t, "verified", sweep.Status)
	}
	updated, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.NotEqual(t, domain.ProofVerified, updated.Status)
}

func TestZeroBalanceNotVulnerable(t *testing.T) {
	// Engine-level guard: a verify action on a proof that has not reached the
	// broadcast stage must fail closed before touching the verifier, and must
	// never record a verified or not_vulnerable outcome.
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	metrics := &recordingMetrics{}
	sink := &recordingCoverageSink{}
	e.Metrics = metrics
	e.CoverageSink = sink
	proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	bindCryptoProofNode(t, st, &proof, agents.RoleVerifier)
	_, err := e.EnqueueCryptoProof(ctx, proof.ID, "verify", false)
	require.NoError(t, err)
	errs := drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.Contains(t, errs[0].Error(), "crypto_verify_status_invalid")
	require.Empty(t, sink.sweeps)
	updated, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.NotEqual(t, domain.ProofVerified, updated.Status)
}

func TestCryptoProofZeroBalanceVerifyMarksNotVulnerable(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	ev, _ := newCryptoEvidence(t, st)
	adapter := &fakeCryptoAdapter{
		chain: impactproof.ChainEVM,
		snapshot: impactproof.WalletSnapshot{
			Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
			Address: cryptoTestWallet, NativeAtomic: "0", Tokens: []impactproof.TokenBalance{},
		},
	}
	exec := &impactproof.Executor{
		Store: st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter},
		Evidence: ev, Now: e.Now, ReceiptPollAttempts: 1, ReceiptPollInterval: time.Millisecond,
	}
	e.CryptoExecutor = exec
	e.CryptoProof = &impactproof.Service{
		Store: st, Executor: exec, Evidence: ev, Now: e.Now, Actor: "operator",
		KeyProvider: func(context.Context, domain.CryptoProofRun, impactproof.SweepPlan) (impactproof.KeyMaterial, error) {
			return impactproof.KeyMaterial{Format: "evm_private_key", Bytes: []byte("test-key-bytes")}, nil
		},
	}
	cov := campaign.NewCoverageService(st, vault.NewRedactor())
	e.CoverageSink = campaign.NewCryptoSink(st, cov, nil)
	dst := seedCryptoDestination(t, st, eng.ID)
	proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	proof.WalletAddress = cryptoTestWallet
	proof.DestinationID = dst.ID
	proof.DestinationAddress = dst.Address
	proof.SourceKind = domain.SourceConfig
	proof.SourceRef = "config/app.env"
	proof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, proof))
	bindCryptoProofNode(t, st, &proof, agents.RoleExploit)

	_, err := e.EnqueueCryptoProof(ctx, proof.ID, CryptoActionPlan, false)
	require.NoError(t, err)
	errs := drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])

	setCryptoProofNodeRole(t, st, &proof, agents.RoleVerifier)
	planned, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.NotEmpty(t, planned.IntentHash)
	require.NotEmpty(t, planned.PlanHash)
	planned.Status = domain.ProofBroadcast
	planned.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, *planned))

	_, err = e.EnqueueCryptoProof(ctx, proof.ID, CryptoActionVerify, false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])

	final, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofSkipped, final.Status)
	require.Equal(t, "no_sweepable_assets", final.SkipReason)
	require.Equal(t, impactproof.VerificationModeIndependentRPC, final.VerifierStatus)
	var refs []string
	require.NoError(t, json.Unmarshal([]byte(final.EvidenceRefsJSON), &refs))
	require.NotEmpty(t, refs)
	capRow, err := st.GetEvidenceCapture(ctx, refs[0])
	require.NoError(t, err)
	require.Equal(t, domain.EvidenceKindWalletBalance, domain.CanonicalCryptoEvidenceKind(capRow.Kind))
	require.Equal(t, domain.SecretClassTargetEvidence, capRow.Class)
	require.Equal(t, domain.CustodyVerified, capRow.Custody)
	require.NoError(t, st.VerifyEvidenceCustodyChain(ctx, capRow.ID))

	item, err := st.GetCampaignCoverageItemByDedupe(ctx, eng.ID, domain.CoverageImpactGoal, campaign.ImpactCryptoWalletCompromiseSweep)
	require.NoError(t, err)
	require.Equal(t, domain.CoverageNotVulnerable, item.Status)
	require.Equal(t, "no_sweepable_assets", item.Reason)
	require.Equal(t, "verifier", item.Source)
	require.Contains(t, item.EvidenceRefsJSON, capRow.ID)
}

func TestCryptoProofVerifiedAndBroadcastNotDowngraded(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	ev, _ := newCryptoEvidence(t, st)

	// Missing adapter capability skip must not downgrade a verified proof.
	verified := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofVerified)
	bindCryptoProofNode(t, st, &verified, agents.RoleExploit)
	_, err := e.EnqueueCryptoProof(ctx, verified.ID, CryptoActionInspect, false)
	require.NoError(t, err)
	errs := drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])
	got, err := st.GetCryptoProofRun(ctx, verified.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofVerified, got.Status)
	require.Empty(t, got.SkipReason)

	// Rediscover returning a skip must not downgrade a verified proof.
	verified2 := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofVerified)
	verified2.SourceRef = "rea-artifact-1"
	verified2.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, verified2))
	bindCryptoProofNode(t, st, &verified2, agents.RoleExploit)
	e.CryptoScanner = &cryptoproof.Scanner{
		Evidence: ev, Now: e.Now,
		ArtifactSource: &fakeCryptoArtifactSource{listErr: platform.NewError(platform.CodeREAProviderUnavailable, "REA provider unavailable")},
	}
	_, err = e.EnqueueCryptoProof(ctx, verified2.ID, CryptoActionDiscover, false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])
	got2, err := st.GetCryptoProofRun(ctx, verified2.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofVerified, got2.Status)
	require.Empty(t, got2.SkipReason)

	// An unsupported verify dry_run request must not downgrade Broadcast.
	broadcast := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofBroadcast)
	bindCryptoProofNode(t, st, &broadcast, agents.RoleVerifier)
	_, err = e.EnqueueCryptoProof(ctx, broadcast.ID, CryptoActionVerify, true)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.Contains(t, errs[0].Error(), "crypto_verify_dry_run_unsupported")
	got3, err := st.GetCryptoProofRun(ctx, broadcast.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofBroadcast, got3.Status)
	require.Empty(t, got3.SkipReason)
}

func TestCryptoProofSkipReasonInjectionRejected(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	ev, _ := newCryptoEvidence(t, st)
	for _, bad := range []string{cryptoTestRawKey, cryptoTestWallet} {
		proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
		proof.WalletAddress = cryptoTestWallet
		proof.UpdatedAt = cryptoTestNow
		require.NoError(t, st.UpdateCryptoProofRun(ctx, proof))
		bindCryptoProofNode(t, st, &proof, agents.RoleExploit)
		adapter := &fakeCryptoAdapter{
			chain:      impactproof.ChainEVM,
			inspectErr: errors.New("capability_unavailable:" + bad),
		}
		e.CryptoExecutor = &impactproof.Executor{
			Store: st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter},
			Evidence: ev, Now: e.Now,
		}
		_, err := e.EnqueueCryptoProof(ctx, proof.ID, CryptoActionInspect, false)
		require.NoError(t, err)
		errs := drainCryptoJobs(t, e)
		require.Len(t, errs, 1)
		require.Error(t, errs[0])
		require.Contains(t, errs[0].Error(), "crypto_skip_reason_invalid")
		got, err := st.GetCryptoProofRun(ctx, proof.ID)
		require.NoError(t, err)
		require.NotContains(t, got.SkipReason, bad)
	}
	evs, err := st.ListEvents(ctx, nil, 0, 2000)
	require.NoError(t, err)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, cryptoTestRawKey)
		require.NotContains(t, ev.PayloadJSON, cryptoTestWallet)
	}
}

func TestJobFailureRecordsReasonNoFake(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	bindCryptoProofNode(t, st, &proof, agents.RoleExploit)
	// No scanner configured: discover must fail closed and record the reason.
	_, err := e.EnqueueCryptoProof(ctx, proof.ID, "discover", false)
	require.NoError(t, err)
	errs := drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.Contains(t, errs[0].Error(), "crypto_scanner_unavailable")

	updated, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.NotEqual(t, domain.ProofVerified, updated.Status)
	require.Equal(t, domain.ProofFailed, updated.Status)
	require.Contains(t, updated.SkipReason, "crypto_scanner_unavailable")

	evs, err := st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	var found bool
	for _, ev := range evs {
		if ev.Kind == "crypto_proof_failed" {
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			require.Contains(t, payload["reason"], "crypto_scanner_unavailable")
			require.Equal(t, "discover", payload["action"])
			found = true
		}
	}
	require.True(t, found, "failed job must append a crypto_proof_failed event with the reason")

	// Unknown action payloads sent directly to dispatch also fail closed with
	// an event and no fake success.
	raw, err := json.Marshal(CryptoProofPayload{ProofID: proof.ID, Action: "bogus_action", Attempt: 1})
	require.NoError(t, err)
	q := e.Queue.(*queue.SQLiteQueue)
	jobID, err := q.Enqueue(ctx, JobKindCryptoProof, raw, e.now())
	require.NoError(t, err)
	require.True(t, st.HasJob(ctx, jobID))
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.Contains(t, errs[0].Error(), "unknown crypto_proof action")
	evs, err = st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	require.NotContains(t, fmt.Sprint(evs), "bogus_action")
	var sawInvalidAction bool
	for _, ev := range evs {
		if ev.Kind == "crypto_proof_failed" {
			var p map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &p))
			if p["action"] == "invalid" {
				sawInvalidAction = true
			}
		}
	}
	require.True(t, sawInvalidAction)

	// Raw key/address in a tampered action payload must never reach events.
	rawActionProof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	bindCryptoProofNode(t, st, &rawActionProof, agents.RoleExploit)
	for _, badAction := range []string{cryptoTestRawKey, cryptoTestWallet} {
		rawPayload, merr := json.Marshal(CryptoProofPayload{ProofID: rawActionProof.ID, Action: badAction, Attempt: 1})
		require.NoError(t, merr)
		_, err = q.Enqueue(ctx, JobKindCryptoProof, rawPayload, e.now())
		require.NoError(t, err)
		errs = drainCryptoJobs(t, e)
		require.Len(t, errs, 1)
		require.Error(t, errs[0])
	}
	evs, err = st.ListEvents(ctx, nil, 0, 2000)
	require.NoError(t, err)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, cryptoTestRawKey)
		require.NotContains(t, ev.PayloadJSON, cryptoTestWallet)
	}

	// Bounded attempts fail closed without executing.
	raw, err = json.Marshal(CryptoProofPayload{ProofID: proof.ID, Action: CryptoActionDiscover, Attempt: MaxCryptoProofAttempts + 1})
	require.NoError(t, err)
	_, err = q.Enqueue(ctx, JobKindCryptoProof, raw, e.now())
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.Contains(t, errs[0].Error(), "crypto_attempt_limit_exceeded")
}

// TestCryptoProofPayloadDecodeStrict ensures unknown fields/trailing JSON fail
// closed and that the bounded helper does not accept malformed payloads.
func TestCryptoProofPayloadDecodeStrict(t *testing.T) {
	_, err := decodeCryptoProofJobPayload([]byte(`{"proof_id":"p1","action":"discover","unexpected":true}`))
	require.Error(t, err)
	_, err = decodeCryptoProofJobPayload([]byte(`{"proof_id":"p1","action":"discover"} trailing`))
	require.Error(t, err)
	_, err = decodeCryptoProofJobPayload([]byte(`{"proof_id":"p1","action":"discover"}`))
	require.NoError(t, err)
	// Make sure test sentinels stay out of error text.
	require.NotContains(t, cryptoTestRedaction, "4c0883a69102937d")
}

// --- V5 Task 11 engine milestone emission tests ---

type recordingTriggerSink struct {
	mu     sync.Mutex
	store  *store.Store
	events []impactproof.TriggerEvent
	err    error
}

func (s *recordingTriggerSink) EnqueueCryptoMilestone(ctx context.Context, ev impactproof.TriggerEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	if s.store != nil {
		dedupe := impactproof.CryptoMilestoneDedupeKey(ev.ProofRunID, ev.Milestone)
		if existing, err := s.store.GetCampaignTriggerByDedupe(ctx, ev.EngagementID, dedupe); err == nil && existing != nil {
			return nil
		}
		payload, _ := json.Marshal(map[string]any{
			"milestone": ev.Milestone, "proof_run_id": ev.ProofRunID,
		})
		trig := domain.CampaignTrigger{
			ID: uuid.NewString(), EngagementID: ev.EngagementID,
			Phase: domain.TriggerPhase(ev.Phase), Kind: domain.TriggerChainMilestone,
			DedupeKey: dedupe, PayloadRedactedJSON: string(payload),
			CreatedAt: cryptoTestNow,
		}
		if err := s.store.CreateCampaignTrigger(ctx, trig); err != nil {
			return err
		}
	}
	s.events = append(s.events, ev)
	return nil
}

func (s *recordingTriggerSink) snapshot() []impactproof.TriggerEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]impactproof.TriggerEvent(nil), s.events...)
}

func (s *recordingTriggerSink) milestones() []string {
	out := []string{}
	for _, ev := range s.snapshot() {
		out = append(out, ev.Milestone)
	}
	return out
}

func (s *recordingTriggerSink) forProof(proofRunID string) []impactproof.TriggerEvent {
	out := []impactproof.TriggerEvent{}
	for _, ev := range s.snapshot() {
		if ev.ProofRunID == proofRunID {
			out = append(out, ev)
		}
	}
	return out
}

func newMilestoneCryptoEngineSetup(t *testing.T, e *Engine, st *store.Store, eng domain.Engagement) (domain.CryptoProofRun, *fakeCryptoAdapter) {
	t.Helper()
	ctx := context.Background()
	ev, _ := newCryptoEvidence(t, st)
	proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	proof.SourceRef = cryptoTestArtifact
	proof.SourceKind = domain.SourceConfig
	dst := seedCryptoDestination(t, st, eng.ID)
	proof.DestinationID = dst.ID
	proof.DestinationAddress = dst.Address
	proof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, proof))
	bindCryptoProofNode(t, st, &proof, agents.RoleExploit)

	adapter := &fakeCryptoAdapter{
		chain: impactproof.ChainEVM,
		snapshot: impactproof.WalletSnapshot{
			Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
			NativeAtomic: "1000",
		},
	}
	exec := &impactproof.Executor{
		Store: st, Adapters: map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter},
		Evidence: ev, Now: e.Now, ReceiptPollAttempts: 1, ReceiptPollInterval: time.Millisecond,
	}
	e.CryptoScanner = &cryptoproof.Scanner{
		Evidence: ev, Now: e.Now,
		ArtifactSource: &fakeCryptoArtifactSource{
			refs: []cryptoproof.ArtifactRef{{
				ID: cryptoTestArtifact, SourceKind: string(domain.SourceAppArtifact),
				SourceRef: cryptoTestArtifact, Path: "config/app.env",
			}},
			data: map[string][]byte{
				cryptoTestArtifact: []byte("EVM_PRIVATE_KEY=" + cryptoTestRawKey + "\n"),
			},
		},
	}
	e.CryptoExecutor = exec
	e.CryptoProof = &impactproof.Service{
		Store: st, Executor: exec, Evidence: ev, Now: e.Now, Actor: "operator",
		KeyProvider: func(context.Context, domain.CryptoProofRun, impactproof.SweepPlan) (impactproof.KeyMaterial, error) {
			return impactproof.KeyMaterial{Format: "evm_private_key", Bytes: []byte("test-key-bytes")}, nil
		},
	}
	e.CoverageSink = &recordingCoverageSink{}
	e.Metrics = &recordingMetrics{}
	return proof, adapter
}

func TestCryptoProofJobEmitsMilestones(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	proof, _ := newMilestoneCryptoEngineSetup(t, e, st, eng)
	rec := &recordingTriggerSink{store: st}
	e.TriggerSink = rec

	// discover -> wallet_key_found
	_, err := e.EnqueueCryptoProof(ctx, proof.ID, "discover", false)
	require.NoError(t, err)
	errs := drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])
	require.Equal(t, []string{"wallet_key_found"}, rec.milestones())

	// inspect -> wallet_balance_checked
	_, err = e.EnqueueCryptoProof(ctx, proof.ID, "inspect", false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])
	require.Equal(t, []string{"wallet_key_found", "wallet_balance_checked"}, rec.milestones())

	// plan -> sweep_planned (the plan-time balance check dedupes against the
	// inspect milestone through the same store dedupe key).
	_, err = e.EnqueueCryptoProof(ctx, proof.ID, "plan", false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])
	require.Equal(t, []string{"wallet_key_found", "wallet_balance_checked", "sweep_planned"}, rec.milestones())

	events := rec.forProof(proof.ID)
	require.Len(t, events, 3)
	updated, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	for _, ev := range events {
		require.Equal(t, eng.ID, ev.EngagementID)
		require.Equal(t, proof.ID, ev.ProofRunID)
		require.Equal(t, "lab", ev.Phase)
		require.Equal(t, "evm", ev.Chain)
		require.Equal(t, "lab_local", ev.Network)
		raw, merr := json.Marshal(ev)
		require.NoError(t, merr)
		require.NotContains(t, string(raw), cryptoTestRawKey)
		require.NotContains(t, string(raw), "4c0883a69102937d")
		if updated.WalletAddress != "" {
			require.NotContains(t, string(raw), updated.WalletAddress)
		}
	}
	require.NotEmpty(t, events[0].CaptureIDs, "wallet_key_found must carry capture IDs")
	require.NotEmpty(t, events[0].Hashes)
	require.Contains(t, events[0].Hashes[0], "sha256:")
	require.NotEmpty(t, events[1].Hashes)
	require.NotEmpty(t, events[2].Hashes)
	require.Len(t, events[2].Hashes, 2)

	trigs, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, trigs, 3)
	for _, trig := range trigs {
		require.Equal(t, domain.TriggerChainMilestone, trig.Kind)
		require.Contains(t, trig.DedupeKey, "crypto:"+proof.ID+":")
		require.NotContains(t, trig.PayloadRedactedJSON, cryptoTestRawKey)
		require.NotContains(t, trig.PayloadRedactedJSON, "4c0883a69102937d")
	}

	// Approved proof observed by the sign action emits sweep_approved even when
	// the subsequent approval/consumption gate fails closed.
	approved, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	approved.Status = domain.ProofApproved
	approved.ApprovedBy = "operator"
	approved.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, *approved))
	_, err = e.EnqueueCryptoProof(ctx, proof.ID, CryptoActionSign, false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	require.Contains(t, rec.milestones(), "sweep_approved")
	approvedEvents := rec.forProof(proof.ID)
	require.Equal(t, "sweep_approved", approvedEvents[len(approvedEvents)-1].Milestone)

	// Capability skip (missing chain adapter) -> sweep_skipped.
	skipProof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	skipProof.Chain = domain.ChainSolana
	skipProof.WalletAddress = "So11111111111111111111111111111111111111112"
	skipProof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, skipProof))
	bindCryptoProofNode(t, st, &skipProof, agents.RoleExploit)
	_, err = e.EnqueueCryptoProof(ctx, skipProof.ID, "inspect", false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0])
	skipEvents := rec.forProof(skipProof.ID)
	require.Len(t, skipEvents, 1)
	require.Equal(t, "sweep_skipped", skipEvents[0].Milestone)
	require.Contains(t, skipEvents[0].MaskedSummary, "capability_unavailable:rpc_not_configured")

	// Verification failure (no plan) -> verification_failed.
	failProof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofBroadcast)
	bindCryptoProofNode(t, st, &failProof, agents.RoleVerifier)
	_, err = e.EnqueueCryptoProof(ctx, failProof.ID, "verify", false)
	require.NoError(t, err)
	errs = drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.Error(t, errs[0])
	failEvents := rec.forProof(failProof.ID)
	require.Len(t, failEvents, 1)
	require.Equal(t, "verification_failed", failEvents[0].Milestone)
	require.Contains(t, failEvents[0].MaskedSummary, "no_plan")
}

func TestCryptoProofMilestoneNotificationFailureDoesNotRollbackProof(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	proof, _ := newMilestoneCryptoEngineSetup(t, e, st, eng)
	rec := &recordingTriggerSink{store: st, err: errors.New("milestone sink unavailable")}
	e.TriggerSink = rec

	_, err := e.EnqueueCryptoProof(ctx, proof.ID, "discover", false)
	require.NoError(t, err)
	errs := drainCryptoJobs(t, e)
	require.Len(t, errs, 1)
	require.NoError(t, errs[0], "milestone notification failure must not fail the proof job")
	require.Empty(t, rec.snapshot())

	got, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.NotEqual(t, domain.ProofFailed, got.Status)
	require.NotEmpty(t, got.KeyFindingID, "proof discovery state must remain persisted")
	require.NotEmpty(t, got.WalletAddress)
	trigs, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, trigs)
}

func TestCryptoProofMilestoneBroadcastAndConfirmedEmission(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	rec := &recordingTriggerSink{store: st}
	// Explicit MilestoneSink injection (Store/Now filled from the engine).
	e.MilestoneSink = &impactproof.MilestoneSink{Sink: rec}
	hashA := "sha256:" + strings.Repeat("a", 64)
	hashB := "sha256:" + strings.Repeat("b", 64)

	e.emitCryptoMilestone(ctx, &proof, impactproof.MilestoneSweepBroadcast, "sweep broadcast", []string{"cap-tx-1"}, []string{hashA})
	e.emitCryptoMilestone(ctx, &proof, impactproof.MilestoneSweepBroadcast, "sweep broadcast", []string{"cap-tx-1"}, []string{hashA})
	e.emitCryptoMilestone(ctx, &proof, impactproof.MilestoneSweepConfirmed, "sweep confirmed", []string{"cap-tx-1", "cap-tx-2"}, []string{hashA, hashB})
	require.Equal(t, []string{"sweep_broadcast", "sweep_confirmed"}, rec.milestones())
	evs := rec.forProof(proof.ID)
	require.Len(t, evs, 2)
	require.Equal(t, "lab", evs[0].Phase)
	require.Contains(t, evs[0].CaptureIDs, "cap-tx-1")
	require.Contains(t, evs[1].Hashes, hashB)

	// Live network emits phase=live.
	live := seedProofRun(t, st, eng.ID, impactproof.NetworkMainnet, domain.ProofRequested)
	e.emitCryptoMilestone(ctx, &live, impactproof.MilestoneSweepSkipped, "mainnet_disabled", nil, nil)
	liveEvs := rec.forProof(live.ID)
	require.Len(t, liveEvs, 1)
	require.Equal(t, "live", liveEvs[0].Phase)
	require.Equal(t, "mainnet", liveEvs[0].Network)

	// Nil trigger sink is a safe no-op even with a proof configured.
	noopEngine, noopStore, noopEng := newCryptoEngine(t)
	noopProof := seedProofRun(t, noopStore, noopEng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	noopEngine.emitCryptoMilestone(ctx, &noopProof, impactproof.MilestoneWalletKeyFound, "0x4c08…2318", []string{"cap-1"}, nil)
	trigs, err := noopStore.ListCampaignTriggersByEngagement(ctx, noopEng.ID)
	require.NoError(t, err)
	require.Empty(t, trigs)
}
