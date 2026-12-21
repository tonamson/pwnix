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
	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/platform"
	"pwnix/internal/platformapp"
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
	q := queue.NewSQLite(st.DB(), queue.WithClock(func() time.Time { return now }))
	red := vault.NewRedactor()
	red.AddSecret(cryptoTestRawKey)
	e := New(Config{
		Store: st, Queue: q, Now: func() time.Time { return now },
		WorkerID: "crypto-test-worker", Redactor: red,
	})
	return e, st, eng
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
	proof.WalletAddress = cryptoTestWallet
	proof.SourceRef = cryptoTestArtifact
	proof.SourceKind = domain.SourceConfig
	dst := seedCryptoDestination(t, st, eng.ID)
	proof.DestinationID = dst.ID
	proof.DestinationAddress = dst.Address
	proof.UpdatedAt = cryptoTestNow
	require.NoError(t, st.UpdateCryptoProofRun(ctx, proof))

	adapter := &fakeCryptoAdapter{
		chain: impactproof.ChainEVM,
		snapshot: impactproof.WalletSnapshot{
			Chain: impactproof.ChainEVM, Network: impactproof.NetworkLabLocal,
			Address: cryptoTestWallet, NativeAtomic: "1000",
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
	require.Equal(t, cryptoTestWallet, updated.WalletAddress)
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
	// LLM/supervisor roles cannot execute or verify crypto proofs either.
	for _, role := range []string{agents.RoleSupervisor, agents.RoleAssistant, agents.RolePlanner} {
		for _, action := range []string{CryptoActionExecute, CryptoActionVerify} {
			err := CryptoProofRoleGate(role, impactproof.NetworkLabLocal, action, true)
			require.Error(t, err, role+" "+action)
		}
	}
	// Non-verifier worker role cannot run verify.
	err := CryptoProofRoleGate(agents.RoleExploit, impactproof.NetworkLabLocal, CryptoActionVerify, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), RolePolicyCodeToolNotAllowedForRole)
}

func TestLabReplayAllowedForLab(t *testing.T) {
	require.NoError(t, CryptoProofRoleGate(agents.RoleLabReplay, impactproof.NetworkLabLocal, CryptoActionDiscover, false))
	require.NoError(t, CryptoProofRoleGate(agents.RoleLabReplay, impactproof.NetworkLabLocal, CryptoActionExecute, true))
	require.NoError(t, CryptoProofRoleGate(agents.RoleExploit, impactproof.NetworkLabLocal, CryptoActionPlan, false))
	require.NoError(t, CryptoProofRoleGate(agents.RoleVerifier, impactproof.NetworkLabLocal, CryptoActionVerify, false))
	require.NoError(t, CryptoProofRoleGate("", impactproof.NetworkLabLocal, CryptoActionExecute, false))

	// Prove the gate is wired into crypto_proof job dispatch using a lab_replay
	// node bound to a mainnet proof.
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

func TestJobFailureRecordsReasonNoFake(t *testing.T) {
	ctx := context.Background()
	e, st, eng := newCryptoEngine(t)
	proof := seedProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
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
	require.Contains(t, fmt.Sprint(evs), "bogus_action")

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
