package impactproof_test

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/cryptoproof/evm"
	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
)

func repoRootForImpactproofTests(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found walking up from test directory")
		}
		dir = parent
	}
}

func queryTableNames(t *testing.T, env *approvalEnv) []string {
	t.Helper()
	rows, err := env.st.DB().Query(`SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
	require.NoError(t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		out = append(out, name)
	}
	require.NoError(t, rows.Err())
	return out
}

func parseProductionGoFiles(t *testing.T, dir string) ([]*ast.File, []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	fset := token.NewFileSet()
	var files []*ast.File
	var paths []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		file, err := parser.ParseFile(fset, path, nil, 0)
		require.NoError(t, err, path)
		files = append(files, file)
		paths = append(paths, path)
	}
	return files, paths
}

func countTypeSpecs(files []*ast.File, names ...string) map[string]int {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	counts := map[string]int{}
	for _, file := range files {
		ast.Inspect(file, func(node ast.Node) bool {
			ts, ok := node.(*ast.TypeSpec)
			if !ok {
				return true
			}
			if want[ts.Name.Name] {
				counts[ts.Name.Name]++
			}
			return true
		})
	}
	return counts
}

func TestM11ReuseNoDuplicateAssetTransferTableOrRegistry(t *testing.T) {
	ctx := context.Background()
	env := newApprovalEnv(t)
	tables := queryTableNames(t, env)
	tableSet := map[string]bool{}
	for _, name := range tables {
		tableSet[name] = true
	}
	// Canonical V5 tables exist exactly once; M11 duplicate asset transfer and
	// raw evidence/registry tables do not exist.
	require.True(t, tableSet["crypto_asset_transfers"])
	for _, forbidden := range []string{
		"partner_asset_transfers", "asset_transfers", "partner_transfers",
		"evidence_captures", "evidence_registry", "raw_registry",
		"partner_evidence", "partner_evidence_registry",
		"partner_approvals", "asset_approvals", "partner_transfer_approvals",
	} {
		require.False(t, tableSet[forbidden], "forbidden duplicate table %s exists", forbidden)
	}
	var partnerAssetTables int
	require.NoError(t, env.st.DB().QueryRowContext(ctx,
		`SELECT count(*) FROM sqlite_master WHERE type='table' AND name LIKE '%asset_transfer%' AND name <> 'crypto_asset_transfers'`).Scan(&partnerAssetTables))
	require.Zero(t, partnerAssetTables)
	for _, canonical := range []string{"target_evidence", "evidence_access_log", "approvals"} {
		var n int
		require.NoError(t, env.st.DB().QueryRowContext(ctx,
			`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, canonical).Scan(&n))
		require.Equal(t, 1, n, canonical)
	}

	root := repoRootForImpactproofTests(t)
	// Migrations define the canonical transfer table once and never the M11
	// duplicate.
	migrations, err := filepath.Glob(filepath.Join(root, "internal", "store", "migrations", "*.sql"))
	require.NoError(t, err)
	require.NotEmpty(t, migrations)
	createTableRE := regexp.MustCompile(`(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?([a-z0-9_]+)`)
	created := map[string]int{}
	for _, path := range migrations {
		data, rerr := os.ReadFile(path)
		require.NoError(t, rerr)
		sqlText := string(data)
		require.NotContains(t, strings.ToLower(sqlText), "partner_asset_transfers", path)
		for _, m := range createTableRE.FindAllStringSubmatch(sqlText, -1) {
			created[strings.ToLower(m[1])]++
		}
	}
	require.Equal(t, 1, created["crypto_asset_transfers"])
	require.Zero(t, created["partner_asset_transfers"])
	require.Zero(t, created["asset_transfers"])

	// Production Go under internal/ contains no duplicate M11 asset transfer
	// service/kind/table identifiers (docs and tests may name them as contract
	// identifiers).
	forbiddenTokens := []string{
		"partner_asset_transfers", "ApprovalKindAssetHandling", "asset_handling",
		"PartnerFlagRegistry", "PartnerAssetTransfer",
	}
	walkErr := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		text := string(data)
		for _, token := range forbiddenTokens {
			require.NotContains(t, text, token, "production file %s contains forbidden duplicate token %s", path, token)
		}
		return nil
	})
	require.NoError(t, walkErr)

	// Only the canonical internal/evidence.Registry type exists; impactproof
	// declares the PartnerFlagSource adapter contract, not a second registry or
	// transfer service.
	evidenceFiles, _ := parseProductionGoFiles(t, filepath.Join(root, "internal", "evidence"))
	impactFiles, _ := parseProductionGoFiles(t, filepath.Join(root, "internal", "impactproof"))
	evidenceTypes := countTypeSpecs(evidenceFiles, "Registry", "PartnerRegistry", "EvidenceRegistry", "RawRegistry")
	require.Equal(t, 1, evidenceTypes["Registry"])
	require.Zero(t, evidenceTypes["PartnerRegistry"])
	require.Zero(t, evidenceTypes["EvidenceRegistry"])
	require.Zero(t, evidenceTypes["RawRegistry"])
	impactTypes := countTypeSpecs(impactFiles,
		"Registry", "PartnerRegistry", "EvidenceRegistry", "RawRegistry",
		"AssetService", "TransferService", "PartnerFlagSource", "PartnerFlagRef")
	require.Zero(t, impactTypes["Registry"])
	require.Zero(t, impactTypes["PartnerRegistry"])
	require.Zero(t, impactTypes["EvidenceRegistry"])
	require.Zero(t, impactTypes["RawRegistry"])
	require.Zero(t, impactTypes["AssetService"])
	require.Zero(t, impactTypes["TransferService"])
	require.Equal(t, 1, impactTypes["PartnerFlagSource"])
	require.Equal(t, 1, impactTypes["PartnerFlagRef"])

	// Adapter method declared once on Service.
	createFromPartnerFlagDecls := 0
	for _, file := range impactFiles {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Name.Name != "CreateFromPartnerFlag" || len(fn.Recv.List) == 0 {
				continue
			}
			recv := fn.Recv.List[0].Type
			if star, ok := recv.(*ast.StarExpr); ok {
				if ident, ok := star.X.(*ast.Ident); ok && ident.Name == "Service" {
					createFromPartnerFlagDecls++
				}
			}
		}
	}
	require.Equal(t, 1, createFromPartnerFlagDecls)

	// Domain approval kinds include the single V5-owned impact_confirmation
	// kind and no duplicate asset_handling/partner transfer approval kind.
	domainFiles, _ := parseProductionGoFiles(t, filepath.Join(root, "internal", "domain"))
	impactConfirmationValues := 0
	for _, file := range domainFiles {
		ast.Inspect(file, func(node ast.Node) bool {
			spec, ok := node.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for _, value := range spec.Values {
				lit, ok := value.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				unquoted, uerr := strconv.Unquote(lit.Value)
				if uerr != nil {
					continue
				}
				if unquoted == "impact_confirmation" {
					impactConfirmationValues++
				}
				require.NotContains(t, strings.ToLower(unquoted), "asset_handling")
				require.NotContains(t, strings.ToLower(unquoted), "partner_asset")
			}
			return true
		})
	}
	require.Equal(t, 1, impactConfirmationValues)
	require.Equal(t, domain.ApprovalKind("impact_confirmation"), domain.ApprovalKindImpactConfirmation)
	require.True(t, domain.ApprovalKindImpactConfirmation.Valid())

	// M11 fake source creates proof/finding/transfer through the canonical V5
	// executor/service and crypto_asset_transfers table only.
	src, ref, cap := partnerFlagFixture(t, env)
	svc := *env.svc
	svc.PartnerFlags = src
	svc.PartnerDestinationID = env.destID
	state := newFakeEVMState()
	state.setNative(env.from, "1000000000000000000")
	adapter := env.newLabAdapter(state)
	ex := env.executor(map[impactproof.Chain]impactproof.ChainAdapter{impactproof.ChainEVM: adapter})
	svc.Executor = ex
	env.svc = &svc

	proof, err := svc.CreateFromPartnerFlag(ctx, ref, impactproof.NetworkLabLocal)
	require.NoError(t, err)
	require.Equal(t, impactproof.SourcePartnerFlag, proof.SourceKind)
	require.NotEmpty(t, proof.KeyFindingID)
	require.NotEmpty(t, proof.DestinationID)
	finding, err := env.st.GetCryptoWalletFinding(ctx, proof.KeyFindingID)
	require.NoError(t, err)
	require.Equal(t, proof.ID, finding.ProofRunID)
	require.Equal(t, cap.ID, finding.EvidenceID)

	snap := validWalletSnapshot(impactproof.ChainEVM, impactproof.NetworkLabLocal, env.from, "1000000000000000000", nil, nil)
	snap.RPCRef = "vault:lab-exec"
	plan, err := ex.Plan(ctx, impactproof.PlanRequest{
		EngagementID: env.eng.ID, ProofRunID: proof.ID, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal, From: env.from, To: env.to,
		Snapshot: snap, FeePolicy: defaultCryptoFeePolicy(),
	})
	require.NoError(t, err)
	loadedProof, err := env.st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	proof = *loadedProof
	require.Equal(t, plan.IntentHash, proof.IntentHash)
	require.Equal(t, plan.PlanHash, proof.PlanHash)
	req := env.requestApprovals(t, proof, impactproof.ApprovalBinding{})
	require.NotEmpty(t, req.ToolApprovalID)
	env.approve(t, req.ToolApprovalID)
	_, err = env.svc.FinalizeApproval(ctx, proof.ID, impactproof.ApprovalBinding{
		ToolApprovalID: req.ToolApprovalID, ToolHash: req.ToolHash,
		IntentHash: proof.IntentHash, PlanHash: proof.PlanHash,
	})
	require.NoError(t, err)
	execState, err := env.svc.Execute(ctx, proof.ID, false)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferBroadcast, execState.Status)
	require.NotEmpty(t, execState.TxHash)
	res, err := ex.Verify(ctx, proof.ID)
	require.NoError(t, err)
	require.True(t, res.Verified, res.Reason)

	transfers, err := env.st.ListCryptoTransfersByPlan(ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, transfers, 1)
	require.Equal(t, domain.TransferConfirmed, transfers[0].Status)
	require.Equal(t, proof.ID, transfers[0].ProofRunID)
	require.NotEmpty(t, transfers[0].TxHash)

	var assetTransferRows int
	require.NoError(t, env.st.DB().QueryRowContext(ctx, `SELECT count(*) FROM crypto_asset_transfers`).Scan(&assetTransferRows))
	require.Equal(t, 1, assetTransferRows)
	var forbiddenRows int
	require.NoError(t, env.st.DB().QueryRowContext(ctx,
		`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='partner_asset_transfers'`).Scan(&forbiddenRows))
	require.Zero(t, forbiddenRows)
}

// torOnlyRoundTripper simulates the M11 Tor-only transport injection: every
// RPC request must flow through the explicitly injected transport and any
// non-fixture host is refused; a direct dial bypassing the transport would
// leave the call counter at zero and fail the assertions below.
type torOnlyRoundTripper struct {
	mu    sync.Mutex
	calls int
	hosts []string
	base  http.RoundTripper
}

func (t *torOnlyRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Hostname() != "127.0.0.1" {
		return nil, errors.New("tor-only transport refused non-injected host")
	}
	t.mu.Lock()
	t.calls++
	t.hosts = append(t.hosts, req.URL.Host)
	t.mu.Unlock()
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

func (t *torOnlyRoundTripper) Calls() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.calls
}

func newEVMInspectFixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var result any
		switch req.Method {
		case "eth_chainId":
			result = "0x7a69"
		case "eth_blockNumber":
			result = "0x64"
		case "eth_getBalance":
			result = "0xde0b6b3a7640000"
		case "eth_getLogs":
			result = []any{}
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32601, "message": "method not found"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	})
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func TestM11TorRPCFactoryInjection(t *testing.T) {
	ctx := context.Background()
	env := newApprovalEnv(t)
	state := newFakeEVMState()
	state.setNative(env.from, "1000000000000000000")
	srv := newFakeEVMServer(t, state, fakeEVMShareOpts{})
	// The shared fake EVM server predates log-scan support; for the transport
	// injection assertion, use a small JSON-RPC fixture that handles the inspect
	// calls (chain id/block/balance/empty Transfer logs).
	inspectSrv := newEVMInspectFixtureServer(t)
	provider := cryptoproof.StaticEndpointProvider{Endpoint: cryptoproof.Endpoint{
		URL: srv.URL, ChainID: "31337", Ref: "tor:evm-lab-exec",
	}}
	inspectProvider := cryptoproof.StaticEndpointProvider{Endpoint: cryptoproof.Endpoint{
		URL: inspectSrv.URL, ChainID: "31337", Ref: "tor:evm-lab-exec",
	}}

	// Actual V5 RPC factory injection point: cryptoproof.Factory with an
	// injected HTTPClient/transport plus endpoint provider. (There is no
	// separate impactproof.RPCFactory type; M11 supplies a Tor-only transport.)
	torFactoryTransport := &torOnlyRoundTripper{}
	factory := &cryptoproof.Factory{
		Endpoints:  provider,
		HTTPClient: &http.Client{Transport: torFactoryTransport},
		Now:        env.nowFn,
	}
	var _ interface {
		Client(context.Context, impactproof.Chain, impactproof.Network, cryptoproof.EndpointKind) (cryptoproof.JSONRPC, error)
	} = factory
	rpc, err := factory.Client(cryptoproof.WithEngagementID(ctx, env.eng.ID),
		impactproof.ChainEVM, impactproof.NetworkLabLocal, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	var chainID string
	require.NoError(t, rpc.Call(ctx, "eth_chainId", nil, &chainID))
	require.Equal(t, "0x7a69", strings.ToLower(chainID))
	require.NoError(t, rpc.Close())
	require.GreaterOrEqual(t, torFactoryTransport.Calls(), 1)

	// Chain adapter injection compiles with the same endpoint transport wiring:
	// all inspection RPCs go through the injected HTTPClient/transport.
	torAdapterTransport := &torOnlyRoundTripper{}
	adapter, err := evm.New(evm.Config{
		EndpointProvider: inspectProvider,
		HTTPClient:       &http.Client{Transport: torAdapterTransport},
		ChainID:          31337,
		Now:              env.nowFn,
	})
	require.NoError(t, err)
	snapshot, err := adapter.Inspect(cryptoproof.WithEngagementID(ctx, env.eng.ID), impactproof.InspectRequest{
		EngagementID: env.eng.ID, Address: env.from, Chain: impactproof.ChainEVM,
		Network: impactproof.NetworkLabLocal,
	})
	require.NoError(t, err)
	require.Equal(t, env.from, snapshot.Address)
	require.Equal(t, "1000000000000000000", snapshot.NativeAtomic)
	require.GreaterOrEqual(t, torAdapterTransport.Calls(), 2)

	// Actual signer injection point: impactproof.Service.KeyProvider returns
	// ephemeral key material for Preview/Execute; ChainAdapter.Sign receives it
	// and must zero the material. M11 PinnedCLISigner plugs in through this
	// callback without a second signer type.
	lab := env.seedLabProof()
	keyProviderCalls := 0
	env.svc.KeyProvider = func(_ context.Context, _ domain.CryptoProofRun, _ impactproof.SweepPlan) (impactproof.KeyMaterial, error) {
		keyProviderCalls++
		return impactproof.KeyMaterial{
			Format: env.keyMat.Format,
			Bytes:  append([]byte(nil), env.keyMat.Bytes...),
		}, nil
	}
	stateOut, err := env.svc.Preview(ctx, lab.proof.ID)
	require.NoError(t, err)
	require.Equal(t, impactproof.TransferSigned, stateOut.Status)
	require.Equal(t, "dry_run", stateOut.SkipReason)
	require.Empty(t, stateOut.TxHash)
	require.Equal(t, 1, keyProviderCalls)
	require.Equal(t, 0, lab.state.sendRawCallsCount(), "preview must not broadcast")
}
