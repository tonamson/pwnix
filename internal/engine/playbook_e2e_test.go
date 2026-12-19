package engine

// V2 U2 Task 15 fake-dind/rtnet/runtime end-to-end suite. It drives the real
// engine, playbook service, ATT&CK recorder, shared approvals, vault, cleanup
// orchestrator and KB pack ingestion with a fake sandbox/gateway/audit so the
// gated live lab suite is not required. No Docker or live target is touched.

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/approval"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/attack"
	"rtresearch/internal/curator"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/kb"
	"rtresearch/internal/l3policy"
	"rtresearch/internal/playbooks"
	"rtresearch/internal/policy"
	"rtresearch/internal/providers"
	"rtresearch/internal/rtnet"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
	"rtresearch/internal/vault"
)

// --- fake runtime ---------------------------------------------------------

type e2eSandbox struct {
	mu      sync.Mutex
	specs   []sandbox.ToolRunSpec
	runFn   func(sandbox.ToolRunSpec) sandbox.ToolRunResult
	imageID string
}

func (f *e2eSandbox) ImageID(context.Context, string) (string, error) {
	if f.imageID == "" {
		return "sha256:" + strings.Repeat("b", 64), nil
	}
	return f.imageID, nil
}
func (f *e2eSandbox) EnsureEngagementNetwork(context.Context, string, string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-egress", ProxyURL: "http://rtguard:8080"}, nil
}
func (f *e2eSandbox) EnsureResearchNetwork(context.Context, string, string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-research", ProxyURL: "http://rtguard:8080"}, nil
}
func (f *e2eSandbox) EnsureOfflineNetwork(_ context.Context, engagementID string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-offline-" + engagementID}, nil
}
func (f *e2eSandbox) EnsureNet(_ context.Context, _ string) (sandbox.GuardEndpoint, error) {
	return sandbox.GuardEndpoint{AdminURL: "http://rtnet:18081", ContainerID: "rtnet-e2e"}, nil
}
func (f *e2eSandbox) EnsureL3Network(_ context.Context, _ *store.Store, engagementID, segmentID string) (sandbox.L3NetworkInfo, error) {
	return sandbox.L3NetworkInfo{
		EngagementID: engagementID, Name: "rt-l3-" + segmentID,
		SegmentName: segmentID, SegmentID: segmentID, SegmentCIDR: "10.0.0.0/24",
		GatewayIP: "10.0.0.2", DNSIP: "10.0.0.2",
	}, nil
}
func (f *e2eSandbox) ListL3Networks(context.Context) ([]sandbox.L3NetworkInfo, error) {
	return nil, nil
}
func (f *e2eSandbox) RunTool(_ context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error) {
	f.mu.Lock()
	f.specs = append(f.specs, spec)
	fn := f.runFn
	f.mu.Unlock()
	res := sandbox.ToolRunResult{ContainerID: "cid-e2e", ExitCode: 0}
	if fn != nil {
		res = fn(spec)
	}
	if res.ContainerID == "" {
		res.ContainerID = "cid-e2e"
	}
	if res.Stdout == nil {
		res.Stdout = []byte("ok\n")
	}
	return res, nil
}
func (f *e2eSandbox) snapshot() []sandbox.ToolRunSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sandbox.ToolRunSpec(nil), f.specs...)
}

type e2eGatewayPush struct {
	EngagementID string
	SegmentID    string
	Prepared     toolexec.PreparedGateway
}

type e2eGatewayController struct {
	mu         sync.Mutex
	segments   map[string]domain.Segment
	pushes     []e2eGatewayPush
	prepareErr error
	pushErr    error
	version    int64
}

func (f *e2eGatewayController) PrepareGateway(_ context.Context, engagementID, segmentID, targetHost string, argPorts []int, protocols []string) (toolexec.PreparedGateway, error) {
	if f.prepareErr != nil {
		return toolexec.PreparedGateway{}, f.prepareErr
	}
	seg, ok := f.segments[segmentID]
	if !ok {
		return toolexec.PreparedGateway{}, fmt.Errorf("segment %q is not configured", segmentID)
	}
	if len(argPorts) == 0 {
		// The production L3Gateway derives action/fixed ports from the
		// manifest; this fake receives only the executor's generic contract,
		// so use the AD management ports exercised by this suite.
		argPorts = []int{135, 445}
	}
	if len(protocols) == 0 {
		protocols = []string{"tcp"}
	}
	allow := make([]rtnet.AllowRule, 0, len(argPorts)*len(protocols))
	for _, port := range argPorts {
		for _, proto := range protocols {
			allow = append(allow, rtnet.AllowRule{IP: targetHost, Port: fmt.Sprint(port), Protocol: proto})
		}
	}
	policy := rtnet.SegmentPolicy{
		SegmentID: segmentID, SegmentName: seg.Name, SegmentCIDR: seg.CIDR,
		Allow: allow,
		Rate: rtnet.RatePolicy{
			PacketsPerSecond: 100, PacketBurst: 200, ConnectionsPerMinute: 60,
			ConnectionBurst: 10, MaxConcurrent: 2,
		},
	}
	info := sandbox.L3NetworkInfo{
		EngagementID: engagementID, Name: "rt-l3-" + segmentID,
		SegmentName: seg.Name, SegmentID: segmentID, SegmentCIDR: seg.CIDR,
		GatewayIP: "10.0.0.2", DNSIP: "10.0.0.2",
	}
	return toolexec.PreparedGateway{
		Info: info, Segment: seg, Policy: policy,
		EffectiveCaps: l3policy.RateCaps{
			PacketsPerSecond: 100, PacketBurst: 200, ConnectionsPerMinute: 60,
			ConnectionBurst: 10, MaxConcurrent: 2, DNSQueriesPerMinute: 60, DNSBurst: 10,
		},
		ResolvedIPs:         []string{targetHost},
		Ports:               append([]int(nil), argPorts...),
		EffectivePorts:      append([]int(nil), argPorts...),
		Protocols:           append([]string(nil), protocols...),
		MatchedScopeRuleIDs: []string{"scope-e2e"},
		TargetHost:          targetHost,
	}, nil
}

func (f *e2eGatewayController) PushGateway(_ context.Context, engagementID, segmentID string, prepared toolexec.PreparedGateway) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pushErr != nil {
		return 0, f.pushErr
	}
	f.version++
	f.pushes = append(f.pushes, e2eGatewayPush{EngagementID: engagementID, SegmentID: segmentID, Prepared: prepared})
	return f.version, nil
}

func (f *e2eGatewayController) ReleaseGateway(context.Context, string, string) error { return nil }

func (f *e2eGatewayController) snapshot() ([]e2eGatewayPush, int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]e2eGatewayPush(nil), f.pushes...), f.version
}

type e2eNetGuard struct {
	mu     sync.Mutex
	pushes []rtnet.PolicySnapshot
}

func (f *e2eNetGuard) PushPolicy(_ context.Context, snapshot rtnet.PolicySnapshot) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pushes = append(f.pushes, snapshot)
	return int64(len(f.pushes)), nil
}

type e2eDataStager struct{}

func (e2eDataStager) StageDataset(_ context.Context, id string) ([]byte, error) {
	switch id {
	case "users-small":
		return []byte("alice\njdoe\n"), nil
	case "passwords-small":
		return []byte("Summer2026!\n"), nil
	default:
		return nil, fmt.Errorf("unknown dataset %q", id)
	}
}

type e2eAudit struct {
	mu    sync.Mutex
	seq   int64
	since []int64
}

func (f *e2eAudit) AuditSince(_ context.Context, since int64) ([]rtnet.AuditEntry, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.since = append(f.since, since)
	f.seq = since + 1
	return []rtnet.AuditEntry{{
		Seq: f.seq, TsUTC: "2026-12-19T12:00:00Z", EngagementID: testEngagementID,
		Segment: "seg-lab", SrcIP: "10.0.0.10", DstIP: "10.0.0.10",
		DstPort: "445", Protocol: "tcp", Action: "allow", Reason: "allow_rule",
		Rule: "rt_a_e2e", Packets: 1, Bytes: 60,
	}}, f.seq, nil
}
func (f *e2eAudit) calls() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int64(nil), f.since...)
}

type e2eResolver struct{ ips map[string]string }

func (f *e2eResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ip, ok := f.ips[strings.ToLower(host)]
	if !ok {
		return nil, fmt.Errorf("no such host %q", host)
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return nil, fmt.Errorf("bad ip for %q", host)
	}
	return []net.IPAddr{{IP: parsed}}, nil
}

// e2eVaultResolver is the real vault service behind the executor resolver
// boundary: secrets are decrypted only at execution time.
type e2eVaultResolver struct{ svc *vault.Service }

func (r e2eVaultResolver) ResolveCredential(ctx context.Context, engagementID, ref string) (toolexec.CredentialMaterial, error) {
	cred, err := r.svc.Store.GetCredential(ctx, ref)
	if err != nil {
		return toolexec.CredentialMaterial{}, toolexec.ErrCredentialUnavailable
	}
	secret, err := r.svc.Resolve(ctx, ref, engagementID)
	if err != nil {
		return toolexec.CredentialMaterial{}, toolexec.ErrCredentialUnavailable
	}
	material := toolexec.CredentialMaterial{User: cred.Principal, Domain: cred.Domain}
	switch cred.Kind {
	case domain.CredentialPassword:
		material.Password = string(secret)
	case domain.CredentialNTLMHash:
		material.NTHash = string(secret)
	default:
		return toolexec.CredentialMaterial{}, toolexec.ErrCredentialUnavailable
	}
	return material, nil
}

// --- harness --------------------------------------------------------------

type playbookE2EHarness struct {
	*harness
	sb       *e2eSandbox
	l3       *e2eGatewayController
	audit    *e2eAudit
	vault    *vault.Service
	executor *toolexec.Executor
}

func newPlaybookE2EHarness(t *testing.T) *playbookE2EHarness {
	t.Helper()
	h := playbookHarness(t)
	clock := func() time.Time { return *h.now }
	now := *h.now

	pol, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)
	pol.L3GatewayEnabled = true
	pol.AllowedPacksTools = []string{"apt-internal"}
	pol.DefaultBudgetTokens = 100000
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, *pol))

	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-e2e", EngagementID: testEngagementID, Type: domain.ScopeIP,
		Value: "10.0.0.10", Ports: "53,88,135,139,389,445,464,636,3268,3269,5985",
		CreatedAt: now,
	}))
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-e2e-domain", EngagementID: testEngagementID, Type: domain.ScopeDomain,
		Value: "corp.example", Ports: "88,389,445", CreatedAt: now,
	}))
	// The domain name is also a verified topology asset so logical AD targets
	// are segment-scoped instead of running with an empty segment.
	require.NoError(t, h.st.CreateAsset(h.ctx, domain.Asset{
		ID: "asset-e2e-domain", EngagementID: testEngagementID, Kind: domain.AssetDomain,
		Name: "corp.example", Hostname: "corp.example", IP: "10.0.0.10",
		SegmentID: "seg-dc", Status: "active", CreatedAt: now, UpdatedAt: now,
	}))

	sealer, err := secrets.New([]byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)
	v := &vault.Service{Store: h.st, Sealer: sealer, Redactor: vault.NewRedactor(), Now: clock}
	h.eng.Vault = v
	if _, err := v.AddCredential(h.ctx, vault.AddCredentialInput{
		ID: "cred-1", EngagementID: testEngagementID, Kind: domain.CredentialPassword,
		Principal: "alice", Domain: "CORP", Target: "10.0.0.10", Secret: []byte("OperatorPass!"),
	}); err != nil {
		t.Fatalf("add credential: %v", err)
	}

	art := &artifacts.Store{Records: h.st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: clock}
	sb := &e2eSandbox{}
	l3 := &e2eGatewayController{
		segments: map[string]domain.Segment{
			"seg-dc": {
				ID: "seg-dc", EngagementID: testEngagementID, Name: "lab-dc",
				Zone: domain.ZoneInternal, CIDR: "10.0.0.0/24", Profile: domain.SegmentProfileL3,
				CreatedAt: now, UpdatedAt: now,
			},
		},
	}
	audit := &e2eAudit{seq: 0}
	ex := &toolexec.Executor{
		Store: h.st, Artifacts: art, Sandbox: sb,
		L3: l3, NetGuard: &e2eNetGuard{}, NetAudit: audit, AuditStore: h.st,
		DataStager:         e2eDataStager{},
		Resolver:           &e2eResolver{ips: map[string]string{"corp.example": "10.0.0.10"}},
		Now:                clock,
		ProxySecret:        func(id string) string { return "proxy-" + id },
		CredentialResolver: e2eVaultResolver{svc: v},
		Vault:              v,
		Redactor:           v.Redactor,
		Approvals:          &approval.Service{Store: h.st, Now: clock},
	}
	h.eng.Tools = ex
	h.eng.Artifacts = art
	h.eng.Approvals = &approval.Service{Store: h.st, Now: clock}
	h.eng.Attack = attack.NewRecorder(h.st, clock)
	h.eng.Caps = &policy.CapTracker{Store: h.st, Now: clock}
	_, err = h.eng.Playbooks.SyncCatalog(h.ctx)
	require.NoError(t, err)
	return &playbookE2EHarness{harness: h, sb: sb, l3: l3, audit: audit, vault: v, executor: ex}
}

var e2eTechniquePattern = regexp.MustCompile(`ATT&CK:\s*(T[0-9]{4}(?:\.[0-9]{3})?)`)

func e2eTechniqueFromRequest(req gateway.CallRequest) string {
	m := e2eTechniquePattern.FindStringSubmatch(req.Req.System)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

func e2eToolCallFor(t *testing.T, techID string) providers.ToolCall {
	t.Helper()
	var tool, args string
	switch techID {
	case "T1046":
		tool = "nmap_scan"
		args = `{"targets":["10.0.0.10"],"ports":"53,88,135,139,389,445,464,636,3268,3269,5985","service_detect":true}`
	case "T1087.002":
		tool = "netexec_action"
		args = `{"protocol":"smb","targets":["10.0.0.10"],"action":"enum_users","domain":"corp.example","credential_ref":"cred-1"}`
	case "T1069.002":
		tool = "netexec_action"
		args = `{"protocol":"ldap","targets":["10.0.0.10"],"action":"enum_groups","domain":"corp.example","credential_ref":"cred-1"}`
	case "T1482", "T1615":
		tool = "bloodhound_collect"
		args = `{"domain":"corp.example","credential_ref":"cred-1","collection":"Default"}`
	default:
		t.Fatalf("no e2e tool call for technique %q", techID)
	}
	return providers.ToolCall{ID: "call-" + uuid.NewString(), Name: tool, Arguments: args}
}

func e2eReport(t *testing.T, techID string) string {
	t.Helper()
	return reportJSON(t, "playbook step done", []string{"observed tool output for " + techID}, nil,
		[]agents.AgentFinding{{
			Title:       "AD discovery evidence " + techID,
			Severity:    "low",
			Evidence:    "tool output artifact for " + techID,
			Impact:      "read-only discovery evidence",
			Remediation: "review lab directory exposure",
			Confidence:  "high",
		}})
}

func (h *playbookE2EHarness) scriptWorker(t *testing.T) {
	t.Helper()
	turns := map[string]int{}
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{}, fmt.Errorf("planner must not run for a compiled playbook")
		case agents.RoleRecon, agents.RoleExploit, agents.RoleAnalyst:
			tech := e2eTechniqueFromRequest(req)
			require.NotEmpty(t, tech, "compiled playbook node must carry ATT&CK context")
			if turns[req.NodeID] == 0 {
				turns[req.NodeID]++
				call := e2eToolCallFor(t, tech)
				return gateway.CallResult{ToolCalls: []providers.ToolCall{call}}, nil
			}
			return gateway.CallResult{Text: e2eReport(t, tech)}, nil
		case agents.RoleVerifier:
			require.Empty(t, req.Req.Tools, "verifier/cleanup node must see no tools")
			return gateway.CallResult{Text: reportJSON(t, "verified evidence and cleanup", []string{"cleanup checked"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "Playbook run complete. Lab-only discovery; no persistence or evasion beyond the plan."}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
}

const (
	e2eNetExecFixture    = `{"protocol":"ldap","targets":["10.0.0.10"],"results":[{"target":"10.0.0.10","hostname":"dc01.corp.example","domain":"corp.example","signing":true,"smbv1":false,"users":["alice","bob"],"groups":["Domain Admins","Domain Users"]}]}`
	e2eBloodHoundFixture = "INFO: Found 5 users\nINFO: Found 7 groups\nINFO: Found 2 computers\nINFO: Found 1 domains\nINFO: Found 2 gpos\nINFO: Found 4 ous\nINFO: Found 0 containers\n"
)

func (h *playbookE2EHarness) scriptSandbox(t *testing.T) {
	t.Helper()
	netexecParsed, ok := toolexec.ParseToolOutput("netexec-json", []byte(e2eNetExecFixture), 1<<20)
	require.True(t, ok, "netexec fixture must parse")
	require.Contains(t, netexecParsed, `"parser":"netexec-json"`)
	bhParsed, ok := toolexec.ParseToolOutput("bloodhound-summary", []byte(e2eBloodHoundFixture), 1<<20)
	require.True(t, ok, "bloodhound fixture must parse")
	require.Contains(t, bhParsed, `"parser":"bloodhound-summary"`)
	h.sb.runFn = func(spec sandbox.ToolRunSpec) sandbox.ToolRunResult {
		joined := strings.Join(spec.Cmd, " ")
		switch {
		case strings.Contains(joined, "nmap"):
			return sandbox.ToolRunResult{ExitCode: 0, Stdout: []byte(`<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port></ports></host></nmaprun>`)}
		case strings.Contains(joined, "nxc"):
			// NetExec 1.5.1 has no --json flag; the parser consumes the stable
			// JSON shape used by the wrapper tests, including LDAP groups.
			return sandbox.ToolRunResult{ExitCode: 0, Stdout: []byte(e2eNetExecFixture)}
		case strings.Contains(joined, "bloodhound-collect"):
			return sandbox.ToolRunResult{ExitCode: 0, Stdout: []byte(e2eBloodHoundFixture)}
		case strings.Contains(joined, "secretsdump"):
			data, err := os.ReadFile(filepath.Join("..", "toolexec", "testdata", "impacket_secretsdump.txt"))
			require.NoError(t, err)
			return sandbox.ToolRunResult{ExitCode: 0, Stdout: data}
		default:
			return sandbox.ToolRunResult{ExitCode: 0, Stdout: []byte("ok\n")}
		}
	}
}

// driveToTerminal approves every pending invocation and resumes until the run
// reaches a terminal state. It fails when a pause has no pending approval.
func (h *playbookE2EHarness) driveToTerminal(t *testing.T, runID string) *domain.Run {
	t.Helper()
	for i := 0; i < 40; i++ {
		run, err := h.st.GetRun(h.ctx, runID)
		require.NoError(t, err)
		switch run.Status {
		case domain.RunCompleted, domain.RunFailed, domain.RunStopped:
			return run
		case domain.RunPaused:
		default:
			t.Fatalf("unexpected run status %q while waiting for approval", run.Status)
		}
		approvals, err := h.st.ListApprovalsByRun(h.ctx, runID)
		require.NoError(t, err)
		pending := 0
		for _, a := range approvals {
			if a.Status != domain.ApprovalPending {
				continue
			}
			pending++
			_, err := h.eng.Approvals.Decide(h.ctx, a.ID, domain.ApprovalApproved, "task15 e2e approval")
			require.NoError(t, err)
		}
		require.NotZero(t, pending, "paused run has no pending approval to drive")
		require.NoError(t, h.eng.ResumeRun(h.ctx, runID))
		job := h.claimJob("test-worker")
		require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	}
	t.Fatalf("run %s did not reach a terminal state", runID)
	return nil
}

func (h *playbookE2EHarness) assertNoSecretInDB(t *testing.T, secrets ...string) {
	t.Helper()
	db := h.st.DB()
	ctx := context.Background()
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'goose_%'`)
	require.NoError(t, err)
	var names []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		names = append(names, name)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	for _, table := range names {
		skip := map[string]bool{}
		if table == "credentials" || table == "loot_items" || table == "cloud_credentials" {
			skip["secret_encrypted"] = true
		}
		q := fmt.Sprintf(`SELECT * FROM %q`, table)
		dataRows, err := db.QueryContext(ctx, q)
		require.NoError(t, err, q)
		colTypes, err := dataRows.ColumnTypes()
		require.NoError(t, err)
		cols := make([]string, len(colTypes))
		for i, ct := range colTypes {
			cols[i] = ct.Name()
		}
		for dataRows.Next() {
			values := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range values {
				ptrs[i] = &values[i]
			}
			require.NoError(t, dataRows.Scan(ptrs...))
			for i, value := range values {
				if skip[cols[i]] {
					continue
				}
				var text string
				switch v := value.(type) {
				case nil:
					continue
				case []byte:
					text = string(v)
				case string:
					text = v
				default:
					text = fmt.Sprint(v)
				}
				for _, secret := range secrets {
					require.NotContains(t, text, secret, "table %s column %s leaked a secret", table, cols[i])
				}
			}
		}
		require.NoError(t, dataRows.Err())
		require.NoError(t, dataRows.Close())
	}
	// Raw SQLite bytes (main + WAL/SHM) catch uncheckpointed pages that a
	// logical table scan cannot see.
	info, err := db.QueryContext(ctx, `PRAGMA database_list`)
	require.NoError(t, err)
	dbPath := ""
	for info.Next() {
		var seq int
		var name, file string
		require.NoError(t, info.Scan(&seq, &name, &file))
		if name == "main" {
			dbPath = file
		}
	}
	require.NoError(t, info.Err())
	require.NoError(t, info.Close())
	require.NotEmpty(t, dbPath)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		raw, rerr := os.ReadFile(dbPath + suffix)
		if os.IsNotExist(rerr) {
			continue
		}
		require.NoError(t, rerr)
		for _, secret := range secrets {
			require.NotContains(t, string(raw), secret, "raw db file %s leaked a secret", filepath.Base(dbPath+suffix))
		}
	}
}

// --- tests ----------------------------------------------------------------

// Shared approval request/decide/consume/replay and double-consume races are
// covered at the HTTP layer by internal/api/v2_approvals_test.go and at the
// service layer by internal/approval/service_test.go. This e2e drives the same
// shared service through engine dispatch without duplicating HTTP plumbing.
func TestPlaybookE2EAdEnumerationApprovalAudit(t *testing.T) {
	h := newPlaybookE2EHarness(t)
	h.scriptWorker(t)
	h.scriptSandbox(t)

	run, playbookRun, err := h.eng.StartPlaybookRun(h.ctx, testEngagementID, "ad-enumeration", "", `{"domain":"corp.example","dc_ip":"10.0.0.10","credential_ref":"cred-1"}`, domain.OriginAPI)
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))

	// First approval pauses before any L3 push or sandbox container.
	paused := h.requireRunStatus(run.ID, domain.RunPaused)
	_ = paused
	pending, err := h.st.ListApprovals(h.ctx, domain.ApprovalPending, testEngagementID)
	require.NoError(t, err)
	require.NotEmpty(t, pending)
	pushes, _ := h.l3.snapshot()
	require.Empty(t, pushes, "no segment push before the first approval")
	require.Empty(t, h.sb.snapshot(), "no sandbox run before the first approval")

	final := h.driveToTerminal(t, run.ID)
	require.Equal(t, domain.RunCompleted, final.Status, final.Error)

	stored, err := h.st.GetPlaybookRun(h.ctx, playbookRun.ID)
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookRunCompleted, stored.Status)

	nodes := h.nodes(run.ID)
	require.Len(t, nodes, 8, "plan + 5 techniques + verifier + final report")
	verifier := h.nodeByRole(run.ID, agents.RoleVerifier)
	require.Contains(t, verifier.Title, "Verify evidence and cleanup")
	require.Equal(t, domain.NodeDone, verifier.Status)

	steps, err := h.st.ListAttackStepsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, steps, 5)
	for _, tech := range []string{"T1046", "T1087.002", "T1069.002", "T1482", "T1615"} {
		found := false
		for _, step := range steps {
			if step.TechniqueID == tech {
				found = true
				require.Equal(t, "success", step.Outcome)
				require.NotEmpty(t, step.EvidenceRefJSON)
			}
		}
		require.True(t, found, "missing ATT&CK step %s", tech)
	}

	items := h.caseItems(run.ID)
	require.NotEmpty(t, items)
	findings := 0
	for _, item := range items {
		if item.Kind == domain.CaseFinding {
			findings++
		}
	}
	require.GreaterOrEqual(t, findings, 5, "each technique report must persist a finding")

	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.NotEmpty(t, approvals)
	for _, a := range approvals {
		require.Equal(t, domain.ApprovalApproved, a.Status)
		require.False(t, a.ConsumedAt.IsZero(), "approval %s must be atomically consumed", a.ID)
	}
	// Replaying a consumed approval fails closed.
	first := approvals[0]
	_, err = h.eng.Approvals.Consume(h.ctx, first.ID, first.InvocationHash, "e2e", "invocation:replay")
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)

	pushes, version := h.l3.snapshot()
	require.Equal(t, 5, len(pushes), "one per-segment push per gateway tool")
	require.Equal(t, int64(5), version)
	for _, push := range pushes {
		require.Equal(t, testEngagementID, push.EngagementID)
		require.Equal(t, "seg-dc", push.SegmentID)
		require.NotEmpty(t, push.Prepared.Policy.Allow)
	}
	require.Len(t, h.sb.snapshot(), 5)

	auditCalls := h.audit.calls()
	require.NotEmpty(t, auditCalls)
	for i := 1; i < len(auditCalls); i++ {
		require.GreaterOrEqual(t, auditCalls[i], auditCalls[i-1], "audit cursor must be monotonic")
	}
	cursor, err := h.st.GetRTNetAuditCursor(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Greater(t, cursor, int64(0))

	evs := h.events(run.ID)
	require.GreaterOrEqual(t, eventCount(evs, "network_flow_allowed"), 5)
	require.Equal(t, 1, eventCount(evs, "playbook_run_started"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "OperatorPass!")
	}
	h.assertNoSecretInDB(t, "OperatorPass!", "8846f7eaee8fb117ad06bdd830b7586c")
}

func TestPlaybookE2ECredentialReuseFromParser(t *testing.T) {
	h := newPlaybookE2EHarness(t)
	h.scriptWorker(t)
	h.scriptSandbox(t)
	run, node := newInternalRunNode(h.harness, agents.RoleExploit)
	run.EngagementID = testEngagementID
	require.NoError(t, h.st.UpdateRun(h.ctx, *run))

	first := providers.ToolCall{
		ID: "call-reuse-1", Name: "impacket_action",
		Arguments: `{"action":"secretsdump","target":"10.0.0.10","credential_ref":"cred-1"}`,
	}
	out, err := h.eng.executeToolCall(h.ctx, run, node, first, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, out.Status)
	_, err = h.eng.Approvals.Decide(h.ctx, out.ApprovalID, domain.ApprovalApproved, "reuse first")
	require.NoError(t, err)
	out, err = h.eng.executeApprovedToolCall(h.ctx, run, node, first, out.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)

	creds, err := h.st.ListCredentialsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	var extracted *domain.Credential
	for i := range creds {
		if creds[i].Kind == domain.CredentialNTLMHash && creds[i].Principal == "alice" {
			extracted = &creds[i]
		}
	}
	require.NotNil(t, extracted, "secretsdump parser must store the alice NTLM hash in the vault")
	secret, err := h.vault.Resolve(h.ctx, extracted.ID, testEngagementID)
	require.NoError(t, err)
	require.Equal(t, "8846f7eaee8fb117ad06bdd830b7586c", string(secret))

	second := providers.ToolCall{
		ID: "call-reuse-2", Name: "netexec_action",
		Arguments: fmt.Sprintf(`{"protocol":"ldap","targets":["10.0.0.10"],"action":"enum_users","domain":"corp.example","credential_ref":%q,"auth_kind":"nthash"}`, extracted.ID),
	}
	out, err = h.eng.executeToolCall(h.ctx, run, node, second, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, out.Status)
	_, err = h.eng.Approvals.Decide(h.ctx, out.ApprovalID, domain.ApprovalApproved, "reuse second")
	require.NoError(t, err)
	out, err = h.eng.executeApprovedToolCall(h.ctx, run, node, second, out.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)

	specs := h.sb.snapshot()
	require.Len(t, specs, 2)
	require.Contains(t, strings.Join(specs[1].Cmd, " "), "8846f7eaee8fb117ad06bdd830b7586c", "hash is injected only at execution time")
	require.NotContains(t, string(second.Arguments), "8846f7eaee8fb117ad06bdd830b7586c")
	require.NotContains(t, string(mustMarshal(t, specs[1].Cmd)), "OperatorPass!")
	h.assertNoSecretInDB(t, "OperatorPass!", "8846f7eaee8fb117ad06bdd830b7586c")
}

func TestPlaybookE2ECapsStopBeforeSandbox(t *testing.T) {
	h := newPlaybookE2EHarness(t)
	h.scriptWorker(t)
	h.scriptSandbox(t)
	pol, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)
	pol.CapsJSON = `{"max_actions":1}`
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, *pol))

	run, _, err := h.eng.StartPlaybookRun(h.ctx, testEngagementID, "ad-enumeration", "", `{"domain":"corp.example","dc_ip":"10.0.0.10","credential_ref":"cred-1"}`, domain.OriginAPI)
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunPaused)

	pending, err := h.st.ListApprovals(h.ctx, domain.ApprovalPending, testEngagementID)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	_, err = h.eng.Approvals.Decide(h.ctx, pending[0].ID, domain.ApprovalApproved, "cap resume")
	require.NoError(t, err)
	require.NoError(t, h.eng.ResumeRun(h.ctx, run.ID))
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunPaused)

	require.Empty(t, h.sb.snapshot(), "cap-exceeded retry must not reach the sandbox")
	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "cap_reached"))
	require.Equal(t, domain.CapMetricActions, findEventPayload(t, evs, "cap_reached")["metric"])
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

// The tool executor is real; the cleanup executor is a fake because
// production has no non-session cleanup executor yet. The assertion is on the
// real orchestrator/attestation path, not on the fake's side effect.
func TestPlaybookE2ECleanupAttestationWithOrchestrator(t *testing.T) {
	h := newPlaybookE2EHarness(t)
	h.scriptSandbox(t)
	cleanupExec := &playbookCleanupExecutor{}
	h.eng.Cleanup = &CleanupOrchestrator{
		Store: h.st,
		Executors: map[domain.CleanupKind]CleanupExecutor{
			domain.CleanupKindPersistence: cleanupExec,
			domain.CleanupKindAccount:     cleanupExec,
		},
		Now: func() time.Time { return *h.now },
	}
	upsertTestPlaybook(t, h.harness, "e2e-persist", "lab", []playbooks.PlaybookTechnique{winrmPersistenceTechnique("Install scheduled task", true)})
	scriptPlaybookWorker(t, h.harness, "winrm_powershell", `{"target":"10.0.0.10","script":"schtasks /create /tn RT-Lab-T1053","credential_ref":"cred-1"}`, nil)

	run, playbookRun, err := h.eng.StartPlaybookRun(h.ctx, testEngagementID, "e2e-persist", "", `{"credential_ref":"cred-1"}`, domain.OriginAPI)
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	final := h.driveToTerminal(t, run.ID)
	require.Equal(t, domain.RunCompleted, final.Status, final.Error)

	stored, err := h.st.GetPlaybookRun(h.ctx, playbookRun.ID)
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookRunCompleted, stored.Status)
	actions, err := h.st.ListCleanupActionsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, domain.CleanupStatusDone, actions[0].Status)
	require.Equal(t, 1, cleanupExec.calls)
	items, err := h.st.ListPersistenceItemsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, domain.RollbackStatusDone, items[0].RollbackStatus)
	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
	for _, ev := range evs {
		if ev.Kind == "cleanup_attestation" {
			require.Contains(t, ev.PayloadJSON, `"all_done":true`)
		}
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestPlaybookE2EKBPackAndSanitizedSearch(t *testing.T) {
	h := newPlaybookE2EHarness(t)
	ctx := context.Background()
	pack, err := os.ReadFile(filepath.Join("..", "curator", "testdata", "packs", "apt-ttp-v1.json"))
	require.NoError(t, err)
	packStore := &curator.OfflinePackStore{Store: h.st, Dir: t.TempDir(), Now: func() time.Time { return *h.now }}
	result, err := packStore.IngestPack(ctx, "apt-ttp-v1.json", pack)
	require.NoError(t, err)
	require.NotZero(t, result.TTPs.Created+result.DetectionRules.Created+result.Playbooks.Created)

	service := kb.NewService(h.st, nil, func() time.Time { return *h.now })
	// Positive pack-backed hits with trust/citation before the hostile corpus.
	ttp, err := service.SearchTTPs(ctx, "T1046", 10)
	require.NoError(t, err)
	require.NotEmpty(t, ttp.Items)
	require.Equal(t, "T1046", ttp.Items[0].TechniqueID)
	require.NotEmpty(t, ttp.Items[0].Trust)
	require.NotEmpty(t, ttp.Items[0].Citation.Type)
	det, err := service.SearchDetectionRules(ctx, "T1046", 10)
	require.NoError(t, err)
	require.NotEmpty(t, det.Items)
	require.NotEmpty(t, det.Items[0].Citation.Type)
	pb, err := service.SearchPlaybooks(ctx, "demo", 10)
	require.NoError(t, err)
	require.NotEmpty(t, pb.Items)
	require.NotEmpty(t, pb.Items[0].Citation.Type)

	// Sanitized hostile query returns bounded results without FTS syntax errors.
	ttp, err = service.SearchTTPs(ctx, `T1046 AND "quoted" NEAR/3 * -x`, 10)
	require.NoError(t, err)
	require.LessOrEqual(t, len(ttp.Items), 10)
	pb, err = service.SearchPlaybooks(ctx, `T1046 AND (demo OR reference)`, 10)
	require.NoError(t, err)
	require.LessOrEqual(t, len(pb.Items), 10)
}

func TestPlaybookE2ESupervisorToolVisibility(t *testing.T) {
	supervisor := map[string]bool{}
	for _, spec := range ListInternalTools(agents.RoleSupervisor) {
		supervisor[spec.Name] = true
	}
	require.True(t, supervisor[agents.ToolRunPlaybook])
	for _, spec := range ListInternalTools(agents.RoleRecon) {
		require.NotEqual(t, agents.ToolRunPlaybook, spec.Name)
	}

	spec, ok := LookupInternalTool(agents.ToolRunPlaybook)
	require.True(t, ok)
	require.Equal(t, []string{agents.RoleSupervisor}, spec.Roles)
	_, err := spec.Execute(context.Background(), InternalToolRequest{})
	require.Error(t, err)

	for _, role := range []string{agents.RoleSupervisor, agents.RolePlanner, agents.RoleReporter} {
		for _, tool := range toolSpecsForRole(role) {
			require.NotContains(t, []string{"nmap_scan", "netexec_action", "winrm_powershell", "poc_runner"}, tool.Name,
				"control-plane role %s must not see sandbox/session tools", role)
		}
	}
}
