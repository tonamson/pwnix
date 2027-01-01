package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/chaingraph"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type mapTestEnv struct {
	t     *testing.T
	ctx   context.Context
	st    *store.Store
	evSvc *evidence.Service
	now   time.Time
	ts    *httptest.Server
	token string
}

// newMapTestEnv wires a Server with a Store + Evidence service (the two deps
// BuildImpactGraph needs) and an httptest server. withEvidence=false leaves
// Evidence nil to exercise the fail-closed 503 path.
func newMapTestEnv(t *testing.T, withEvidence bool) *mapTestEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "map.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	sealer, err := secrets.New(bytes.Repeat([]byte{0x4a}, 32))
	require.NoError(t, err)
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	redactor := vault.NewRedactor()
	redactor.AddSecret("operator-secret-sentinel-map-7f3d9a2c")
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	registry := evidence.NewRegistry(st, redactor)
	registry.Artifacts = artStore
	registry.Sealer = sealer
	registry.Now = nowFn

	env := &mapTestEnv{t: t, ctx: ctx, st: st, now: now, token: "map-test-token-0123456789abcdef"}
	deps := Deps{Store: st, Sealer: sealer, Auth: NewAuth(env.token), Now: nowFn}
	if withEvidence {
		env.evSvc = &evidence.Service{
			Store: st, Artifacts: artStore, Sealer: sealer, Verify: verifySvc,
			Redactor: redactor, Registry: registry, Now: nowFn,
		}
		deps.Evidence = env.evSvc
	}
	srv := New(deps)
	env.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(env.ts.Close)
	return env
}

func (e *mapTestEnv) seedEngagement(id string) {
	e.t.Helper()
	require.NoError(e.t, e.st.CreateEngagement(e.ctx, domain.Engagement{
		ID: id, Name: "Engagement " + id, Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementActive, ValidFrom: e.now.Add(-time.Hour), ValidTo: e.now.Add(24 * time.Hour),
		CreatedAt: e.now, UpdatedAt: e.now,
	}))
}

type mapTestResponse struct {
	Data struct {
		Nodes          []mapNode               `json:"nodes"`
		Edges          []mapEdge               `json:"edges"`
		GoalReach      map[string]mapGoalReach `json:"goal_reach"`
		ActiveSeverity activeSeverity          `json:"active_severity"`
		Overrides      []mapOverrideItem       `json:"overrides"`
	} `json:"data"`
}

func findMapNodeByLifecycle(nodes []mapNode, lifecycle string) (mapNode, bool) {
	for _, n := range nodes {
		if n.Lifecycle == lifecycle {
			return n, true
		}
	}
	return mapNode{}, false
}

func (e *mapTestEnv) getMap(engID string) (*http.Response, mapTestResponse) {
	e.t.Helper()
	resp, data := doJSON(e.t, http.MethodGet, e.ts.URL+"/api/v1/engagements/"+engID+"/map", e.token, nil)
	var out mapTestResponse
	if resp.StatusCode == http.StatusOK {
		require.NoError(e.t, json.Unmarshal(data, &out), "body: %s", string(data))
	}
	return resp, out
}

func findMapNode(nodes []mapNode, kind string) (mapNode, bool) {
	for _, n := range nodes {
		if n.Kind == kind {
			return n, true
		}
	}
	return mapNode{}, false
}

func TestGetEngagementMapEmpty(t *testing.T) {
	env := newMapTestEnv(t, true)
	env.seedEngagement("eng-empty")

	resp, out := env.getMap("eng-empty")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Empty(t, out.Data.Nodes)
	require.Empty(t, out.Data.Edges)
}

func TestGetEngagementMapShapesNodes(t *testing.T) {
	env := newMapTestEnv(t, true)
	engID := "eng-shape"
	env.seedEngagement(engID)

	require.NoError(t, env.st.CreateAsset(env.ctx, domain.Asset{
		ID: "asset-a", EngagementID: engID, Kind: domain.AssetHost, Name: "host-a",
		Status: domain.AssetStatusObserved, CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreateFinding(env.ctx, domain.Finding{
		ID: "finding-a", EngagementID: engID, Title: "Verified RCE", Severity: domain.SeverityHigh,
		VulnClass: "rce", Status: domain.FindingStatusVerified,
		CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		AffectedAssetIDsJSON: `["asset-a"]`, Summary: "s", Impact: "i", Remediation: "r",
		VerificationPolicy:     domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreateEvidence(env.ctx, domain.Evidence{
		ID: "ev-a", EngagementID: engID, FindingID: "finding-a", Kind: domain.EvidenceKindArtifact,
		Title: "ev", ArtifactID: "art-a", Trust: domain.EvidenceTrustDerived,
		ProvenanceJSON: "{}", CreatedAt: env.now,
	}))
	// Impact proof with TargetRef=finding.ID creates the impact_goal node and a
	// verified `impacts` edge finding -> goal.
	require.NoError(t, env.st.CreateImpactProof(env.ctx, domain.ImpactProof{
		ID: "proof-a", EngagementID: engID, Goal: domain.GoalServerRCE, Kind: "server_side_state",
		TargetRef: "finding-a", BeforeJSON: `{"state":"before"}`, AfterJSON: `{"state":"after"}`,
		ProofSHA256: "sha256:" + string(bytesRepeat('a', 64)), EvidenceIDs: []string{"ev-a"},
		ExploitActor: "worker", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.UpdateImpactProofStatus(env.ctx, "proof-a", domain.ImpactProofVerified, "verifier"))

	resp, out := env.getMap(engID)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	findingNode, ok := findMapNode(out.Data.Nodes, "finding")
	require.True(t, ok, "finding node present")
	require.Equal(t, "finding", findingNode.Phase)
	require.True(t, findingNode.Verified)

	goalNode, ok := findMapNode(out.Data.Nodes, "impact_goal")
	require.True(t, ok, "impact_goal node present")
	require.Equal(t, "impact", goalNode.Phase)

	var impactsEdge *mapEdge
	for i := range out.Data.Edges {
		if out.Data.Edges[i].From == findingNode.ID && out.Data.Edges[i].To == goalNode.ID {
			impactsEdge = &out.Data.Edges[i]
		}
	}
	require.NotNil(t, impactsEdge, "impacts edge finding->goal present")
	require.Equal(t, "impacts", impactsEdge.Kind)
}

func TestGetEngagementMapDepMissing(t *testing.T) {
	env := newMapTestEnv(t, false) // Evidence nil
	env.seedEngagement("eng-nodep")

	resp, _ := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/engagements/eng-nodep/map", env.token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}

func TestPhaseForKind(t *testing.T) {
	cases := map[chaingraph.NodeKind]string{
		chaingraph.NodeKindAsset:         "recon",
		chaingraph.NodeKindHost:          "recon",
		chaingraph.NodeKindService:       "recon",
		chaingraph.NodeKindRoute:         "recon",
		chaingraph.NodeKindSegment:       "recon",
		chaingraph.NodeKindIdentity:      "agent",
		chaingraph.NodeKindCredential:    "agent",
		chaingraph.NodeKindSession:       "agent",
		chaingraph.NodeKindFinding:       "finding",
		chaingraph.NodeKindChain:         "chain",
		chaingraph.NodeKindImpactGoal:    "impact",
		chaingraph.NodeKindCloudResource: "other",
		chaingraph.NodeKindCryptoAsset:   "other",
		chaingraph.NodeKindDataStore:     "other",
	}
	require.Len(t, cases, 14, "must cover all 14 NodeKind values")
	for kind, want := range cases {
		require.Equal(t, want, phaseForKind(kind), "kind %q", kind)
	}
}

func TestGetEngagementMapSeverity(t *testing.T) {
	env := newMapTestEnv(t, true)
	engID := "eng-sev"
	env.seedEngagement(engID)

	require.NoError(t, env.st.CreateAsset(env.ctx, domain.Asset{
		ID: "asset-s", EngagementID: engID, Kind: domain.AssetHost, Name: "host-s",
		Status: domain.AssetStatusObserved, CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreateFinding(env.ctx, domain.Finding{
		ID: "finding-s", EngagementID: engID, Title: "High finding", Severity: domain.SeverityHigh,
		VulnClass: "rce", Status: domain.FindingStatusVerified,
		CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		AffectedAssetIDsJSON: `["asset-s"]`, Summary: "s", Impact: "i", Remediation: "r",
		VerificationPolicy:     domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: env.now, UpdatedAt: env.now,
	}))

	resp, out := env.getMap(engID)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	findingNode, ok := findMapNode(out.Data.Nodes, "finding")
	require.True(t, ok, "finding node present")
	require.Equal(t, "high", findingNode.Severity, "finding node carries its severity")

	// Non-finding (recon) nodes carry no severity.
	assetNode, ok := findMapNode(out.Data.Nodes, "host")
	require.True(t, ok, "asset/host node present")
	require.Empty(t, assetNode.Severity, "non-finding node severity stays empty")
}

func TestFindingSeverity(t *testing.T) {
	cases := []struct {
		name string
		kind chaingraph.NodeKind
		meta string
		want string
	}{
		{"finding high", chaingraph.NodeKindFinding, `{"severity":"high"}`, "high"},
		{"finding missing severity", chaingraph.NodeKindFinding, `{}`, ""},
		{"finding empty severity", chaingraph.NodeKindFinding, `{"severity":""}`, ""},
		{"finding bad json", chaingraph.NodeKindFinding, `{bad`, ""},
		{"non-finding ignored", chaingraph.NodeKindHost, `{"severity":"high"}`, ""},
	}
	for _, tc := range cases {
		require.Equal(t, tc.want, findingSeverity(tc.kind, tc.meta), tc.name)
	}
}

// TestGetEngagementMapLifecycle exercises the Task 8 wire fields: lifecycle +
// active + badges per node, per-goal reachability (broken by a fixed finding),
// and the active_severity rollup that excludes non-active findings.
func TestGetEngagementMapLifecycle(t *testing.T) {
	env := newMapTestEnv(t, true)
	engID := "eng-lifecycle"
	env.seedEngagement(engID)

	require.NoError(t, env.st.CreateAsset(env.ctx, domain.Asset{
		ID: "asset-l", EngagementID: engID, Kind: domain.AssetHost, Name: "host-l",
		Status: domain.AssetStatusObserved, CreatedAt: env.now, UpdatedAt: env.now,
	}))

	// --- Fixed finding: verified + 2 fail retests -> lifecycle=fixed, active=false.
	// It impacts a goal, so removing it cuts the goal's only path.
	require.NoError(t, env.st.CreateFinding(env.ctx, domain.Finding{
		ID: "finding-fixed", EngagementID: engID, Title: "Fixed RCE", Severity: domain.SeverityCritical,
		VulnClass: "rce", Status: domain.FindingStatusVerified,
		CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		AffectedAssetIDsJSON: `["asset-l"]`, Summary: "s", Impact: "i", Remediation: "r",
		VerificationPolicy:     domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	for i, at := range []time.Time{env.now.Add(-2 * time.Hour), env.now.Add(-time.Hour)} {
		require.NoError(t, env.st.CreateFindingRetestOutcome(env.ctx, domain.FindingRetestOutcome{
			ID: "rt-" + string(rune('a'+i)), FindingID: "finding-fixed", RunID: "run-1",
			EngagementID: engID, Outcome: domain.RetestOutcomeFail, At: at,
		}))
	}
	require.NoError(t, env.st.CreateEvidence(env.ctx, domain.Evidence{
		ID: "ev-l", EngagementID: engID, FindingID: "finding-fixed", Kind: domain.EvidenceKindArtifact,
		Title: "ev", ArtifactID: "art-l", Trust: domain.EvidenceTrustDerived,
		ProvenanceJSON: "{}", CreatedAt: env.now,
	}))
	require.NoError(t, env.st.CreateImpactProof(env.ctx, domain.ImpactProof{
		ID: "proof-l", EngagementID: engID, Goal: domain.GoalServerRCE, Kind: "server_side_state",
		TargetRef: "finding-fixed", BeforeJSON: `{"state":"before"}`, AfterJSON: `{"state":"after"}`,
		ProofSHA256: "sha256:" + string(bytesRepeat('b', 64)), EvidenceIDs: []string{"ev-l"},
		ExploitActor: "worker", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.UpdateImpactProofStatus(env.ctx, "proof-l", domain.ImpactProofVerified, "verifier"))

	// --- Stale finding: verified high, newest evidence older than the stale
	// window -> lifecycle=stale, active=true, retest_due badge. asset-l has no
	// segment, so it cannot be "absent".
	require.NoError(t, env.st.CreateFinding(env.ctx, domain.Finding{
		ID: "finding-stale", EngagementID: engID, Title: "Stale High", Severity: domain.SeverityHigh,
		VulnClass: "rce", Status: domain.FindingStatusVerified,
		CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		AffectedAssetIDsJSON: `["asset-l"]`, Summary: "s", Impact: "i", Remediation: "r",
		VerificationPolicy:     domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: env.now.Add(-10 * 24 * time.Hour), UpdatedAt: env.now.Add(-8 * 24 * time.Hour),
	}))

	resp, out := env.getMap(engID)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	fixedNode, ok := findMapNodeByLifecycle(out.Data.Nodes, "fixed")
	require.True(t, ok, "fixed finding node present")
	require.False(t, fixedNode.Active, "fixed finding is not active")

	staleNode, ok := findMapNodeByLifecycle(out.Data.Nodes, "stale")
	require.True(t, ok, "stale finding node present")
	require.True(t, staleNode.Active, "stale finding is active")
	require.Contains(t, staleNode.Badges, "retest_due", "stale finding carries retest_due badge")

	// Non-finding nodes: active with no lifecycle/badges.
	hostNode, ok := findMapNode(out.Data.Nodes, "host")
	require.True(t, ok, "host node present")
	require.True(t, hostNode.Active)
	require.Empty(t, hostNode.Lifecycle)
	require.Empty(t, hostNode.Badges)

	// Goal reachability: the fixed finding cut the only path.
	goalNode, ok := findMapNode(out.Data.Nodes, "impact_goal")
	require.True(t, ok, "impact_goal node present")
	gr, ok := out.Data.GoalReach[goalNode.ID]
	require.True(t, ok, "goal_reach keyed by goal node id")
	require.False(t, gr.Reachable, "goal unreachable after fix")
	require.Contains(t, gr.CutBy, fixedNode.ID, "cut_by names the fixed finding node")

	// active_severity counts only the active (stale high) finding; the fixed
	// critical is excluded.
	require.Equal(t, 0, out.Data.ActiveSeverity.C, "fixed critical excluded")
	require.Equal(t, 1, out.Data.ActiveSeverity.H, "stale high counted")
}

func bytesRepeat(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

func findMapNodeByLabel(nodes []mapNode, label string) (mapNode, bool) {
	for _, n := range nodes {
		if n.Label == label {
			return n, true
		}
	}
	return mapNode{}, false
}

// TestMapOverlayFlags exercises the Task 6 honeypot + scope overlay fields: an
// assigned honeypot endpoint flags its asset node; the scope matcher yields
// out/unknown/in per asset (fail-closed: no host -> unknown, never in); and a
// verified finding on an out-of-scope asset keeps its severity + lifecycle.
func TestMapOverlayFlags(t *testing.T) {
	env := newMapTestEnv(t, true)
	engID := "eng-overlay"
	env.seedEngagement(engID)

	// Scope: allow in.example.com and honey.example.com; out.example.com denied.
	for i, host := range []string{"in.example.com", "honey.example.com"} {
		require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
			ID: "scope-" + string(rune('a'+i)), EngagementID: engID,
			Type: domain.ScopeDomain, Value: host, CreatedAt: env.now,
		}))
	}

	// Assigned honeypot target keyed by endpoint host honey.example.com.
	honeypotTarget := domain.AssignedTarget{
		ID: "tgt-honey", Kind: domain.AssignedTargetHoneypot, AuthorizationRef: "auth-honey",
		Endpoints: []domain.AssignedTargetEndpoint{{
			Ref: "ep-1", Host: "honey.example.com", Port: 80, Protocol: "http",
			FingerprintKind: domain.FingerprintHTTPBannerSHA256, ExpectedFingerprint: strings.Repeat("0", 64),
		}},
	}
	raw, err := json.Marshal([]domain.AssignedTarget{honeypotTarget})
	require.NoError(t, err)
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		AssignedTargetsJSON: string(raw), UpdatedAt: env.now,
	}))

	seedAsset := func(id, name, hostname string) {
		require.NoError(t, env.st.CreateAsset(env.ctx, domain.Asset{
			ID: id, EngagementID: engID, Kind: domain.AssetHost, Name: name, Hostname: hostname,
			Status: domain.AssetStatusObserved, CreatedAt: env.now, UpdatedAt: env.now,
		}))
	}
	seedAsset("asset-in", "in-host", "in.example.com")
	seedAsset("asset-out", "out-host", "out.example.com")
	seedAsset("asset-unknown", "unknown-host", "") // no host/IP -> unknown
	seedAsset("asset-honey", "honey-host", "honey.example.com")

	// Verified finding on the out-of-scope asset: must keep severity + lifecycle.
	require.NoError(t, env.st.CreateFinding(env.ctx, domain.Finding{
		ID: "finding-out", EngagementID: engID, Title: "OOS High", Severity: domain.SeverityHigh,
		VulnClass: "rce", Status: domain.FindingStatusVerified,
		CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		AffectedAssetIDsJSON: `["asset-out"]`, Summary: "s", Impact: "i", Remediation: "r",
		VerificationPolicy:     domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreateEvidence(env.ctx, domain.Evidence{
		ID: "ev-out", EngagementID: engID, FindingID: "finding-out", Kind: domain.EvidenceKindArtifact,
		Title: "ev", ArtifactID: "art-out", Trust: domain.EvidenceTrustDerived,
		ProvenanceJSON: "{}", CreatedAt: env.now,
	}))

	resp, out := env.getMap(engID)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	inNode, ok := findMapNodeByLabel(out.Data.Nodes, "in-host")
	require.True(t, ok, "in-scope asset node present")
	require.Empty(t, inNode.Scope, "in-scope asset omits scope")
	require.False(t, inNode.Honeypot)

	outNode, ok := findMapNodeByLabel(out.Data.Nodes, "out-host")
	require.True(t, ok, "out-of-scope asset node present (shown, not dropped)")
	require.Equal(t, "out", outNode.Scope, "denied asset flagged out")

	unknownNode, ok := findMapNodeByLabel(out.Data.Nodes, "unknown-host")
	require.True(t, ok, "hostless asset node present")
	require.Equal(t, "unknown", unknownNode.Scope, "asset with no host is unknown, never in")

	honeyNode, ok := findMapNodeByLabel(out.Data.Nodes, "honey-host")
	require.True(t, ok, "honeypot asset node present")
	require.True(t, honeyNode.Honeypot, "honeypot endpoint flags its asset node")
	require.Empty(t, honeyNode.Scope, "honeypot host is in scope")

	// Review focus: the verified finding on the out-of-scope asset keeps its
	// severity + lifecycle (scope never strips finding state).
	findingNode, ok := findMapNode(out.Data.Nodes, "finding")
	require.True(t, ok, "finding on out-of-scope asset still present")
	require.Equal(t, "high", findingNode.Severity)
	require.Equal(t, "verified", findingNode.Lifecycle)
	require.True(t, findingNode.Active)
	require.Empty(t, findingNode.Scope, "finding nodes carry no scope overlay")
}

func TestActiveSeverityOf(t *testing.T) {
	view := chaingraph.GraphView{Nodes: []chaingraph.ImpactNode{
		{Kind: chaingraph.NodeKindFinding, Active: true, MetadataJSON: `{"severity":"critical"}`},
		{Kind: chaingraph.NodeKindFinding, Active: false, MetadataJSON: `{"severity":"high"}`},
		{Kind: chaingraph.NodeKindHost, Active: true, MetadataJSON: `{"severity":"high"}`},
	}}
	require.Equal(t, activeSeverity{C: 1}, activeSeverityOf(view))
}
