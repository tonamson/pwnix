package chaingraph

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type impactTestEnv struct {
	t         *testing.T
	ctx       context.Context
	dir       string
	dbPath    string
	st        *store.Store
	artifacts *artifacts.Store
	sealer    *secrets.Sealer
	redactor  *vault.Redactor
	verifySvc *verify.Service
	evidence  *evidence.Service
	now       time.Time
	idSeq     int
	operator  string
}

func newImpactTestEnv(t *testing.T) *impactTestEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "impact.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	sealer, err := secrets.New(bytes.Repeat([]byte{0x4a}, 32))
	require.NoError(t, err)

	env := &impactTestEnv{
		t: t, ctx: ctx, dir: dir, dbPath: dbPath, st: st, sealer: sealer,
		now:      time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC),
		operator: "operator-secret-sentinel-7f3d9a2c1b",
	}
	env.redactor = vault.NewRedactor()
	env.redactor.AddSecret(env.operator)

	nowFn := func() time.Time { return env.now }
	env.artifacts = &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	env.verifySvc = &verify.Service{Store: st, Now: nowFn}
	env.evidence = env.newEvidenceService(st)
	return env
}

func (e *impactTestEnv) newEvidenceService(st *store.Store) *evidence.Service {
	e.t.Helper()
	nowFn := func() time.Time { return e.now }
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(e.dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	registry := evidence.NewRegistry(st, e.redactor)
	registry.Artifacts = artStore
	registry.Sealer = e.sealer
	registry.Now = nowFn
	return &evidence.Service{
		Store: st, Artifacts: artStore, Sealer: e.sealer, Verify: verifySvc,
		Redactor: e.redactor, Registry: registry, Now: nowFn,
		NewID: func() string {
			e.idSeq++
			return fmt.Sprintf("cap_a1_%04d", e.idSeq)
		},
	}
}

func (e *impactTestEnv) deps() GraphDeps {
	return GraphDeps{Store: e.st, Evidence: e.evidence, Now: func() time.Time { return e.now }}
}

func (e *impactTestEnv) reopen() {
	e.t.Helper()
	require.NoError(e.t, e.st.Close())
	st, err := store.Open(e.ctx, e.dbPath)
	require.NoError(e.t, err)
	e.t.Cleanup(func() { _ = st.Close() })
	e.st = st
	e.evidence = e.newEvidenceService(st)
	e.verifySvc = &verify.Service{Store: st, Now: func() time.Time { return e.now }}
}

func (e *impactTestEnv) seedEngagement(id string) {
	e.t.Helper()
	now := e.now
	require.NoError(e.t, e.st.CreateEngagement(e.ctx, domain.Engagement{
		ID: id, Name: "Engagement " + id, Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
}

func (e *impactTestEnv) seedAsset(engID, id, name string, kind domain.AssetKind) domain.Asset {
	e.t.Helper()
	a := domain.Asset{
		ID: id, EngagementID: engID, Kind: kind, Name: name,
		Status: domain.AssetStatusObserved, CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateAsset(e.ctx, a))
	return a
}

func (e *impactTestEnv) seedSegment(engID, id, name string) domain.Segment {
	e.t.Helper()
	seg := domain.Segment{
		ID: id, EngagementID: engID, Name: name, Zone: domain.ZoneInternal,
		CIDR: "10.10.0.0/16", Profile: domain.SegmentProfileInternal,
		AttributesJSON: "{}", CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateSegment(e.ctx, seg))
	return seg
}

func (e *impactTestEnv) seedService(assetID, id string, port int) {
	e.t.Helper()
	require.NoError(e.t, e.st.CreateService(e.ctx, domain.Service{
		ID: id, AssetID: assetID, Port: port, Protocol: "tcp", Banner: "svc",
		Tech: "test", TLSJSON: "{}", CreatedAt: e.now, UpdatedAt: e.now,
	}))
}

func (e *impactTestEnv) seedCredential(engID, id, principal string, secret []byte) {
	e.t.Helper()
	require.NoError(e.t, e.st.CreateCredential(e.ctx, domain.Credential{
		ID: id, EngagementID: engID, Kind: domain.CredentialPassword,
		Principal: principal, SecretEncrypted: secret, MetadataJSON: "{}",
		Status: domain.CredentialStatusActive, CreatedAt: e.now, UpdatedAt: e.now,
	}))
}

func (e *impactTestEnv) seedSession(engID, id string, metadata string) {
	e.t.Helper()
	require.NoError(e.t, e.st.CreateSession(e.ctx, domain.Session{
		ID: id, EngagementID: engID, Provider: domain.SessionProviderDind,
		Kind: domain.SessionKindShell, Status: domain.SessionStatusRunning,
		ImageRef: "test:latest", CleanupSpecJSON: "{}", MetadataJSON: metadata,
		CreatedAt: e.now, UpdatedAt: e.now,
	}))
}

func (e *impactTestEnv) seedFinding(engID, id, title string, status domain.FindingStatus, assets []string) domain.Finding {
	e.t.Helper()
	assetJSON := jsonStringList(e.t, assets)
	f := domain.Finding{
		ID: id, EngagementID: engID, Title: title, Severity: domain.SeverityHigh,
		VulnClass: "auth_bypass", Status: status,
		CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		AffectedAssetIDsJSON: assetJSON, Summary: "summary", Impact: "impact",
		Remediation: "fix", VerificationPolicy: domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateFinding(e.ctx, f))
	return f
}

func (e *impactTestEnv) seedDomainEvidence(engID, findingID, id string) {
	e.t.Helper()
	require.NoError(e.t, e.st.CreateEvidence(e.ctx, domain.Evidence{
		ID: id, EngagementID: engID, FindingID: findingID, Kind: domain.EvidenceKindArtifact,
		Title: "evidence " + id, ArtifactID: "artifact-" + id, Trust: domain.EvidenceTrustDerived,
		ProvenanceJSON: "{}", CreatedAt: e.now,
	}))
}

func (e *impactTestEnv) captureEvidence(engID, findingID string, kind domain.EvidenceKind, format string, raw []byte) domain.EvidenceCapture {
	e.t.Helper()
	req := evidence.CaptureRequest{
		EngagementID: engID, FindingID: findingID, Class: domain.SecretClassTargetEvidence,
		Kind: kind, Format: format, Source: "test/fixture", Data: raw, CapturedBy: "operator",
	}
	if kind == domain.EvidenceKindFlag {
		req.Format = string(domain.KeyFormatCTFFlag)
	}
	cap, err := e.evidence.Capture(e.ctx, req)
	require.NoError(e.t, err)
	return cap
}

func (e *impactTestEnv) seedChain(engID, runID, id, title string, verified bool, steps []domain.FindingChainStep) domain.FindingChain {
	e.t.Helper()
	c := domain.FindingChain{
		ID: id, EngagementID: engID, RunID: runID, Title: title,
		Status: domain.FindingChainStatusCandidate, ChainSeverity: domain.SeverityHigh,
		ProposedSeverity: domain.SeverityHigh, PrerequisitesJSON: "[]", StepsJSON: "[]",
		VerificationRecordJSON: "{}", CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateFindingChain(e.ctx, c))
	for _, step := range steps {
		step.ChainID = id
		require.NoError(e.t, e.st.AddFindingChainStep(e.ctx, step))
	}
	if verified {
		c.Status = domain.FindingChainStatusVerified
		c.VerificationArtifactID = "art-chain-verify-" + id
		c.ApprovalID = "appr-chain-" + id
		c.VerificationRecordJSON = `{"mode":"lab_replica"}`
		require.NoError(e.t, e.st.UpdateFindingChainStatus(e.ctx, c))
	}
	return c
}

func (e *impactTestEnv) seedImpactProof(engID, id string, goal domain.ImpactGoalV4, targetRef string, evidenceIDs []string, verified bool) domain.ImpactProof {
	e.t.Helper()
	p := domain.ImpactProof{
		ID: id, EngagementID: engID, Goal: goal, Kind: "server_side_state",
		TargetRef: targetRef, BeforeJSON: `{"state":"before"}`, AfterJSON: `{"state":"after"}`,
		ProofSHA256: "sha256:" + strings.Repeat("a", 64), EvidenceIDs: evidenceIDs,
		ExploitActor: "worker", CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateImpactProof(e.ctx, p))
	if verified {
		p.Status = domain.ImpactProofVerified
		p.VerifiedBy = "verifier"
		require.NoError(e.t, e.st.UpdateImpactProofStatus(e.ctx, id, domain.ImpactProofVerified, "verifier"))
	}
	return p
}

func (e *impactTestEnv) seedCampaignGoal(engID, briefID, coverageID, goal string) {
	e.t.Helper()
	require.NoError(e.t, e.st.CreateCampaignBrief(e.ctx, domain.CampaignBrief{
		ID: briefID, EngagementID: engID, Version: 1, Status: domain.CampaignBriefApproved,
		BriefJSON: `{"title":"brief"}`, ScopeJSON: "[]", ImpactGoalsJSON: `["` + goal + `"]`,
		TargetSnapshotHash: "sha256:" + strings.Repeat("b", 64),
		ContentHash:        "sha256:" + strings.Repeat("c", 64),
		ConfirmationText:   "confirmed", CreatedBy: "operator", ApprovedBy: "operator",
		ApprovedAt: e.now, CreatedAt: e.now,
	}))
	require.NoError(e.t, e.st.UpsertCampaignCoverageItem(e.ctx, domain.CampaignCoverageItem{
		ID: coverageID, EngagementID: engID, Kind: domain.CoverageImpactGoal,
		DedupeKey: goal, Title: goal, Status: domain.CoverageUntested,
		Source: "operator_brief", EvidenceRefsJSON: "[]", FindingIDsJSON: "[]",
		MetadataJSON: "{}", CreatedAt: e.now, UpdatedAt: e.now,
	}))
}

func findImpactNode(view GraphView, kind NodeKind, refID string) (ImpactNode, bool) {
	for _, n := range view.Nodes {
		if n.Kind == kind && n.RefID == refID {
			return n, true
		}
	}
	return ImpactNode{}, false
}

func hasImpactEdge(view GraphView, fromID, toID string, kind EdgeKind) bool {
	for _, e := range view.Edges {
		if e.FromNodeID == fromID && e.ToNodeID == toID && e.Kind == kind {
			return true
		}
	}
	return false
}

func graphJSON(t *testing.T, view GraphView) string {
	t.Helper()
	raw, err := json.Marshal(view)
	require.NoError(t, err)
	return string(raw)
}

func TestImpactGraphCrossEngagementDenied(t *testing.T) {
	t.Run("cross_engagement_chain_step_finding", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		env.seedEngagement("eng-b")
		findingB := env.seedFinding("eng-b", "finding-b-secret", "B-only title", domain.FindingStatusCandidate, nil)
		require.NoError(t, env.st.CreateFindingChain(env.ctx, domain.FindingChain{
			ID: "chain-a", EngagementID: "eng-a", Title: "Chain A", Status: domain.FindingChainStatusCandidate,
			ChainSeverity: domain.SeverityHigh, PrerequisitesJSON: "[]", StepsJSON: "[]",
			VerificationRecordJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
		}))
		require.NoError(t, env.st.AddFindingChainStep(env.ctx, domain.FindingChainStep{
			ID: "step-a", ChainID: "chain-a", Seq: 1, FindingID: findingB.ID,
			StepRole: "first", Description: "cross", EvidenceRefJSON: "[]",
		}))
		_, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), findingB.ID)
		require.NotContains(t, err.Error(), "B-only title")
	})

	t.Run("cross_engagement_evidence_ref", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		env.seedEngagement("eng-b")
		findingA := env.seedFinding("eng-a", "finding-a", "Finding A", domain.FindingStatusCandidate, nil)
		findingB := env.seedFinding("eng-b", "finding-b", "Finding B", domain.FindingStatusCandidate, nil)
		evB := env.captureEvidence("eng-b", findingB.ID, domain.EvidenceKindFlag, "", []byte("flag{cross-engagement-secret}"))
		env.seedChain("eng-a", "", "chain-a", "Chain A", false, []domain.FindingChainStep{{
			ID: "step-a", Seq: 1, FindingID: findingA.ID, StepRole: "first",
			EvidenceRefJSON: `["` + evB.ID + `"]`,
		}})
		_, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), evB.ID)
	})

	t.Run("cross_engagement_impact_proof_evidence", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		env.seedEngagement("eng-b")
		findingB := env.seedFinding("eng-b", "finding-b", "Finding B", domain.FindingStatusCandidate, nil)
		evB := env.captureEvidence("eng-b", findingB.ID, domain.EvidenceKindFlag, "", []byte("flag{cross-proof-secret}"))
		env.seedImpactProof("eng-a", "proof-a", domain.GoalServerRCE, "target", []string{evB.ID}, false)
		_, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), evB.ID)
	})

	t.Run("cross_engagement_session_credential", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		env.seedEngagement("eng-b")
		env.seedCredential("eng-b", "cred-b", "alice", []byte("opaque"))
		env.seedSession("eng-a", "sess-a", `{"secret_refs":["cred-b"]}`)
		_, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), "cred-b")
	})

	t.Run("cross_engagement_finding_asset", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		env.seedEngagement("eng-b")
		env.seedAsset("eng-b", "asset-b", "b.example", domain.AssetHost)
		env.seedFinding("eng-a", "finding-a", "Finding A", domain.FindingStatusCandidate, []string{"asset-b"})
		_, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), "asset-b")
	})

	t.Run("cross_engagement_session_segment", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		env.seedEngagement("eng-b")
		env.seedSegment("eng-b", "seg-b", "B segment")
		env.seedSession("eng-a", "sess-a", `{"secret_refs":[]}`)
		_, err := env.st.DB().ExecContext(env.ctx, `UPDATE sessions SET segment_id=? WHERE id=? AND engagement_id=?`, "seg-b", "sess-a", "eng-a")
		require.NoError(t, err)
		_, err = BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), "seg-b")
	})

	t.Run("cross_engagement_coverage_finding", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		env.seedEngagement("eng-b")
		findingB := env.seedFinding("eng-b", "finding-b", "Finding B", domain.FindingStatusCandidate, nil)
		require.NoError(t, env.st.UpsertCampaignCoverageItem(env.ctx, domain.CampaignCoverageItem{
			ID: "cov-a", EngagementID: "eng-a", Kind: domain.CoverageImpactGoal,
			DedupeKey: "rce_code_execution", Title: "RCE", Status: domain.CoverageUntested,
			Source: "operator_brief", EvidenceRefsJSON: "[]",
			FindingIDsJSON: `["` + findingB.ID + `"]`, MetadataJSON: "{}",
			CreatedAt: env.now, UpdatedAt: env.now,
		}))
		_, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.NotContains(t, err.Error(), findingB.ID)
	})

	t.Run("engagement_isolation", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		env.seedEngagement("eng-b")
		assetA := env.seedAsset("eng-a", "asset-a", "a.example", domain.AssetHost)
		env.seedAsset("eng-b", "asset-b", "b.example", domain.AssetHost)
		findingA := env.seedFinding("eng-a", "finding-a", "Finding A", domain.FindingStatusVerified, []string{assetA.ID})
		findingB := env.seedFinding("eng-b", "finding-b", "Finding B", domain.FindingStatusVerified, []string{"asset-b"})
		env.seedDomainEvidence("eng-a", findingA.ID, "ev-a")
		env.seedDomainEvidence("eng-b", findingB.ID, "ev-b")
		view, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.NoError(t, err)
		require.Equal(t, "eng-a", view.EngagementID)
		for _, n := range view.Nodes {
			require.Equal(t, "eng-a", n.EngagementID)
			require.NotEqual(t, findingB.ID, n.RefID)
			require.NotContains(t, n.EvidenceRefs, "ev-b")
		}
		for _, e := range view.Edges {
			require.Equal(t, "eng-a", e.EngagementID)
			require.NotContains(t, e.EvidenceRefs, "ev-b")
		}
		raw := graphJSON(t, view)
		require.NotContains(t, raw, findingB.ID)
		require.NotContains(t, raw, "Finding B")
		require.NotContains(t, raw, "ev-b")
	})
}

func TestImpactGraphDeterministicAndRestartStable(t *testing.T) {
	env := newImpactTestEnv(t)
	env.seedEngagement("eng-a")
	env.seedSegment("eng-a", "seg-a", "Internal")
	asset := env.seedAsset("eng-a", "asset-a", "host-a.example", domain.AssetHost)
	env.seedAsset("eng-a", "asset-b", "host-b.example", domain.AssetHost)
	require.NoError(t, env.st.CreateAssetEdge(env.ctx, domain.AssetEdge{
		ID: "edge-asset-a", EngagementID: "eng-a", FromAssetID: asset.ID,
		ToAssetID: "asset-b", Kind: "can_access", CreatedAt: env.now,
	}))
	env.seedService(asset.ID, "svc-a", 443)
	env.seedCredential("eng-a", "cred-a", "alice", []byte("opaque-secret"))
	env.seedSession("eng-a", "sess-a", `{"secret_refs":["cred-a"]}`)
	_, err := env.st.DB().ExecContext(env.ctx, `UPDATE segments SET pivot_via_session_id=? WHERE id=? AND engagement_id=?`, "sess-a", "seg-a", "eng-a")
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(env.ctx, `UPDATE sessions SET segment_id=? WHERE id=? AND engagement_id=?`, "seg-a", "sess-a", "eng-a")
	require.NoError(t, err)
	require.NoError(t, env.st.UpsertCloudAccountScope(env.ctx, domain.CloudAccountScope{
		CredentialRef: "cred-a", EngagementID: "eng-a", Provider: "aws", AccountID: "123456789012",
		RegionsJSON: "[]", ProjectsJSON: "[]", ScopesJSON: "[]", ReadOnly: true,
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	_, err = env.st.UpsertCloudResource(env.ctx, domain.CloudResource{
		ID: "cloud-db", EngagementID: "eng-a", Provider: "aws", Account: "123456789012",
		Region: "us-east-1", ResourceID: "db-1", Kind: "database", Name: "prod-db",
		TagsJSON: "{}", Status: domain.CloudResourceStatusDiscovered,
		FirstSeen: env.now, LastSeen: env.now, CreatedAt: env.now, UpdatedAt: env.now,
	})
	require.NoError(t, err)

	finding := env.seedFinding("eng-a", "finding-a", "Verified ATO", domain.FindingStatusVerified, []string{asset.ID})
	cap := env.captureEvidence("eng-a", finding.ID, domain.EvidenceKindFlag, "", []byte("flag{verified-impact-proof}"))
	env.seedDomainEvidence("eng-a", finding.ID, "ev-a-domain")
	env.seedChain("eng-a", "", "chain-a", "Verified chain", true, []domain.FindingChainStep{{
		ID: "step-a-1", Seq: 1, FindingID: finding.ID, StepRole: "initial",
		EvidenceRefJSON: `["ev-a-domain"]`,
	}})
	env.seedCampaignGoal("eng-a", "brief-a", "cov-goal-a", string(domain.GoalServerRCE))
	env.seedImpactProof("eng-a", "proof-a", domain.GoalServerRCE, finding.ID, []string{cap.ID}, true)

	view, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
	require.NoError(t, err)
	require.NotEmpty(t, view.Nodes)
	require.NotEmpty(t, view.Edges)
	require.True(t, sort.SliceIsSorted(view.Nodes, func(i, j int) bool { return view.Nodes[i].ID < view.Nodes[j].ID }))
	require.True(t, sort.SliceIsSorted(view.Edges, func(i, j int) bool { return view.Edges[i].ID < view.Edges[j].ID }))
	for _, n := range view.Nodes {
		require.Equal(t, "eng-a", n.EngagementID)
		require.True(t, sort.StringsAreSorted(n.EvidenceRefs), "node %s evidence refs must be sorted", n.ID)
	}
	for _, e := range view.Edges {
		require.Equal(t, "eng-a", e.EngagementID)
		require.True(t, sort.StringsAreSorted(e.EvidenceRefs), "edge %s evidence refs must be sorted", e.ID)
	}

	findingNode, ok := findImpactNode(view, NodeKindFinding, finding.ID)
	require.True(t, ok)
	require.True(t, findingNode.Verified)
	require.Contains(t, findingNode.EvidenceRefs, cap.ID)
	require.Contains(t, findingNode.EvidenceRefs, "ev-a-domain")
	chainNode, ok := findImpactNode(view, NodeKindChain, "chain-a")
	require.True(t, ok)
	require.True(t, chainNode.Verified)
	require.True(t, hasImpactEdge(view, findingNode.ID, chainNode.ID, EdgeKindMemberOf))
	goalNode, ok := findImpactNode(view, NodeKindImpactGoal, string(domain.GoalServerRCE))
	require.True(t, ok)
	require.True(t, goalNode.Verified)
	require.Contains(t, goalNode.EvidenceRefs, cap.ID)
	dataStore, ok := findImpactNode(view, NodeKindDataStore, "cloud-db")
	require.True(t, ok)
	credNode, ok := findImpactNode(view, NodeKindCredential, "cred-a")
	require.True(t, ok)
	require.True(t, hasImpactEdge(view, credNode.ID, dataStore.ID, EdgeKindControls))
	sessionNode, ok := findImpactNode(view, NodeKindSession, "sess-a")
	require.True(t, ok)
	segNode, ok := findImpactNode(view, NodeKindSegment, "seg-a")
	require.True(t, ok)
	require.True(t, hasImpactEdge(view, sessionNode.ID, segNode.ID, EdgeKindCanAccess))
	baseHash, err := CanonicalStateHash(stateHashInputFromView(view))
	require.NoError(t, err)

	// A different clock value must not change the read model.
	env.now = env.now.Add(6 * time.Hour)
	viewAgain, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
	require.NoError(t, err)
	require.Equal(t, view, viewAgain)
	againHash, err := CanonicalStateHash(stateHashInputFromView(viewAgain))
	require.NoError(t, err)
	require.Equal(t, baseHash, againHash)

	// Close and reopen the SQLite store plus evidence service: same bytes.
	env.reopen()
	viewRestart, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
	require.NoError(t, err)
	require.Equal(t, view, viewRestart)
	restartHash, err := CanonicalStateHash(stateHashInputFromView(viewRestart))
	require.NoError(t, err)
	require.Equal(t, baseHash, restartHash)
}

func TestImpactGraphNoRawOperatorSecrets(t *testing.T) {
	env := newImpactTestEnv(t)
	env.seedEngagement("eng-a")
	operator := env.operator
	rawTarget := "flag{raw-target-evidence-do-not-leak}"
	dbSecret := "credential-ciphertext-sentinel-9e8d7c"
	sessionSecret := "session-metadata-sentinel-5b4a3c"
	cloudSecret := "cloud-tags-sentinel-1f2e3d"
	httpSecret := "cloud_secret_" + strings.Repeat("x", 16)
	proofSecret := "proof-state-sentinel-abcdef"
	env.redactor.AddSecret(httpSecret)
	env.redactor.AddSecret(cloudSecret)

	assetID := "asset-" + operator
	asset := env.seedAsset("eng-a", assetID, "host-"+operator+"-"+httpSecret+".example", domain.AssetHost)

	finding := env.seedFinding("eng-a", "finding-a", "Title "+operator, domain.FindingStatusVerified, []string{asset.ID})
	_, err := env.st.DB().ExecContext(env.ctx, `UPDATE findings SET metadata_json=? WHERE id=?`, `{"operator":"`+operator+`"}`, finding.ID)
	require.NoError(t, err)
	cap := env.captureEvidence("eng-a", finding.ID, domain.EvidenceKindFlag, "", []byte(rawTarget))
	env.seedDomainEvidence("eng-a", finding.ID, "ev-a-domain")

	credID := "cred-" + operator
	env.seedCredential("eng-a", credID, "principal-"+operator, []byte(dbSecret))
	env.seedSession("eng-a", "sess-a", `{"secret_refs":[],"raw":"`+sessionSecret+`"}`)
	env.seedSegment("eng-a", "seg-a", "seg-"+operator)
	require.NoError(t, env.st.UpsertCloudAccountScope(env.ctx, domain.CloudAccountScope{
		CredentialRef: credID, EngagementID: "eng-a", Provider: "aws-" + operator,
		AccountID: "acct-" + operator, RegionsJSON: "[]", ProjectsJSON: "[]",
		ScopesJSON: "[]", ReadOnly: true, CreatedAt: env.now, UpdatedAt: env.now,
	}))
	_, err = env.st.UpsertCloudResource(env.ctx, domain.CloudResource{
		ID: "cloud-" + operator, EngagementID: "eng-a", Provider: "aws-" + operator,
		Account: "acct-" + operator, Region: "us-east-" + httpSecret + "-" + cloudSecret,
		ResourceID: "res-" + operator, Kind: "bucket", Name: "bucket-" + operator,
		TagsJSON:  `{"secret":"` + cloudSecret + `"}`,
		Status:    domain.CloudResourceStatusDiscovered,
		FirstSeen: env.now, LastSeen: env.now, CreatedAt: env.now, UpdatedAt: env.now,
	})
	require.NoError(t, err)

	proof := env.seedImpactProof("eng-a", "proof-a", domain.GoalServerRCE, finding.ID, []string{cap.ID}, false)
	_, err = env.st.DB().ExecContext(env.ctx, `UPDATE impact_proofs SET before_json=?, after_json=? WHERE id=?`,
		`{"raw":"`+proofSecret+`"}`, `{"raw":"changed-`+proofSecret+`"}`, proof.ID)
	require.NoError(t, err)
	env.seedChain("eng-a", "", "chain-a", "Chain "+operator, false, []domain.FindingChainStep{{
		ID: "step-a-1", Seq: 1, FindingID: finding.ID, StepRole: "initial", EvidenceRefJSON: `["ev-a-domain"]`,
	}})

	view, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
	require.NoError(t, err)
	sentinels := []string{operator, rawTarget, dbSecret, sessionSecret, cloudSecret, proofSecret, httpSecret}
	raw := graphJSON(t, view)
	for _, secret := range sentinels {
		require.NotContains(t, raw, secret)
	}
	sawCloudIdentity := false
	sawCloudResource := false
	for _, n := range view.Nodes {
		require.LessOrEqual(t, len(n.MetadataJSON), MaxImpactMetadataBytes)
		for _, secret := range sentinels {
			require.NotContains(t, n.ID, secret)
			require.NotContains(t, n.RefID, secret)
			require.NotContains(t, n.Label, secret)
			require.NotContains(t, n.MetadataJSON, secret)
		}
		if n.Kind == NodeKindIdentity && strings.HasPrefix(n.RefID, "cloud:") {
			sawCloudIdentity = true
			require.Contains(t, n.RefID, "[REDACTED]")
		}
		if n.Kind == NodeKindDataStore || n.Kind == NodeKindCloudResource {
			sawCloudResource = true
		}
		var obj map[string]any
		require.NoError(t, json.Unmarshal([]byte(n.MetadataJSON), &obj))
		require.NotNil(t, obj)
	}
	require.True(t, sawCloudIdentity, "cloud identity node must be derived from the secret-bearing scope")
	require.True(t, sawCloudResource, "cloud resource node must be derived")
	for _, e := range view.Edges {
		require.LessOrEqual(t, len(e.MetadataJSON), MaxImpactMetadataBytes)
		for _, secret := range sentinels {
			require.NotContains(t, e.ID, secret)
			require.NotContains(t, e.MetadataJSON, secret)
		}
		var obj map[string]any
		require.NoError(t, json.Unmarshal([]byte(e.MetadataJSON), &obj))
		require.NotNil(t, obj)
	}
}

func TestImpactGraphRejectsRedactedReferenceCollisions(t *testing.T) {
	env := newImpactTestEnv(t)
	collisionSecret := "collision-secret-value-123"
	env.redactor.AddSecret(collisionSecret)
	env.seedEngagement("eng-a")
	env.seedAsset("eng-a", collisionSecret, "first.example", domain.AssetDomain)
	env.seedAsset("eng-a", "[REDACTED]", "second.example", domain.AssetDomain)
	_, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrInvalidImpactGraph)
	require.NotContains(t, err.Error(), collisionSecret)
	require.NotContains(t, err.Error(), "[REDACTED]")
}

func TestImpactGraphRejectsCrossNamespaceIdentityCollision(t *testing.T) {
	env := newImpactTestEnv(t)
	env.seedEngagement("eng-a")
	require.NoError(t, env.st.CreateCredential(env.ctx, domain.Credential{
		ID: "cred-a", EngagementID: "eng-a", Kind: domain.CredentialPassword,
		Domain: "cloud", Principal: "aws:" + env.operator,
		SecretEncrypted: []byte("opaque"), MetadataJSON: "{}",
		Status: domain.CredentialStatusActive, CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.UpsertCloudAccountScope(env.ctx, domain.CloudAccountScope{
		CredentialRef: "cred-a", EngagementID: "eng-a", Provider: "aws",
		AccountID: env.operator, RegionsJSON: "[]", ProjectsJSON: "[]", ScopesJSON: "[]",
		ReadOnly: true, CreatedAt: env.now, UpdatedAt: env.now,
	}))
	view, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrInvalidImpactGraph)
	require.NotContains(t, err.Error(), env.operator)
	require.NotContains(t, err.Error(), "[REDACTED]")
	require.Empty(t, view.Nodes)
	require.Empty(t, view.Edges)
}

func TestImpactGraphRejectsNonCanonicalOrSecretGoals(t *testing.T) {
	t.Run("noncanonical brief goal", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		require.NoError(t, env.st.CreateCampaignBrief(env.ctx, domain.CampaignBrief{
			ID: "brief-bad", EngagementID: "eng-a", Version: 1, Status: domain.CampaignBriefApproved,
			BriefJSON: `{"title":"brief"}`, ScopeJSON: "[]", ImpactGoalsJSON: `["not_a_goal"]`,
			TargetSnapshotHash: "sha256:" + strings.Repeat("b", 64),
			ContentHash:        "sha256:" + strings.Repeat("c", 64),
			ConfirmationText:   "confirmed", CreatedBy: "operator", ApprovedBy: "operator",
			ApprovedAt: env.now, CreatedAt: env.now,
		}))
		_, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrInvalidImpactGraph)
		require.NotContains(t, err.Error(), "not_a_goal")
	})

	t.Run("secret-shaped coverage goal", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		secretGoal := env.operator
		require.NoError(t, env.st.UpsertCampaignCoverageItem(env.ctx, domain.CampaignCoverageItem{
			ID: "cov-bad", EngagementID: "eng-a", Kind: domain.CoverageImpactGoal,
			DedupeKey: secretGoal, Title: secretGoal, Status: domain.CoverageUntested,
			Source: "operator_brief", EvidenceRefsJSON: "[]", FindingIDsJSON: "[]",
			MetadataJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
		}))
		_, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrInvalidImpactGraph)
		require.NotContains(t, err.Error(), secretGoal)
	})

	t.Run("canonical v3 goal accepted", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		env.seedCampaignGoal("eng-a", "brief-a", "cov-a", "account_takeover_admin")
		view, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.NoError(t, err)
		node, ok := findImpactNode(view, NodeKindImpactGoal, "account_takeover_admin")
		require.True(t, ok)
		require.False(t, node.Verified)
	})
}

func TestImpactGraphStrictExplicitEvidenceAndVerifiedRequiresEvidence(t *testing.T) {
	t.Run("unknown finding verification evidence", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		finding := env.seedFinding("eng-a", "finding-a", "Finding", domain.FindingStatusCandidate, nil)
		_, err := env.st.DB().ExecContext(env.ctx, `UPDATE findings SET verification_record_json=? WHERE id=?`,
			`{"evidence_ids":["forged-finding-ev"]}`, finding.ID)
		require.NoError(t, err)
		_, err = BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrImpactEvidenceInvalid)
		require.NotContains(t, err.Error(), "forged-finding-ev")
	})

	t.Run("unknown chain verification evidence", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		finding := env.seedFinding("eng-a", "finding-a", "Finding", domain.FindingStatusCandidate, nil)
		env.seedChain("eng-a", "", "chain-a", "Chain", false, []domain.FindingChainStep{{
			ID: "step-a", Seq: 1, FindingID: finding.ID, StepRole: "initial", EvidenceRefJSON: "[]",
		}})
		_, err := env.st.DB().ExecContext(env.ctx, `UPDATE finding_chains SET verification_record_json=? WHERE id=?`,
			`{"evidence_ids":["forged-chain-ev"]}`, "chain-a")
		require.NoError(t, err)
		_, err = BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrImpactEvidenceInvalid)
		require.NotContains(t, err.Error(), "forged-chain-ev")
	})

	t.Run("unknown asset edge evidence", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		env.seedAsset("eng-a", "asset-a", "a.example", domain.AssetHost)
		env.seedAsset("eng-a", "asset-b", "b.example", domain.AssetHost)
		require.NoError(t, env.st.CreateAssetEdge(env.ctx, domain.AssetEdge{
			ID: "edge-a", EngagementID: "eng-a", FromAssetID: "asset-a", ToAssetID: "asset-b",
			Kind: "can_access", EvidenceRef: "forged-asset-ev", CreatedAt: env.now,
		}))
		_, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrImpactEvidenceInvalid)
		require.NotContains(t, err.Error(), "forged-asset-ev")
	})

	t.Run("unknown coverage evidence", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		require.NoError(t, env.st.UpsertCampaignCoverageItem(env.ctx, domain.CampaignCoverageItem{
			ID: "cov-a", EngagementID: "eng-a", Kind: domain.CoverageImpactGoal,
			DedupeKey: string(domain.GoalServerRCE), Title: string(domain.GoalServerRCE),
			Status: domain.CoverageUntested, Source: "operator_brief",
			EvidenceRefsJSON: `["forged-cov-ev"]`, FindingIDsJSON: "[]", MetadataJSON: "{}",
			CreatedAt: env.now, UpdatedAt: env.now,
		}))
		_, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrImpactEvidenceInvalid)
		require.NotContains(t, err.Error(), "forged-cov-ev")
	})

	t.Run("verified status with zero evidence does not verify", func(t *testing.T) {
		env := newImpactTestEnv(t)
		env.seedEngagement("eng-a")
		env.seedAsset("eng-a", "asset-a", "a.example", domain.AssetHost)
		finding := env.seedFinding("eng-a", "finding-a", "Verified without evidence", domain.FindingStatusVerified, []string{"asset-a"})
		env.seedChain("eng-a", "", "chain-a", "Verified chain without evidence", true, []domain.FindingChainStep{{
			ID: "step-a", Seq: 1, FindingID: finding.ID, StepRole: "initial", EvidenceRefJSON: "[]",
		}})
		view, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
		require.NoError(t, err)
		findingNode, ok := findImpactNode(view, NodeKindFinding, finding.ID)
		require.True(t, ok)
		require.False(t, findingNode.Verified)
		chainNode, ok := findImpactNode(view, NodeKindChain, "chain-a")
		require.True(t, ok)
		require.False(t, chainNode.Verified)
	})
}

func TestImpactGraphNilDepsAndEmptyEngagementFailClosed(t *testing.T) {
	env := newImpactTestEnv(t)
	env.seedEngagement("eng-a")
	empty, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
	require.NoError(t, err)
	require.Equal(t, "eng-a", empty.EngagementID)
	require.NotNil(t, empty.Nodes)
	require.NotNil(t, empty.Edges)
	require.Empty(t, empty.Nodes)
	require.Empty(t, empty.Edges)

	var nilCtx context.Context
	_, err = BuildImpactGraph(nilCtx, env.deps(), "eng-a")
	require.Error(t, err)
	_, err = BuildImpactGraph(env.ctx, GraphDeps{}, "eng-a")
	require.Error(t, err)
	_, err = BuildImpactGraph(env.ctx, GraphDeps{Store: env.st}, "eng-a")
	require.Error(t, err)
	_, err = BuildImpactGraph(env.ctx, GraphDeps{Evidence: env.evidence}, "eng-a")
	require.Error(t, err)
	_, err = BuildImpactGraph(env.ctx, GraphDeps{Store: env.st, Evidence: env.evidence}, "eng-a")
	require.Error(t, err, "nil clock must fail closed")
	_, err = BuildImpactGraph(env.ctx, env.deps(), "")
	require.Error(t, err)
	_, err = BuildImpactGraph(env.ctx, env.deps(), "   ")
	require.Error(t, err)
	_, err = BuildImpactGraph(env.ctx, GraphDeps{Store: env.st, Evidence: &evidence.Service{}}, "eng-a")
	require.Error(t, err)
	noRedactor := &evidence.Service{Store: env.st}
	_, err = BuildImpactGraph(env.ctx, GraphDeps{
		Store: env.st, Evidence: noRedactor, Now: func() time.Time { return env.now },
	}, "eng-a")
	require.Error(t, err, "missing evidence redactor must fail closed")
	require.NotContains(t, err.Error(), env.operator)
}

func TestImpactGraphExcludesCandidatesFromVerifiedState(t *testing.T) {
	env := newImpactTestEnv(t)
	env.seedEngagement("eng-a")
	asset := env.seedAsset("eng-a", "asset-a", "host-a.example", domain.AssetHost)
	verified := env.seedFinding("eng-a", "finding-verified", "Verified finding", domain.FindingStatusVerified, []string{asset.ID})
	verifiedCap := env.captureEvidence("eng-a", verified.ID, domain.EvidenceKindFlag, "", []byte("flag{verified}"))
	env.seedDomainEvidence("eng-a", verified.ID, "ev-verified")
	env.seedChain("eng-a", "", "chain-verified", "Verified chain", true, []domain.FindingChainStep{{
		ID: "step-verified", Seq: 1, FindingID: verified.ID, StepRole: "initial", EvidenceRefJSON: `["ev-verified"]`,
	}})
	env.seedCampaignGoal("eng-a", "brief-a", "cov-goal-a", string(domain.GoalServerRCE))
	env.seedImpactProof("eng-a", "proof-verified", domain.GoalServerRCE, verified.ID, []string{verifiedCap.ID}, true)

	candidate := env.seedFinding("eng-a", "finding-candidate", "Candidate finding", domain.FindingStatusCandidate, []string{asset.ID})
	candidateCap := env.captureEvidence("eng-a", candidate.ID, domain.EvidenceKindFlag, "", []byte("flag{candidate}"))
	env.seedDomainEvidence("eng-a", candidate.ID, "ev-candidate")
	env.seedChain("eng-a", "", "chain-candidate", "Candidate chain", false, []domain.FindingChainStep{{
		ID: "step-candidate", Seq: 1, FindingID: candidate.ID, StepRole: "initial", EvidenceRefJSON: `["ev-candidate"]`,
	}})
	env.seedImpactProof("eng-a", "proof-draft", domain.GoalServerRCE, candidate.ID, []string{candidateCap.ID}, false)

	view, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
	require.NoError(t, err)
	verifiedNode, ok := findImpactNode(view, NodeKindFinding, verified.ID)
	require.True(t, ok)
	require.True(t, verifiedNode.Verified)
	candidateNode, ok := findImpactNode(view, NodeKindFinding, candidate.ID)
	require.True(t, ok)
	require.False(t, candidateNode.Verified)
	chainCandidate, ok := findImpactNode(view, NodeKindChain, "chain-candidate")
	require.True(t, ok)
	require.False(t, chainCandidate.Verified)
	goal, ok := findImpactNode(view, NodeKindImpactGoal, string(domain.GoalServerRCE))
	require.True(t, ok)
	require.True(t, goal.Verified)

	// Candidate-only additions must not change the verified-progress state hash.
	input := stateHashInputFromView(view)
	baseHash, err := CanonicalStateHash(input)
	require.NoError(t, err)

	extraCandidate := env.seedFinding("eng-a", "finding-candidate-2", "More candidate spam", domain.FindingStatusCandidate, []string{asset.ID})
	env.seedChain("eng-a", "", "chain-candidate-2", "More candidate spam", false, []domain.FindingChainStep{{
		ID: "step-candidate-2", Seq: 1, FindingID: extraCandidate.ID, StepRole: "initial", EvidenceRefJSON: "[]",
	}})
	env.seedImpactProof("eng-a", "proof-draft-2", domain.GoalServerRCE, extraCandidate.ID, []string{verifiedCap.ID}, false)

	viewAfterSpam, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
	require.NoError(t, err)
	afterSpamHash, err := CanonicalStateHash(stateHashInputFromView(viewAfterSpam))
	require.NoError(t, err)
	require.Equal(t, baseHash, afterSpamHash)
}

func TestImpactGraphDerivesPlatformRouteAndCryptoLinks(t *testing.T) {
	env := newImpactTestEnv(t)
	env.seedEngagement("eng-a")
	asset := env.seedAsset("eng-a", "asset-a", "host-a.example", domain.AssetHost)
	finding := env.seedFinding("eng-a", "finding-a", "Verified finding", domain.FindingStatusVerified, []string{asset.ID})
	cap := env.captureEvidence("eng-a", finding.ID, domain.EvidenceKindFlag, "", []byte("flag{crypto-proof}"))

	require.NoError(t, env.st.CreateSourceAsset(env.ctx, domain.SourceAsset{
		ID: "source-a", EngagementID: "eng-a", Kind: domain.SourceKindRepo,
		URI: "repo://fixture", Status: domain.SourceStatusIndexed,
		MetadataJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.ReplaceSourceIndex(env.ctx, "source-a", nil, nil, nil, []domain.SourceRoute{{
		ID: "route-a", SourceAssetID: "source-a", Method: "GET", Path: "/admin", Line: 1, MetadataJSON: "{}",
	}}, nil, nil))

	require.NoError(t, env.st.CreatePlatformTarget(env.ctx, domain.PlatformTarget{
		ID: "target-a", EngagementID: "eng-a", TargetKind: domain.AppTargetGameIAP,
		Name: "Game target", Platform: "android", AuthorizationNote: "authorized",
		AuthorizedBy: "owner", Status: domain.PlatformTargetAuthorized,
		MetadataJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreateMITMSession(env.ctx, domain.MITMSession{
		ID: "mitm-a", EngagementID: "eng-a", TargetID: "target-a",
		Status: domain.MITMSessionRunning, Profile: "default", CARef: "ca-ref",
		CreatedAt: env.now, UpdatedAt: env.now,
	}))

	require.NoError(t, env.st.CreateCryptoProofRun(env.ctx, domain.CryptoProofRun{
		ID: "run-crypto", EngagementID: "eng-a", Kind: domain.ProofKeyDiscovery,
		Status: domain.ProofVerified, Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
		SourceKind: domain.SourceAppArtifact, SourceRef: "fixture", KeyFindingID: finding.ID,
		WalletAddress:  "0x1234567890abcdef1234567890abcdef12345678",
		IntentHash:     "sha256:" + strings.Repeat("d", 64),
		PlanHash:       "sha256:" + strings.Repeat("e", 64),
		CapabilityJSON: "{}", CapsJSON: "{}", ResultJSON: "{}",
		EvidenceRefsJSON: `["` + cap.ID + `"]`, VerifierStatus: "independent_rpc",
		CreatedBy: "operator", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.UpsertCryptoWalletFinding(env.ctx, domain.CryptoWalletFinding{
		ID: "wallet-a", EngagementID: "eng-a", ProofRunID: "run-crypto",
		EvidenceID: cap.ID, SourceKind: domain.SourceAppArtifact, SourceRef: "fixture",
		Path: "config.json", Line: 1, Format: domain.KeyFormatEVMPrivateKey,
		Chain: domain.ChainEVM, Address: "0x1234567890abcdef1234567890abcdef12345678",
		KeyFingerprint: strings.Repeat("ab", 16),
		RawSHA256:      "sha256:" + strings.Repeat("f", 64),
		MaskedPreview:  "private_key:…xxxx", Confidence: 0.9, Validated: true,
		ProvenanceJSON: "{}", CreatedAt: env.now,
	}))

	view, err := BuildImpactGraph(env.ctx, env.deps(), "eng-a")
	require.NoError(t, err)
	_, ok := findImpactNode(view, NodeKindRoute, "route-a")
	require.True(t, ok)
	targetNode, ok := findImpactNode(view, NodeKindAsset, "target-a")
	require.True(t, ok)
	mitmNode, ok := findImpactNode(view, NodeKindSession, "mitm-a")
	require.True(t, ok)
	require.True(t, hasImpactEdge(view, mitmNode.ID, targetNode.ID, EdgeKindCanAccess))
	cryptoRun, ok := findImpactNode(view, NodeKindCryptoAsset, "run-crypto")
	require.True(t, ok)
	require.True(t, cryptoRun.Verified)
	require.Contains(t, cryptoRun.EvidenceRefs, cap.ID)
	walletNode, ok := findImpactNode(view, NodeKindCredential, "wallet-a")
	require.True(t, ok)
	require.True(t, walletNode.Verified)
	require.Contains(t, walletNode.EvidenceRefs, cap.ID)
	var walletEdge *ImpactEdge
	for i := range view.Edges {
		e := view.Edges[i]
		if e.FromNodeID == walletNode.ID && e.ToNodeID == cryptoRun.ID && e.Kind == EdgeKindMemberOf {
			walletEdge = &e
			break
		}
	}
	require.NotNil(t, walletEdge)
	require.True(t, walletEdge.Verified, "wallet->proof-run edge verifies only when both endpoints are verified")
}
