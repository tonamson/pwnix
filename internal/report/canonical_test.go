package report

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type canonicalFixture struct {
	ctx   context.Context
	st    *store.Store
	arts  *artifacts.Store
	engID string
	runID string
	now   time.Time
	ver   *verify.Service
	red   *vault.Redactor
	deps  Deps
}

func newCanonicalFixture(t *testing.T, minReplays int) *canonicalFixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "report.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	engID := "eng-u4"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "U4 Engagement", Client: "Acme", Status: domain.EngagementActive, Environment: domain.EnvironmentLab,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	runID := "run-u4"
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "assess", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	ver := &verify.Service{Store: st, Now: func() time.Time { return now }, MinLabReplays: minReplays}
	red := vault.NewRedactor()
	red.AddSecret("Sup3rSecret!")
	return &canonicalFixture{ctx: ctx, st: st, arts: arts, engID: engID, runID: runID, now: now, ver: ver, red: red,
		deps: Deps{Store: st, Artifacts: arts, Verify: ver, Redactor: red, Now: func() time.Time { return now }}}
}

func (f *canonicalFixture) seedFinding(t *testing.T, id, title string, status domain.FindingStatus, policy string) domain.Finding {
	t.Helper()
	fnd := domain.Finding{
		ID: id, EngagementID: f.engID, RunID: f.runID, NodeID: "node-1", Title: title,
		Severity: domain.SeverityHigh, VulnClass: "web", Status: status,
		Summary: "summary", Impact: "impact", Remediation: "fix", Confidence: 0.9,
		ProvenanceAgent: "analyst", ProvenanceNode: "node-1", VerificationPolicy: policy,
		MetadataJSON: "{}", CreatedAt: f.now, UpdatedAt: f.now,
	}
	require.NoError(t, f.st.CreateFinding(f.ctx, fnd))
	return fnd
}

func (f *canonicalFixture) seedPOC(t *testing.T, id, findingID, scriptID, check string) domain.POC {
	t.Helper()
	p := domain.POC{ID: id, FindingID: findingID, Title: "PoC " + id, Language: domain.POCLanguagePython,
		ScriptArtifactID: scriptID, Entrypoint: "poc.py", ExpectedCheckJSON: check,
		CreatedAt: f.now, UpdatedAt: f.now}
	require.NoError(t, f.st.CreatePOC(f.ctx, p))
	return p
}

func (f *canonicalFixture) replayPass(t *testing.T, p domain.POC, mode domain.POCRunMode) domain.POCRun {
	t.Helper()
	r, err := f.ver.RecordPOCRun(f.ctx, domain.POCRun{POCID: p.ID, FindingID: p.FindingID, RunID: f.runID, Mode: mode, Result: domain.POCRunResultPass, StartedAt: f.now, EndedAt: f.now})
	require.NoError(t, err)
	return r
}

func (f *canonicalFixture) seedLegacyCase(t *testing.T, id string, status domain.CaseStatus, trust domain.CaseTrust) {
	t.Helper()
	content := `{"title":"Legacy finding","severity":"high","affected_asset":"app.example.test","summary":"legacy summary","evidence":"GET /admin returned 200","impact":"legacy impact","remediation":"fix it","reproduction_steps":["GET /admin"],"attack_techniques":["T1190"]}`
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID: id, RunID: f.runID, Kind: domain.CaseFinding, Status: status, Trust: trust,
		Title: "Legacy finding", ContentJSON: content, ProvenanceAgent: "verifier", ProvenanceNode: "node-1",
		ProvenanceSource: "agent_report", ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(time.Second), UpdatedAt: f.now.Add(time.Second),
	}))
}

func TestBuildDocumentMergesCanonicalAndLegacyWithGate(t *testing.T) {
	f := newCanonicalFixture(t, 1)
	f.seedFinding(t, "f-verified", "Verified RCE Sup3rSecret!", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	check := `{"kind":"marker","value":"PWNED"}`
	p := f.seedPOC(t, "poc-1", "f-verified", "script-1", check)
	run := f.replayPass(t, p, domain.POCRunModeLabReplica)
	require.NotEmpty(t, run.ID)
	require.NoError(t, f.st.CreateEvidence(f.ctx, domain.Evidence{ID: "ev-1", EngagementID: f.engID, RunID: f.runID, FindingID: "f-verified", Kind: domain.EvidenceKindPOCRun, Title: "PoC run output", ArtifactID: "art-ev", SHA256: strings.Repeat("a", 64), ProvenanceJSON: "{}", Trust: domain.EvidenceTrustDerived, CreatedAt: f.now}))

	// Only an in_scope_target pass: never verifies.
	f.seedFinding(t, "f-target", "Target only", domain.FindingStatusVerified, domain.VerificationPolicyStandard)
	pt := f.seedPOC(t, "poc-target", "f-target", "script-target", check)
	f.replayPass(t, pt, domain.POCRunModeInScopeTarget)
	// Rejected canonical finding.
	f.seedFinding(t, "f-rejected", "Rejected", domain.FindingStatusRejected, domain.VerificationPolicyStandard)
	// Legacy verified M5 case item, unverified and rejected.
	f.seedLegacyCase(t, "case-verified", domain.CaseStatusVerified, domain.CaseTrustDerived)
	f.seedLegacyCase(t, "case-unverified", domain.CaseStatusOpen, domain.CaseTrustDerived)
	f.seedLegacyCase(t, "case-rejected", domain.CaseStatusRejected, domain.CaseTrustDerived)

	doc, ledger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	require.Equal(t, DocumentVersion, doc.Version)
	require.Equal(t, f.now, doc.GeneratedAt)
	require.NotEmpty(t, doc.InputHash)
	main := map[string]DocumentFinding{}
	appendix := map[string]DocumentFinding{}
	for _, fd := range doc.Findings {
		if fd.AppendixReason == "" {
			main[fd.ID] = fd
		} else {
			appendix[fd.ID] = fd
		}
	}
	require.Contains(t, main, "f-verified")
	require.Contains(t, main, "case-verified")
	require.Equal(t, 1, countPrefix(doc.Findings, "case-verified"), "legacy verified must not be duplicated")
	require.Contains(t, appendix, "f-target")
	require.Contains(t, appendix, "f-rejected")
	require.Equal(t, "rejected", appendix["f-rejected"].AppendixReason)
	require.Equal(t, "unverified", appendix["case-unverified"].AppendixReason)
	require.Equal(t, "rejected", appendix["case-rejected"].AppendixReason)
	require.NotEmpty(t, appendix["f-target"].AppendixReason)
	vf := main["f-verified"]
	require.True(t, vf.Canonical)
	require.Equal(t, "finding", vf.SourceKind)
	require.NotNil(t, vf.POC)
	require.Equal(t, "poc-1", vf.POC.ID)
	require.NotNil(t, vf.Verification)
	require.Equal(t, run.ID, vf.Verification.POCRunID)
	require.Equal(t, 1, vf.Verification.PassingLabReplays)
	require.Equal(t, 1, vf.Verification.RequiredReplays)
	require.Equal(t, verify.VerificationHash("poc-1", "script-1", check), vf.Verification.VerificationHash)
	require.Contains(t, vf.Evidence, EvidenceRef{Kind: "poc_run", ID: "ev-1", ArtifactID: "art-ev", Excerpt: "PoC run output"})
	require.Contains(t, vf.Title, "[REDACTED]")
	require.NotContains(t, vf.Title, "Sup3rSecret!")
	// Legacy adapted with Canonical=false, case_item source.
	lf := main["case-verified"]
	require.False(t, lf.Canonical)
	require.Equal(t, "case_item", lf.SourceKind)
	// Input hash stable across calls and changes on stored data change.
	doc2, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	require.Equal(t, doc.InputHash, doc2.InputHash)
	require.NoError(t, f.st.CreateAttackStep(f.ctx, domain.AttackStep{ID: "as-1", EngagementID: f.engID, RunID: f.runID, NodeID: "node-1", Tactic: "execution", TechniqueID: "T1059", TechniqueName: "Command and Scripting Interpreter", Platform: "linux", Target: "app.example.test", Outcome: "success", Timestamp: f.now, EvidenceRefJSON: `["ev-1"]`}))
	doc3, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	require.NotEqual(t, doc.InputHash, doc3.InputHash)
	require.NotNil(t, ledger)
	require.NotNil(t, ledger.Doc)
}

func countPrefix(list []DocumentFinding, id string) int {
	n := 0
	for _, f := range list {
		if f.ID == id {
			n++
		}
	}
	return n
}

func TestBuildDocumentVerificationPoliciesZeroOneTwoPasses(t *testing.T) {
	check := `{"kind":"marker","value":"PWNED"}`
	// standard MinLabReplays=1: target-only stays appendix; one lab pass main.
	f := newCanonicalFixture(t, 1)
	f.seedFinding(t, "f-0", "zero", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	p0 := f.seedPOC(t, "poc-0", "f-0", "script-0", check)
	f.replayPass(t, p0, domain.POCRunModeInScopeTarget)
	f.seedFinding(t, "f-1", "one", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	p1 := f.seedPOC(t, "poc-1", "f-1", "script-1", check)
	f.replayPass(t, p1, domain.POCRunModeLabReplica)
	doc, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	find := func(d *Document, id string) DocumentFinding {
		for _, fd := range d.Findings {
			if fd.ID == id {
				return fd
			}
		}
		t.Fatalf("missing finding %s", id)
		return DocumentFinding{}
	}
	require.Empty(t, find(doc, "f-1").AppendixReason)
	require.NotEmpty(t, find(doc, "f-0").AppendixReason)

	// standard MinLabReplays=2: stored verified with one pass -> insufficient_lab_replays; two passes -> main.
	f2 := newCanonicalFixture(t, 2)
	f2.seedFinding(t, "f-2a", "insufficient", domain.FindingStatusVerified, domain.VerificationPolicyStandard)
	p2a := f2.seedPOC(t, "poc-2a", "f-2a", "script-2a", check)
	f2.replayPass(t, p2a, domain.POCRunModeLabReplica)
	f2.seedFinding(t, "f-2b", "enough", domain.FindingStatusVerified, domain.VerificationPolicyStandard)
	p2b := f2.seedPOC(t, "poc-2b", "f-2b", "script-2b", check)
	f2.replayPass(t, p2b, domain.POCRunModeLabReplica)
	f2.replayPass(t, p2b, domain.POCRunModeLabReplica)
	doc2, _, err := BuildDocument(f2.ctx, f2.deps, BuildDocumentOptions{EngagementID: f2.engID, RunID: f2.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	fa := find(doc2, "f-2a")
	require.Equal(t, "insufficient_lab_replays", fa.AppendixReason)
	require.Equal(t, 1, fa.Verification.PassingLabReplays)
	require.Equal(t, 2, fa.Verification.RequiredReplays)
	require.Empty(t, find(doc2, "f-2b").AppendixReason)

	// research_repro MinLabReplays=1: 1 pass insufficient, 2 passes + the
	// explicit MarkVerifiedFromResearch gate -> main.
	f3 := newCanonicalFixture(t, 1)
	f3.seedFinding(t, "f-r1", "research one", domain.FindingStatusVerified, domain.VerificationPolicyResearchRepro)
	pr1 := f3.seedPOC(t, "poc-r1", "f-r1", "script-r1", check)
	f3.replayPass(t, pr1, domain.POCRunModeLabReplica)
	f3.seedFinding(t, "f-r2", "research two", domain.FindingStatusCandidate, domain.VerificationPolicyResearchRepro)
	pr2 := f3.seedPOC(t, "poc-r2", "f-r2", "script-r2", check)
	r2a := f3.replayPass(t, pr2, domain.POCRunModeLabReplica)
	r2b := f3.replayPass(t, pr2, domain.POCRunModeLabReplica)
	require.NoError(t, f3.ver.MarkVerifiedFromResearch(f3.ctx, "f-r2", []string{r2a.ID, r2b.ID}, "two matching lab replays"))
	doc3, _, err := BuildDocument(f3.ctx, f3.deps, BuildDocumentOptions{EngagementID: f3.engID, RunID: f3.runID, Profile: domain.ReportProfileAPTAttack})
	require.NoError(t, err)
	require.Equal(t, "insufficient_lab_replays", find(doc3, "f-r1").AppendixReason)
	require.Empty(t, find(doc3, "f-r2").AppendixReason)
}

func TestBuildDocumentNoFabricatedPersistenceAndCVSS(t *testing.T) {
	f := newCanonicalFixture(t, 1)
	f.seedFinding(t, "f-cvss", "CVSS finding", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	// Update metadata via direct SQL to set valid vector+score.
	_, err := f.st.DB().ExecContext(f.ctx, `UPDATE findings SET metadata_json=? WHERE id=?`, `{"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","cvss_score":9.8}`, "f-cvss")
	require.NoError(t, err)
	f.seedFinding(t, "f-bad", "Bad CVSS", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	_, err = f.st.DB().ExecContext(f.ctx, `UPDATE findings SET metadata_json=? WHERE id=?`, `{"cvss_vector":"CVSS:9.0/AV:N","cvss_score":99}`, "f-bad")
	require.NoError(t, err)
	doc, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	require.True(t, doc.PersistenceNotPerformed)
	require.Empty(t, doc.PersistenceTimeline)
	require.Empty(t, doc.Cleanup)
	require.Empty(t, doc.AttackSteps)
	var gotCVSS, gotBad DocumentFinding
	for _, fd := range doc.Findings {
		if fd.ID == "f-cvss" {
			gotCVSS = fd
		}
		if fd.ID == "f-bad" {
			gotBad = fd
		}
	}
	require.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", gotCVSS.CVSSVector)
	require.NotNil(t, gotCVSS.CVSSScore)
	require.InDelta(t, 9.8, *gotCVSS.CVSSScore, 0.001)
	require.Empty(t, gotBad.CVSSVector)
	require.Nil(t, gotBad.CVSSScore)
	require.NotEmpty(t, doc.Warnings)
}

func TestBuildDocumentRedactsVaultExactSecretAndInputHash(t *testing.T) {
	f := newCanonicalFixture(t, 1)
	f.seedFinding(t, "f-secret", "Leak Sup3rSecret! Authorization: Bearer sk-SECRETVALUE123456 and a@b.com", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	p := f.seedPOC(t, "poc-secret", "f-secret", "script-secret", `{"kind":"marker","value":"PWNED"}`)
	f.replayPass(t, p, domain.POCRunModeLabReplica)
	require.NoError(t, f.st.CreateEvidence(f.ctx, domain.Evidence{ID: "ev-secret", EngagementID: f.engID, RunID: f.runID, FindingID: "f-secret", Kind: domain.EvidenceKindArtifact, Title: "cookie: session=Sup3rSecret!", ArtifactID: "art-secret", ProvenanceJSON: "{}", Trust: domain.EvidenceTrustDerived, CreatedAt: f.now}))
	doc, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "Sup3rSecret!")
	require.NotContains(t, string(raw), "sk-SECRETVALUE123456")
	require.Equal(t, string(raw), f.red.RedactString(string(raw)))
	// Mutating GeneratedAt alone keeps input hash.
	h1, err := doc.ComputeInputHash()
	require.NoError(t, err)
	doc.GeneratedAt = doc.GeneratedAt.Add(time.Hour)
	h2, err := doc.ComputeInputHash()
	require.NoError(t, err)
	require.Equal(t, h1, h2)
	// Missing dependencies fail closed.
	_, _, err = BuildDocument(f.ctx, Deps{Store: f.st, Verify: f.ver}, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.ErrorIs(t, err, ErrRedactorRequired)
	_, _, err = BuildDocument(f.ctx, Deps{Store: f.st, Redactor: f.red}, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.ErrorIs(t, err, ErrVerifyRequired)
}

func TestBuildDocumentTargetVerificationMainEligible(t *testing.T) {
	check := `{"kind":"marker","value":"PWNED"}`
	f := newCanonicalFixture(t, 1)
	f.ver.AllowTargetVerification = true
	f.seedFinding(t, "f-tv", "Target verified Sup3rSecret!", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	p := f.seedPOC(t, "poc-tv", "f-tv", "script-tv", check)
	run := f.replayPass(t, p, domain.POCRunModeInScopeTarget)
	require.NotEmpty(t, run.ID)

	doc, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	var fd DocumentFinding
	found := false
	for _, d := range doc.Findings {
		if d.ID == "f-tv" {
			fd = d
			found = true
		}
	}
	require.True(t, found)
	require.Empty(t, fd.AppendixReason, "target-verified finding must be in the main body, not the appendix")
	require.Equal(t, string(domain.FindingStatusVerified), fd.VerificationStatus)
	require.NotNil(t, fd.Verification)
	require.Equal(t, string(domain.POCRunModeInScopeTarget), fd.Verification.Mode)
	require.Equal(t, run.ID, fd.Verification.POCRunID)
}
