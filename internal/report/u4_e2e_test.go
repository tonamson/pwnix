package report

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/vault"
)

func TestU4GoldenProfilesAllProfilesENVIDeterministic(t *testing.T) {
	f := seedProfileFixture(t)
	// Add another legacy unverified finding and attack step variety.
	f.seedFinding(t, "f-second", "Second candidate", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	require.NoError(t, f.st.CreateAttackStep(f.ctx, domain.AttackStep{ID: "as-e2e", EngagementID: f.engID, RunID: f.runID, NodeID: "node-1", Tactic: "persistence", TechniqueID: "T1053", TechniqueName: "Scheduled Task/Job", Platform: "linux", Target: "app.example.test", Outcome: "success", Timestamp: f.now.Add(time.Minute), EvidenceRefJSON: `["ev-profile"]`}))
	profiles := []domain.ReportProfile{domain.ReportProfileBugBounty, domain.ReportProfileClientRedteam, domain.ReportProfileAPTAttack, domain.ReportProfileTechnicalWriteup}
	// Verify all profiles EN/VI byte-identical across runs and structurally valid.
	for _, profile := range profiles {
		doc, ledger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: profile})
		require.NoError(t, err)
		require.Empty(t, ValidateDocument(doc, ledger, f.red), profile)
		for _, lang := range []string{"en", "vi"} {
			rr1, err := RenderProfile(doc, lang)
			require.NoError(t, err)
			rr2, err := RenderProfile(doc, lang)
			require.NoError(t, err)
			require.Equal(t, rr1.Markdown, rr2.Markdown, "%s/%s", profile, lang)
			require.Equal(t, rr1.Blocks, rr2.Blocks)
			require.Empty(t, ValidateProfileRendered(rr1, doc, ledger, f.red), "%s/%s", profile, lang)
			require.Equal(t, ProfileHeadings(profile, lang), rr1.HeadingOrder)
			// HTML/JSON/Navigator deterministic.
			h1, err := RenderHTML(doc, rr1)
			require.NoError(t, err)
			h2, err := RenderHTML(doc, rr2)
			require.NoError(t, err)
			require.Equal(t, h1, h2)
			j1, err := RenderDocumentJSON(doc)
			require.NoError(t, err)
			j2, err := RenderDocumentJSON(doc)
			require.NoError(t, err)
			require.Equal(t, j1, j2)
			n1, err := BuildAttackNavigatorLayer(doc)
			require.NoError(t, err)
			n2, err := BuildAttackNavigatorLayer(doc)
			require.NoError(t, err)
			require.Equal(t, n1, n2)
			// Main contains verified only; appendix candidate absent from main.
			md := rr1.Markdown
			if profile != domain.ReportProfileAPTAttack {
				require.Contains(t, md, "f-profile")
			}
			if profile != domain.ReportProfileTechnicalWriteup && profile != domain.ReportProfileBugBounty {
				appIdx := strings.Index(md, "## "+ProfileHeadings(profile, lang)[len(ProfileHeadings(profile, lang))-1]+"\n")
				require.Greater(t, appIdx, 0)
				require.NotContains(t, md[:appIdx], "f-second")
			}
			if profile == domain.ReportProfileAPTAttack {
				require.Contains(t, md, "T1059.001")
			}
		}
	}
	// Golden ZIP export all profiles EN/VI deterministic and contains PoC package.
	for _, profile := range profiles {
		for _, lang := range []string{"en", "vi"} {
			opts := ProfileExportOptions{EngagementID: f.engID, RunID: f.runID, Profile: profile, Language: lang, IncludeEvidence: true, RedactPII: true, Now: func() time.Time { return f.now }}
			z1, m1, err := ExportProfileZIP(f.ctx, f.deps, opts)
			require.NoError(t, err, "%s/%s", profile, lang)
			z2, m2, err := ExportProfileZIP(f.ctx, f.deps, opts)
			require.NoError(t, err)
			require.Equal(t, z1, z2)
			require.Equal(t, m1, m2)
			require.Equal(t, 2, m1.SchemaVersion)
			require.Equal(t, "profile_report", m1.Kind)
			require.Equal(t, string(profile), m1.Profile)
			require.Equal(t, lang, m1.Language)
			// Inspect zip entries.
			zr, err := zip.NewReader(bytes.NewReader(z1), int64(len(z1)))
			require.NoError(t, err)
			foundPoc := false
			for _, zf := range zr.File {
				if strings.HasPrefix(zf.Name, "poc/f-profile/poc.py") {
					foundPoc = true
				}
				if zf.FileInfo().IsDir() {
					continue
				}
				rc, err := zf.Open()
				require.NoError(t, err)
				data, err := io.ReadAll(rc)
				require.NoError(t, err)
				require.NoError(t, rc.Close())
				require.NotContains(t, string(data), "Sup3rSecret!")
				require.NotContains(t, string(data), "user@example.com")
			}
			require.True(t, foundPoc, "%s/%s missing PoC package", profile, lang)
		}
	}
	// Rollup profile document works with run_id="".
	rollupDoc, rollupLedger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: "", Profile: domain.ReportProfileClientRedteam})
	require.NoError(t, err)
	require.Equal(t, "", rollupDoc.RunID)
	require.Empty(t, ValidateDocument(rollupDoc, rollupLedger, f.red))
	rollupRR, err := RenderProfile(rollupDoc, "en")
	require.NoError(t, err)
	require.Empty(t, ValidateProfileRendered(rollupRR, rollupDoc, rollupLedger, f.red))
	require.Contains(t, rollupRR.Markdown, "f-profile")
	rollupZip, rollupMan, err := ExportProfileZIP(f.ctx, f.deps, ProfileExportOptions{EngagementID: f.engID, RunID: "", Profile: domain.ReportProfileClientRedteam, Language: "en", IncludeEvidence: true, RedactPII: true, Now: func() time.Time { return f.now }})
	require.NoError(t, err)
	require.Equal(t, "", rollupMan.RunID)
	require.NotEmpty(t, rollupZip)
}

func TestU4VerificationGatePoliciesAndHashEquality(t *testing.T) {
	check := `{"kind":"marker","value":"PWNED"}`
	// Standard MinLabReplays=1: verify.Service + report gate hash equality.
	f := newCanonicalFixture(t, 1)
	f.seedFinding(t, "f-gate", "Gate finding", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	p := f.seedPOC(t, "poc-gate", "f-gate", "script-gate", check)
	run, err := f.ver.RecordPOCRun(f.ctx, domain.POCRun{POCID: p.ID, FindingID: "f-gate", RunID: f.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass, StartedAt: f.now, EndedAt: f.now})
	require.NoError(t, err)
	doc, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	var got DocumentFinding
	for _, fd := range doc.Findings {
		if fd.ID == "f-gate" {
			got = fd
		}
	}
	require.Empty(t, got.AppendixReason)
	require.NotNil(t, got.Verification)
	require.Equal(t, run.VerificationHash, got.Verification.VerificationHash)
	require.Equal(t, run.ID, got.Verification.POCRunID)
	require.Equal(t, 1, got.Verification.PassingLabReplays)
	stored, err := f.st.GetPOC(f.ctx, p.ID)
	require.NoError(t, err)
	require.Equal(t, stored.VerificationHash, got.Verification.VerificationHash)

	// Standard MinLabReplays=2: 1 pass insufficient; 2 passes main.
	f2 := newCanonicalFixture(t, 2)
	f2.seedFinding(t, "f-m2", "M2 finding", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	p2 := f2.seedPOC(t, "poc-m2", "f-m2", "script-m2", check)
	_, err = f2.ver.RecordPOCRun(f2.ctx, domain.POCRun{POCID: p2.ID, FindingID: "f-m2", RunID: f2.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.NoError(t, err)
	// Force stored verified to exercise the report gate's insufficient_lab_replays branch.
	_, err = f2.st.DB().ExecContext(f2.ctx, `UPDATE findings SET status='verified' WHERE id=?`, "f-m2")
	require.NoError(t, err)
	doc2, _, err := BuildDocument(f2.ctx, f2.deps, BuildDocumentOptions{EngagementID: f2.engID, RunID: f2.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	var app DocumentFinding
	for _, fd := range doc2.Findings {
		if fd.ID == "f-m2" {
			app = fd
		}
	}
	require.Equal(t, "insufficient_lab_replays", app.AppendixReason)
	_, err = f2.ver.RecordPOCRun(f2.ctx, domain.POCRun{POCID: p2.ID, FindingID: "f-m2", RunID: f2.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.NoError(t, err)
	doc2b, _, err := BuildDocument(f2.ctx, f2.deps, BuildDocumentOptions{EngagementID: f2.engID, RunID: f2.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	for _, fd := range doc2b.Findings {
		if fd.ID == "f-m2" {
			require.Empty(t, fd.AppendixReason)
		}
	}

	// research_repro requires 2 lab passes even with MinLabReplays=1.
	f3 := newCanonicalFixture(t, 1)
	f3.seedFinding(t, "f-res", "Research", domain.FindingStatusCandidate, domain.VerificationPolicyResearchRepro)
	p3 := f3.seedPOC(t, "poc-res", "f-res", "script-res", check)
	_, err = f3.ver.RecordPOCRun(f3.ctx, domain.POCRun{POCID: p3.ID, FindingID: "f-res", RunID: f3.runID, Mode: domain.POCRunModeInScopeTarget, Result: domain.POCRunResultPass})
	require.NoError(t, err)
	doc3a, _, err := BuildDocument(f3.ctx, f3.deps, BuildDocumentOptions{EngagementID: f3.engID, RunID: f3.runID, Profile: domain.ReportProfileTechnicalWriteup})
	require.NoError(t, err)
	for _, fd := range doc3a.Findings {
		if fd.ID == "f-res" {
			require.NotEmpty(t, fd.AppendixReason)
		}
	}
	r3a, err := f3.ver.RecordPOCRun(f3.ctx, domain.POCRun{POCID: p3.ID, FindingID: "f-res", RunID: f3.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.NoError(t, err)
	r3b, err := f3.ver.RecordPOCRun(f3.ctx, domain.POCRun{POCID: p3.ID, FindingID: "f-res", RunID: f3.runID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
	require.NoError(t, err)
	require.NoError(t, f3.ver.MarkVerifiedFromResearch(f3.ctx, "f-res", []string{r3a.ID, r3b.ID}, "two matching lab replays"))
	doc3b, _, err := BuildDocument(f3.ctx, f3.deps, BuildDocumentOptions{EngagementID: f3.engID, RunID: f3.runID, Profile: domain.ReportProfileTechnicalWriteup})
	require.NoError(t, err)
	for _, fd := range doc3b.Findings {
		if fd.ID == "f-res" {
			require.Empty(t, fd.AppendixReason)
			require.Equal(t, 2, fd.Verification.PassingLabReplays)
			require.Equal(t, 2, fd.Verification.RequiredReplays)
		}
	}
}

func TestU4RedactorFromVaultLeaksNothingIntoReports(t *testing.T) {
	f := newCanonicalFixture(t, 1)
	sealer, err := secrets.New(bytes.Repeat([]byte{5}, 32))
	require.NoError(t, err)
	vaultSvc := &vault.Service{Store: f.st, Sealer: sealer, Now: func() time.Time { return f.now }}
	_, err = vaultSvc.AddCredential(f.ctx, vault.AddCredentialInput{EngagementID: f.engID, Kind: domain.CredentialPassword, Principal: "alice", Secret: []byte("VaultExactSecret!42")})
	require.NoError(t, err)
	red, err := vault.BuildRedactor(f.ctx, f.st, sealer)
	require.NoError(t, err)
	f.red = red
	f.deps.Redactor = red
	f.seedFinding(t, "f-vault", "Leak VaultExactSecret!42", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	p := f.seedPOC(t, "poc-vault", "f-vault", "script-vault", `{"kind":"marker","value":"PWNED"}`)
	f.replayPass(t, p, domain.POCRunModeLabReplica)
	doc, ledger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileClientRedteam})
	require.NoError(t, err)
	require.Empty(t, ValidateDocument(doc, ledger, red))
	rr, err := RenderProfile(doc, "en")
	require.NoError(t, err)
	require.NotContains(t, rr.Markdown, "VaultExactSecret!42")
	html, err := RenderHTML(doc, rr)
	require.NoError(t, err)
	require.NotContains(t, string(html), "VaultExactSecret!42")
	js, err := RenderDocumentJSON(doc)
	require.NoError(t, err)
	require.NotContains(t, string(js), "VaultExactSecret!42")
	require.True(t, json.Valid(js))
	nav, err := BuildAttackNavigatorLayer(doc)
	require.NoError(t, err)
	require.NotContains(t, string(nav), "VaultExactSecret!42")
	_ = sha256.Sum256(js)
	_ = hex.EncodeToString
}
