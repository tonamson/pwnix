package report

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestLegacyM5VerifiedPoCFindingRendersAndExports(t *testing.T) {
	f := seedProfileFixture(t)
	art, err := f.arts.Put(f.ctx, f.runID, "legacy_poc_artifact", domain.ArtifactUntrusted, "text/x-python", []byte("#!/usr/bin/env python3\nprint('LEGACY-PWNED')\n"))
	require.NoError(t, err)
	content := fmt.Sprintf(`{"title":"Legacy M5 PoC finding","severity":"high","affected_asset":"legacy.example.test","summary":"legacy summary","evidence":"GET /legacy returned 200","impact":"legacy impact","remediation":"legacy fix","reproduction_steps":["run legacy poc"],"poc_artifact_id":%q}`, art.ID)
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID: "case-legacy-poc", RunID: f.runID, Kind: domain.CaseFinding, Status: domain.CaseStatusVerified, Trust: domain.CaseTrustDerived,
		Title: "Legacy M5 PoC finding", ContentJSON: content, ProvenanceAgent: "verifier", ProvenanceNode: "node-1",
		ProvenanceSource: "agent_report", ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(2 * time.Second), UpdatedAt: f.now.Add(2 * time.Second),
	}))
	unverifiedContent := fmt.Sprintf(`{"title":"Legacy M5 unverified PoC","severity":"medium","affected_asset":"legacy.example.test","summary":"legacy summary","evidence":"GET /legacy returned 200","impact":"legacy impact","remediation":"legacy fix","reproduction_steps":["run legacy poc"],"poc_artifact_id":%q}`, art.ID)
	require.NoError(t, f.st.CreateCaseItem(f.ctx, domain.CaseItem{
		ID: "case-legacy-unverified-poc", RunID: f.runID, Kind: domain.CaseFinding, Status: domain.CaseStatusOpen, Trust: domain.CaseTrustDerived,
		Title: "Legacy M5 unverified PoC", ContentJSON: unverifiedContent, ProvenanceAgent: "verifier", ProvenanceNode: "node-1",
		ProvenanceSource: "agent_report", ArtifactRefsJSON: "[]", CreatedAt: f.now.Add(3 * time.Second), UpdatedAt: f.now.Add(3 * time.Second),
	}))
	doc, ledger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	require.Empty(t, ValidateDocument(doc, ledger, f.red))
	var legacyVerified, legacyUnverified *DocumentFinding
	for i := range doc.Findings {
		switch doc.Findings[i].ID {
		case "case-legacy-poc":
			legacyVerified = &doc.Findings[i]
		case "case-legacy-unverified-poc":
			legacyUnverified = &doc.Findings[i]
		}
	}
	require.NotNil(t, legacyVerified)
	require.False(t, legacyVerified.Canonical)
	require.Empty(t, legacyVerified.AppendixReason)
	require.NotNil(t, legacyVerified.POC)
	require.Equal(t, art.ID, legacyVerified.POC.ID)
	grounded, ok := ledger.Doc.POCs[legacyVerified.POC.ID]
	require.True(t, ok)
	require.Equal(t, *legacyVerified.POC, grounded)
	require.True(t, ledger.Doc.POCGated[legacyVerified.ID])
	require.NotNil(t, legacyUnverified)
	require.Equal(t, "unverified", legacyUnverified.AppendixReason)
	require.NotNil(t, legacyUnverified.POC)
	_, ok = ledger.Doc.POCs[legacyUnverified.POC.ID]
	require.True(t, ok)
	require.False(t, ledger.Doc.POCGated[legacyUnverified.ID])

	rr, err := RenderProfile(doc, "en")
	require.NoError(t, err)
	require.Empty(t, ValidateProfileRendered(rr, doc, ledger, f.red))
	require.Contains(t, rr.Markdown, "case-legacy-poc")

	svc, _ := newReportService(t, f, nil)
	res, err := svc.RenderProfileReport(f.ctx, RenderRequest{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en", Persist: true})
	require.NoError(t, err)
	require.NotNil(t, res.ReportRun)
	got, fresh, err := svc.GetProfileReport(f.ctx, res.ReportRun.ID)
	require.NoError(t, err)
	require.True(t, fresh)
	require.Contains(t, got.Preview.Markdown, "case-legacy-poc")

	zipBytes, manifest, err := ExportProfileZIP(f.ctx, f.deps, ProfileExportOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en", IncludeEvidence: true, RedactPII: true, Now: func() time.Time { return f.now }})
	require.NoError(t, err)
	require.NotEmpty(t, zipBytes)
	require.NotEmpty(t, manifest.Files)
	z := readProfileZip(t, zipBytes)
	require.Contains(t, string(z["report.md"]), "case-legacy-poc")

	// Tampering an unverified legacy finding into the main section must still
	// fail the PoC gate.
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var forged Document
	require.NoError(t, json.Unmarshal(raw, &forged))
	forged.ground = doc.ground
	forged.redactor = doc.redactor
	for i := range forged.Findings {
		if forged.Findings[i].ID == "case-legacy-unverified-poc" {
			forged.Findings[i].AppendixReason = ""
		}
	}
	errs := ValidateDocument(&forged, ledger, f.red)
	require.NotEmpty(t, errs)
	joined := ""
	for _, e := range errs {
		joined += e.Error() + "\n"
	}
	require.Contains(t, joined, "PoC reference is not gated")
}

func TestBuildDocumentScrubsPIIDefaultAndAllowsExplicitInclude(t *testing.T) {
	f := newCanonicalFixture(t, 1)
	f.seedFinding(t, "f-pii", "Contact user@example.com +1-555-123-4567", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	doc, ledger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	require.Empty(t, ValidateDocument(doc, ledger, f.red))
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "user@example.com")
	require.NotContains(t, string(raw), "+1-555-123-4567")
	require.Contains(t, string(raw), "[USER_EMAIL]")
	require.Contains(t, string(raw), "[PHONE]")

	rawAllowed, ledgerAllowed, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, IncludePII: true})
	require.NoError(t, err)
	require.Empty(t, ValidateDocument(rawAllowed, ledgerAllowed, f.red))
	data, err := json.Marshal(rawAllowed)
	require.NoError(t, err)
	require.Contains(t, string(data), "user@example.com")
	require.Contains(t, string(data), "+1-555-123-4567")
}
