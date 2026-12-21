package report

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestProfileHeadingsENVIParity(t *testing.T) {
	wantEN := map[domain.ReportProfile][]string{
		domain.ReportProfileBugBounty:        {"Title", "Severity & CVSS", "Affected Asset", "Summary", "Steps to Reproduce", "PoC Script", "Impact", "Evidence", "Remediation", "References"},
		domain.ReportProfileClientRedteam:    {"Executive Summary", "Scope & Authorization", "Methodology", "Recon & Attack Surface", "Findings", "Exploitation Results", "Persistence & Evasion Timeline", "Impact, Remediation & Detection", "Attack Graph Snapshot", "Appendix"},
		domain.ReportProfileAPTAttack:        {"ATT&CK Matrix Coverage", "Attack Timeline", "Persistence & Evasion", "Cleanup & Rollback Attestation", "Detection Opportunities", "Indicators", "Environment & Scope", "Appendix"},
		domain.ReportProfileTechnicalWriteup: {"Root Cause", "Exploitation Reasoning", "PoC Walkthrough", "Fix & Remediation", "Verification & Reproducibility", "References"},
	}
	for profile, en := range wantEN {
		require.Equal(t, en, ProfileHeadings(profile, "en"), profile)
		vi := ProfileHeadings(profile, "vi")
		require.Len(t, vi, len(en), profile)
		seen := map[string]bool{}
		for i, h := range en {
			require.NotEmpty(t, h)
			require.NotEqual(t, h, vi[i], "VI heading must be translated: %s", profile)
			require.False(t, seen[h], "duplicate EN heading")
			seen[h] = true
		}
		seenVI := map[string]bool{}
		for _, h := range vi {
			require.False(t, seenVI[h], "duplicate VI heading")
			seenVI[h] = true
		}
	}
	require.Equal(t, []string{"Executive Summary", "Scope & Authorization", "Methodology", "Recon & Attack Surface", "Findings", "Exploitation Results", "Persistence & Evasion Timeline", "Impact, Remediation & Detection", "Attack Graph Snapshot", "Appendix"}, ProfileHeadings(domain.ReportProfileClientRedteam, "en"))
}

func seedProfileFixture(t *testing.T) *canonicalFixture {
	t.Helper()
	f := newCanonicalFixture(t, 1)
	f.seedFinding(t, "f-profile", "Verified profile finding", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	_, err := f.st.DB().ExecContext(f.ctx, `UPDATE findings SET affected_asset_ids_json=? WHERE id=?`, `["app.example.test"]`, "f-profile")
	require.NoError(t, err)
	scriptArt, err := f.arts.Put(f.ctx, f.runID, "poc_script", domain.ArtifactUntrusted, "text/x-python", []byte("#!/usr/bin/env python3\nprint('PWNED')\n"))
	require.NoError(t, err)
	evArt, err := f.arts.Put(f.ctx, f.runID, "http_response", domain.ArtifactUntrusted, "text/plain", []byte("HTTP/1.1 200 OK\nPWNED Sup3rSecret!\n"))
	require.NoError(t, err)
	require.NoError(t, f.st.CreateEvidence(f.ctx, domain.Evidence{ID: "ev-profile", EngagementID: f.engID, RunID: f.runID, FindingID: "f-profile", Kind: domain.EvidenceKindArtifact, Title: "Verified evidence", ArtifactID: evArt.ID, SHA256: evArt.SHA256, ProvenanceJSON: "{}", Trust: domain.EvidenceTrustDerived, CreatedAt: f.now}))
	p := f.seedPOC(t, "poc-profile", "f-profile", scriptArt.ID, `{"kind":"marker","value":"PWNED"}`)
	f.replayPass(t, p, domain.POCRunModeLabReplica)
	f.seedFinding(t, "f-unverified-profile", "Unverified profile candidate", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	f.seedLegacyCase(t, "case-verified-profile", domain.CaseStatusVerified, domain.CaseTrustDerived)
	f.seedLegacyCase(t, "case-rejected-profile", domain.CaseStatusRejected, domain.CaseTrustDerived)
	require.NoError(t, f.st.CreateAttackStep(f.ctx, domain.AttackStep{ID: "as-profile", EngagementID: f.engID, RunID: f.runID, NodeID: "node-1", Tactic: "execution", TechniqueID: "T1059.001", TechniqueName: "PowerShell", Platform: "windows", Target: "app.example.test", Outcome: "success", Timestamp: f.now, EvidenceRefJSON: `[]`}))
	require.NoError(t, f.st.CreateCleanupAction(f.ctx, domain.CleanupAction{ID: "cl-profile", EngagementID: f.engID, RunID: f.runID, Kind: domain.CleanupKindFile, TargetRef: "app.example.test", Status: domain.CleanupStatusDone, AttestationJSON: `{"verified":true}`, CreatedAt: f.now, UpdatedAt: f.now}))
	return f
}

func TestRenderProfilesOnlyVerifiedMainAndDeterministic(t *testing.T) {
	f := seedProfileFixture(t)
	doc, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	for _, profile := range []domain.ReportProfile{domain.ReportProfileBugBounty, domain.ReportProfileClientRedteam, domain.ReportProfileAPTAttack, domain.ReportProfileTechnicalWriteup} {
		for _, lang := range []string{"en", "vi"} {
			doc.Profile = profile
			rr1, err := RenderProfile(doc, lang)
			require.NoError(t, err, "%s/%s", profile, lang)
			rr2, err := RenderProfile(doc, lang)
			require.NoError(t, err)
			require.Equal(t, rr1.Markdown, rr2.Markdown)
			require.Equal(t, rr1.Blocks, rr2.Blocks)
			require.Equal(t, ProfileHeadings(profile, lang), rr1.HeadingOrder)
			require.Len(t, rr1.Sections, len(ProfileHeadings(profile, lang)))
			// headings in exact order and matching blocks.
			pos := -1
			for i, h := range ProfileHeadings(profile, lang) {
				idx := strings.Index(rr1.Markdown, "\n## "+h+"\n")
				if idx < 0 {
					idx = strings.Index(rr1.Markdown, "## "+h+"\n")
				}
				require.Greater(t, idx, pos, "%s/%s heading %q missing or out of order", profile, lang, h)
				pos = idx
				require.Equal(t, h, rr1.Sections[i].Heading)
				require.NotEmpty(t, rr1.Sections[i].Blocks)
				require.Equal(t, BlockHeading, rr1.Sections[i].Blocks[0].Kind)
			}
			// main contains verified only; unverified/rejected only appendix.
			md := rr1.Markdown
			appendixHeading := ProfileHeadings(profile, lang)[len(ProfileHeadings(profile, lang))-1]
			if profile == domain.ReportProfileTechnicalWriteup || profile == domain.ReportProfileBugBounty {
				require.NotContains(t, md, "f-unverified-profile")
				require.NotContains(t, md, "case-rejected-profile")
				require.Contains(t, md, "f-profile")
			} else if profile == domain.ReportProfileAPTAttack {
				appIdx := strings.Index(md, "## "+appendixHeading+"\n")
				require.Greater(t, appIdx, 0)
				require.NotContains(t, md[:appIdx], "f-unverified-profile")
				require.NotContains(t, md[:appIdx], "case-rejected-profile")
				require.Contains(t, md, "T1059.001")
			} else {
				appIdx := strings.Index(md, "## "+appendixHeading+"\n")
				require.Greater(t, appIdx, 0)
				require.Contains(t, md[:appIdx], "f-profile")
				require.NotContains(t, md[:appIdx], "f-unverified-profile")
				require.NotContains(t, md[:appIdx], "case-rejected-profile")
				require.Contains(t, md[appIdx:], "f-unverified-profile")
				require.Contains(t, md[appIdx:], "case-rejected-profile")
			}
			require.True(t, strings.Contains(md, "not performed") || profile == domain.ReportProfileBugBounty || profile == domain.ReportProfileTechnicalWriteup || profile == domain.ReportProfileClientRedteam && false, "persistence phrase expected where applicable")
		}
	}
	// Bug bounty specifics.
	doc.Profile = domain.ReportProfileBugBounty
	rr, err := RenderProfile(doc, "en")
	require.NoError(t, err)
	require.Contains(t, rr.Markdown, "Run the verified PoC")
	require.Contains(t, rr.Markdown, "poc/f-profile/")
	require.Contains(t, rr.Markdown, "CVSS not recorded")
	_ = rr
	// APT specifics.
	doc.Profile = domain.ReportProfileAPTAttack
	apt, err := RenderProfile(doc, "en")
	require.NoError(t, err)
	require.Contains(t, apt.Markdown, "T1059.001")
	require.Contains(t, apt.Markdown, "lab")
	require.Contains(t, apt.Markdown, "cl-profile")
	// technical writeup includes root cause/reasoning/walkthrough/fix sections.
	doc.Profile = domain.ReportProfileTechnicalWriteup
	tech, err := RenderProfile(doc, "en")
	require.NoError(t, err)
	require.Contains(t, tech.Markdown, "Root Cause")
	require.Contains(t, tech.Markdown, "poc/f-profile/")
	_ = tech
	// Empty engagement produces valid profiles with "not performed".
	empty := newCanonicalFixture(t, 1)
	emptyDoc, _, err := BuildDocument(empty.ctx, empty.deps, BuildDocumentOptions{EngagementID: empty.engID, RunID: empty.runID, Profile: domain.ReportProfileAPTAttack})
	require.NoError(t, err)
	emptyApt, err := RenderProfile(emptyDoc, "en")
	require.NoError(t, err)
	require.Contains(t, emptyApt.Markdown, "not performed")
}

func TestRenderProfileNeutralizesUntrustedMarkdownAndBlocks(t *testing.T) {
	f := newCanonicalFixture(t, 1)
	f.seedFinding(t, "f-xss", "Bad <script>alert(1)</script> [x](javascript:alert(1)) ``` # Heading Sup3rSecret!", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	p := f.seedPOC(t, "poc-xss", "f-xss", "script-xss", `{"kind":"marker","value":"PWNED"}`)
	f.replayPass(t, p, domain.POCRunModeLabReplica)
	require.NoError(t, f.st.CreateEvidence(f.ctx, domain.Evidence{ID: "ev-xss", EngagementID: f.engID, RunID: f.runID, FindingID: "f-xss", Kind: domain.EvidenceKindArtifact, Title: "<img src=x onerror=alert(1)> Sup3rSecret! [x](javascript:evil)", ArtifactID: "art-xss", ProvenanceJSON: "{}", Trust: domain.EvidenceTrustDerived, CreatedAt: f.now}))
	doc, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	for _, profile := range []domain.ReportProfile{domain.ReportProfileBugBounty, domain.ReportProfileClientRedteam, domain.ReportProfileAPTAttack, domain.ReportProfileTechnicalWriteup} {
		doc.Profile = profile
		rr, err := RenderProfile(doc, "en")
		require.NoError(t, err)
		out := rr.Markdown
		require.NotContains(t, out, "<script")
		require.NotContains(t, out, "<img")
		require.NotContains(t, out, "javascript:")
		require.NotContains(t, out, "Sup3rSecret!")
		if profile == domain.ReportProfileBugBounty || profile == domain.ReportProfileClientRedteam {
			require.Contains(t, out, "[REDACTED]")
		}
		require.NotContains(t, out, "\n# Heading")
		// No injected top-level heading.
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "## ") {
				found := false
				for _, h := range ProfileHeadings(profile, "en") {
					if line == "## "+h {
						found = true
						break
					}
				}
				require.True(t, found, "unexpected top-level heading %q", line)
			}
		}
		for _, b := range rr.Blocks {
			switch b.Kind {
			case BlockHeading, BlockParagraph, BlockList, BlockCode, BlockTable, BlockLink:
			default:
				t.Fatalf("unexpected block kind %q", b.Kind)
			}
			require.NotContains(t, b.Text, "<script")
			if b.Kind == BlockLink {
				require.True(t, strings.HasPrefix(b.Href, "http://") || strings.HasPrefix(b.Href, "https://"))
			}
		}
	}
}
