package partner

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/anon"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func TestDevReportGroundingAndRender(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: "eng-1", Name: "e", Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{ID: "run-1", EngagementID: "eng-1", Goal: "g", Origin: domain.OriginAPI, Status: domain.RunCompleted, CreatedAt: now}))
	require.NoError(t, st.CreateFinding(ctx, domain.Finding{
		ID: "f-verified", EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", Title: "Verified issue",
		Severity: domain.SeverityHigh, VulnClass: "web", Status: domain.FindingStatusVerified,
		Summary: "s", Impact: "impact text", Remediation: "fix text", Confidence: 0.9,
		ProvenanceAgent: "analyst", ProvenanceNode: "node-1", VerificationPolicy: "standard",
		MetadataJSON: `{"where":"endpoint"}`, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateFinding(ctx, domain.Finding{
		ID: "f-unverified", EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", Title: "Unverified candidate",
		Severity: domain.SeverityLow, VulnClass: "web", Status: domain.FindingStatusCandidate,
		Summary: "s", Impact: "i", Remediation: "r", Confidence: 0.5,
		ProvenanceAgent: "analyst", ProvenanceNode: "node-1", VerificationPolicy: "standard",
		MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	rep, err := BuildDevReport(ctx, DevReportDeps{Store: st, Artifacts: arts, Now: func() time.Time { return now }}, DevReportRequest{EngagementID: "eng-1", RunID: "run-1", Language: "en"})
	require.NoError(t, err)
	require.Len(t, rep.Issues, 1)
	require.Equal(t, "f-verified", rep.Issues[0].FindingID)
	require.Len(t, rep.Appendix, 1)
	require.Equal(t, "not verified", rep.Appendix[0].AppendixReason)
	require.NotEmpty(t, rep.ArtifactID)
	require.NotEmpty(t, rep.InputHash)
	require.Contains(t, rep.AttackPathMermaid, "flowchart LR")

	// Render requires both Exempt and BaseRedactor.
	_, err = RenderDevReport(*rep, RenderOptions{})
	require.ErrorIs(t, err, ErrRedactorRequired)
	exempt := anon.NewExemptionRegistry()
	require.NoError(t, exempt.Add("flag-1", "flag{DEV}"))
	out, err := RenderDevReport(*rep, RenderOptions{
		Exempt: exempt,
		BaseRedactor: func(s string) string {
			return strings.ReplaceAll(s, "bridge-secret", "[REDACTED]")
		},
	})
	require.NoError(t, err)
	require.Contains(t, string(out), "Developer Fix Report")
	require.Contains(t, string(out), "f-verified")
	require.Contains(t, string(out), "flowchart LR")

	// Render fails closed when a non-flag sentinel reaches output and base redactor doesn't remove it? Basic check with redaction.
	badExempt := anon.NewExemptionRegistry()
	require.NoError(t, badExempt.Add("flag-1", "flag{KEEP}"))
	out, err = RenderDevReport(*rep, RenderOptions{
		Exempt: badExempt,
		BaseRedactor: func(s string) string {
			return strings.ReplaceAll(s, "bridge-secret", "[REDACTED]")
		},
	})
	require.NoError(t, err)
	require.NotContains(t, string(out), "bridge-secret")
}

func TestDevReportENVIMermaidAndEncodings(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 6, 10, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: "eng-1", Name: "e", Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{ID: "run-1", EngagementID: "eng-1", Goal: "g", Origin: domain.OriginAPI, Status: domain.RunCompleted, CreatedAt: now}))
	require.NoError(t, st.CreateFinding(ctx, domain.Finding{
		ID: "f-1", EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", Title: "SQL injection\n<b>x</b>",
		Severity: domain.SeverityCritical, VulnClass: "web", Status: domain.FindingStatusVerified,
		Summary: "s", Impact: "impact", Remediation: "fix", Confidence: 0.9,
		ProvenanceAgent: "analyst", ProvenanceNode: "node-1", VerificationPolicy: "standard",
		MetadataJSON: `{"where":"/login"}`, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateFinding(ctx, domain.Finding{
		ID: "f-2", EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", Title: "Low candidate",
		Severity: domain.SeverityLow, VulnClass: "web", Status: domain.FindingStatusCandidate,
		Summary: "s", Impact: "impact", Remediation: "fix", Confidence: 0.5,
		ProvenanceAgent: "analyst", ProvenanceNode: "node-1", VerificationPolicy: "standard",
		MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertPartnerEngagement(ctx, domain.PartnerEngagement{
		EngagementID: "eng-1", PartnerName: "p", TargetKind: domain.TargetKindHoneypot,
		AuthorizationRecordArtifactID: "auth", BlueTeamTelemetry: domain.BlueTeamTelemetryNotAvailable,
		EgressMode: domain.PartnerEgressTorOnly, SourceMaxTotalBytes: 268435456, SourceChunkBytes: 8388608,
		SourceMaxFiles: 50000, RetentionDays: 90, FlagFingerprintSalt: make([]byte, 32), CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertPartnerOperation(ctx, domain.PartnerOperation{ID: "op-1", EngagementID: "eng-1", Kind: "collection", Plane: "tor", Status: "running", CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, st.CreatePartnerFlag(ctx, domain.FlagRecord{
		ID: "flag-bin", EngagementID: "eng-1", OperationID: "op-1", Label: "wallet.dat", Filename: "wallet.dat",
		Format: "bitcoin_wallet", SHA256: strings.Repeat("c", 64), RawValue: "AAECAwQ=", RawEncoding: "base64",
		Captured: true, SizeBytes: 5, CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	en, err := BuildDevReport(ctx, DevReportDeps{Store: st, Artifacts: arts, Now: func() time.Time { return now }}, DevReportRequest{EngagementID: "eng-1", RunID: "run-1", Language: "en"})
	require.NoError(t, err)
	vi, err := BuildDevReport(ctx, DevReportDeps{Store: st, Artifacts: arts, Now: func() time.Time { return now }}, DevReportRequest{EngagementID: "eng-1", RunID: "run-1", Language: "vi"})
	require.NoError(t, err)
	require.Equal(t, "en", en.Language)
	require.Equal(t, "vi", vi.Language)
	require.Equal(t, en.AttackPathMermaid, vi.AttackPathMermaid)
	var found bool
	for _, issue := range en.Issues {
		if issue.ID == "flag-bin" {
			found = true
			require.Equal(t, "base64", issue.ObtainedEncoding)
			require.Equal(t, "AAECAwQ=", issue.Obtained)
		}
	}
	require.True(t, found)
	issues := make([]DevIssue, 0, 50)
	for i := 0; i < 50; i++ {
		issues = append(issues, DevIssue{ID: "i", Title: "bad \" label\nnext", EvidenceArtifactID: "ev"})
	}
	mermaid := BuildMermaidForIssues(issues)
	require.Contains(t, mermaid, "flowchart LR")
	require.NotContains(t, mermaid, "\"\"")
	require.LessOrEqual(t, strings.Count(mermaid, "[\""), 30)
	require.NotContains(t, mermaid, "\n<b>")
}
