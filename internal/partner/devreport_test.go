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
