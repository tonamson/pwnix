package report

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func newReportService(t *testing.T, f *canonicalFixture, narrator NarrativeFunc) (*Service, *approval.Service) {
	t.Helper()
	appr := &approval.Service{Store: f.st, Now: func() time.Time { return f.now }}
	svc, err := NewService(ServiceDeps{Store: f.st, Artifacts: f.arts, Verify: f.ver, Redactor: f.red, Approvals: appr, Now: func() time.Time { return f.now }, Narrator: narrator, MaxTimeout: 30 * time.Second})
	require.NoError(t, err)
	return svc, appr
}

func TestReportServiceRenderProfilePersistsValidatedArtifacts(t *testing.T) {
	f := seedProfileFixture(t)
	svc, _ := newReportService(t, f, nil)
	require.Nil(t, svc.Narrator)
	res, err := svc.RenderProfileReport(f.ctx, RenderRequest{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileClientRedteam, Language: "en", Persist: true})
	require.NoError(t, err)
	require.NotNil(t, res.ReportRun)
	require.Equal(t, domain.ReportRunStatusRendered, res.ReportRun.Status)
	require.NotEmpty(t, res.InputHash)
	require.Equal(t, res.InputHash, res.ReportRun.InputHash)
	require.Equal(t, "deterministic_only", res.NarrativeStatus)
	require.Equal(t, 2, res.Preview.VerifiedFindings)
	require.NotEmpty(t, res.Preview.Headings)
	require.NotEmpty(t, res.Preview.Blocks)
	require.Contains(t, res.Preview.Markdown, "not performed")
	require.Contains(t, res.Preview.Markdown, ProfileHeadings(domain.ReportProfileClientRedteam, "en")[0])
	// Artifact stored redacted.
	data, _, err := f.arts.Read(f.ctx, res.ReportRun.ArtifactID, 8<<20)
	require.NoError(t, err)
	require.NotContains(t, string(data), "Sup3rSecret!")
	var parsed Document
	require.NoError(t, json.Unmarshal(data, &parsed))
	require.Equal(t, DocumentVersion, parsed.Version)
	// Events report_rendered no content/secrets.
	evs, err := f.st.ListEvents(f.ctx, nil, 0, 1000)
	require.NoError(t, err)
	found := false
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "Sup3rSecret!")
		if ev.Kind == "report_rendered" {
			found = true
			var p map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &p))
			require.Equal(t, res.ReportRun.ID, p["report_run_id"])
			require.Contains(t, p, "narrative_status")
		}
	}
	require.True(t, found)
	// CheckFresh true then change contributes to stale false.
	fresh, err := svc.CheckFresh(f.ctx, res.ReportRun.ID)
	require.NoError(t, err)
	require.True(t, fresh)
	_, err = f.st.DB().ExecContext(f.ctx, `UPDATE findings SET summary=? WHERE id=?`, "changed summary", "f-profile")
	require.NoError(t, err)
	fresh, err = svc.CheckFresh(f.ctx, res.ReportRun.ID)
	require.NoError(t, err)
	require.False(t, fresh)
	staleRes, err := svc.EnsureFresh(f.ctx, res.ReportRun.ID)
	require.NoError(t, err)
	require.NotNil(t, staleRes.ReportRun)
	require.NotEqual(t, res.ReportRun.ID, staleRes.ReportRun.ID)
	// Preview does not persist.
	before, _ := f.st.ListReportRunsByEngagement(f.ctx, f.engID)
	prev, err := svc.PreviewProfileReport(f.ctx, RenderRequest{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en"})
	require.NoError(t, err)
	require.Nil(t, prev.ReportRun)
	after, _ := f.st.ListReportRunsByEngagement(f.ctx, f.engID)
	require.Equal(t, len(before), len(after))
	// rtd nil narrator with require_narrative fails closed.
	_, err = svc.RenderProfileReport(f.ctx, RenderRequest{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en", RequireNarrative: true, Persist: true})
	require.ErrorIs(t, err, ErrNarratorUnavailable)
	// Fresh EnsureFresh loads stored artifact without writing new row.
	ensure, err := svc.EnsureFresh(f.ctx, staleRes.ReportRun.ID)
	require.NoError(t, err)
	require.Equal(t, staleRes.ReportRun.ID, ensure.ReportRun.ID)
	after2, _ := f.st.ListReportRunsByEngagement(f.ctx, f.engID)
	require.Equal(t, len(after), len(after2))
	// Validation failure has no persistence: invalid profile rejected.
	_, err = svc.RenderProfileReport(f.ctx, RenderRequest{EngagementID: f.engID, RunID: f.runID, Profile: "pdf", Persist: true})
	require.Error(t, err)
	// Fake narrator: good narrative included; bad narrative dropped with event.
	f2 := seedProfileFixture(t)
	goodSvc, _ := newReportService(t, f2, func(ctx context.Context, req NarrativeRequest) (NarrativeResult, error) {
		return NarrativeResult{Narrative: "One verified finding was recorded. Persistence and evasion activity was not performed.", Summary: "short summary"}, nil
	})
	inc, err := goodSvc.RenderProfileReport(f2.ctx, RenderRequest{EngagementID: f2.engID, RunID: f2.runID, Profile: domain.ReportProfileClientRedteam, Language: "en", RequireNarrative: true, Persist: true})
	require.NoError(t, err)
	require.Equal(t, "included", inc.NarrativeStatus)
	require.Contains(t, inc.Rendered.Markdown, "One verified finding was recorded.")
	f3 := seedProfileFixture(t)
	badSvc, _ := newReportService(t, f3, func(ctx context.Context, req NarrativeRequest) (NarrativeResult, error) {
		return NarrativeResult{Narrative: "See https://evil.example and CVE-2026-9999"}, nil
	})
	drop, err := badSvc.RenderProfileReport(f3.ctx, RenderRequest{EngagementID: f3.engID, RunID: f3.runID, Profile: domain.ReportProfileClientRedteam, Language: "en", RequireNarrative: true, Persist: true})
	require.NoError(t, err)
	require.Equal(t, "dropped", drop.NarrativeStatus)
	require.True(t, drop.NarrativeDropped)
	require.NotContains(t, drop.Rendered.Markdown, "https://evil.example")
	evs3, _ := f3.st.ListEvents(f3.ctx, nil, 0, 1000)
	droppedEv := false
	for _, ev := range evs3 {
		if ev.Kind == "report_narrative_dropped" {
			droppedEv = true
			require.Contains(t, ev.PayloadJSON, "attempts")
			require.Contains(t, ev.PayloadJSON, "reason")
			require.NotContains(t, ev.PayloadJSON, "evil.example")
		}
	}
	require.True(t, droppedEv)
	// Narrator error also explicit dropped fallback.
	f4 := seedProfileFixture(t)
	errSvc, _ := newReportService(t, f4, func(ctx context.Context, req NarrativeRequest) (NarrativeResult, error) {
		return NarrativeResult{}, errors.New("narrator down")
	})
	er, err := errSvc.RenderProfileReport(f4.ctx, RenderRequest{EngagementID: f4.engID, RunID: f4.runID, Profile: domain.ReportProfileClientRedteam, Language: "en", RequireNarrative: true, Persist: true})
	require.NoError(t, err)
	require.Equal(t, "dropped", er.NarrativeStatus)
}

func TestReportExportApprovalSingleUse(t *testing.T) {
	f := seedProfileFixture(t)
	svc, apprSvc := newReportService(t, f, nil)
	rendered, err := svc.RenderProfileReport(f.ctx, RenderRequest{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en", Persist: true})
	require.NoError(t, err)
	runID := rendered.ReportRun.ID
	// Missing approval fail closed.
	_, err = svc.ExportReport(f.ctx, ExportRequest{ReportRunID: runID, Format: "zip", IncludeEvidence: true, RedactPII: true})
	require.ErrorIs(t, err, ErrApprovalRequired)
	// Request/approve/export each format consumes once.
	for _, format := range []string{"zip", "md", "json", "html"} {
		exAppr, err := svc.RequestExportApproval(f.ctx, ExportApprovalRequest{ReportRunID: runID, Format: format, Language: "en", IncludeEvidence: true, RedactPII: true})
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalKindReportExport, exAppr.ApprovalKind)
		require.Equal(t, domain.ApprovalPending, exAppr.Status)
		_, err = apprSvc.Decide(f.ctx, exAppr.ID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		// Wrong hash rejected without artifact/row.
		_, err = svc.ExportReport(f.ctx, ExportRequest{ReportRunID: runID, Format: format, Language: "en", IncludeEvidence: true, RedactPII: true, ApprovalID: exAppr.ID, ApprovalHash: strings.Repeat("0", 64)})
		require.ErrorIs(t, err, ErrApprovalHashMismatch)
		res, err := svc.ExportReport(f.ctx, ExportRequest{ReportRunID: runID, Format: format, Language: "en", IncludeEvidence: true, RedactPII: true, ApprovalID: exAppr.ID, ApprovalHash: exAppr.InvocationHash})
		require.NoError(t, err, format)
		require.NotEmpty(t, res.Data)
		require.Equal(t, domain.ReportFormat(format), res.Export.Format)
		require.NotEmpty(t, res.Export.ArtifactID)
		require.NotContains(t, string(res.Data), "Sup3rSecret!")
		// Second export same approval denied.
		_, err = svc.ExportReport(f.ctx, ExportRequest{ReportRunID: runID, Format: format, Language: "en", IncludeEvidence: true, RedactPII: true, ApprovalID: exAppr.ID, ApprovalHash: exAppr.InvocationHash})
		require.ErrorIs(t, err, ErrApprovalConsumed)
	}
	rows, err := f.st.ListReportExportsByReportRun(f.ctx, runID)
	require.NoError(t, err)
	require.Len(t, rows, 4)
	// Expired/denied/wrong kind cases.
	exAppr, err := svc.RequestExportApproval(f.ctx, ExportApprovalRequest{ReportRunID: runID, Format: "zip", Language: "en", IncludeEvidence: true, RedactPII: true})
	require.NoError(t, err)
	_, err = apprSvc.Decide(f.ctx, exAppr.ID, domain.ApprovalDenied, "no")
	require.NoError(t, err)
	_, err = svc.ExportReport(f.ctx, ExportRequest{ReportRunID: runID, Format: "zip", Language: "en", IncludeEvidence: true, RedactPII: true, ApprovalID: exAppr.ID, ApprovalHash: exAppr.InvocationHash})
	require.ErrorIs(t, err, ErrApprovalInvalid)
	// Expired approval.
	exAppr2, err := svc.RequestExportApproval(f.ctx, ExportApprovalRequest{ReportRunID: runID, Format: "md", Language: "en", IncludeEvidence: true, RedactPII: true})
	require.NoError(t, err)
	_, err = apprSvc.Decide(f.ctx, exAppr2.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	_, err = f.st.DB().ExecContext(f.ctx, `UPDATE approvals SET expires_at=? WHERE id=?`, f.now.Add(-time.Minute).Format("2006-01-02T15:04:05.000000000Z"), exAppr2.ID)
	require.NoError(t, err)
	_, err = svc.ExportReport(f.ctx, ExportRequest{ReportRunID: runID, Format: "md", Language: "en", IncludeEvidence: true, RedactPII: true, ApprovalID: exAppr2.ID, ApprovalHash: exAppr2.InvocationHash})
	require.ErrorIs(t, err, ErrApprovalExpired)
	// Stale report rejected: change finding then request fresh approval bound to stored hash? stored hash mismatch -> ReportStale.
	exAppr3, err := svc.RequestExportApproval(f.ctx, ExportApprovalRequest{ReportRunID: runID, Format: "json", Language: "en", IncludeEvidence: true, RedactPII: true})
	require.NoError(t, err)
	_, err = apprSvc.Decide(f.ctx, exAppr3.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	_, err = f.st.DB().ExecContext(f.ctx, `UPDATE findings SET summary=? WHERE id=?`, "stale change", "f-profile")
	require.NoError(t, err)
	_, err = svc.ExportReport(f.ctx, ExportRequest{ReportRunID: runID, Format: "json", Language: "en", IncludeEvidence: true, RedactPII: true, ApprovalID: exAppr3.ID, ApprovalHash: exAppr3.InvocationHash})
	require.ErrorIs(t, err, ErrReportStale)
	// Wrong format rejected.
	_, err = svc.RequestExportApproval(f.ctx, ExportApprovalRequest{ReportRunID: runID, Format: "pdf"})
	require.ErrorIs(t, err, ErrInvalidExportFormat)
	// Unknown report run maps not found.
	_, err = svc.RequestExportApproval(f.ctx, ExportApprovalRequest{ReportRunID: "missing", Format: "zip"})
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestReportServiceScrubsPIIInPreviewAndPersistedArtifact(t *testing.T) {
	f := seedProfileFixture(t)
	_, err := f.st.DB().ExecContext(f.ctx, `UPDATE findings SET title=?, summary=?, impact=? WHERE id=?`,
		"Contact user@example.com +1-555-123-4567",
		"Summary for user@example.com",
		"Impact phone +1-555-123-4567", "f-profile")
	require.NoError(t, err)
	svc, appr := newReportService(t, f, nil)
	prev, err := svc.PreviewProfileReport(f.ctx, RenderRequest{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en"})
	require.NoError(t, err)
	blocks, _ := json.Marshal(prev.Preview.Blocks)
	for _, leak := range []string{"user@example.com", "+1-555-123-4567"} {
		require.NotContains(t, prev.Preview.Markdown, leak)
		require.NotContains(t, string(blocks), leak)
	}
	require.Contains(t, prev.Preview.Markdown, "[USER_EMAIL]")
	require.Contains(t, prev.Preview.Markdown, "[PHONE]")

	res, err := svc.RenderProfileReport(f.ctx, RenderRequest{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en", Persist: true})
	require.NoError(t, err)
	require.NotNil(t, res.ReportRun)
	require.NotContains(t, res.Preview.Markdown, "user@example.com")
	require.NotContains(t, res.Preview.Markdown, "+1-555-123-4567")
	artBytes, _, err := f.arts.Read(f.ctx, res.ReportRun.ArtifactID, 8<<20)
	require.NoError(t, err)
	require.True(t, json.Valid(artBytes))
	require.NotContains(t, string(artBytes), "user@example.com")
	require.NotContains(t, string(artBytes), "+1-555-123-4567")
	require.Contains(t, string(artBytes), "[USER_EMAIL]")
	require.Contains(t, string(artBytes), "[PHONE]")
	var stored Document
	require.NoError(t, json.Unmarshal(artBytes, &stored))
	for _, fd := range stored.Findings {
		if fd.ID == "f-profile" {
			require.NotContains(t, fd.Title, "user@example.com")
			require.NotContains(t, fd.Summary, "user@example.com")
			require.NotContains(t, fd.Impact, "+1-555-123-4567")
		}
	}
	got, fresh, err := svc.GetProfileReport(f.ctx, res.ReportRun.ID)
	require.NoError(t, err)
	require.True(t, fresh)
	require.NotContains(t, got.Preview.Markdown, "user@example.com")
	require.NotContains(t, got.Preview.Markdown, "+1-555-123-4567")

	// Explicit opt-out for direct Service callers is configurable.
	allow, err := svc.PreviewProfileReport(f.ctx, RenderRequest{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en", IncludePII: true})
	require.NoError(t, err)
	require.Contains(t, allow.Preview.Markdown, "user@example.com")
	require.Contains(t, allow.Preview.Markdown, "+1-555-123-4567")
	// Explicit operator-approved opt-out export works against the default
	// redacted persisted report while still checking canonical freshness.
	exAppr, err := svc.RequestExportApproval(f.ctx, ExportApprovalRequest{ReportRunID: res.ReportRun.ID, Format: "md", Language: "en", IncludeEvidence: true, IncludePII: true})
	require.NoError(t, err)
	var payload ExportApprovalPayload
	require.NoError(t, json.Unmarshal([]byte(exAppr.ProposedActionJSON), &payload))
	require.False(t, payload.RedactPII)
	_, err = appr.Decide(f.ctx, exAppr.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	allowExport, err := svc.ExportReport(f.ctx, ExportRequest{ReportRunID: res.ReportRun.ID, Format: "md", Language: "en", IncludeEvidence: true, IncludePII: true, ApprovalID: exAppr.ID, ApprovalHash: exAppr.InvocationHash})
	require.NoError(t, err)
	require.Contains(t, string(allowExport.Data), "user@example.com")
	require.Contains(t, string(allowExport.Data), "+1-555-123-4567")
}

func TestReportServiceTimeoutAndCancellationRespected(t *testing.T) {
	f := seedProfileFixture(t)
	svc, _ := newReportService(t, f, nil)
	// Deterministic build timeout check: a tiny MaxTimeout yields an already
	// elapsed deadline caught synchronously before any persistence.
	tiny := *svc
	tiny.MaxTimeout = time.Nanosecond
	_, err := tiny.RenderProfileReport(f.ctx, RenderRequest{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en", Persist: true})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	runs, err := f.st.ListReportRunsByEngagement(f.ctx, f.engID)
	require.NoError(t, err)
	require.Empty(t, runs)
	// Caller cancellation is respected.
	cancelCtx, cancel := context.WithCancel(f.ctx)
	cancel()
	_, err = svc.PreviewProfileReport(cancelCtx, RenderRequest{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty, Language: "en"})
	require.ErrorIs(t, err, context.Canceled)

	// Narrator timeout is propagated (not converted into a fake success) and
	// leaves no persisted report.
	f2 := seedProfileFixture(t)
	appr2 := &approval.Service{Store: f2.st, Now: func() time.Time { return f2.now }}
	slowSvc, err := NewService(ServiceDeps{Store: f2.st, Artifacts: f2.arts, Verify: f2.ver, Redactor: f2.red, Approvals: appr2, Now: func() time.Time { return f2.now }, MaxTimeout: 20 * time.Millisecond, Narrator: func(ctx context.Context, req NarrativeRequest) (NarrativeResult, error) {
		<-ctx.Done()
		return NarrativeResult{}, ctx.Err()
	}})
	require.NoError(t, err)
	start := time.Now()
	_, err = slowSvc.RenderProfileReport(f2.ctx, RenderRequest{EngagementID: f2.engID, RunID: f2.runID, Profile: domain.ReportProfileClientRedteam, Language: "en", RequireNarrative: true, Persist: true})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), 2*time.Second)
	runs2, err := f2.st.ListReportRunsByEngagement(f2.ctx, f2.engID)
	require.NoError(t, err)
	require.Empty(t, runs2)

	// Export path honors cancellation/timeout before consuming approval.
	f3 := seedProfileFixture(t)
	svc3, appr3 := newReportService(t, f3, nil)
	rendered, err := svc3.RenderProfileReport(f3.ctx, RenderRequest{EngagementID: f3.engID, RunID: f3.runID, Profile: domain.ReportProfileBugBounty, Language: "en", Persist: true})
	require.NoError(t, err)
	exAppr, err := svc3.RequestExportApproval(f3.ctx, ExportApprovalRequest{ReportRunID: rendered.ReportRun.ID, Format: "md", Language: "en", IncludeEvidence: true, RedactPII: true})
	require.NoError(t, err)
	_, err = appr3.Decide(f3.ctx, exAppr.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	_, err = svc3.ExportReport(cancelCtx, ExportRequest{ReportRunID: rendered.ReportRun.ID, Format: "md", Language: "en", IncludeEvidence: true, RedactPII: true, ApprovalID: exAppr.ID, ApprovalHash: exAppr.InvocationHash})
	require.ErrorIs(t, err, context.Canceled)
	tinyExport := *svc3
	tinyExport.MaxTimeout = time.Nanosecond
	_, err = tinyExport.ExportReport(f3.ctx, ExportRequest{ReportRunID: rendered.ReportRun.ID, Format: "md", Language: "en", IncludeEvidence: true, RedactPII: true, ApprovalID: exAppr.ID, ApprovalHash: exAppr.InvocationHash})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	storedAppr, err := f3.st.GetApproval(f3.ctx, exAppr.ID)
	require.NoError(t, err)
	require.True(t, storedAppr.ConsumedAt.IsZero())
	require.Empty(t, storedAppr.ConsumedRef)
}
