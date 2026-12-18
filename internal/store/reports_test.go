package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func TestListReportCaseItemsFiltersProvenanceKindAndEngagement(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-a", Name: "A", Status: domain.EngagementActive, CreatedAt: t0, UpdatedAt: t0,
	}))
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-b", Name: "B", Status: domain.EngagementActive, CreatedAt: t0, UpdatedAt: t0,
	}))
	for _, r := range []domain.Run{
		{ID: "run-a1", EngagementID: "eng-a", Goal: "a1", Origin: domain.OriginAPI, Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: t0},
		{ID: "run-a2", EngagementID: "eng-a", Goal: "a2", Origin: domain.OriginAPI, Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: t0},
		{ID: "run-b1", EngagementID: "eng-b", Goal: "b1", Origin: domain.OriginAPI, Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: t0},
	} {
		require.NoError(t, st.CreateRun(ctx, r))
	}
	items := []domain.CaseItem{
		{ID: "report-a1", RunID: "run-a1", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: `{"report_kind":"report"}`, ProvenanceAgent: "reporter", ProvenanceSource: "x", ArtifactRefsJSON: "[]", CreatedAt: t0, UpdatedAt: t0},
		{ID: "report-a2", RunID: "run-a2", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: `{"report_kind":"report"}`, ProvenanceAgent: "x", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]", CreatedAt: t0.Add(time.Second), UpdatedAt: t0.Add(time.Second)},
		{ID: "report-b1", RunID: "run-b1", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: `{"report_kind":"report"}`, ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]", CreatedAt: t0.Add(2 * time.Second), UpdatedAt: t0.Add(2 * time.Second)},
		// Normalized report_kind key spellings are returned as candidates and
		// accepted by report.IsReportCaseItem (canonical filtering lives in Go).
		{ID: "report-a1-normalized", RunID: "run-a1", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: `{"Report_Kind":"report"}`, ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]", CreatedAt: t0.Add(3 * time.Second), UpdatedAt: t0.Add(3 * time.Second)},
		{ID: "report-a2-normalized", RunID: "run-a2", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: `{"reportKind":"report"}`, ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]", CreatedAt: t0.Add(4 * time.Second), UpdatedAt: t0.Add(4 * time.Second)},
		// A reporter note with a non-report marker is still a candidate at the
		// store layer; callers filter it out via report.IsReportCaseItem.
		{ID: "other-note", RunID: "run-a1", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "note", ContentJSON: `{"report_kind":"other"}`, ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]", CreatedAt: t0.Add(5 * time.Second), UpdatedAt: t0.Add(5 * time.Second)},
		// Excluded at the store layer: wrong kind, wrong provenance, invalid JSON.
		{ID: "obs", RunID: "run-a1", Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "obs", ContentJSON: `{"report_kind":"report"}`, ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]", CreatedAt: t0, UpdatedAt: t0},
		{ID: "analyst-note", RunID: "run-a1", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "note", ContentJSON: `{"report_kind":"report"}`, ProvenanceAgent: "analyst", ProvenanceSource: "agent_report", ArtifactRefsJSON: "[]", CreatedAt: t0, UpdatedAt: t0},
		{ID: "bad-json", RunID: "run-a1", Kind: domain.CaseNote, Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "note", ContentJSON: `{not-json`, ProvenanceAgent: "reporter", ProvenanceSource: "reporter", ArtifactRefsJSON: "[]", CreatedAt: t0, UpdatedAt: t0},
	}
	for _, it := range items {
		require.NoError(t, st.CreateCaseItem(ctx, it))
	}

	all, err := st.ListReportCaseItems(ctx, "")
	require.NoError(t, err)
	ids := []string{}
	for _, it := range all {
		ids = append(ids, it.ID)
	}
	require.Equal(t, []string{"report-a1", "report-a2", "report-b1", "report-a1-normalized", "report-a2-normalized", "other-note"}, ids)

	a, err := st.ListReportCaseItems(ctx, "eng-a")
	require.NoError(t, err)
	ids = nil
	for _, it := range a {
		ids = append(ids, it.ID)
	}
	require.Equal(t, []string{"report-a1", "report-a2", "report-a1-normalized", "report-a2-normalized", "other-note"}, ids)

	b, err := st.ListReportCaseItems(ctx, "eng-b")
	require.NoError(t, err)
	require.Len(t, b, 1)
	require.Equal(t, "report-b1", b[0].ID)

	none, err := st.ListReportCaseItems(ctx, "missing")
	require.NoError(t, err)
	require.NotNil(t, none)
	require.Empty(t, none)
}
