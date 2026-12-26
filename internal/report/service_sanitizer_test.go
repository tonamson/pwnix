package report

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
)

func TestReportServiceSanitizerHook(t *testing.T) {
	f := seedProfileFixture(t)
	appr := &approval.Service{Store: f.st, Now: func() time.Time { return f.now }}
	svc, err := NewService(ServiceDeps{
		Store: f.st, Artifacts: f.arts, Verify: f.ver, Redactor: f.red, Approvals: appr,
		Now: func() time.Time { return f.now }, MaxTimeout: 30 * time.Second,
		Sanitizer: func(v string) string { return strings.ReplaceAll(v, "app.example.test", "[REDACTED-ASSET]") },
	})
	require.NoError(t, err)
	res, err := svc.RenderProfileReport(f.ctx, RenderRequest{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileClientRedteam, Language: "en", Persist: true,
	})
	require.NoError(t, err)
	data, _, err := f.arts.Read(f.ctx, res.ReportRun.ArtifactID, 8<<20)
	require.NoError(t, err)
	require.NotContains(t, string(data), "app.example.test")
	require.Contains(t, string(data), "[REDACTED-ASSET]")
	evs, err := f.st.ListEvents(f.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "app.example.test")
	}
}
