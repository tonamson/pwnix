package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestGlobalRealIPSentinelStoreWrites(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	const sentinel = "192.0.2.55"
	const visible = "M11-VISIBLE-SENTINEL"
	st.TextSanitizer = func(v string) string {
		return strings.ReplaceAll(v, sentinel, "[REDACTED-IP]")
	}

	runID := "run-sanitizer"
	ev, err := st.AppendEvent(ctx, domain.Event{
		RunID: &runID, Kind: "kind_" + sentinel, ActorType: domain.EventActorSystem,
		ActorID: "actor_" + sentinel, NodeID: "node_" + sentinel,
		PayloadJSON: `{"note":"` + sentinel + ` ` + visible + `"}`,
	})
	require.NoError(t, err)
	require.NotContains(t, ev.PayloadJSON, sentinel)
	require.Contains(t, ev.PayloadJSON, visible)
	require.NotContains(t, ev.Kind, sentinel)
	require.NotContains(t, ev.ActorID, sentinel)
	require.NotContains(t, ev.NodeID, sentinel)
	var storedPayload string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT payload_json FROM events WHERE seq=?`, ev.Seq).Scan(&storedPayload))
	require.NotContains(t, storedPayload, sentinel)

	// AppendEventTx path (verify service uses this) is sanitized before hashing.
	err = st.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		_, aerr := st.AppendEventTx(ctx, conn, domain.Event{
			RunID: &runID, Kind: "verify_finding_override", ActorType: domain.EventActorSystem,
			PayloadJSON: `{"reason":"override from ` + sentinel + `"}`,
		})
		return aerr
	})
	require.NoError(t, err)

	// rtnet cursor event writer is sanitized before hashing.
	err = st.AppendEventsAndAdvanceRTNetCursor(ctx, engID, []domain.Event{{
		Kind: "network_flow_denied", ActorType: domain.EventActorSystem,
		PayloadJSON: `{"dst":"` + sentinel + `"}`,
	}}, 1)
	require.NoError(t, err)

	// Approvals: request and decision text.
	now := time.Now().UTC()
	ap := domain.Approval{
		ID: "ap-sanitize", EngagementID: engID, RunID: runID, NodeID: "node",
		Status: domain.ApprovalPending, Description: "desc " + sentinel,
		ProposedActionJSON: `{"cmd":"` + sentinel + `"}`, Reason: "reason " + sentinel,
		PlanNodeIDsJSON: `["n-` + sentinel + `"]`, BlastRadiusJSON: `{"r":"` + sentinel + `"}`,
		CleanupPlanJSON: `{"c":"` + sentinel + `"}`, RequestedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	require.NoError(t, st.RequestApproval(ctx, ap))
	got, err := st.GetApproval(ctx, "ap-sanitize")
	require.NoError(t, err)
	require.NotContains(t, got.Description, sentinel)
	require.NotContains(t, got.ProposedActionJSON, sentinel)
	require.NotContains(t, got.Reason, sentinel)
	require.NotContains(t, got.PlanNodeIDsJSON, sentinel)
	require.NotContains(t, got.BlastRadiusJSON, sentinel)
	require.NotContains(t, got.CleanupPlanJSON, sentinel)
	require.NoError(t, st.DecideApproval(ctx, "ap-sanitize", domain.ApprovalApproved, "ok "+sentinel, now))
	got, err = st.GetApproval(ctx, "ap-sanitize")
	require.NoError(t, err)
	require.NotContains(t, got.Reason, sentinel)

	// Report run/export store writes.
	require.NoError(t, st.CreateReportRun(ctx, domain.ReportRun{
		ID: "rr-" + sentinel, EngagementID: engID, RunID: runID,
		Profile: domain.ReportProfileBugBounty, Language: domain.ReportLanguageEN,
		InputHash: "hash-" + sentinel, Status: domain.ReportRunStatusPending,
	}))
	gotRun, err := st.GetReportRun(ctx, "rr-[REDACTED-IP]")
	require.NoError(t, err)
	require.Equal(t, "rr-[REDACTED-IP]", gotRun.ID)
	require.Equal(t, engID, gotRun.EngagementID)
	require.Equal(t, "hash-[REDACTED-IP]", gotRun.InputHash)
	require.NoError(t, st.CreateReportExport(ctx, domain.ReportExport{
		ID: "ex-" + sentinel, ReportRunID: gotRun.ID, Format: domain.ReportFormatJSON,
		ArtifactID: "art-" + sentinel, SHA256: "sha-" + sentinel, SizeBytes: 10,
	}))
	var exportID, artifactID string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT id, artifact_id FROM report_exports WHERE report_run_id=?`, gotRun.ID).Scan(&exportID, &artifactID))
	require.Equal(t, "ex-[REDACTED-IP]", exportID)
	require.Equal(t, "art-[REDACTED-IP]", artifactID)

	// Tor settings/profile writes.
	require.NoError(t, st.UpsertTorSettings(ctx, domain.TorSettings{
		Enabled: true, SocksPort: 9050, DNSPort: 5353, ControlPort: 9051,
		BridgeTransport: "obfs4", BootstrapTimeoutSeconds: 60, MaxRetryAttempts: 3,
		RetryBaseMS: 250, RetryMaxMS: 1000, RotationStrategy: "socks_credentials",
		RequestTimeoutSeconds: 30, OASTMode: "disabled", UpdatedBy: "by-" + sentinel,
		UpdatedAt: now,
	}))
	settings, err := st.GetTorSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, "by-[REDACTED-IP]", settings.UpdatedBy)
	require.NoError(t, st.UpsertTorProfile(ctx, domain.TorProfile{
		EngagementID: engID, Enabled: true, SocksUsername: "socks-" + sentinel,
		SocksPasswordEncrypted: []byte{1, 2, 3}, CircuitGeneration: 1,
		ExitFingerprintHash: "fp-" + sentinel, CreatedAt: now, UpdatedAt: now,
	}))
	profile, err := st.GetTorProfile(ctx, engID)
	require.NoError(t, err)
	require.Equal(t, "socks-[REDACTED-IP]", profile.SocksUsername)
	require.Equal(t, "fp-[REDACTED-IP]", profile.ExitFingerprintHash)

	// Raw DB must NOT contain the sentinel IP anywhere.
	rows, err := st.DB().QueryContext(ctx, `SELECT payload_json FROM events WHERE run_id=?`, runID)
	require.NoError(t, err)
	for rows.Next() {
		var p string
		require.NoError(t, rows.Scan(&p))
		require.NotContains(t, p, sentinel)
	}
	require.NoError(t, rows.Err())
	rows.Close()
	var approvalRaw string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT description || proposed_action_json || reason FROM approvals WHERE id='ap-sanitize'`).Scan(&approvalRaw))
	require.NotContains(t, approvalRaw, sentinel)

	// Event hash chain remains valid after sanitization before hashing.
	require.NoError(t, st.VerifyEventChain(ctx))
	require.NotZero(t, ev.Seq)
}
