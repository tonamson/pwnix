package initialaccess_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/initialaccess"
)

func TestM9InitialAccessE2ESecurity(t *testing.T) {
	env := newIAEnv(t)
	// Free-form recipient/domain/package are not accepted: only operator-assigned refs.
	_, err := env.svc.ExecutePhishing(context.Background(), initialaccess.PhishingRequest{
		EngagementID: env.engID, RunID: env.runID, TargetID: "tgt-1",
		SMTPServiceRef: "svc-smtp", LandingServiceRef: "svc-landing",
		Campaign: "attachment_marker", RecipientRef: "attacker@evil.example",
	})
	require.ErrorIs(t, err, initialaccess.ErrRecipientInvalid)

	// Supplied artifact payload never stores passwords; capture log has no secret.
	env.phishing.capture = []initialaccess.CaptureAttempt{{Username: "demo", Matched: true}}
	req := initialaccess.PhishingRequest{
		EngagementID: env.engID, RunID: env.runID, TargetID: "tgt-1",
		SMTPServiceRef: "svc-smtp", LandingServiceRef: "svc-landing",
		CaptureServiceRef: "svc-capture", Campaign: "credential_capture",
		RecipientRef: "rec-1", DemoUserRef: "demo-1",
	}
	_, err = env.svc.ExecutePhishing(context.Background(), req)
	var step *initialaccess.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	_, err = env.approvals.Decide(context.Background(), step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	req.ApprovalID, req.ApprovalHash = step.ApprovalID, step.ApprovalHash
	res, err := env.svc.ExecutePhishing(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, 1, res.DemoUserMatches)
	events, err := env.st.ListEvents(context.Background(), &env.runID, 0, 100)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "demo-secret-never-persist")
		require.NotContains(t, ev.PayloadJSON, "password")
	}
	_ = time.Second
}
