package approval_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
)

func TestApprovalServiceSanitizer(t *testing.T) {
	ctx := context.Background()
	env := newApprovalEnv(t)
	env.svc.Sanitizer = func(v string) string { return strings.ReplaceAll(v, "192.0.2.55", "[REDACTED-IP]") }
	a, err := env.svc.Request(ctx, approval.RequestInput{
		EngagementID: env.engID, RunID: "run-1", NodeID: "node-1", ToolInvocationID: "inv-1",
		Description: "desc 192.0.2.55", Risk: "high", ProposedActionJSON: `{"host":"192.0.2.55"}`,
		InvocationHash: "hash-1",
	})
	require.NoError(t, err)
	require.NotContains(t, a.Description, "192.0.2.55")
	require.NotContains(t, a.ProposedActionJSON, "192.0.2.55")
	got, err := env.svc.Decide(ctx, a.ID, domain.ApprovalApproved, "ok 192.0.2.55")
	require.NoError(t, err)
	require.NotContains(t, got.Reason, "192.0.2.55")
	stored, err := env.st.GetApproval(ctx, a.ID)
	require.NoError(t, err)
	require.NotContains(t, stored.Description, "192.0.2.55")
	require.NotContains(t, stored.Reason, "192.0.2.55")
}
