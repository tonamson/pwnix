package evidence

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

func seedBinderFixtures(t *testing.T, env *evidenceTestEnv) (appID, scopeID, approvalID, runID string) {
	t.Helper()
	now := env.clock
	artID := "art-binder-1"
	require.NoError(t, env.records.CreateArtifact(context.Background(), domain.Artifact{
		ID: artID, Path: "/tmp/" + artID, MediaType: "application/vnd.android.package-archive",
		Size: 16, SHA256: strings.Repeat("a", 64), Provenance: "test", Trust: "untrusted", CreatedAt: now,
	}))
	appID = "app-binder-1"
	require.NoError(t, env.records.CreateValidatedAppArtifact(context.Background(), domain.AppArtifact{
		ID: appID, EngagementID: "eng-1", ArtifactID: artID, Kind: "apk",
		TargetKind: domain.AppTargetMobileAndroid, Filename: "fixture.apk",
		SHA256: strings.Repeat("a", 64), SizeBytes: 16, Trust: "untrusted",
		Status: domain.AppArtifactValidated, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	scopeID = "scope-binder-1"
	require.NoError(t, env.records.AddScopeRule(context.Background(), domain.ScopeRule{
		ID: scopeID, EngagementID: "eng-1", Type: domain.ScopeDomain,
		Value: "example.com", CreatedAt: now,
	}))
	runID = "run-binder-1"
	require.NoError(t, env.records.CreateRun(context.Background(), domain.Run{
		ID: runID, EngagementID: "eng-1", Goal: "bind", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now,
	}))
	approvalID = "apr-binder-1"
	require.NoError(t, env.records.CreateApproval(context.Background(), domain.Approval{
		ID: approvalID, EngagementID: "eng-1", ApprovalKind: domain.ApprovalKindToolInvocation,
		RunID: runID, Risk: "medium", Description: "rea_static artifact analysis",
		ProposedActionJSON: `{"tool":"rea_analyze_artifact","approval_class":"rea_static","artifact_id":"` + appID + `","scope_ref":"` + scopeID + `"}`,
		Status:             domain.ApprovalApproved, RequestedAt: now, ExpiresAt: now.Add(time.Hour), DecidedAt: now,
	}))
	return appID, scopeID, approvalID, runID
}

func TestScopeCaptureBinderValidation(t *testing.T) {
	env := newEvidenceTestEnv(t)
	appID, scopeID, approvalID, runID := seedBinderFixtures(t, env)
	binder := NewScopeCaptureBinder(env.records)
	binder.Now = func() time.Time { return env.clock }
	base := Capture{
		EngagementID: "eng-1", RunID: runID, NodeID: "node-1", ArtifactID: appID,
		CaptureSource: "rea_static", ScopeRef: scopeID, ApprovalID: approvalID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindFlag, Raw: []byte("flag{binder}"),
	}
	require.NoError(t, binder.ValidateCaptureBinding(context.Background(), base))

	cases := []struct {
		name   string
		mutate func(*Capture)
		setup  func(t *testing.T)
	}{
		{"missing approval", func(c *Capture) { c.ApprovalID = "" }, nil},
		{"missing scope", func(c *Capture) { c.ScopeRef = "" }, nil},
		{"unknown approval", func(c *Capture) { c.ApprovalID = "apr-missing" }, nil},
		{"unknown scope", func(c *Capture) { c.ScopeRef = "scope-missing" }, nil},
		{"missing artifact", func(c *Capture) { c.ArtifactID = "" }, nil},
		{"wrong artifact", func(c *Capture) { c.ArtifactID = "app-other" }, nil},
		{"cross engagement run", func(c *Capture) { c.RunID = "run-other" }, func(t *testing.T) {
			now := env.clock
			require.NoError(t, env.records.CreateRun(context.Background(), domain.Run{
				ID: "run-other", EngagementID: "eng-2", Goal: "other", Origin: domain.OriginAPI,
				Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now,
			}))
		}},
		{"approval bound different run", func(c *Capture) { c.RunID = "run-other-eng1" }, func(t *testing.T) {
			now := env.clock
			require.NoError(t, env.records.CreateRun(context.Background(), domain.Run{
				ID: "run-other-eng1", EngagementID: "eng-1", Goal: "other", Origin: domain.OriginAPI,
				Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now,
			}))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.setup != nil {
				tc.setup(t)
			}
			c := base
			tc.mutate(&c)
			err := binder.ValidateCaptureBinding(context.Background(), c)
			require.Error(t, err)
			require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
		})
	}

	// Wrong kind / wrong artifact / denied / expired approvals.
	badApprovals := []struct {
		name string
		apr  domain.Approval
	}{
		{
			name: "wrong kind",
			apr: domain.Approval{
				ID: "apr-binder-wrong-kind", EngagementID: "eng-1",
				ApprovalKind: domain.ApprovalKindCloudAction, RunID: runID, Risk: "medium",
				Description:        "rea_static artifact analysis",
				ProposedActionJSON: `{"tool":"rea_analyze_artifact","approval_class":"rea_static","artifact_id":"` + appID + `","scope_ref":"` + scopeID + `"}`,
				Status:             domain.ApprovalApproved, RequestedAt: env.clock, ExpiresAt: env.clock.Add(time.Hour), DecidedAt: env.clock,
			},
		},
		{
			name: "wrong artifact",
			apr: domain.Approval{
				ID: "apr-binder-wrong-artifact", EngagementID: "eng-1",
				ApprovalKind: domain.ApprovalKindToolInvocation, RunID: runID, Risk: "medium",
				Description:        "rea_static artifact analysis",
				ProposedActionJSON: `{"tool":"rea_analyze_artifact","approval_class":"rea_static","artifact_id":"other-artifact"}`,
				Status:             domain.ApprovalApproved, RequestedAt: env.clock, ExpiresAt: env.clock.Add(time.Hour), DecidedAt: env.clock,
			},
		},
		{
			name: "denied",
			apr: domain.Approval{
				ID: "apr-binder-denied", EngagementID: "eng-1",
				ApprovalKind: domain.ApprovalKindToolInvocation, RunID: runID, Risk: "medium",
				Description:        "rea_static artifact analysis",
				ProposedActionJSON: `{"tool":"rea_analyze_artifact","approval_class":"rea_static","artifact_id":"` + appID + `","scope_ref":"` + scopeID + `"}`,
				Status:             domain.ApprovalDenied, RequestedAt: env.clock, ExpiresAt: env.clock.Add(time.Hour), DecidedAt: env.clock,
			},
		},
		{
			name: "expired",
			apr: domain.Approval{
				ID: "apr-binder-expired", EngagementID: "eng-1",
				ApprovalKind: domain.ApprovalKindToolInvocation, RunID: runID, Risk: "medium",
				Description:        "rea_static artifact analysis",
				ProposedActionJSON: `{"tool":"rea_analyze_artifact","approval_class":"rea_static","artifact_id":"` + appID + `","scope_ref":"` + scopeID + `"}`,
				Status:             domain.ApprovalApproved, RequestedAt: env.clock.Add(-2 * time.Hour), ExpiresAt: env.clock.Add(-time.Hour), DecidedAt: env.clock.Add(-2 * time.Hour),
			},
		},
	}
	for _, tc := range badApprovals {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, env.records.CreateApproval(context.Background(), tc.apr))
			c := base
			c.ApprovalID = tc.apr.ID
			err := binder.ValidateCaptureBinding(context.Background(), c)
			require.Error(t, err)
			require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
		})
	}
	base.ApprovalID = approvalID

	// Store Capture invokes the production binder and writes no blob/row on denial.
	env.st.Binder = binder
	bad := base
	bad.ApprovalID = "apr-missing"
	_, err := env.st.Capture(context.Background(), bad)
	require.Error(t, err)
	require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
	require.Empty(t, evidenceBlobFiles(t, env.dir))
}

func TestDeleteCaptureRollsBackUncommittedEvidence(t *testing.T) {
	env := newEvidenceTestEnv(t)
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindFlag, []byte("flag{rollback}"))
	require.NotEmpty(t, evidenceBlobFiles(t, env.dir))
	require.NoError(t, env.st.DeleteCapture(env.ctx, ev.ID))
	list, err := env.records.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, list)
	require.Empty(t, evidenceBlobFiles(t, env.dir))
	logs, err := env.records.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Empty(t, logs)
}
