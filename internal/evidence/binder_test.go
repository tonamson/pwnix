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

func TestScopeCaptureBinderStrictApprovalBindings(t *testing.T) {
	env := newEvidenceTestEnv(t)
	appID, scopeID, approvalID, runID := seedBinderFixtures(t, env)
	binder := NewScopeCaptureBinder(env.records)
	binder.Now = func() time.Time { return env.clock }
	base := Capture{
		EngagementID: "eng-1", RunID: runID, NodeID: "node-1", ArtifactID: appID,
		CaptureSource: "rea_static", ScopeRef: scopeID, ApprovalID: approvalID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindFlag, Raw: []byte("flag{binder}"),
	}
	createApproval := func(id, proposal, nodeID, description string) string {
		t.Helper()
		require.NoError(t, env.records.CreateApproval(context.Background(), domain.Approval{
			ID: id, EngagementID: "eng-1", ApprovalKind: domain.ApprovalKindToolInvocation,
			RunID: runID, NodeID: nodeID, Risk: "medium", Description: description,
			ProposedActionJSON: proposal, Status: domain.ApprovalApproved,
			RequestedAt: env.clock, ExpiresAt: env.clock.Add(time.Hour), DecidedAt: env.clock,
		}))
		return id
	}
	argsProposal := func(artifactID, scope string) string {
		return `{"tool":"rea_analyze_artifact","approval_class":"rea_static","args":{"artifact_id":"` + artifactID + `","scope_ref":"` + scope + `"}}`
	}

	t.Run("approval node binding requires capture node", func(t *testing.T) {
		id := createApproval("apr-node-bound", argsProposal(appID, scopeID), "node-bound", "rea_static")
		c := base
		c.ApprovalID = id
		c.NodeID = ""
		err := binder.ValidateCaptureBinding(context.Background(), c)
		require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
		c.NodeID = "node-other"
		err = binder.ValidateCaptureBinding(context.Background(), c)
		require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
		c.NodeID = "node-bound"
		require.NoError(t, binder.ValidateCaptureBinding(context.Background(), c))
	})

	t.Run("args scope_ref and artifact_id must match", func(t *testing.T) {
		id := createApproval("apr-args-mismatch", argsProposal(appID, "scope-other"), "", "rea_static")
		c := base
		c.ApprovalID = id
		err := binder.ValidateCaptureBinding(context.Background(), c)
		require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))

		id = createApproval("apr-args-artifact-mismatch", argsProposal("app-other", scopeID), "", "rea_static")
		c.ApprovalID = id
		err = binder.ValidateCaptureBinding(context.Background(), c)
		require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))

		id = createApproval("apr-args-match", argsProposal(appID, scopeID), "", "rea_static")
		c.ApprovalID = id
		require.NoError(t, binder.ValidateCaptureBinding(context.Background(), c))
	})

	t.Run("approval requires artifact binding", func(t *testing.T) {
		id := createApproval("apr-no-artifact",
			`{"tool":"rea_analyze_artifact","approval_class":"rea_static","args":{"scope_ref":"`+scopeID+`"}}`, "", "rea_static")
		c := base
		c.ApprovalID = id
		err := binder.ValidateCaptureBinding(context.Background(), c)
		require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))

		id = createApproval("apr-no-artifact-top",
			`{"approval_class":"rea_static","scope_ref":"`+scopeID+`"}`, "", "rea_static")
		c.ApprovalID = id
		err = binder.ValidateCaptureBinding(context.Background(), c)
		require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
	})

	t.Run("empty proposal description fallback rejected", func(t *testing.T) {
		for _, id := range []string{
			createApproval("apr-empty-proposal", "{}", "", "rea_static artifact analysis for "+appID),
			createApproval("apr-blank-proposal", "", "", "rea_analyze_artifact "+scopeID),
		} {
			c := base
			c.ApprovalID = id
			err := binder.ValidateCaptureBinding(context.Background(), c)
			require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
		}
	})

	t.Run("only approved campaign brief is valid scope binding", func(t *testing.T) {
		now := env.clock
		mkBrief := func(id string, version int, status domain.CampaignBriefStatus) {
			t.Helper()
			require.NoError(t, env.records.CreateCampaignBrief(context.Background(), domain.CampaignBrief{
				ID: id, EngagementID: "eng-1", Version: version, Status: status,
				BriefJSON: "{}", ScopeJSON: "[]", ImpactGoalsJSON: "[]",
				TargetSnapshotHash: "sha256:" + strings.Repeat("a", 64),
				ContentHash:        "sha256:" + strings.Repeat("b", 64),
				CreatedBy:          "owner", ApprovedBy: "owner", ApprovedAt: now, CreatedAt: now,
			}))
		}
		mkBrief("brief-proposed", 1, domain.CampaignBriefProposed)
		mkBrief("brief-approved", 2, domain.CampaignBriefApproved)
		id := createApproval("apr-brief", argsProposal(appID, "brief-proposed"), "", "rea_static")
		c := base
		c.ApprovalID = id
		c.ScopeRef = "brief-proposed"
		err := binder.ValidateCaptureBinding(context.Background(), c)
		require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))

		id = createApproval("apr-brief-approved", argsProposal(appID, "brief-approved"), "", "rea_static")
		c.ApprovalID = id
		c.ScopeRef = "brief-approved"
		require.NoError(t, binder.ValidateCaptureBinding(context.Background(), c))
	})
}

func TestScopeCaptureBinderSourceAndApprovalClassBinding(t *testing.T) {
	env := newEvidenceTestEnv(t)
	appID, scopeID, reaApprovalID, runID := seedBinderFixtures(t, env)
	binder := NewScopeCaptureBinder(env.records)
	binder.Now = func() time.Time { return env.clock }
	createApproval := func(id, proposal string) string {
		t.Helper()
		require.NoError(t, env.records.CreateApproval(context.Background(), domain.Approval{
			ID: id, EngagementID: "eng-1", ApprovalKind: domain.ApprovalKindToolInvocation,
			RunID: runID, Risk: "medium", Description: "class binding test",
			ProposedActionJSON: proposal, Status: domain.ApprovalApproved,
			RequestedAt: env.clock, ExpiresAt: env.clock.Add(time.Hour), DecidedAt: env.clock,
		}))
		return id
	}
	labApprovalID := createApproval("apr-lab-xf", `{"tool":"platform_evidence_capture","approval_class":"mobile_dynamic","capture_source":"lab-xenforo","lab_profile":"lab-xenforo","artifact_id":"`+
		appID+`","scope_ref":"`+scopeID+`"}`)
	mitmApprovalID := createApproval("apr-mitm", `{"tool":"mitm_capture","approval_class":"mitm_capture","artifact_id":"`+
		appID+`","scope_ref":"`+scopeID+`"}`)

	labCapture := Capture{
		EngagementID: "eng-1", RunID: runID, NodeID: "node-1", ArtifactID: appID,
		CaptureSource: "lab-xenforo", ScopeRef: scopeID, ApprovalID: reaApprovalID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindSessionToken, Raw: []byte("xfsess-alice"),
	}
	// Offline static approval must never authorize dynamic/lab target capture.
	err := binder.ValidateCaptureBinding(context.Background(), labCapture)
	require.Error(t, err)
	require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))

	// The same rea_static approval still authorizes offline rea_static capture.
	reaCapture := labCapture
	reaCapture.CaptureSource = "rea_static"
	require.NoError(t, binder.ValidateCaptureBinding(context.Background(), reaCapture))

	// The proper mobile_dynamic lab-xenforo approval authorizes lab capture.
	properLab := labCapture
	properLab.ApprovalID = labApprovalID
	require.NoError(t, binder.ValidateCaptureBinding(context.Background(), properLab))

	// A mobile_dynamic lab approval cannot authorize offline rea_static capture.
	wrongSource := reaCapture
	wrongSource.ApprovalID = labApprovalID
	err = binder.ValidateCaptureBinding(context.Background(), wrongSource)
	require.Error(t, err)
	require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))

	// mitm_capture has its own approval class and tool mapping.
	mitmCapture := labCapture
	mitmCapture.CaptureSource = "mitm_capture"
	mitmCapture.ApprovalID = mitmApprovalID
	require.NoError(t, binder.ValidateCaptureBinding(context.Background(), mitmCapture))
	mitmWithRea := mitmCapture
	mitmWithRea.ApprovalID = reaApprovalID
	err = binder.ValidateCaptureBinding(context.Background(), mitmWithRea)
	require.Error(t, err)
	require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))

	badProposals := []struct {
		name     string
		proposal string
	}{
		{
			name: "wrong tool for mobile_dynamic",
			proposal: `{"tool":"rea_analyze_artifact","approval_class":"mobile_dynamic","capture_source":"lab-xenforo","lab_profile":"lab-xenforo","artifact_id":"` +
				appID + `","scope_ref":"` + scopeID + `"}`,
		},
		{
			name: "missing approval class",
			proposal: `{"tool":"platform_evidence_capture","capture_source":"lab-xenforo","lab_profile":"lab-xenforo","artifact_id":"` +
				appID + `","scope_ref":"` + scopeID + `"}`,
		},
		{
			name: "rea_static class with platform tool",
			proposal: `{"tool":"platform_evidence_capture","approval_class":"rea_static","capture_source":"lab-xenforo","lab_profile":"lab-xenforo","artifact_id":"` +
				appID + `","scope_ref":"` + scopeID + `"}`,
		},
		{
			name: "capture source mismatch",
			proposal: `{"tool":"platform_evidence_capture","approval_class":"mobile_dynamic","capture_source":"rea_static","lab_profile":"lab-xenforo","artifact_id":"` +
				appID + `","scope_ref":"` + scopeID + `"}`,
		},
		{
			name: "missing lab profile",
			proposal: `{"tool":"platform_evidence_capture","approval_class":"mobile_dynamic","capture_source":"lab-xenforo","artifact_id":"` +
				appID + `","scope_ref":"` + scopeID + `"}`,
		},
		{
			name: "wrong lab profile",
			proposal: `{"tool":"platform_evidence_capture","approval_class":"mobile_dynamic","capture_source":"lab-xenforo","lab_profile":"lab-iap","artifact_id":"` +
				appID + `","scope_ref":"` + scopeID + `"}`,
		},
		{
			name: "nested args mismatch",
			proposal: `{"tool":"platform_evidence_capture","approval_class":"mobile_dynamic","capture_source":"lab-xenforo","lab_profile":"lab-xenforo","artifact_id":"` +
				appID + `","scope_ref":"` + scopeID + `","args":{"capture_source":"mitm_capture"}}`,
		},
		{
			name: "artifact mismatch",
			proposal: `{"tool":"platform_evidence_capture","approval_class":"mobile_dynamic","capture_source":"lab-xenforo","lab_profile":"lab-xenforo","artifact_id":"other-app","scope_ref":"` +
				scopeID + `"}`,
		},
		{
			name: "scope mismatch",
			proposal: `{"tool":"platform_evidence_capture","approval_class":"mobile_dynamic","capture_source":"lab-xenforo","lab_profile":"lab-xenforo","artifact_id":"` +
				appID + `","scope_ref":"other-scope"}`,
		},
	}
	for i, tc := range badProposals {
		t.Run(tc.name, func(t *testing.T) {
			id := createApproval("apr-bad-lab-"+string(rune('a'+i)), tc.proposal)
			capture := labCapture
			capture.ApprovalID = id
			err := binder.ValidateCaptureBinding(context.Background(), capture)
			require.Error(t, err)
			require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
		})
	}

	// Unknown capture sources fail closed rather than inheriting rea_static.
	unknown := labCapture
	unknown.CaptureSource = "third_party_capture"
	unknown.ApprovalID = labApprovalID
	err = binder.ValidateCaptureBinding(context.Background(), unknown)
	require.Error(t, err)
	require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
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

func TestScopeCaptureBinderIAPReplayApproval(t *testing.T) {
	env := newEvidenceTestEnv(t)
	appID, scopeID, _, runID := seedBinderFixtures(t, env)
	approvalID := "apr-iap-replay-1"
	require.NoError(t, env.records.CreateApproval(context.Background(), domain.Approval{
		ID: approvalID, EngagementID: "eng-1", ApprovalKind: domain.ApprovalKindToolInvocation,
		RunID: runID, Risk: "high", Description: "iap replay lab fixture",
		ProposedActionJSON: `{"tool":"iap_server_replay","action":"purchase","approval_class":"iap_replay","artifact_id":"` + appID + `","scope_ref":"` + scopeID + `"}`,
		Status:             domain.ApprovalApproved, RequestedAt: env.clock, ExpiresAt: env.clock.Add(time.Hour), DecidedAt: env.clock,
	}))
	binder := NewScopeCaptureBinder(env.records)
	binder.Now = func() time.Time { return env.clock }
	capture := Capture{
		EngagementID: "eng-1", RunID: runID, NodeID: "node-1", ArtifactID: appID,
		CaptureSource: "iap_fixture:ledger_after", ScopeRef: scopeID, ApprovalID: approvalID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindLedgerState,
		Raw: []byte(`{"ledger":[]}`),
	}
	require.NoError(t, binder.ValidateCaptureBinding(context.Background(), capture))

	// A rea_static capture source cannot reuse the iap_replay approval and vice versa.
	wrongSource := capture
	wrongSource.CaptureSource = "rea_static"
	require.Error(t, binder.ValidateCaptureBinding(context.Background(), wrongSource))
	reaApproval := "apr-rea-replay-1"
	require.NoError(t, env.records.CreateApproval(context.Background(), domain.Approval{
		ID: reaApproval, EngagementID: "eng-1", ApprovalKind: domain.ApprovalKindToolInvocation,
		RunID: runID, Risk: "medium", Description: "rea static",
		ProposedActionJSON: `{"tool":"rea_analyze_artifact","approval_class":"rea_static","artifact_id":"` + appID + `","scope_ref":"` + scopeID + `"}`,
		Status:             domain.ApprovalApproved, RequestedAt: env.clock, ExpiresAt: env.clock.Add(time.Hour), DecidedAt: env.clock,
	}))
	iapCapture := capture
	iapCapture.ApprovalID = reaApproval
	require.Error(t, binder.ValidateCaptureBinding(context.Background(), iapCapture))
}

func TestScopeCaptureBinderPlatformEvidenceSources(t *testing.T) {
	env := newEvidenceTestEnv(t)
	appID, scopeID, _, _ := seedBinderFixtures(t, env)
	binder := NewScopeCaptureBinder(env.records)
	binder.Now = func() time.Time { return env.clock }
	createApproval := func(id, proposal string) string {
		t.Helper()
		require.NoError(t, env.records.CreateApproval(context.Background(), domain.Approval{
			ID: id, EngagementID: "eng-1", ApprovalKind: domain.ApprovalKindToolInvocation,
			Risk: "high", Description: "platform capture approval",
			ProposedActionJSON: proposal, Status: domain.ApprovalApproved,
			RequestedAt: env.clock, ExpiresAt: env.clock.Add(time.Hour), DecidedAt: env.clock,
		}))
		return id
	}
	base := Capture{
		EngagementID: "eng-1", ArtifactID: appID, ScopeRef: scopeID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindLedgerState,
		Raw: []byte(`{"balance":1}`),
	}

	// Platform evidence capture supports explicit mobile/desktop dynamic
	// classes while rejecting static or unrelated classes.
	for _, tc := range []struct {
		name   string
		class  string
		wantOK bool
	}{
		{"mobile_dynamic", "mobile_dynamic", true},
		{"desktop_dynamic", "desktop_dynamic", true},
		{"rea_static", "rea_static", false},
		{"iap_replay", "iap_replay", false},
	} {
		t.Run("platform_evidence_capture/"+tc.name, func(t *testing.T) {
			aprID := createApproval("apr-plat-"+tc.name,
				`{"tool":"platform_evidence_capture","approval_class":"`+tc.class+`","capture_source":"platform_evidence_capture","artifact_id":"`+
					appID+`","scope_ref":"`+scopeID+`"}`)
			capture := base
			capture.CaptureSource = "platform_evidence_capture"
			capture.ApprovalID = aprID
			err := binder.ValidateCaptureBinding(context.Background(), capture)
			if tc.wantOK {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
			}
		})
	}

	// Missing class, wrong tool, wrong source and wrong artifact still fail.
	badProposals := []struct {
		name     string
		proposal string
	}{
		{"missing class", `{"tool":"platform_evidence_capture","capture_source":"platform_evidence_capture","artifact_id":"` + appID + `","scope_ref":"` + scopeID + `"}`},
		{"wrong tool", `{"tool":"mitm_capture","approval_class":"mobile_dynamic","capture_source":"platform_evidence_capture","artifact_id":"` + appID + `","scope_ref":"` + scopeID + `"}`},
		{"wrong capture source", `{"tool":"platform_evidence_capture","approval_class":"mobile_dynamic","capture_source":"iap_fixture","artifact_id":"` + appID + `","scope_ref":"` + scopeID + `"}`},
		{"wrong artifact", `{"tool":"platform_evidence_capture","approval_class":"mobile_dynamic","capture_source":"platform_evidence_capture","artifact_id":"other-app","scope_ref":"` + scopeID + `"}`},
	}
	for i, tc := range badProposals {
		t.Run("bad/"+tc.name, func(t *testing.T) {
			aprID := createApproval("apr-plat-bad-"+string(rune('a'+i)), tc.proposal)
			capture := base
			capture.CaptureSource = "platform_evidence_capture"
			capture.ApprovalID = aprID
			err := binder.ValidateCaptureBinding(context.Background(), capture)
			require.Error(t, err)
			require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
		})
	}

	// IAP fixture capture stages share one approval policy family: an approval
	// preview carrying "iap_fixture" authorizes "iap_fixture:platform_chain".
	iapApprovalID := createApproval("apr-iap-prefix",
		`{"tool":"platform_evidence_capture","approval_class":"iap_replay","capture_source":"iap_fixture","lab_profile":"lab-game-iap","artifact_id":"`+
			appID+`","scope_ref":"`+scopeID+`"}`)
	iapCapture := base
	iapCapture.CaptureSource = "iap_fixture:platform_chain"
	iapCapture.ApprovalID = iapApprovalID
	require.NoError(t, binder.ValidateCaptureBinding(context.Background(), iapCapture))

	// Exact stage source also matches; mismatched family/class still fail.
	iapApprovalStage := createApproval("apr-iap-stage",
		`{"tool":"platform_evidence_capture","approval_class":"iap_replay","capture_source":"iap_fixture:platform_chain","artifact_id":"`+
			appID+`","scope_ref":"`+scopeID+`"}`)
	iapCapture.ApprovalID = iapApprovalStage
	require.NoError(t, binder.ValidateCaptureBinding(context.Background(), iapCapture))

	for _, tc := range []struct {
		name     string
		proposal string
	}{
		{"wrong family", `{"tool":"platform_evidence_capture","approval_class":"iap_replay","capture_source":"lab-xenforo","artifact_id":"` + appID + `","scope_ref":"` + scopeID + `"}`},
		{"wrong class", `{"tool":"platform_evidence_capture","approval_class":"mobile_dynamic","capture_source":"iap_fixture","artifact_id":"` + appID + `","scope_ref":"` + scopeID + `"}`},
		{"wrong lab profile", `{"tool":"platform_evidence_capture","approval_class":"iap_replay","capture_source":"iap_fixture","lab_profile":"lab-xenforo","artifact_id":"` + appID + `","scope_ref":"` + scopeID + `"}`},
	} {
		t.Run("iap_bad/"+tc.name, func(t *testing.T) {
			aprID := createApproval("apr-iap-bad-"+strings.ReplaceAll(tc.name, " ", "_"), tc.proposal)
			capture := iapCapture
			capture.ApprovalID = aprID
			err := binder.ValidateCaptureBinding(context.Background(), capture)
			require.Error(t, err)
			require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
		})
	}
}
