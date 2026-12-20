package toolexec

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/iaplab"
	"pwnix/internal/platform"
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/toolcatalog"
)

func (h *harness) iapRequest(args map[string]any) ExecuteRequest {
	h.t.Helper()
	raw, err := json.Marshal(args)
	require.NoError(h.t, err)
	policy := h.policy
	policy.LabProfiles = []string{"lab-game-iap"}
	return ExecuteRequest{
		Engagement:   h.engagement,
		Policy:       policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     "iap_server_replay",
		Args:         raw,
	}
}

func seedIAPCapability(t *testing.T, h *harness, status domain.CapabilityStatus, reason string) {
	t.Helper()
	now := h.clock.Now().UTC()
	capability := domain.Capability{
		Name: "iap_fixture", Status: status, Reason: reason,
		DetailJSON: `{"fixture_id":"iap-lab-1"}`, UpdatedAt: now,
	}
	if status == domain.CapabilityAvailable {
		capability.VerifiedAt = now
		capability.ProbeHash = "sha256:" + strings.Repeat("a", 64)
	}
	require.NoError(t, h.records.UpsertCapability(h.ctx, capability))
}

func seedIAPArtifactAndScope(t *testing.T, h *harness) (string, string) {
	t.Helper()
	now := h.clock.Now().UTC()
	underlyingID := "art-iap-fixture"
	require.NoError(t, h.records.CreateArtifact(h.ctx, domain.Artifact{
		ID: underlyingID, Path: "/tmp/" + underlyingID, MediaType: "application/json",
		Size: 16, SHA256: strings.Repeat("a", 64), Provenance: "test", Trust: "untrusted",
		CreatedAt: now,
	}))
	appID := "app-iap-fixture"
	require.NoError(t, h.records.CreateValidatedAppArtifact(h.ctx, domain.AppArtifact{
		ID: appID, EngagementID: testEngagementID, ArtifactID: underlyingID,
		Kind: "iap_fixture", TargetKind: domain.AppTargetGameIAP, Filename: "iap-fixture.json",
		SHA256: strings.Repeat("b", 64), SizeBytes: 16, Trust: "untrusted",
		Status: domain.AppArtifactValidated, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	scopeID := "scope-iap-fixture"
	require.NoError(t, h.records.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: scopeID, EngagementID: testEngagementID, Type: domain.ScopeIP,
		Value: "127.0.0.1", CreatedAt: now,
	}))
	return appID, scopeID
}

func newIAPEvidenceStore(t *testing.T, h *harness) *evidence.Store {
	t.Helper()
	sealer, err := secrets.New(bytes.Repeat([]byte{0x49}, 32))
	require.NoError(t, err)
	return &evidence.Store{
		Records: h.records, Sealer: sealer, Dir: t.TempDir(),
		MaxItemBytes: 8 << 20, MaxCampaignBytes: 64 << 20,
	}
}

func TestIAPManifestPreflightAndExecution(t *testing.T) {
	baseArgs := func(fixtureID, artifactID, scopeRef string) map[string]any {
		return map[string]any{
			"fixture_id": fixtureID, "account_id": "acct-1", "sku": "coins-100",
			"action": "receipt_verify", "receipt": "rcpt-1",
			"artifact_id": artifactID, "scope_ref": scopeRef,
		}
	}
	skipEvents := func(t *testing.T, h *harness) []domain.Event {
		t.Helper()
		events, err := h.records.ListEventsByKindAndActor(h.ctx, IAPCapabilitySkipEventKind, testEngagementID)
		require.NoError(t, err)
		return events
	}
	requireNoWork := func(t *testing.T, h *harness) {
		t.Helper()
		require.Empty(t, h.sb.getRunSpecs(), "no sandbox run may happen on IAP denial")
		approvals, err := h.records.ListApprovalsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, approvals, "no approval may be created on IAP capability denial")
		invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, invs)
	}

	t.Run("missing capability fails closed before approval", func(t *testing.T) {
		h := newHarness(t)
		_, err := h.ex.Execute(h.ctx, h.iapRequest(baseArgs("iap-lab-1", "app-iap-fixture", "scope-iap-fixture")))
		require.Error(t, err)
		require.Equal(t, platform.CodeIAPFixtureUnavailable, platform.Code(err), err)
		require.ErrorIs(t, err, ErrDenied)
		requireNoWork(t, h)
		events := skipEvents(t, h)
		require.Len(t, events, 1)
		require.Contains(t, events[0].PayloadJSON, `"tool":"iap_server_replay"`)
		require.Contains(t, events[0].PayloadJSON, `"capability":"iap_fixture"`)
		require.Contains(t, events[0].PayloadJSON, `"stage":"iap_preflight"`)
	})

	t.Run("skipped capability emits capability_skip event", func(t *testing.T) {
		h := newHarness(t)
		seedIAPCapability(t, h, domain.CapabilitySkipped, "lab-iap fixture not verified")
		_, err := h.ex.Execute(h.ctx, h.iapRequest(baseArgs("iap-lab-1", "app-iap-fixture", "scope-iap-fixture")))
		require.Error(t, err)
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err), err)
		requireNoWork(t, h)
		events := skipEvents(t, h)
		require.Len(t, events, 1)
		require.Contains(t, events[0].PayloadJSON, `"code":"capability_skip"`)
		require.Contains(t, events[0].PayloadJSON, "lab-iap fixture not verified")
	})

	t.Run("missing evidence store fails closed", func(t *testing.T) {
		h := newHarness(t)
		seedIAPCapability(t, h, domain.CapabilityAvailable, "")
		appID, scopeID := seedIAPArtifactAndScope(t, h)
		h.ex.IAPEndpoint = "http://127.0.0.1:1"
		_, err := h.ex.Execute(h.ctx, h.iapRequest(baseArgs("iap-lab-1", appID, scopeID)))
		require.Error(t, err)
		require.Equal(t, platform.CodeTargetEvidenceRedactionFailed, platform.Code(err), err)
		requireNoWork(t, h)
	})

	t.Run("missing or invalid artifact and scope fail closed", func(t *testing.T) {
		h := newHarness(t)
		seedIAPCapability(t, h, domain.CapabilityAvailable, "")
		h.ex.EvidenceStore = newIAPEvidenceStore(t, h)
		h.ex.IAPEndpoint = "http://127.0.0.1:1"
		_, err := h.ex.Execute(h.ctx, h.iapRequest(baseArgs("iap-lab-1", "missing-app", "scope-missing")))
		require.Error(t, err)
		require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err), err)
		appID, _ := seedIAPArtifactAndScope(t, h)
		_, err = h.ex.Execute(h.ctx, h.iapRequest(baseArgs("iap-lab-1", appID, "scope-missing")))
		require.Error(t, err)
		require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err), err)
		requireNoWork(t, h)
	})

	t.Run("unreachable endpoint fails closed capability_skip", func(t *testing.T) {
		h := newHarness(t)
		seedIAPCapability(t, h, domain.CapabilityAvailable, "")
		appID, scopeID := seedIAPArtifactAndScope(t, h)
		h.ex.EvidenceStore = newIAPEvidenceStore(t, h)
		h.ex.IAPEndpoint = "http://127.0.0.1:1"
		_, err := h.ex.Execute(h.ctx, h.iapRequest(baseArgs("iap-lab-1", appID, scopeID)))
		require.Error(t, err)
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err), err)
		requireNoWork(t, h)
		events := skipEvents(t, h)
		require.Len(t, events, 1)
		require.Contains(t, events[0].PayloadJSON, `"stage":"iap_endpoint_probe"`)
	})

	t.Run("manifest with wrong approval class denied", func(t *testing.T) {
		h := newHarness(t)
		seedIAPCapability(t, h, domain.CapabilityAvailable, "")
		base, ok := toolcatalog.Get("iap_server_replay")
		require.True(t, ok)
		base.ApprovalClass = "recon"
		base.ActionClasses = map[string]string{"purchase": "recon", "receipt_verify": "recon"}
		base.LabOnly = false
		base.LabProfile = ""
		base.RequiresApproval = false
		h.ex.ManifestLookup = func(name string) (toolcatalog.Manifest, bool) {
			if name == "iap_server_replay" {
				return base, true
			}
			return toolcatalog.Get(name)
		}
		_, err := h.ex.Execute(h.ctx, h.iapRequest(baseArgs("iap-lab-1", "app-iap-fixture", "scope-iap-fixture")))
		require.Error(t, err)
		require.Equal(t, platform.CodeApprovalRequired, platform.Code(err), err)
		requireNoWork(t, h)
	})

	t.Run("approved lab run captures host Task 5 evidence surviving cleanup", func(t *testing.T) {
		h := newHarness(t)
		seedIAPCapability(t, h, domain.CapabilityAvailable, "")
		appID, scopeID := seedIAPArtifactAndScope(t, h)
		evStore := newIAPEvidenceStore(t, h)
		h.ex.EvidenceStore = evStore
		now := h.clock.Now().UTC()
		require.NoError(t, h.records.CreateRun(h.ctx, domain.Run{
			ID: testRunID, EngagementID: testEngagementID, Goal: "iap replay",
			Origin: domain.OriginAPI, Status: domain.RunRunning,
			ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now,
		}))

		fixture, err := iaplab.NewFixture(h.ctx, iaplab.Config{PaymentMode: iaplab.PaymentModeVulnerable})
		require.NoError(t, err)
		h.ex.IAPEndpoint = fixture.URL()
		args := baseArgs(fixture.ID, appID, scopeID)

		req := h.iapRequest(args)
		are := h.requireApproval(req)
		approval, err := h.records.GetApproval(h.ctx, are.ApprovalID)
		require.NoError(t, err)
		require.Contains(t, approval.ProposedActionJSON, `"approval_class":"iap_replay"`)
		require.Contains(t, approval.ProposedActionJSON, `"artifact_id":"`+appID+`"`)
		require.Contains(t, approval.ProposedActionJSON, `"scope_ref":"`+scopeID+`"`)
		h.approve(are.ApprovalID)

		// Simulate the sandboxed proof-only replay CLI against the real local
		// HTTP fixture (no local ephemeral evidence store/approval auto-provision).
		proof, err := iaplab.ExecuteHTTPReplay(h.ctx, fixture.URL(), iaplab.Replay{
			FixtureID: fixture.ID, AccountID: "acct-1", SKU: "coins-100",
			Receipt: "rcpt-1", Action: iaplab.ReplayActionReceiptVerify,
		})
		require.NoError(t, err)
		simulatedCLI, err := json.Marshal(map[string]any{
			"fixture_id": fixture.ID, "account_id": "acct-1", "sku": "coins-100",
			"action": "receipt_verify", "before": proof.Before, "after": proof.After,
			"sha256": proof.SHA256, "evidence_ids": []string{},
			"order_id": proof.OrderID, "receipt_id": proof.ReceiptID,
			"summary": proof.Summary, "query": proof.Query,
			"approval_id": are.ApprovalID, "scope_ref": scopeID, "artifact_id": appID,
		})
		require.NoError(t, err)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-iap", ExitCode: 0, Stdout: simulatedCLI})
		req.ApprovalID = are.ApprovalID
		res, err := h.ex.Execute(h.ctx, req)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		require.Contains(t, res.Output, `"parser":"iap-replay-json"`)
		require.Contains(t, res.Output, `"sha256":"sha256:`)

		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		spec := specs[0]
		require.Equal(t, "pwnix-lab-iap:local", spec.Image)
		require.True(t, spec.Offline, "IAP lab tool must run on an isolated offline lab network")
		require.Equal(t, "rt-offline-"+testEngagementID, spec.NetworkName)
		require.Contains(t, h.sb.offlineNetworkCalls, testEngagementID)
		manifest, ok := toolcatalog.Get("iap_server_replay")
		require.True(t, ok)
		wantArgv, err := manifest.BuildArgs(req.Args)
		require.NoError(t, err)
		require.Equal(t, append(append([]string{}, wantArgv...), "--endpoint", fixture.URL()), spec.Cmd)
		require.Equal(t, fixture.URL(), spec.Env["PWNIX_IAP_ENDPOINT"])
		require.Equal(t, fixture.URL(), spec.Env["PWNIX_V4_IAP_URL"])
		require.Equal(t, are.ApprovalID, spec.Env["PWNIX_IAP_APPROVAL_ID"])
		require.Equal(t, appID, spec.Env["PWNIX_IAP_ARTIFACT_ID"])
		require.Equal(t, scopeID, spec.Env["PWNIX_IAP_SCOPE_REF"])
		require.Equal(t, "1", spec.Env["PWNIX_IAP_PROOF_ONLY"])
		require.NotContains(t, spec.Env, "PWNIX_IAP_PROVISION_LAB_DEFAULTS")
		require.NotContains(t, spec.Env, "PWNIX_IAP_DATA_DIR")
		require.Empty(t, skipEvents(t, h))

		var normalized struct {
			EvidenceIDs []string `json:"evidence_ids"`
		}
		require.NoError(t, json.Unmarshal([]byte(res.Output), &normalized))
		require.NotEmpty(t, normalized.EvidenceIDs)
		// Close the fixture and simulate sandbox removal; evidence remains
		// retrievable from the host Task 5 encrypted evidence store.
		require.NoError(t, fixture.Close())
		rawTypes := map[domain.EvidenceKind]bool{}
		evs, err := h.records.ListTargetEvidence(h.ctx, testEngagementID)
		require.NoError(t, err)
		require.Len(t, evs, len(normalized.EvidenceIDs))
		for _, id := range normalized.EvidenceIDs {
			rc, ev, err := evStore.OpenRaw(h.ctx, id, "verifier")
			require.NoError(t, err)
			raw, err := io.ReadAll(rc)
			require.NoError(t, err)
			require.NoError(t, rc.Close())
			require.NotEmpty(t, raw)
			require.Equal(t, domain.SecretClassTargetEvidence, ev.SecretClass)
			require.Equal(t, appID, ev.ArtifactID)
			rawTypes[ev.Kind] = true
		}
		require.True(t, rawTypes[domain.EvidenceKindReceipt])
		require.True(t, rawTypes[domain.EvidenceKindLedgerState])
		// Tool output/stdout artifact is the sanitized proof, not raw ledger proof.
		require.NotContains(t, res.Output, "balance_after")
	})
}
