package toolexec

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/iaplab"
	"pwnix/internal/platform"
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

		req.ApprovalID = are.ApprovalID
		res, err := h.ex.Execute(h.ctx, req)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		require.Contains(t, res.Output, `"parser":"iap-replay-json"`)
		require.Contains(t, res.Output, `"sha256":"sha256:`)
		require.NotContains(t, res.Output, "balance_after")
		require.NotContains(t, res.Output, "rcpt-1")
		require.Empty(t, h.sb.getRunSpecs(), "host-side replay must not launch an unreachable sandbox container")
		require.Empty(t, skipEvents(t, h))

		entries, err := fixture.Ledger(h.ctx, "acct-1")
		require.NoError(t, err)
		require.Len(t, entries, 1, "host-side replay must reach the configured fixture endpoint")

		var normalized struct {
			EvidenceIDs []string `json:"evidence_ids"`
		}
		require.NoError(t, json.Unmarshal([]byte(res.Output), &normalized))
		require.NotEmpty(t, normalized.EvidenceIDs)
		// The stdout artifact is the sanitized proof shape (no raw ledger
		// state, receipt token or internal SQL query).
		stdoutRaw, _, err := h.art.Read(h.ctx, res.Invocation.StdoutArtifactID, 1<<20)
		require.NoError(t, err)
		require.NotContains(t, string(stdoutRaw), "balance_after")
		require.NotContains(t, string(stdoutRaw), "iap_ledger_entries")
		require.NotContains(t, string(stdoutRaw), `"query"`)
		require.NotContains(t, string(stdoutRaw), "rcpt-1")
		// Close the fixture (simulating target cleanup); evidence remains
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
			if ev.Kind == domain.EvidenceKindReceipt {
				require.Equal(t, "rcpt-1", string(raw))
			}
		}
		require.True(t, rawTypes[domain.EvidenceKindReceipt])
		require.True(t, rawTypes[domain.EvidenceKindLedgerState])
	})
}

func TestIAPEvidenceCaptureRejectsForgedSHAAndRollsBackMidFailure(t *testing.T) {
	setup := func(t *testing.T, maxCampaignBytes int64) (*harness, *iaplab.Fixture, map[string]any, domain.ToolInvocation, string) {
		t.Helper()
		h := newHarness(t)
		seedIAPCapability(t, h, domain.CapabilityAvailable, "")
		appID, scopeID := seedIAPArtifactAndScope(t, h)
		evStore := newIAPEvidenceStore(t, h)
		if maxCampaignBytes > 0 {
			evStore.MaxCampaignBytes = maxCampaignBytes
		}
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
		args := map[string]any{
			"fixture_id": fixture.ID, "account_id": "acct-1", "sku": "coins-100",
			"action": "receipt_verify", "receipt": "rcpt-1",
			"artifact_id": appID, "scope_ref": scopeID,
		}
		req := h.iapRequest(args)
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		inv := domain.ToolInvocation{
			ID: "inv-iap-capture", RunID: testRunID, NodeID: testNodeID,
			ToolName: "iap_server_replay", ApprovalID: are.ApprovalID,
			Status: domain.InvocationRunning,
		}
		return h, fixture, args, inv, are.ApprovalID
	}
	buildProof := func(t *testing.T, h *harness, fixture *iaplab.Fixture, args map[string]any, approvalID string) iapProofOutput {
		t.Helper()
		proof, err := iaplab.ExecuteHTTPReplay(h.ctx, fixture.URL(), iaplab.Replay{
			FixtureID: fixture.ID, AccountID: "acct-1", SKU: "coins-100",
			Receipt: "rcpt-1", Action: iaplab.ReplayActionReceiptVerify,
		})
		require.NoError(t, err)
		return iapProofOutput{
			FixtureID: fixture.ID, AccountID: "acct-1", SKU: "coins-100",
			Action: "receipt_verify", Before: proof.Before, After: proof.After,
			SHA256: proof.SHA256, EvidenceIDs: []string{}, OrderID: proof.OrderID,
			ReceiptID: proof.ReceiptID, Summary: proof.Summary, Query: proof.Query,
			ApprovalID: approvalID, ScopeRef: args["scope_ref"].(string), ArtifactID: args["artifact_id"].(string),
		}
	}

	t.Run("forged or mismatched sha256 rejected without evidence or artifacts", func(t *testing.T) {
		for _, mutate := range []struct {
			name string
			edit func(*iapProofOutput)
		}{
			{name: "all-zero digest", edit: func(p *iapProofOutput) { p.SHA256 = "sha256:" + strings.Repeat("0", 64) }},
			{name: "tampered before/after state", edit: func(p *iapProofOutput) {
				p.After = json.RawMessage(`{"tampered":true}`)
			}},
		} {
			t.Run(mutate.name, func(t *testing.T) {
				h, fixture, args, inv, approvalID := setup(t, 0)
				defer func() { require.NoError(t, fixture.Close()) }()
				proof := buildProof(t, h, fixture, args, approvalID)
				mutate.edit(&proof)
				raw, err := json.Marshal(proof)
				require.NoError(t, err)
				req := h.iapRequest(args)
				_, err = h.ex.captureIAPProofEvidence(h.ctx, req, args, inv, raw)
				require.Error(t, err)
				require.Equal(t, platform.CodeEvidenceProofRequired, platform.Code(err), err)
				require.Contains(t, err.Error(), "sha256")
				evs, err := h.records.ListTargetEvidence(h.ctx, testEngagementID)
				require.NoError(t, err)
				require.Empty(t, evs)
				arts, err := h.records.ListArtifactsByRun(h.ctx, testRunID)
				require.NoError(t, err)
				require.Empty(t, arts)
			})
		}
	})

	t.Run("binding mismatch rejected without evidence or artifacts", func(t *testing.T) {
		h, fixture, args, inv, approvalID := setup(t, 0)
		defer func() { require.NoError(t, fixture.Close()) }()
		proof := buildProof(t, h, fixture, args, approvalID)
		proof.ScopeRef = "scope-other"
		raw, err := json.Marshal(proof)
		require.NoError(t, err)
		req := h.iapRequest(args)
		_, err = h.ex.captureIAPProofEvidence(h.ctx, req, args, inv, raw)
		require.Error(t, err)
		require.Equal(t, platform.CodeEvidenceProofRequired, platform.Code(err), err)
		require.Contains(t, err.Error(), "scope_ref")
		evs, err := h.records.ListTargetEvidence(h.ctx, testEngagementID)
		require.NoError(t, err)
		require.Empty(t, evs)
	})

	t.Run("mid-capture failure rolls back prior evidence and leaves no raw artifact", func(t *testing.T) {
		// Receipt capture (6 bytes) succeeds; ledger before state exceeds the
		// 32-byte campaign cap and fails, triggering rollback of the receipt.
		h, fixture, args, _, _ := setup(t, 32)
		defer func() { require.NoError(t, fixture.Close()) }()
		req := h.iapRequest(args)
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		req.ApprovalID = are.ApprovalID
		res, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.Equal(t, platform.CodeTargetEvidenceTooLarge, platform.Code(err), err)
		require.Contains(t, err.Error(), "exceeds limit")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, res.Artifacts)
		require.Empty(t, res.Invocation.StdoutArtifactID)
		require.NotContains(t, res.Output, "balance_after")
		require.NotContains(t, res.Output, "ledger")
		require.NotContains(t, res.Output, `"before"`)
		evs, err := h.records.ListTargetEvidence(h.ctx, testEngagementID)
		require.NoError(t, err)
		require.Empty(t, evs, "partial evidence captures must be rolled back")
		arts, err := h.records.ListArtifactsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, arts, "failed capture must not persist a raw stdout artifact")
		stored, err := h.records.GetToolInvocation(h.ctx, res.Invocation.ID)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationFailed, stored.Status)
		require.Empty(t, stored.StdoutArtifactID)
		blobDir := filepath.Join(h.ex.EvidenceStore.Dir, "blobs")
		entries, err := os.ReadDir(blobDir)
		if err == nil {
			require.Empty(t, entries, "rollback must remove encrypted blobs")
		}
	})
}

func TestIAPEndpointValidationAndHealthProbe(t *testing.T) {
	valid := map[string]string{
		"http://127.0.0.1:18090":    "http://127.0.0.1:18090",
		"http://lab-iap:8080/":      "http://lab-iap:8080",
		"http://172.18.0.5:8080":    "http://172.18.0.5:8080",
		"http://10.20.30.40:18090":  "http://10.20.30.40:18090",
		"http://192.168.50.6:18090": "http://192.168.50.6:18090",
	}
	for raw, want := range valid {
		got, err := validateIAPEndpointURL(raw)
		require.NoError(t, err, raw)
		require.Equal(t, want, got)
	}
	for _, raw := range []string{
		"", "https://lab-iap:8080", "http://lab-iap", "http://lab-iap:8080/path",
		"http://lab-iap:8080?x=1", "http://user:pass@lab-iap:8080", "http://8.8.8.8:8080",
		"http://203.0.113.9:8080",
	} {
		_, err := validateIAPEndpointURL(raw)
		require.Error(t, err, raw)
	}

	h := newHarness(t)
	fixture, err := iaplab.NewFixture(h.ctx, iaplab.Config{PaymentMode: iaplab.PaymentModeVulnerable})
	require.NoError(t, err)
	defer func() { require.NoError(t, fixture.Close()) }()
	require.NoError(t, probeIAPEndpoint(h.ctx, fixture.URL(), fixture.ID))
	require.Error(t, probeIAPEndpoint(h.ctx, fixture.URL(), "iap-other"))

	t.Setenv(iapEndpointEnv, fixture.URL())
	endpoint, err := h.ex.resolveIAPEndpoint()
	require.NoError(t, err)
	require.Equal(t, fixture.URL(), endpoint)
	h.ex.IAPEndpoint = "http://lab-iap:8080"
	endpoint, err = h.ex.resolveIAPEndpoint()
	require.NoError(t, err)
	require.Equal(t, "http://lab-iap:8080", endpoint)
}
