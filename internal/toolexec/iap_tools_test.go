package toolexec

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/sandbox"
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

func TestIAPManifestPreflightAndExecution(t *testing.T) {
	args := map[string]any{
		"fixture_id": "iap-lab-1", "account_id": "acct-1", "sku": "coins-100",
		"action": "receipt_verify", "receipt": "rcpt-1",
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
		_, err := h.ex.Execute(h.ctx, h.iapRequest(args))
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
		_, err := h.ex.Execute(h.ctx, h.iapRequest(args))
		require.Error(t, err)
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err), err)
		requireNoWork(t, h)
		events := skipEvents(t, h)
		require.Len(t, events, 1)
		require.Contains(t, events[0].PayloadJSON, `"code":"capability_skip"`)
		require.Contains(t, events[0].PayloadJSON, "lab-iap fixture not verified")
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
		_, err := h.ex.Execute(h.ctx, h.iapRequest(args))
		require.Error(t, err)
		require.Equal(t, platform.CodeApprovalRequired, platform.Code(err), err)
		requireNoWork(t, h)
	})

	t.Run("available capability and approved iap_replay executes proof", func(t *testing.T) {
		h := newHarness(t)
		seedIAPCapability(t, h, domain.CapabilityAvailable, "")
		req := h.iapRequest(args)
		are := h.requireApproval(req)
		approval, err := h.records.GetApproval(h.ctx, are.ApprovalID)
		require.NoError(t, err)
		require.Contains(t, approval.ProposedActionJSON, `"approval_class":"iap_replay"`)
		h.approve(are.ApprovalID)
		stdout := `{"fixture_id":"iap-lab-1","account_id":"acct-1","sku":"coins-100","action":"receipt_verify","before":{},"after":{},"sha256":"sha256:` + strings.Repeat("a", 64) + `","evidence_ids":["ev-1"],"order_id":"ord-iap-lab-1-1","receipt_id":"receipt-iap-lab-1-1","summary":"receipt=sha256:abcd…","query":"select"}`
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-iap", ExitCode: 0, Stdout: []byte(stdout)})
		req.ApprovalID = are.ApprovalID
		res, err := h.ex.Execute(h.ctx, req)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		require.Contains(t, res.Output, `"parser":"iap-replay-json"`)
		require.Contains(t, res.Output, `"sha256":"sha256:`)
		require.Contains(t, res.Output, `"evidence_ids":["ev-1"]`)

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
		require.Equal(t, wantArgv, spec.Cmd)
		require.Contains(t, spec.Cmd, "--endpoint")
		require.Contains(t, spec.Cmd, toolcatalog.IAPLabEndpoint)
		require.Equal(t, toolcatalog.IAPLabEndpoint, spec.Env["PWNIX_IAP_ENDPOINT"])
		require.Equal(t, toolcatalog.IAPLabEndpoint, spec.Env["PWNIX_V4_IAP_URL"])
		require.Equal(t, "/work/out/iap-evidence", spec.Env["PWNIX_IAP_DATA_DIR"])
		require.Equal(t, testEngagementID, spec.Env["PWNIX_IAP_ENGAGEMENT_ID"])
		require.NotEmpty(t, spec.Env["PWNIX_IAP_PROVISION_LAB_DEFAULTS"])
		require.Empty(t, skipEvents(t, h))
	})
}
