package toolexec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cloudbroker"
	"pwnix/internal/cloudtools"
	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/vault"
)

type vaultReadOnlyHarness struct {
	*harness
	broker *cloudbroker.Broker
	vault  *vault.Service
	runner *fakeCloudRunner
	cred   *domain.CloudCredential
}

func newVaultReadOnlyHarness(t *testing.T, readOnly bool) *vaultReadOnlyHarness {
	t.Helper()
	h := newHarness(t)
	ctx := h.ctx
	h.engagement.Environment = domain.EnvironmentLab
	require.NoError(t, h.records.UpdateEngagement(ctx, h.engagement))
	h.policy.CloudEnabled = true
	h.policy.LabProfiles = []string{"lab-cloud"}
	h.policy.CapsJSON = "{}"
	require.NoError(t, h.records.UpsertEngagementPolicy(ctx, h.policy))
	settings := domain.CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{}`),
		LabCloudEnabled:       true,
		CredentialTTLSeconds:  300,
		RateLimit:             domain.DefaultCloudRatePolicy(),
		UpdatedAt:             h.clock.Now(),
	}
	require.NoError(t, h.records.UpsertCloudSettings(ctx, settings))
	require.NoError(t, h.records.UpsertLabSettings(ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-cloud"}, UpdatedAt: h.clock.Now(),
	}))
	attrs, err := json.Marshal(map[string]any{
		"provider": "aws", "account_id": "123456789012", "regions": []string{"us-east-1"},
	})
	require.NoError(t, err)
	require.NoError(t, h.records.CreateAsset(ctx, domain.Asset{
		ID: "cloud-asset-ro", EngagementID: testEngagementID, Kind: domain.AssetCloudResource,
		Name: "123456789012", AttributesJSON: string(attrs),
		CreatedAt: h.clock.Now(), UpdatedAt: h.clock.Now(),
	}))
	sealer, err := secrets.New(bytes.Repeat([]byte{0x68}, 32))
	require.NoError(t, err)
	vaultSvc := &vault.Service{
		Store: h.records, Sealer: sealer, Redactor: vault.NewRedactor(),
		Now: h.clock.Now,
	}
	broker := cloudbroker.NewVaultBroker(h.records, vaultSvc, vaultSvc.Redactor)
	broker.Now = h.clock.Now
	ro := readOnly
	cred, err := broker.AddCredential(ctx, cloudbroker.AddCredentialInput{
		EngagementID: testEngagementID, Provider: domain.CloudProviderAWS,
		AccountID: "123456789012", Regions: []string{"us-east-1"},
		CredentialType: cloudbroker.CredentialTypeAWSAccessKey,
		SecretJSON:     json.RawMessage(fmt.Sprintf(`{"access_key_id":%q,"secret_access_key":%q}`, cloudTestAccessKey, cloudTestSecretKey)),
		Label:          "vault scoped", ReadOnly: &ro,
	})
	require.NoError(t, err)
	runner := &fakeCloudRunner{
		result: sandbox.ToolRunResult{ContainerID: "cid", ExitCode: 0, Stdout: []byte(`{"provider":"aws","findings":[],"resources":[]}`)},
	}
	h.ex.CloudBroker = broker
	h.ex.CloudRunner = runner
	h.ex.CloudSettings = h.records
	h.ex.CloudFindings = &fakeCloudFindingsRecorder{}
	return &vaultReadOnlyHarness{harness: h, broker: broker, vault: vaultSvc, runner: runner, cred: cred}
}

func (h *vaultReadOnlyHarness) request(tool string, args map[string]any) ExecuteRequest {
	raw, err := json.Marshal(args)
	require.NoError(h.t, err)
	return ExecuteRequest{
		Engagement: h.engagement, Policy: h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings, RunID: testRunID, NodeID: testNodeID,
		ToolName: tool, Args: raw,
	}
}

func TestCloudActionWriteIntentPerToolArgs(t *testing.T) {
	args := func(name string, extra map[string]any) map[string]any {
		m := map[string]any{
			"cloud_account_id": "123456789012", "credential_ref": "cred-1",
			"region": "us-east-1",
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	cases := []struct {
		tool string
		args map[string]any
		want bool
	}{
		{"prowler_scan", args("prowler_scan", nil), false},
		{"scoutsuite_scan", args("scoutsuite_scan", nil), false},
		{"cloud_enum_scan", map[string]any{"keyword": "acme-corp"}, false},
		{"pacu_action", args("pacu_action", map[string]any{"action": "enum_iam"}), false},
		{"pacu_action", args("pacu_action", map[string]any{"action": "iam_backdoor_users_keys"}), true},
		{"stratus_run", args("stratus_run", map[string]any{"technique_id": cloudtools.StratusTechniqueIDs()[0]}), true},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			m, ok := toolcatalog.Get(tc.tool)
			require.True(t, ok)
			effective, err := toolcatalog.ActionPolicyForManifest(m, tc.args)
			require.NoError(t, err)
			got, err := cloudActionWriteIntent(m, effective, tc.args)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	// Unknown Pacu action fails closed even if called with a fabricated policy.
	pacu, _ := toolcatalog.Get("pacu_action")
	_, err := cloudActionWriteIntent(pacu, toolcatalog.EffectiveActionPolicy{ApprovalClass: "cloud_read"}, map[string]any{"action": "unknown"})
	require.Error(t, err)
}

func TestExecutorReadOnlyCredentialDeniesMutatingCloudActionsBeforeSandbox(t *testing.T) {
	for _, tc := range []struct {
		name string
		tool string
		args func(credID string) map[string]any
	}{
		{
			name: "stratus_run",
			tool: "stratus_run",
			args: func(credID string) map[string]any {
				return map[string]any{
					"cloud_account_id": "123456789012", "credential_ref": credID,
					"technique_id": "aws.defense-evasion.cloudtrail-stop", "region": "us-east-1",
				}
			},
		},
		{
			name: "pacu_mutating",
			tool: "pacu_action",
			args: func(credID string) map[string]any {
				return map[string]any{
					"cloud_account_id": "123456789012", "credential_ref": credID,
					"action": "iam_backdoor_users_keys", "region": "us-east-1",
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newVaultReadOnlyHarness(t, true)
			req := h.request(tc.tool, tc.args(h.cred.ID))
			_, err := h.ex.Execute(h.ctx, req)
			require.ErrorIs(t, err, ErrDenied)
			require.ErrorIs(t, err, cloudbroker.ErrCloudScopeDenied)
			require.Empty(t, h.runner.getSpecs(), "read-only write must fail before sandbox")
			require.Empty(t, h.runner.getNetworkCalls(), "read-only write must fail before cloud network")
			approvals, aerr := h.records.ListApprovalsByRun(h.ctx, testRunID)
			require.NoError(t, aerr)
			require.Empty(t, approvals, "read-only write must fail before approval creation")
			var uses int
			require.NoError(t, h.records.DB().QueryRowContext(h.ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, h.cred.ID).Scan(&uses))
			require.Zero(t, uses)
		})
	}
}

func TestExecutorReadOnlyCredentialAllowsPacuReadApprovalPreview(t *testing.T) {
	h := newVaultReadOnlyHarness(t, true)
	req := h.request("pacu_action", map[string]any{
		"cloud_account_id": "123456789012", "credential_ref": h.cred.ID,
		"action": "enum_iam", "region": "us-east-1",
	})
	_, err := h.ex.Execute(h.ctx, req)
	var are *ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
	require.Equal(t, "cloud_read", proposed["approval_class"])
	require.Empty(t, h.runner.getSpecs())
	approvals, aerr := h.records.ListApprovalsByRun(h.ctx, testRunID)
	require.NoError(t, aerr)
	require.Len(t, approvals, 1)
	var uses int
	require.NoError(t, h.records.DB().QueryRowContext(h.ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, h.cred.ID).Scan(&uses))
	require.Zero(t, uses)
	_ = context.Background
	_ = time.Now
}
