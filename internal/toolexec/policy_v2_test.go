package toolexec

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/toolcatalog"
)

func policyV2TestManifest(t *testing.T, name string, actionClasses map[string]string, risk string) toolcatalog.Manifest {
	t.Helper()
	schema := json.RawMessage(`{
		"type":"object","additionalProperties":false,
		"properties":{
			"action":{"type":"string","enum":["dump","persist","scan"]},
			"target":{"type":"string","minLength":1,"maxLength":64},
			"credential_ref":{"type":"string","minLength":1,"maxLength":128}
		},
		"required":["action","target"]
	}`)
	m := toolcatalog.Manifest{
		Name:               name,
		Description:        "U2 policy v2 test tool",
		Pack:               "apt-internal",
		Class:              "apt",
		Image:              "pwnix-tools-apt:local",
		Binary:             "/usr/local/bin/policy-v2-probe",
		ArgvPrefix:         []string{"/usr/local/bin/policy-v2-probe"},
		InputSchema:        schema,
		Risk:               risk,
		NetworkMode:        "proxy",
		OutputParser:       "pack_m6_echo_parser",
		AllowedRoles:       []string{"analyst", "exploit"},
		TimeoutMaxS:        60,
		MaxOutputBytes:     4096,
		RequiresApproval:   true,
		Version:            "1",
		License:            "MIT",
		LicenseNote:        "test license",
		ApprovalClass:      "credential_access",
		ActionClasses:      actionClasses,
		AttackTechniqueIDs: []string{"T1046"},
		SandboxLimits: &toolcatalog.SandboxLimits{
			MemoryBytes: 64 * 1024 * 1024,
			NanoCPUs:    0.5,
			PidsLimit:   256,
		},
	}
	return m
}

var policyV2ToolSeq int

func registerPolicyV2Tool(t *testing.T, m toolcatalog.Manifest) toolcatalog.Manifest {
	t.Helper()
	policyV2ToolSeq++
	m.Name = fmt.Sprintf("%s_%d", m.Name, policyV2ToolSeq)
	err := toolcatalog.RegisterArgBuilder(m.Name, func(manifest toolcatalog.Manifest, args map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
		action, _ := args["action"].(string)
		target, _ := args["target"].(string)
		if strings.TrimSpace(action) == "" || strings.TrimSpace(target) == "" {
			return nil, errors.New("action and target are required")
		}
		return []string{manifest.Binary, action, target}, nil
	})
	require.NoError(t, err)
	withPackManifest(t, m)
	return m
}

func policyV2Request(h *harness, toolName, args, approvalID, approvalHash string) ExecuteRequest {
	req := packRequest(h, toolName, args, approvalID)
	req.TargetHost = "10.10.0.5"
	req.SegmentID = "seg-lab"
	req.ApprovalHash = approvalHash
	return req
}

func TestPolicyV2StepUpApprovalFlow(t *testing.T) {
	h := newHarness(t)
	manifest := registerPolicyV2Tool(t, policyV2TestManifest(t, "policy_v2_flow", map[string]string{
		"dump": "credential_dump", "persist": "persistence", "scan": "recon",
	}, "high"))
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-v2", ExitCode: 0, Stdout: []byte("ok")})

	args := `{"action":"dump","target":"10.10.0.5"}`
	_, err := h.ex.Execute(h.ctx, policyV2Request(h, manifest.Name, args, "", ""))
	var required *ApprovalRequiredError
	require.ErrorAs(t, err, &required)
	require.NotEmpty(t, required.ApprovalID)
	require.Len(t, required.ApprovalHash, 64)
	require.NotEmpty(t, required.RequiredClasses)
	require.Contains(t, required.RequiredClasses, "credential_dump")
	require.Empty(t, h.sb.getRunSpecs(), "container must not run before approval")

	apr, gerr := h.records.GetApproval(h.ctx, required.ApprovalID)
	require.NoError(t, gerr)
	require.Equal(t, testEngagementID, apr.EngagementID)
	require.Equal(t, domain.ApprovalKindToolInvocation, apr.ApprovalKind)
	require.Equal(t, domain.ApprovalPending, apr.Status)
	require.Equal(t, required.ApprovalHash, apr.InvocationHash)
	require.True(t, apr.ExpiresAt.Equal(h.clock.Now().Add(15*time.Minute)))
	require.JSONEq(t, `{"hosts":["10.10.0.5"],"accounts":[],"actions":1}`, apr.BlastRadiusJSON)
	require.JSONEq(t, `{"kind":"ephemeral_container","remove":true,"revoke_temp_creds":true}`, apr.CleanupPlanJSON)
	require.Contains(t, apr.ProposedActionJSON, `"tool":"`+manifest.Name+`"`)
	require.NotContains(t, apr.ProposedActionJSON, "password")
	require.NotEmpty(t, apr.ToolInvocationID)
	inv, ierr := h.records.GetToolInvocation(h.ctx, apr.ToolInvocationID)
	require.NoError(t, ierr)
	require.Equal(t, domain.InvocationNeedsApproval, inv.Status)

	// Pending retry rejects without running or consuming.
	_, err = h.ex.Execute(h.ctx, policyV2Request(h, manifest.Name, args, apr.ID, apr.InvocationHash))
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.Empty(t, h.sb.getRunSpecs())

	svc := &approval.Service{Store: h.records, Now: h.clock.Now}
	approved, err := svc.Decide(h.ctx, apr.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, approved.Status)

	// Tampered args/hash reject without consuming the approval.
	tamperedArgs := `{"action":"scan","target":"10.10.0.5"}`
	_, err = h.ex.Execute(h.ctx, policyV2Request(h, manifest.Name, tamperedArgs, apr.ID, apr.InvocationHash))
	require.ErrorIs(t, err, ErrApprovalInvalid)
	stillPending, err := h.records.GetApproval(h.ctx, apr.ID)
	require.NoError(t, err)
	require.True(t, stillPending.ConsumedAt.IsZero())
	require.Empty(t, h.sb.getRunSpecs())

	// The approved retry consumes once and executes.
	res, err := h.ex.Execute(h.ctx, policyV2Request(h, manifest.Name, args, apr.ID, apr.InvocationHash))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Len(t, h.sb.getRunSpecs(), 1)
	consumed, err := h.records.GetApproval(h.ctx, apr.ID)
	require.NoError(t, err)
	require.True(t, consumed.ConsumedAt.Equal(h.clock.Now()))
	require.NotEmpty(t, consumed.ConsumedRef)

	// Replay is rejected and never creates another container.
	_, err = h.ex.Execute(h.ctx, policyV2Request(h, manifest.Name, args, apr.ID, apr.InvocationHash))
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)
	require.Len(t, h.sb.getRunSpecs(), 1)

	// Expired approval is rejected with the U1 sentinel.
	h2 := newHarness(t)
	manifest2 := registerPolicyV2Tool(t, policyV2TestManifest(t, "policy_v2_expired", map[string]string{
		"dump": "credential_dump", "persist": "persistence", "scan": "recon",
	}, "high"))
	h2.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-v2-expired", ExitCode: 0, Stdout: []byte("ok")})
	_, err = h2.ex.Execute(h2.ctx, policyV2Request(h2, manifest2.Name, args, "", ""))
	require.ErrorAs(t, err, &required)
	approved2, err := (&approval.Service{Store: h2.records, Now: h2.clock.Now}).Decide(h2.ctx, required.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	h2.clock.Advance(16 * time.Minute)
	_, err = h2.ex.Execute(h2.ctx, policyV2Request(h2, manifest2.Name, args, approved2.ID, approved2.InvocationHash))
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.ErrorIs(t, err, approval.ErrApprovalExpired)
	require.Empty(t, h2.sb.getRunSpecs())
}

func TestPolicyV2StepUpClassesNeverAutoAllowedInProduction(t *testing.T) {
	for _, tc := range []struct {
		action string
		class  string
	}{
		{"dump", "credential_dump"},
		{"persist", "persistence"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			h := newHarness(t)
			h.engagement.Environment = domain.EnvironmentProduction
			h.engagement.Profile = domain.EngagementProfileAPTInternal
			configureTestTor(t, h)
			h.policy.CampaignRulesJSON = `[{"id":"allow-all","action_class":"` + tc.class + `","decision":"auto_allow"}]`
			require.NoError(t, h.records.UpsertEngagementPolicy(h.ctx, h.policy))
			manifest := registerPolicyV2Tool(t, policyV2TestManifest(t, "policy_v2_noallow", map[string]string{
				"dump": "credential_dump", "persist": "persistence", "scan": "recon",
			}, "low"))
			manifest.RequiresApproval = false
			withPackManifest(t, manifest)
			args := fmt.Sprintf(`{"action":%q,"target":"10.10.0.5"}`, tc.action)
			_, err := h.ex.Execute(h.ctx, policyV2Request(h, manifest.Name, args, "", ""))
			var required *ApprovalRequiredError
			require.ErrorAs(t, err, &required)
			require.Contains(t, required.RequiredClasses, tc.class)
			require.Empty(t, h.sb.getRunSpecs())
		})
	}
}

func TestPolicyV2WebPhase2RequiresApprovalInLab(t *testing.T) {
	for _, name := range []string{"gitleaks_scan", "trufflehog_scan"} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.engagement.Environment = domain.EnvironmentLab
			_, err := h.ex.Execute(h.ctx, packRequest(h, name, `{"input_artifact_id":"artifact-1"}`, ""))
			var required *ApprovalRequiredError
			require.ErrorAs(t, err, &required)
			require.Equal(t, []string{"scan"}, required.RequiredClasses)
			require.Equal(t, domain.ApprovalPending, required.Approval.Status)
			require.Empty(t, h.sb.getRunSpecs())
			require.Empty(t, h.sb.getEnsureNetCalls())
			require.Empty(t, h.sb.getEnsureL3Calls())
		})
	}
}

func TestPolicyV2PreConsumedApprovalEngineRef(t *testing.T) {
	h := newHarness(t)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-preconsumed", ExitCode: 0, Stdout: []byte("ok")})
	manifest := registerPolicyV2Tool(t, policyV2TestManifest(t, "policy_v2_preconsumed", map[string]string{
		"dump": "credential_dump", "persist": "persistence", "scan": "recon",
	}, "high"))
	args := `{"action":"dump","target":"10.10.0.5"}`
	are := h.requireApproval(policyV2Request(h, manifest.Name, args, "", ""))
	apr, err := h.records.GetApproval(h.ctx, are.ApprovalID)
	require.NoError(t, err)
	require.NotEmpty(t, apr.ToolInvocationID)
	h.approve(are.ApprovalID)

	svc := &approval.Service{Store: h.records, Now: h.clock.Now}
	consumed, err := svc.Consume(h.ctx, apr.ID, apr.InvocationHash, "engine", "invocation:"+apr.ToolInvocationID)
	require.NoError(t, err)
	require.NotZero(t, consumed.ConsumedAt)
	require.Equal(t, "invocation:"+apr.ToolInvocationID, consumed.ConsumedRef)

	res, err := h.ex.Execute(h.ctx, policyV2Request(h, manifest.Name, args, apr.ID, apr.InvocationHash))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Len(t, h.sb.getRunSpecs(), 1)
}

func TestPolicyV2ConcurrentApprovedInvocationSingleUse(t *testing.T) {
	h := newHarness(t)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-concurrent", ExitCode: 0, Stdout: []byte("ok")})
	manifest := registerPolicyV2Tool(t, policyV2TestManifest(t, "policy_v2_concurrent", map[string]string{
		"dump": "credential_dump", "persist": "persistence", "scan": "recon",
	}, "high"))
	args := `{"action":"dump","target":"10.10.0.5"}`
	are := h.requireApproval(policyV2Request(h, manifest.Name, args, "", ""))
	h.approve(are.ApprovalID)
	req := policyV2Request(h, manifest.Name, args, are.ApprovalID, are.ApprovalHash)

	const workers = 4
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			_, errs[index] = h.ex.Execute(h.ctx, req)
		}(i)
	}
	wg.Wait()

	success := 0
	for _, err := range errs {
		if err == nil {
			success++
			continue
		}
		require.ErrorIs(t, err, ErrApprovalInvalid)
	}
	require.Equal(t, 1, success)
	require.Len(t, h.sb.getRunSpecs(), 1)

	apr, err := h.records.GetApproval(h.ctx, are.ApprovalID)
	require.NoError(t, err)
	require.NotZero(t, apr.ConsumedAt)
	require.Equal(t, "invocation:"+apr.ToolInvocationID, apr.ConsumedRef)
}

func TestPolicyV2ApprovalHashBindings(t *testing.T) {
	h := newHarness(t)
	manifest := policyV2TestManifest(t, "policy_v2_hash", map[string]string{
		"dump": "credential_dump", "persist": "persistence", "scan": "recon",
	}, "high")
	argsObj := map[string]any{"action": "dump", "target": "10.10.0.5"}
	effective, err := toolcatalog.ActionPolicyForManifest(manifest, argsObj)
	require.NoError(t, err)
	canonical := `{"action":"dump","credential_ref":"cred-1","target":"10.10.0.5"}`
	argsObj["credential_ref"] = "cred-1"
	credNow := h.ex.now()
	require.NoError(t, h.records.CreateCredential(h.ctx, domain.Credential{
		ID: "cred-1", EngagementID: testEngagementID, Kind: domain.CredentialPassword,
		Principal: "alice", SecretEncrypted: []byte{1, 2, 3}, MetadataJSON: "{}",
		Status: domain.CredentialStatusActive, CreatedAt: credNow, UpdatedAt: credNow,
	}))
	hash := func(m toolcatalog.Manifest, args map[string]any, eff toolcatalog.ResolvedActionPolicy, rawArgs, imageID string, l3 json.RawMessage) string {
		hsh, herr := h.ex.computeInvocationHashV2(h.ctx, testEngagementID, m, rawArgs, args, eff, `[]`, imageID, l3, "")
		require.NoError(t, herr)
		require.Len(t, hsh, 64)
		return hsh
	}
	base := hash(manifest, argsObj, effective, canonical, "sha256:img-1", json.RawMessage(`{"version":1,"allow":[]}`))
	require.Equal(t, base, hash(manifest, argsObj, effective, canonical, "sha256:img-1", json.RawMessage(`{"allow":[],"version":1}`)))

	// Action/action class change.
	argsDump := map[string]any{"action": "scan", "target": "10.10.0.5", "credential_ref": "cred-1"}
	effDump, err := toolcatalog.ActionPolicyForManifest(manifest, argsDump)
	require.NoError(t, err)
	require.NotEqual(t, base, hash(manifest, argsDump, effDump, `{"action":"scan","credential_ref":"cred-1","target":"10.10.0.5"}`, "sha256:img-1", json.RawMessage(`{"version":1,"allow":[]}`)))
	// Same action but force a distinct resolved action policy.
	effChanged := effective
	effChanged.ApprovalClass = "destructive"
	require.NotEqual(t, base, hash(manifest, argsObj, effChanged, canonical, "sha256:img-1", json.RawMessage(`{"version":1,"allow":[]}`)))
	// Args change.
	require.NotEqual(t, base, hash(manifest, argsObj, effective, `{"action":"dump","credential_ref":"cred-1","target":"10.10.0.6"}`, "sha256:img-1", json.RawMessage(`{"version":1,"allow":[]}`)))
	// Credential ref change.
	argsCred := map[string]any{"action": "dump", "target": "10.10.0.5", "credential_ref": "cred-2"}
	require.NotEqual(t, base, hash(manifest, argsCred, effective, `{"action":"dump","credential_ref":"cred-2","target":"10.10.0.5"}`, "sha256:img-1", json.RawMessage(`{"version":1,"allow":[]}`)))
	// Credential metadata (kind/status/updated_at) changes re-bind the hash.
	updateCredential := func(query string, args ...any) {
		_, uerr := h.records.DB().ExecContext(h.ctx, query, args...)
		require.NoError(t, uerr)
	}
	updateCredential(`UPDATE credentials SET kind=? WHERE id=?`, string(domain.CredentialNTLMHash), "cred-1")
	require.NotEqual(t, base, hash(manifest, argsObj, effective, canonical, "sha256:img-1", json.RawMessage(`{"version":1,"allow":[]}`)))
	updateCredential(`UPDATE credentials SET kind=? WHERE id=?`, string(domain.CredentialPassword), "cred-1")
	updateCredential(`UPDATE credentials SET status=? WHERE id=?`, string(domain.CredentialStatusRevoked), "cred-1")
	require.NotEqual(t, base, hash(manifest, argsObj, effective, canonical, "sha256:img-1", json.RawMessage(`{"version":1,"allow":[]}`)))
	updateCredential(`UPDATE credentials SET status=? WHERE id=?`, string(domain.CredentialStatusActive), "cred-1")
	newUpdatedAt := credNow.Add(2 * time.Minute).UTC().Format("2006-01-02T15:04:05.000000000Z")
	updateCredential(`UPDATE credentials SET updated_at=? WHERE id=?`, newUpdatedAt, "cred-1")
	require.NotEqual(t, base, hash(manifest, argsObj, effective, canonical, "sha256:img-1", json.RawMessage(`{"version":1,"allow":[]}`)))
	// L3 policy change.
	require.NotEqual(t, base, hash(manifest, argsObj, effective, canonical, "sha256:img-1", json.RawMessage(`{"version":1,"allow":[{"ip":"10.10.0.5","port":"445"}]}`)))
	// Image digest change.
	require.NotEqual(t, base, hash(manifest, argsObj, effective, canonical, "sha256:img-2", json.RawMessage(`{"version":1,"allow":[]}`)))
}

func TestPolicyV2LegacyManifestRegression(t *testing.T) {
	h := newHarness(t)
	policyV2ToolSeq++
	manifest := toolcatalog.Manifest{
		Name:        fmt.Sprintf("policy_v2_legacy_probe_%d", policyV2ToolSeq),
		Description: "legacy non action_classes manifest",
		Pack:        "web-mvp", Class: "internal", Image: "pwnix-sandbox-web:local",
		Binary: "/usr/bin/legacy-probe", ArgvPrefix: []string{"/usr/bin/legacy-probe"},
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"target":{"type":"string"}},"required":["target"]}`),
		Risk:        "low", NetworkMode: "proxy", OutputParser: "pack_m6_echo_parser",
		AllowedRoles: []string{"analyst"}, TimeoutMaxS: 30, MaxOutputBytes: 1024, Version: "1",
	}
	require.NoError(t, toolcatalog.RegisterArgBuilder(manifest.Name, func(m toolcatalog.Manifest, args map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
		return []string{m.Binary, fmt.Sprint(args["target"])}, nil
	}))
	withPackManifest(t, manifest)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-legacy", ExitCode: 0, Stdout: []byte("ok")})
	req := packRequest(h, manifest.Name, `{"target":"example.com"}`, "")
	// Uses legacy policy.Evaluate (auto-allow low-risk internal) with no approval.
	res, err := h.ex.Execute(h.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Len(t, h.sb.getRunSpecs(), 1)
	approvals, err := h.records.ListApprovalsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Empty(t, approvals)

	// PolicyV2Enabled can force legacy evaluation even for an action_classes
	// manifest that would otherwise use the v2 path. The v2 campaign rule
	// denies recon, so a successful run proves legacy policy.Evaluate was used.
	v2Manifest := toolcatalog.Manifest{
		Name:        fmt.Sprintf("policy_v2_force_legacy_probe_%d", policyV2ToolSeq),
		Description: "action_classes manifest forced onto legacy evaluation",
		Pack:        "web-mvp", Class: "internal", Image: "pwnix-sandbox-web:local",
		Binary: "/usr/bin/force-legacy-probe", ArgvPrefix: []string{"/usr/bin/force-legacy-probe"},
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"target":{"type":"string"}},"required":["target"]}`),
		Risk:        "low", NetworkMode: "proxy", OutputParser: "pack_m6_echo_parser",
		AllowedRoles: []string{"analyst"}, TimeoutMaxS: 30, MaxOutputBytes: 1024, Version: "1",
		ApprovalClass: "recon", ActionClasses: map[string]string{"_default": "recon"},
	}
	require.NoError(t, toolcatalog.RegisterArgBuilder(v2Manifest.Name, func(m toolcatalog.Manifest, args map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
		return []string{m.Binary, fmt.Sprint(args["target"])}, nil
	}))
	withPackManifest(t, v2Manifest)
	h.policy.CampaignRulesJSON = `[{"id":"deny-recon","action_class":"recon","decision":"deny"}]`

	// Default selection is v2, so the campaign deny rule blocks execution.
	_, err = h.ex.Execute(h.ctx, packRequest(h, v2Manifest.Name, `{"target":"example.org"}`, ""))
	require.ErrorIs(t, err, ErrDenied)
	require.Len(t, h.sb.getRunSpecs(), 1)

	h.ex.PolicyV2Enabled = func(domain.Engagement, toolcatalog.Manifest) bool { return false }
	require.False(t, h.ex.policyV2Enabled(h.engagement, v2Manifest))
	res, err = h.ex.Execute(h.ctx, packRequest(h, v2Manifest.Name, `{"target":"example.org"}`, ""))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Len(t, h.sb.getRunSpecs(), 2)
}

func TestToolexecClassifyCommandWrapper(t *testing.T) {
	require.Equal(t, "destructive", ClassifyCommand("Remove-Item -Recurse C:\\Temp"))
	require.Equal(t, "persistence", ClassifyCommand("schtasks /create /tn x /tr y"))
	require.Equal(t, "remote_exec", ClassifyCommand("whoami"))
}
