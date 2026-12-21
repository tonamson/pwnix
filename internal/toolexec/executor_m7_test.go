package toolexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approvalhash"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	"pwnix/internal/labrunner"
	"pwnix/internal/labservice"
	"pwnix/internal/phase3"
	"pwnix/internal/policy"
	"pwnix/internal/rtguard"
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/toolcatalog"
)

const (
	cloudTestAccessKey = "AKIAIOSFODNN7EXAMPLE"
	cloudTestSecretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

type countingCloudBackend struct {
	cloudbroker.CredentialBackend
	mu          sync.Mutex
	decrypts    int
	uses        int
	failDecrypt bool
}

func (c *countingCloudBackend) DecryptCredential(ctx context.Context, engagementID, credentialID string) ([]byte, error) {
	c.mu.Lock()
	c.decrypts++
	fail := c.failDecrypt
	c.mu.Unlock()
	if fail {
		return nil, errors.New("decrypt failure injected")
	}
	return c.CredentialBackend.DecryptCredential(ctx, engagementID, credentialID)
}

func (c *countingCloudBackend) RecordUse(ctx context.Context, use domain.CloudCredentialUse) error {
	c.mu.Lock()
	c.uses++
	c.mu.Unlock()
	return c.CredentialBackend.RecordUse(ctx, use)
}

func (c *countingCloudBackend) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.decrypts, c.uses
}

func (c *countingCloudBackend) setFailDecrypt(v bool) {
	c.mu.Lock()
	c.failDecrypt = v
	c.mu.Unlock()
}

type fakeCloudFindingsRecorder struct {
	mu     sync.Mutex
	inputs []CloudFindingsInput
	err    error
}

func (f *fakeCloudFindingsRecorder) RecordCloudFindings(_ context.Context, in CloudFindingsInput) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	copied := in
	if in.Parsed != nil {
		cp := *in.Parsed
		copied.Parsed = &cp
	}
	copied.ParsedJSON = append([]byte(nil), in.ParsedJSON...)
	f.inputs = append(f.inputs, copied)
	return nil
}

func (f *fakeCloudFindingsRecorder) recorded() []CloudFindingsInput {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]CloudFindingsInput(nil), f.inputs...)
}

type fakeCloudRunner struct {
	mu           sync.Mutex
	networkCalls []networkCall
	networkErr   error
	specs        []sandbox.CloudToolRunSpec
	result       sandbox.ToolRunResult
	err          error
}

func (f *fakeCloudRunner) EnsureCloudNetwork(_ context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.networkCalls = append(f.networkCalls, networkCall{EngagementID: engagementID, ProxySecret: proxySecret})
	if f.networkErr != nil {
		return sandbox.NetworkInfo{}, f.networkErr
	}
	return sandbox.NetworkInfo{
		Name:     "pwnix-cloud-" + engagementID,
		ProxyURL: "http://cloud_" + engagementID + ":" + proxySecret + "@rtguard:8080",
	}, nil
}

func (f *fakeCloudRunner) RunCloudTool(_ context.Context, spec sandbox.CloudToolRunSpec) (sandbox.ToolRunResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.specs = append(f.specs, spec)
	return f.result, f.err
}

func (f *fakeCloudRunner) getSpecs() []sandbox.CloudToolRunSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]sandbox.CloudToolRunSpec, len(f.specs))
	copy(out, f.specs)
	return out
}

func (f *fakeCloudRunner) getNetworkCalls() []networkCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]networkCall(nil), f.networkCalls...)
}

func (f *fakeCloudRunner) setResult(res sandbox.ToolRunResult) {
	f.mu.Lock()
	f.result = res
	f.mu.Unlock()
}

func (f *fakeCloudRunner) setError(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

func (f *fakeCloudRunner) setNetworkError(err error) {
	f.mu.Lock()
	f.networkErr = err
	f.mu.Unlock()
}

type cloudHarness struct {
	*harness
	broker   *cloudbroker.Broker
	counter  *countingCloudBackend
	runner   *fakeCloudRunner
	sealer   *secrets.Sealer
	account  *domain.CloudAccount
	cred     *domain.CloudCredential
	settings domain.CloudSettings
}

func newCloudHarness(t *testing.T) *cloudHarness {
	t.Helper()
	h := newHarness(t)
	h.policy.CloudEnabled = true

	sealer, err := secrets.New(bytes.Repeat([]byte{0x66}, 32))
	require.NoError(t, err)
	broker := cloudbroker.NewBroker(h.records, sealer)
	counter := &countingCloudBackend{CredentialBackend: broker.Backend}
	broker.Backend = counter
	runner := &fakeCloudRunner{
		result: sandbox.ToolRunResult{
			ContainerID: "cloud-cid-1",
			ExitCode:    0,
			Stdout:      []byte(`{"provider":"aws","account_ref":"123456789012","findings":[],"resources":[]}`),
		},
	}
	settings := domain.CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{}`),
		CredentialTTLSeconds:  300,
		RateLimit:             domain.CloudRatePolicy{RequestsPerMinute: 120, Burst: 20, MaxConcurrent: 4},
		UpdatedAt:             h.clock.Now(),
	}
	require.NoError(t, h.records.UpsertCloudSettings(h.ctx, settings))
	account, err := broker.AddAccount(h.ctx, domain.CloudAccount{
		ID:           "acct-1",
		EngagementID: testEngagementID,
		Provider:     domain.CloudProviderAWS,
		AccountID:    "123456789012",
		DisplayName:  "Test AWS",
		Regions:      []string{"us-east-1", "us-west-2"},
		Enabled:      true,
	})
	require.NoError(t, err)
	cred, err := broker.AddCredential(h.ctx, cloudbroker.AddCredentialInput{
		EngagementID:   testEngagementID,
		CloudAccountID: account.ID,
		Label:          "test-key",
		CredentialType: cloudbroker.CredentialTypeAWSAccessKey,
		SecretJSON: json.RawMessage(fmt.Sprintf(
			`{"access_key_id":%q,"secret_access_key":%q}`, cloudTestAccessKey, cloudTestSecretKey)),
	})
	require.NoError(t, err)
	h.ex.CloudBroker = broker
	h.ex.CloudRunner = runner
	h.ex.CloudSettings = h.records
	h.ex.CloudFindings = &fakeCloudFindingsRecorder{}
	ch := &cloudHarness{
		harness: h, broker: broker, counter: counter, runner: runner,
		sealer: sealer, account: account, cred: cred, settings: settings,
	}
	ch.resetCounter()
	return ch
}

func (ch *cloudHarness) resetCounter() {
	ch.counter.mu.Lock()
	ch.counter.decrypts = 0
	ch.counter.uses = 0
	ch.counter.mu.Unlock()
}

func (ch *cloudHarness) enableLabCloud(t *testing.T) {
	t.Helper()
	ch.policy.LabProfiles = []string{"lab-cloud"}
	ch.settings.LabCloudEnabled = true
	ch.settings.AllowInsecureLabEndpoints = false
	ch.settings.UpdatedAt = ch.clock.Now()
	require.NoError(t, ch.records.UpsertCloudSettings(ch.ctx, ch.settings))
	require.NoError(t, ch.records.UpsertLabSettings(ch.ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-cloud"},
		EnabledServices:    []string{},
		UpdatedAt:          ch.clock.Now(),
	}))
}

func (ch *cloudHarness) request(approvalID string) ExecuteRequest {
	return ExecuteRequest{
		Engagement:   ch.engagement,
		Policy:       ch.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), ch.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), ch.rateRules...),
		RateSettings: ch.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     "prowler_scan",
		Args: json.RawMessage(fmt.Sprintf(
			`{"cloud_account_id":%q,"credential_ref":%q,"services":["s3"],"region":"us-east-1"}`,
			ch.account.ID, ch.cred.ID)),
		ApprovalID: approvalID,
	}
}

func (ch *cloudHarness) osintRequest(approvalID string) ExecuteRequest {
	return ExecuteRequest{
		Engagement:   ch.engagement,
		Policy:       ch.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), ch.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), ch.rateRules...),
		RateSettings: ch.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     "cloud_enum_scan",
		Args:         json.RawMessage(`{"keyword":"acme-corp"}`),
		ApprovalID:   approvalID,
	}
}

func (ch *cloudHarness) pacuRequest(approvalID, action string) ExecuteRequest {
	return ExecuteRequest{
		Engagement:   ch.engagement,
		Policy:       ch.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), ch.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), ch.rateRules...),
		RateSettings: ch.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     "pacu_action",
		Args: json.RawMessage(fmt.Sprintf(
			`{"cloud_account_id":%q,"credential_ref":%q,"action":%q,"region":"us-east-1"}`,
			ch.account.ID, ch.cred.ID, action)),
		ApprovalID: approvalID,
	}
}

func (ch *cloudHarness) stratusRequest(approvalID string) ExecuteRequest {
	return ExecuteRequest{
		Engagement:   ch.engagement,
		Policy:       ch.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), ch.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), ch.rateRules...),
		RateSettings: ch.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     "stratus_run",
		Args: json.RawMessage(fmt.Sprintf(
			`{"cloud_account_id":%q,"credential_ref":%q,"technique_id":"aws.defense-evasion.cloudtrail-stop","region":"us-east-1"}`,
			ch.account.ID, ch.cred.ID)),
		ApprovalID: approvalID,
	}
}

func (ch *cloudHarness) eventsByKind(t *testing.T, kind string) []domain.Event {
	t.Helper()
	rows, err := ch.records.DB().QueryContext(ch.ctx, `SELECT payload_json, kind FROM events WHERE kind=? ORDER BY seq`, kind)
	require.NoError(t, err)
	defer rows.Close()
	var out []domain.Event
	for rows.Next() {
		var payload, k string
		require.NoError(t, rows.Scan(&payload, &k))
		out = append(out, domain.Event{Kind: k, PayloadJSON: payload})
	}
	require.NoError(t, rows.Err())
	return out
}

func (ch *cloudHarness) assertNoSecretLeak(t *testing.T, extraSecrets ...string) {
	t.Helper()
	tokens := append([]string{cloudTestAccessKey, cloudTestSecretKey}, extraSecrets...)
	check := func(label, s string) {
		for _, token := range tokens {
			if token == "" {
				continue
			}
			require.NotContains(t, s, token, "%s leaked a cloud credential", label)
		}
	}
	var proposed, description string
	rows, err := ch.records.DB().QueryContext(ch.ctx, `SELECT proposed_action_json, description FROM approvals`)
	require.NoError(t, err)
	for rows.Next() {
		require.NoError(t, rows.Scan(&proposed, &description))
		check("approval proposed_action_json", proposed)
		check("approval description", description)
	}
	require.NoError(t, rows.Err())
	rows.Close()

	rows, err = ch.records.DB().QueryContext(ch.ctx, `SELECT args_json, normalized_argv_json, scope_check_json FROM tool_invocations`)
	require.NoError(t, err)
	for rows.Next() {
		var args, argv, scope string
		require.NoError(t, rows.Scan(&args, &argv, &scope))
		check("invocation args", args)
		check("invocation argv", argv)
		check("invocation scope", scope)
	}
	require.NoError(t, rows.Err())
	rows.Close()

	rows, err = ch.records.DB().QueryContext(ch.ctx, `SELECT payload_json FROM events`)
	require.NoError(t, err)
	for rows.Next() {
		var payload string
		require.NoError(t, rows.Scan(&payload))
		check("event payload", payload)
	}
	require.NoError(t, rows.Err())
	rows.Close()

	require.NoError(t, filepath.WalkDir(ch.artifactsDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, readErr := os.ReadFile(p)
		if readErr != nil {
			return readErr
		}
		check("artifact "+p, string(data))
		return nil
	}))
}

func TestM7CloudApprovalPreviewAndHashBinding(t *testing.T) {
	ch := newCloudHarness(t)
	req := ch.request("")
	_, err := ch.ex.Execute(ch.ctx, req)
	require.Error(t, err)
	var are *ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	approval := are.Approval
	require.Equal(t, domain.ApprovalPending, approval.Status)
	require.Len(t, approval.InvocationHash, 64)
	require.NotEmpty(t, approval.InvocationHash)

	decrypts, uses := ch.counter.counts()
	require.Zero(t, decrypts, "approval request must not decrypt")
	require.Zero(t, uses, "approval request must not write credential uses")
	require.Empty(t, ch.runner.getSpecs())
	require.Empty(t, ch.runner.getNetworkCalls())
	require.Empty(t, ch.guard.getSnapshots())

	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(approval.ProposedActionJSON), &proposed))
	require.Equal(t, "prowler_scan", proposed["tool"])
	require.Equal(t, "pwnix-cloud-tools:local", proposed["image"])
	require.Equal(t, "sha256:runtime-image", proposed["image_id"])
	require.Equal(t, "cloud", proposed["network_mode"])
	require.Equal(t, "cloud_read", proposed["approval_class"])
	require.Equal(t, "medium", proposed["risk"])
	require.Equal(t, "aws", proposed["cloud_provider"])
	require.Equal(t, "123456789012", proposed["cloud_provider_account_id"])
	require.Equal(t, "acct-1", proposed["cloud_account_id"])
	require.Equal(t, "us-east-1", proposed["region"])
	require.Equal(t, "https://sts.amazonaws.com", proposed["endpoint"])
	require.Equal(t, ch.cred.ID, proposed["credential_ref"])
	require.Equal(t, cloudbroker.SecretMasked, proposed["credential_masked"])
	require.Equal(t, true, proposed["credential_secret_set"])
	require.Equal(t, cloudbroker.SecretMasked, proposed["secret_masked"])
	require.Equal(t, true, proposed["secret_set"])
	require.NotEmpty(t, ch.sb.getEnsureImageRefs())
	for _, ref := range ch.sb.getEnsureImageRefs() {
		require.Equal(t, "pwnix-cloud-tools:local", ref)
	}
	rate, ok := proposed["cloud_rate_policy"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, float64(120), rate["requests_per_minute"])
	require.Equal(t, float64(20), rate["burst"])
	require.Equal(t, float64(4), rate["max_concurrent"])
	require.Contains(t, proposed["proxy_hosts"], "sts.amazonaws.com")
	argv, ok := proposed["argv"].([]any)
	require.True(t, ok)
	require.Equal(t, []any{
		"/usr/local/bin/pwnix-prowler",
		"--provider", "aws",
		"--account-id", "123456789012",
		"--account-ref", "acct-1",
		"--region", "us-east-1",
		"--endpoint", "https://sts.amazonaws.com",
		"--profile", "pwnix-cloud",
		"--output=json",
		"--services", "s3",
	}, argv)
	require.NotContains(t, approval.ProposedActionJSON, cloudTestAccessKey)
	require.NotContains(t, approval.ProposedActionJSON, cloudTestSecretKey)
	require.NotContains(t, approval.ProposedActionJSON, "proxy-secret")
	require.NotContains(t, approval.ProposedActionJSON, "proxy-url")

	// Hash binding tamper sensitivity: every context/credential/image/argv/
	// effective-policy/rate field changes the canonical approval hash.
	preview := &cloudbroker.ScopePreview{
		ResolvedCloudContext: cloudbroker.ResolvedCloudContext{
			CloudAccountID:    "acct-1",
			Provider:          domain.CloudProviderAWS,
			ProviderAccountID: "123456789012",
			Regions:           []string{"us-east-1", "us-west-2"},
			Region:            "us-east-1",
			Endpoint:          "https://sts.amazonaws.com",
			CredentialID:      ch.cred.ID,
			CredentialType:    cloudbroker.CredentialTypeAWSAccessKey,
			SecretSet:         true,
			ReadOnly:          false,
			AllowedActions:    []string{"cloud_read", "cloud_write"},
		},
		RatePolicy: ch.settings.RateLimit,
	}
	m, ok := toolcatalog.Get("prowler_scan")
	require.True(t, ok)
	argsObj := map[string]any{
		"cloud_account_id": "acct-1", "credential_ref": ch.cred.ID,
		"services": []any{"s3"}, "region": "us-east-1",
	}
	effective, err := toolcatalog.ActionPolicyForManifest(m, argsObj)
	require.NoError(t, err)
	baseInput := cloudApprovalBindingInput{
		EngagementID:        testEngagementID,
		RunID:               testRunID,
		NodeID:              testNodeID,
		Manifest:            m,
		Effective:           effective,
		CanonicalArgs:       `{"cloud_account_id":"acct-1","credential_ref":"` + ch.cred.ID + `","region":"us-east-1","services":["s3"]}`,
		ArgsObj:             argsObj,
		Argv:                []string{"/usr/local/bin/pwnix-prowler", "--provider", "aws"},
		ImageRef:            "pwnix-cloud-tools:local",
		ImageDigest:         "sha256:runtime-image",
		Preview:             preview,
		CredentialVersion:   "1",
		CredentialUpdatedAt: "2026-12-17T12:00:00Z",
		CredentialType:      cloudbroker.CredentialTypeAWSAccessKey,
		Purpose:             "cloud_tool:prowler_scan",
		RatePolicy:          ch.settings.RateLimit,
		ProxyHosts:          []string{"sts.amazonaws.com"},
	}
	baseHash, err := computeCloudApprovalHash(baseInput)
	require.NoError(t, err)
	require.Len(t, baseHash, 64)
	again, err := computeCloudApprovalHash(baseInput)
	require.NoError(t, err)
	require.Equal(t, baseHash, again)

	mutators := map[string]func(*cloudApprovalBindingInput){
		"engagement":    func(in *cloudApprovalBindingInput) { in.EngagementID = "eng-2" },
		"run":           func(in *cloudApprovalBindingInput) { in.RunID = "run-2" },
		"node":          func(in *cloudApprovalBindingInput) { in.NodeID = "node-2" },
		"tool":          func(in *cloudApprovalBindingInput) { in.Manifest.Name = "scoutsuite_scan" },
		"args":          func(in *cloudApprovalBindingInput) { in.CanonicalArgs = `{"cloud_account_id":"acct-1"}` },
		"action_policy": func(in *cloudApprovalBindingInput) { in.Effective.ApprovalClass = "cloud_write" },
		"lab_policy": func(in *cloudApprovalBindingInput) {
			in.Effective.LabProfile = "lab-cloud"
			in.Effective.LabOnly = true
		},
		"provider": func(in *cloudApprovalBindingInput) {
			copyP := *in.Preview
			copyP.Provider = domain.CloudProviderGCP
			in.Preview = &copyP
		},
		"provider_account_id": func(in *cloudApprovalBindingInput) {
			copyP := *in.Preview
			copyP.ProviderAccountID = "999999999999"
			in.Preview = &copyP
		},
		"cloud_account_id": func(in *cloudApprovalBindingInput) {
			copyP := *in.Preview
			copyP.CloudAccountID = "acct-2"
			in.Preview = &copyP
		},
		"region": func(in *cloudApprovalBindingInput) {
			copyP := *in.Preview
			copyP.Region = "us-west-2"
			in.Preview = &copyP
		},
		"endpoint": func(in *cloudApprovalBindingInput) {
			copyP := *in.Preview
			copyP.Endpoint = "https://iam.amazonaws.com"
			in.Preview = &copyP
		},
		"credential_ref": func(in *cloudApprovalBindingInput) {
			copyP := *in.Preview
			copyP.CredentialID = "cred-2"
			in.Preview = &copyP
			in.CredentialVersion = "2"
		},
		"credential_version":    func(in *cloudApprovalBindingInput) { in.CredentialVersion = "2" },
		"credential_updated_at": func(in *cloudApprovalBindingInput) { in.CredentialUpdatedAt = "2026-12-18T00:00:00Z" },
		"argv": func(in *cloudApprovalBindingInput) {
			in.Argv = []string{"/usr/local/bin/pwnix-prowler", "--output=json"}
		},
		"image_ref":    func(in *cloudApprovalBindingInput) { in.ImageRef = "pwnix-cloud-scoutsuite:local" },
		"image_digest": func(in *cloudApprovalBindingInput) { in.ImageDigest = "sha256:other" },
		"rate_policy":  func(in *cloudApprovalBindingInput) { in.RatePolicy.Burst = 21 },
		"proxy_hosts":  func(in *cloudApprovalBindingInput) { in.ProxyHosts = []string{"iam.amazonaws.com"} },
		"read_only_scope": func(in *cloudApprovalBindingInput) {
			copyP := *in.Preview
			copyP.ReadOnly = true
			copyP.AllowedActions = []string{"cloud_read"}
			in.Preview = &copyP
		},
	}
	for name, mutate := range mutators {
		t.Run("hash/"+name, func(t *testing.T) {
			mutated := baseInput
			if mutated.Preview != nil {
				copyP := *mutated.Preview
				mutated.Preview = &copyP
			}
			mutate(&mutated)
			h, err := computeCloudApprovalHash(mutated)
			require.NoError(t, err)
			require.NotEqual(t, baseHash, h)
		})
	}

	// Verify against the M6 canonical helper explicitly for the same binding.
	want, err := approvalhash.Compute(approvalhash.Binding{
		EngagementID:    baseInput.EngagementID,
		ToolName:        baseInput.Manifest.Name,
		ValidatedArgs:   json.RawMessage(baseInput.CanonicalArgs),
		EffectivePolicy: baseInput.Effective,
		ImageRef:        baseInput.ImageRef,
		ImageDigest:     baseInput.ImageDigest,
		NetworkMode:     baseInput.Effective.NetworkMode,
		CredentialScope: preview.CredentialID,
		AccountScope:    preview.CloudAccountID,
		Extra: map[string]string{
			"run_id":                "run-1",
			"node_id":               "node-1",
			"argv":                  strings.Join(baseInput.Argv, "\x00"),
			"credential_version":    "1",
			"credential_updated_at": "2026-12-17T12:00:00Z",
			"credential_type":       cloudbroker.CredentialTypeAWSAccessKey,
			"cloud_rate_policy":     `{"requests_per_minute":120,"burst":20,"max_concurrent":4}`,
			"proxy_hosts":           "sts.amazonaws.com",
			"purpose":               "cloud_tool:prowler_scan",
			"provider":              "aws",
			"provider_account_id":   "123456789012",
			"cloud_account_id":      "acct-1",
			"region":                "us-east-1",
			"regions":               "us-east-1,us-west-2",
			"endpoint":              "https://sts.amazonaws.com",
			"credential_ref":        ch.cred.ID,
			"lab_cloud_required":    "false",
			"read_only":             "false",
			"allowed_actions":       "cloud_read,cloud_write",
			"projects":              "",
			"scopes":                "",
		},
	})
	require.NoError(t, err)
	// baseInput has no action/technique selector, so ActionRefs is nil in both.
	require.Equal(t, baseHash, want)
}

func TestM7CloudApprovalFlowSingleUseAndPostStartInjection(t *testing.T) {
	ch := newCloudHarness(t)
	req := ch.request("")
	_, err := ch.ex.Execute(ch.ctx, req)
	require.Error(t, err)
	var are *ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	decrypts, uses := ch.counter.counts()
	require.Zero(t, decrypts)
	require.Zero(t, uses)
	ch.approve(are.ApprovalID)

	// Output deliberately echoes credential material; the executor and parser
	// redact before artifact storage/parser/snippet.
	ch.runner.setResult(sandbox.ToolRunResult{
		ContainerID: "cloud-cid-1",
		ExitCode:    0,
		Stdout: []byte(fmt.Sprintf(
			`{"provider":"aws","account_ref":"123456789012","findings":[{"id":"f1","title":"leak %s %s","severity":"high","status":"FAIL","service":"s3","resource":"arn:aws:s3:::acme"}],"resources":[]}`,
			cloudTestAccessKey, cloudTestSecretKey)),
		Duration: 100 * time.Millisecond,
	})
	req.ApprovalID = are.ApprovalID
	res, err := ch.ex.Execute(ch.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Equal(t, are.Approval.ToolInvocationID, res.Invocation.ID)
	require.Equal(t, are.ApprovalID, res.Invocation.ApprovalID)
	require.NotContains(t, res.Output, cloudTestAccessKey)
	require.NotContains(t, res.Output, cloudTestSecretKey)
	require.Contains(t, res.Output, "[REDACTED]")

	decrypts, uses = ch.counter.counts()
	require.Equal(t, 1, decrypts, "approved execution decrypts exactly once")
	require.Equal(t, 1, uses, "approved execution records exactly one credential use")
	useRows, err := ch.records.ListCloudCredentialUses(ch.ctx, ch.cred.ID)
	require.NoError(t, err)
	require.Len(t, useRows, 1)
	require.Equal(t, testRunID, useRows[0].RunID)
	require.Equal(t, res.Invocation.ID, useRows[0].ToolInvocationID)
	require.Equal(t, "cloud_tool:prowler_scan", useRows[0].Purpose)
	require.Equal(t, ch.account.ID, useRows[0].CloudAccountID)

	usedEvents := ch.eventsByKind(t, "cloud_credential_used")
	require.Len(t, usedEvents, 1)
	var usedPayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(usedEvents[0].PayloadJSON), &usedPayload))
	require.Equal(t, ch.cred.ID, usedPayload["credential_id"])
	require.Equal(t, ch.account.ID, usedPayload["cloud_account_id"])
	require.Equal(t, "prowler_scan", usedPayload["tool"])
	require.Equal(t, res.Invocation.ID, usedPayload["invocation_id"])
	require.Equal(t, "cloud_tool:prowler_scan", usedPayload["purpose"])

	// Guard snapshot: Cloud profile only, custom cloud rate settings, scoped to
	// resolved endpoint, distinct proxy secret, no target/research rules.
	snapshots := ch.guard.getSnapshots()
	require.NotEmpty(t, snapshots)
	snap := snapshots[len(snapshots)-1]
	require.Empty(t, snap.Engagements)
	require.Empty(t, snap.Research)
	require.Empty(t, snap.CloudOSINT)
	cloudGuard, ok := snap.Cloud[testEngagementID]
	require.True(t, ok)
	require.NotEqual(t, "proxy-secret-"+testEngagementID, cloudGuard.ProxySecret)
	require.NotEmpty(t, cloudGuard.ProxySecret)
	require.Equal(t, []rtguard.ScopeRule{{
		Type: "domain", Value: "sts.amazonaws.com", Ports: "443",
	}}, cloudGuard.ScopeRules)
	require.Equal(t, 120, cloudGuard.RateSettings.DefaultRequestsPerMinute)
	require.Equal(t, 20, cloudGuard.RateSettings.DefaultBurst)
	require.Equal(t, 4, cloudGuard.RateSettings.DefaultMaxConcurrent)
	require.Empty(t, cloudGuard.RateRules)

	netCalls := ch.runner.getNetworkCalls()
	require.Len(t, netCalls, 1)
	require.Equal(t, testEngagementID, netCalls[0].EngagementID)
	require.Equal(t, cloudGuard.ProxySecret, netCalls[0].ProxySecret)

	specs := ch.runner.getSpecs()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.Equal(t, testEngagementID, spec.EngagementID)
	require.Equal(t, testRunID, spec.RunID)
	require.Equal(t, res.Invocation.ID, spec.ToolInvocationID)
	require.Equal(t, "pwnix-cloud-tools:local", spec.Image)
	require.Equal(t, "pwnix-cloud-"+testEngagementID, spec.CloudNetwork)
	require.Equal(t, []string{"sts.amazonaws.com"}, spec.ProxyHosts)
	require.Equal(t, []string{"/work/out"}, spec.CollectFiles)
	require.Equal(t, []string{
		"/usr/local/bin/pwnix-prowler",
		"--provider", "aws",
		"--account-id", "123456789012",
		"--account-ref", "acct-1",
		"--region", "us-east-1",
		"--endpoint", "https://sts.amazonaws.com",
		"--profile", "pwnix-cloud",
		"--output=json",
		"--services", "s3",
	}, spec.Cmd)
	require.Equal(t, map[string]string{
		"AWS_SHARED_CREDENTIALS_FILE": "/run/pwnix-cloud/credentials",
		"AWS_CONFIG_FILE":             "/run/pwnix-cloud/config",
		"AWS_PROFILE":                 "pwnix-cloud",
		"AWS_EC2_METADATA_DISABLED":   "true",
	}, spec.Env)
	for _, v := range spec.Env {
		require.NotContains(t, v, cloudTestAccessKey)
		require.NotContains(t, v, cloudTestSecretKey)
		require.NotContains(t, v, "proxy")
	}
	for _, arg := range spec.Cmd {
		require.NotContains(t, arg, cloudTestAccessKey)
		require.NotContains(t, arg, cloudTestSecretKey)
		require.NotContains(t, arg, cloudGuard.ProxySecret)
	}
	require.Len(t, spec.SecretFiles, 3)
	byPath := map[string]sandbox.CloudSecretFile{}
	for _, f := range spec.SecretFiles {
		byPath[f.Path] = f
		require.Equal(t, sandbox.SandboxFileUID, f.UID)
		require.Equal(t, sandbox.SandboxFileGID, f.GID)
		require.Contains(t, []int64{sandbox.CredentialFileMode, sandbox.ReadOnlyFileMode}, f.Mode)
	}
	credFile, ok := byPath["/run/pwnix-cloud/credentials"]
	require.True(t, ok)
	require.Contains(t, string(credFile.Data), cloudTestSecretKey)
	require.Equal(t, int64(0o400), credFile.Mode)
	configFile, ok := byPath["/run/pwnix-cloud/config"]
	require.True(t, ok)
	require.Equal(t, int64(0o400), configFile.Mode)
	proxyFile, ok := byPath["/run/pwnix-cloud/proxy-url"]
	require.True(t, ok)
	require.Equal(t, int64(0o400), proxyFile.Mode)
	require.Contains(t, string(proxyFile.Data), "cloud_"+testEngagementID+":")
	require.Contains(t, string(proxyFile.Data), cloudGuard.ProxySecret)

	// Single use: reusing the approval fails and causes no extra decrypt/use/run.
	_, err = ch.ex.Execute(ch.ctx, req)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	decrypts, uses = ch.counter.counts()
	require.Equal(t, 1, decrypts)
	require.Equal(t, 1, uses)
	require.Len(t, ch.runner.getSpecs(), 1)

	ch.assertNoSecretLeak(t, cloudGuard.ProxySecret)
}

func TestM7CloudCollectedFilesParsedAndStoredAsUntrusted(t *testing.T) {
	ch := newCloudHarness(t)
	req := ch.request("")
	_, err := ch.ex.Execute(ch.ctx, req)
	require.Error(t, err)
	var are *ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	ch.approve(are.ApprovalID)
	req.ApprovalID = are.ApprovalID

	fileJSON := []byte(`{"provider":"aws","account_ref":"123456789012","findings":[{"id":"f1","title":"collected","severity":"high","status":"FAIL","service":"s3","resource":"arn:aws:s3:::acme"}],"resources":[]}`)
	ch.runner.setResult(sandbox.ToolRunResult{
		ContainerID: "cloud-cid-1",
		ExitCode:    0,
		Stdout:      []byte("noise that should be ignored when files parse"),
		CollectedFiles: []sandbox.CollectedFile{
			{Path: "/work/out/prowler.ocsf.json", Data: fileJSON},
		},
	})
	res, err := ch.ex.Execute(ch.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)

	var parsed CloudNormalizedOutput
	require.NoError(t, json.Unmarshal([]byte(res.Output), &parsed))
	require.Equal(t, "prowler-json", parsed.Tool)
	require.Len(t, parsed.Findings, 1)
	require.Equal(t, "collected", parsed.Findings[0].Title)
	require.NotContains(t, res.Output, "noise that should be ignored")

	var collectedArt *domain.Artifact
	for i := range res.Artifacts {
		if res.Artifacts[i].Provenance == "tool:prowler_scan:out:prowler.ocsf.json" {
			collectedArt = &res.Artifacts[i]
			break
		}
	}
	require.NotNil(t, collectedArt, "collected cloud file must be persisted")
	require.Equal(t, domain.ArtifactUntrusted, collectedArt.Trust)
	data, _, err := ch.art.Read(ch.ctx, collectedArt.ID, 0)
	require.NoError(t, err)
	require.JSONEq(t, string(fileJSON), string(data))
}

func TestM7CloudLeaseEnvProjectValidation(t *testing.T) {
	require.NoError(t, validateCloudLeaseEnv(map[string]string{"GOOGLE_CLOUD_PROJECT": "proj-1.example:dev"}))
	for _, bad := range []string{"", " proj", "proj id", "-proj", strings.Repeat("a", 129)} {
		err := validateCloudLeaseEnv(map[string]string{"GOOGLE_CLOUD_PROJECT": bad})
		require.Error(t, err, "value %q must be rejected", bad)
	}
}

func TestM7CloudUnapprovedAndDeniedZeroDecryptUse(t *testing.T) {
	t.Run("missing approval", func(t *testing.T) {
		ch := newCloudHarness(t)
		req := ch.request("does-not-exist")
		_, err := ch.ex.Execute(ch.ctx, req)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
		require.Empty(t, ch.runner.getSpecs())
		require.Empty(t, ch.runner.getNetworkCalls())
	})
	t.Run("pending approval", func(t *testing.T) {
		ch := newCloudHarness(t)
		req := ch.request("")
		_, err := ch.ex.Execute(ch.ctx, req)
		var are *ApprovalRequiredError
		require.ErrorAs(t, err, &are)
		_, err = ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
		require.Empty(t, ch.runner.getSpecs())
	})
	t.Run("denied approval", func(t *testing.T) {
		ch := newCloudHarness(t)
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		var are *ApprovalRequiredError
		require.ErrorAs(t, err, &are)
		require.NoError(t, ch.records.DecideApproval(ch.ctx, are.ApprovalID, domain.ApprovalDenied, "no", ch.clock.Now()))
		_, err = ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
		require.Empty(t, ch.runner.getSpecs())
	})
	t.Run("expired approval", func(t *testing.T) {
		ch := newCloudHarness(t)
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		var are *ApprovalRequiredError
		require.ErrorAs(t, err, &are)
		ch.approve(are.ApprovalID)
		ch.clock.Set(are.Approval.ExpiresAt)
		_, err = ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Contains(t, err.Error(), "expired")
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
	})
	t.Run("args hash mismatch", func(t *testing.T) {
		ch := newCloudHarness(t)
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		var are *ApprovalRequiredError
		require.ErrorAs(t, err, &are)
		ch.approve(are.ApprovalID)
		changed := ch.request(are.ApprovalID)
		changed.Args = json.RawMessage(fmt.Sprintf(
			`{"cloud_account_id":%q,"credential_ref":%q,"services":["iam"],"region":"us-east-1"}`,
			ch.account.ID, ch.cred.ID))
		_, err = ch.ex.Execute(ch.ctx, changed)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
		require.Empty(t, ch.runner.getSpecs())
	})
	t.Run("credential ref change hash mismatch", func(t *testing.T) {
		ch := newCloudHarness(t)
		cred2, err := ch.broker.AddCredential(ch.ctx, cloudbroker.AddCredentialInput{
			EngagementID: testEngagementID, CloudAccountID: ch.account.ID,
			Label: "second", CredentialType: cloudbroker.CredentialTypeAWSAccessKey,
			SecretJSON: json.RawMessage(fmt.Sprintf(
				`{"access_key_id":%q,"secret_access_key":%q}`, cloudTestAccessKey, cloudTestSecretKey)),
		})
		require.NoError(t, err)
		_, err = ch.ex.Execute(ch.ctx, ch.request(""))
		var are *ApprovalRequiredError
		require.ErrorAs(t, err, &are)
		ch.approve(are.ApprovalID)
		changed := ch.request(are.ApprovalID)
		changed.Args = json.RawMessage(fmt.Sprintf(
			`{"cloud_account_id":%q,"credential_ref":%q,"services":["s3"],"region":"us-east-1"}`,
			ch.account.ID, cred2.ID))
		_, err = ch.ex.Execute(ch.ctx, changed)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
	})
	t.Run("endpoint change hash mismatch", func(t *testing.T) {
		ch := newCloudHarness(t)
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		var are *ApprovalRequiredError
		require.ErrorAs(t, err, &are)
		ch.approve(are.ApprovalID)
		settings := ch.settings
		settings.EndpointAllowlistJSON = json.RawMessage(`{"aws":["https://iam.amazonaws.com"]}`)
		require.NoError(t, ch.records.UpsertCloudSettings(ch.ctx, settings))
		_, err = ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
	})
	t.Run("credential updated_at hash mismatch", func(t *testing.T) {
		ch := newCloudHarness(t)
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		var are *ApprovalRequiredError
		require.ErrorAs(t, err, &are)
		ch.approve(are.ApprovalID)
		newTime := ch.clock.Now().Add(time.Minute).UTC().Format("2006-01-02T15:04:05.000000000Z")
		_, err = ch.records.DB().ExecContext(ch.ctx, `UPDATE cloud_credentials SET updated_at=? WHERE id=?`, newTime, ch.cred.ID)
		require.NoError(t, err)
		_, err = ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
	})
	t.Run("policy disabled engagement", func(t *testing.T) {
		ch := newCloudHarness(t)
		ch.policy.CloudEnabled = false
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		require.ErrorIs(t, err, ErrDenied)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
		events := ch.eventsByKind(t, "cloud_scope_denied")
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, "policy_denied")
	})
	t.Run("endpoint denied before approval", func(t *testing.T) {
		ch := newCloudHarness(t)
		settings := ch.settings
		settings.EndpointAllowlistJSON = json.RawMessage(`{"aws":[]}`)
		require.NoError(t, ch.records.UpsertCloudSettings(ch.ctx, settings))
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		require.ErrorIs(t, err, ErrDenied)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
		require.Empty(t, ch.runner.getSpecs())
		events := ch.eventsByKind(t, "cloud_scope_denied")
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, "cloud_endpoint_denied")
	})
	t.Run("revoked credential denied before approval", func(t *testing.T) {
		ch := newCloudHarness(t)
		require.NoError(t, ch.broker.RevokeCredential(ch.ctx, testEngagementID, ch.cred.ID))
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		require.ErrorIs(t, err, ErrDenied)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
		events := ch.eventsByKind(t, "cloud_credential_denied")
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, "cloud_credential_unavailable")
	})
	t.Run("image unavailable", func(t *testing.T) {
		ch := newCloudHarness(t)
		ch.sb.setEnsureImageError(errors.New("image boom"))
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		require.ErrorIs(t, err, ErrDenied)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
		events := ch.eventsByKind(t, "cloud_scope_denied")
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, "cloud_image_unavailable")
	})
	t.Run("cloud settings unavailable", func(t *testing.T) {
		ch := newCloudHarness(t)
		ch.ex.CloudSettings = failingCloudSettingsReader{}
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		require.ErrorIs(t, err, ErrDenied)
		events := ch.eventsByKind(t, "cloud_scope_denied")
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, "cloud_settings_unavailable")
	})
	t.Run("network unavailable after approval consumes without decrypt", func(t *testing.T) {
		ch := newCloudHarness(t)
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		var are *ApprovalRequiredError
		require.ErrorAs(t, err, &are)
		ch.approve(are.ApprovalID)
		ch.runner.setNetworkError(errors.New("network boom"))
		_, err = ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
		require.ErrorIs(t, err, ErrDenied)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
		require.Empty(t, ch.runner.getSpecs())
		events := ch.eventsByKind(t, "cloud_scope_denied")
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, "cloud_network_unavailable")
		// Approval remains consumed: retry even after network recovers is invalid.
		ch.runner.setNetworkError(nil)
		_, err = ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
	})
	t.Run("guard push failure after approval consumes without decrypt", func(t *testing.T) {
		ch := newCloudHarness(t)
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		var are *ApprovalRequiredError
		require.ErrorAs(t, err, &are)
		ch.approve(are.ApprovalID)
		ch.guard.setError(errors.New("guard boom"))
		_, err = ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
		require.ErrorIs(t, err, ErrDenied)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
		require.Empty(t, ch.runner.getSpecs())
	})
}

type failingCloudSettingsReader struct{}

func (failingCloudSettingsReader) GetCloudSettings(context.Context) (*domain.CloudSettings, error) {
	return nil, errors.New("settings read failure")
}

func TestM7CloudLeaseFailureConsumesApprovalWithoutContainer(t *testing.T) {
	ch := newCloudHarness(t)
	_, err := ch.ex.Execute(ch.ctx, ch.request(""))
	var are *ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	ch.approve(are.ApprovalID)
	ch.counter.setFailDecrypt(true)
	_, err = ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDenied)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	decrypts, uses := ch.counter.counts()
	require.Equal(t, 1, decrypts, "lease resolution attempted once")
	require.Zero(t, uses, "failed lease must not record a use")
	require.Empty(t, ch.runner.getSpecs(), "lease failure must not create/run a container")
	events := ch.eventsByKind(t, "cloud_credential_denied")
	require.NotEmpty(t, events)
	require.Contains(t, events[len(events)-1].PayloadJSON, "lease_resolution_failed")
	require.Empty(t, ch.eventsByKind(t, "cloud_credential_used"))

	// Approval remains consumed after lease failure.
	ch.counter.setFailDecrypt(false)
	_, err = ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
	require.ErrorIs(t, err, ErrApprovalInvalid)
	decrypts, uses = ch.counter.counts()
	require.Equal(t, 1, decrypts)
	require.Zero(t, uses)
	require.Empty(t, ch.runner.getSpecs())
	invs, err := ch.records.ListToolInvocationsByRun(ch.ctx, testRunID)
	require.NoError(t, err)
	require.Len(t, invs, 1)
	require.Equal(t, domain.InvocationFailed, invs[0].Status)
}

func TestM7CloudOSINTFlowAndGuardIsolation(t *testing.T) {
	ch := newCloudHarness(t)
	ch.runner.setResult(sandbox.ToolRunResult{
		ContainerID: "cloud-osint-cid",
		ExitCode:    0,
		Stdout:      []byte(`{"provider":"aws","name":"acme-logs","url":"https://acme-logs.s3.amazonaws.com"}` + "\n"),
		Duration:    50 * time.Millisecond,
	})
	_, err := ch.ex.Execute(ch.ctx, ch.osintRequest(""))
	var are *ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
	require.Equal(t, "cloud_osint", proposed["class"])
	require.Equal(t, "research", proposed["network_mode"])
	require.Equal(t, []any{"/usr/local/bin/pwnix-cloud-enum", "--keyword", "acme-corp", "--output=json"}, proposed["argv"])
	require.Equal(t, "cloud_read", proposed["approval_class"])
	require.NotContains(t, proposed, "credential_masked")
	require.Contains(t, proposed, "cloud_rate_policy")
	require.Contains(t, proposed["proxy_hosts"], "*.s3.amazonaws.com")
	decrypts, uses := ch.counter.counts()
	require.Zero(t, decrypts)
	require.Zero(t, uses)

	ch.approve(are.ApprovalID)
	res, err := ch.ex.Execute(ch.ctx, ch.osintRequest(are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.NotEmpty(t, res.Output)

	snapshots := ch.guard.getSnapshots()
	require.NotEmpty(t, snapshots)
	snap := snapshots[len(snapshots)-1]
	require.Contains(t, snap.CloudOSINT, testEngagementID)
	require.NotContains(t, snap.Cloud, testEngagementID)
	osintGuard := snap.CloudOSINT[testEngagementID]
	require.NotEmpty(t, osintGuard.ProxySecret)
	require.NotEqual(t, deriveCloudProxySecret(testEngagementID, "proxy-secret-"+testEngagementID), osintGuard.ProxySecret)
	require.Equal(t, 120, osintGuard.RateSettings.DefaultRequestsPerMinute)
	require.Equal(t, 20, osintGuard.RateSettings.DefaultBurst)
	require.Equal(t, 4, osintGuard.RateSettings.DefaultMaxConcurrent)
	values := map[string]bool{}
	for _, rule := range osintGuard.ScopeRules {
		values[rule.Value] = true
	}
	for _, host := range []string{
		"s3.amazonaws.com", "blob.core.windows.net", "storage.googleapis.com",
		"digitaloceanspaces.com", "cloudflarestorage.com",
	} {
		require.True(t, values[host], "CloudOSINT allowlist must include %s", host)
	}
	require.False(t, values["example.com"])
	require.Len(t, osintGuard.ScopeRules, 5)

	specs := ch.runner.getSpecs()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.Empty(t, spec.Env)
	require.Equal(t, cloudtoolsResearchHosts(), spec.ProxyHosts)
	require.Equal(t, []string{"/usr/local/bin/pwnix-cloud-enum", "--keyword", "acme-corp", "--output=json"}, spec.Cmd)
	require.Len(t, spec.SecretFiles, 1)
	require.Equal(t, "/run/pwnix-cloud/proxy-url", spec.SecretFiles[0].Path)
	require.Contains(t, string(spec.SecretFiles[0].Data), "cloud_osint_"+testEngagementID+":")
	require.Equal(t, sandbox.GuardProxyURL(rtguard.CloudOSINTPrincipal(testEngagementID), osintGuard.ProxySecret), string(spec.SecretFiles[0].Data))
	require.Empty(t, ch.eventsByKind(t, "cloud_credential_used"))
	decrypts, uses = ch.counter.counts()
	require.Zero(t, decrypts)
	require.Zero(t, uses)
}

func cloudtoolsResearchHosts() []string {
	return []string{
		"s3.amazonaws.com", "*.s3.amazonaws.com",
		"blob.core.windows.net", "*.blob.core.windows.net",
		"storage.googleapis.com", "*.storage.googleapis.com",
		"digitaloceanspaces.com", "*.digitaloceanspaces.com",
		"cloudflarestorage.com", "*.cloudflarestorage.com",
	}
}

func TestM7CloudLabProfileAndSettingsGates(t *testing.T) {
	t.Run("pacu mutating denied without lab profile in engagement policy", func(t *testing.T) {
		ch := newCloudHarness(t)
		_, err := ch.ex.Execute(ch.ctx, ch.pacuRequest("", "iam_backdoor_users_keys"))
		require.ErrorIs(t, err, ErrDenied)
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
		events := ch.eventsByKind(t, "cloud_scope_denied")
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, "policy_denied")
	})
	t.Run("pacu mutating denied when global lab settings missing profile", func(t *testing.T) {
		ch := newCloudHarness(t)
		ch.policy.LabProfiles = []string{"lab-cloud"}
		ch.settings.LabCloudEnabled = true
		require.NoError(t, ch.records.UpsertCloudSettings(ch.ctx, ch.settings))
		// AllowedLabProfiles default [] -> fail closed.
		_, err := ch.ex.Execute(ch.ctx, ch.pacuRequest("", "iam_backdoor_users_keys"))
		require.ErrorIs(t, err, ErrDenied)
		events := ch.eventsByKind(t, "cloud_scope_denied")
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, "lab_profile_not_enabled_globally")
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
	})
	t.Run("pacu mutating denied when cloud lab_cloud_enabled false", func(t *testing.T) {
		ch := newCloudHarness(t)
		ch.policy.LabProfiles = []string{"lab-cloud"}
		ch.settings.LabCloudEnabled = false
		require.NoError(t, ch.records.UpsertCloudSettings(ch.ctx, ch.settings))
		require.NoError(t, ch.records.UpsertLabSettings(ch.ctx, domain.LabSettings{
			AllowedLabProfiles: []string{"lab-cloud"}, UpdatedAt: ch.clock.Now(),
		}))
		_, err := ch.ex.Execute(ch.ctx, ch.pacuRequest("", "iam_backdoor_users_keys"))
		require.ErrorIs(t, err, ErrDenied)
		events := ch.eventsByKind(t, "cloud_scope_denied")
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, "lab_cloud_disabled")
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
	})
	t.Run("pacu read and mutating policies resolve", func(t *testing.T) {
		ch := newCloudHarness(t)
		// Pacu read actions are not lab-only per spec; they resolve cloud_read
		// without requiring the lab-cloud profile.
		_, err := ch.ex.Execute(ch.ctx, ch.pacuRequest("", "whoami"))
		var are *ApprovalRequiredError
		require.ErrorAs(t, err, &are)
		var proposed map[string]any
		require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
		require.Equal(t, "cloud_read", proposed["approval_class"])
		require.Equal(t, "medium", proposed["risk"])
		require.NotContains(t, proposed, "lab_profile")
		require.NotContains(t, proposed, "lab_only")

		ch.enableLabCloud(t)
		_, err = ch.ex.Execute(ch.ctx, ch.pacuRequest("", "iam_backdoor_users_keys"))
		require.ErrorAs(t, err, &are)
		require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
		require.Equal(t, "cloud_write", proposed["approval_class"])
		require.Equal(t, "high", proposed["risk"])
		require.Equal(t, "lab-cloud", proposed["lab_profile"])
		require.Equal(t, true, proposed["lab_only"])
		require.Equal(t, "cloud_lab", proposed["network_mode"])

		_, err = ch.ex.Execute(ch.ctx, ch.stratusRequest(""))
		require.ErrorAs(t, err, &are)
		require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
		require.Equal(t, "cloud_write", proposed["approval_class"])
		require.Equal(t, "high", proposed["risk"])
		require.Equal(t, "cloud_lab", proposed["network_mode"])
		decrypts, uses := ch.counter.counts()
		require.Zero(t, decrypts)
		require.Zero(t, uses)
	})
}

func TestM7CloudUnconfiguredDeniesStructured(t *testing.T) {
	t.Run("broker unconfigured", func(t *testing.T) {
		ch := newCloudHarness(t)
		ch.ex.CloudBroker = nil
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		require.ErrorIs(t, err, ErrDenied)
		events := ch.eventsByKind(t, "cloud_credential_denied")
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, "cloud_broker_not_configured")
		require.Empty(t, ch.runner.getSpecs())
		require.Empty(t, ch.runner.getNetworkCalls())
	})
	t.Run("runner unconfigured", func(t *testing.T) {
		ch := newCloudHarness(t)
		ch.ex.CloudRunner = nil
		_, err := ch.ex.Execute(ch.ctx, ch.osintRequest(""))
		require.ErrorIs(t, err, ErrDenied)
		events := ch.eventsByKind(t, "cloud_scope_denied")
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, "cloud_runner_not_configured")
	})
	t.Run("sandbox type assertion fallback", func(t *testing.T) {
		ch := newCloudHarness(t)
		combo := &cloudCapableSandbox{fakeSandbox: ch.sb, runner: ch.runner}
		ch.ex.Sandbox = combo
		ch.ex.CloudRunner = nil
		_, err := ch.ex.Execute(ch.ctx, ch.osintRequest(""))
		var are *ApprovalRequiredError
		require.ErrorAs(t, err, &are)
		ch.approve(are.ApprovalID)
		_, err = ch.ex.Execute(ch.ctx, ch.osintRequest(are.ApprovalID))
		require.NoError(t, err)
		require.Len(t, ch.runner.getSpecs(), 1)
	})
}

type cloudCapableSandbox struct {
	*fakeSandbox
	runner *fakeCloudRunner
}

func (c *cloudCapableSandbox) EnsureCloudNetwork(ctx context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error) {
	return c.runner.EnsureCloudNetwork(ctx, engagementID, proxySecret)
}

func (c *cloudCapableSandbox) RunCloudTool(ctx context.Context, spec sandbox.CloudToolRunSpec) (sandbox.ToolRunResult, error) {
	return c.runner.RunCloudTool(ctx, spec)
}

func TestM7CloudExecutionFailureCleanupAndRedaction(t *testing.T) {
	ch := newCloudHarness(t)
	_, err := ch.ex.Execute(ch.ctx, ch.request(""))
	var are *ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	ch.approve(are.ApprovalID)
	ch.runner.setResult(sandbox.ToolRunResult{
		ContainerID: "cloud-cid-fail",
		ExitCode:    1,
		Stdout:      []byte("output " + cloudTestSecretKey),
		Stderr:      []byte("error " + cloudTestAccessKey),
	})
	ch.runner.setError(errors.New("backend failure echoed " + cloudTestSecretKey))
	res, err := ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
	require.Error(t, err)
	require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
	require.NotContains(t, err.Error(), cloudTestSecretKey)
	require.NotContains(t, err.Error(), cloudTestAccessKey)
	require.NotContains(t, res.Output, cloudTestSecretKey)
	require.NotContains(t, res.Output, cloudTestAccessKey)
	decrypts, uses := ch.counter.counts()
	require.Equal(t, 1, decrypts)
	require.Equal(t, 1, uses)
	require.Len(t, ch.runner.getSpecs(), 1)
	require.Len(t, ch.eventsByKind(t, "cloud_credential_used"), 1,
		"use event reflects the container attempt even when the run fails")
	ch.assertNoSecretLeak(t, "proxy-secret-"+testEngagementID)
}

func TestM7CloudCloudSnapshotPreservesExistingProfiles(t *testing.T) {
	ch := newCloudHarness(t)
	// Existing target engagement profile first.
	are := ch.requireApproval(ch.httpRequest(""))
	ch.approve(are.ApprovalID)
	ch.sb.setRunResult(httpFetchResult("ok", false, 0))
	_, err := ch.ex.Execute(ch.ctx, ch.httpRequest(are.ApprovalID))
	require.NoError(t, err)

	// Cloud tool then preserves the target profile in its snapshot.
	_, err = ch.ex.Execute(ch.ctx, ch.request(""))
	var care *ApprovalRequiredError
	require.ErrorAs(t, err, &care)
	ch.approve(care.ApprovalID)
	_, err = ch.ex.Execute(ch.ctx, ch.request(care.ApprovalID))
	require.NoError(t, err)
	snap := ch.guard.getSnapshots()
	require.NotEmpty(t, snap)
	last := snap[len(snap)-1]
	require.Contains(t, last.Engagements, testEngagementID)
	require.Contains(t, last.Cloud, testEngagementID)
	require.Equal(t, "proxy-secret-"+testEngagementID, last.Engagements[testEngagementID].ProxySecret)
	require.NotEqual(t, last.Engagements[testEngagementID].ProxySecret, last.Cloud[testEngagementID].ProxySecret)
}

func TestM7CloudSettingsRateIncludedInApprovalHash(t *testing.T) {
	ch := newCloudHarness(t)
	_, err := ch.ex.Execute(ch.ctx, ch.request(""))
	var first *ApprovalRequiredError
	require.ErrorAs(t, err, &first)
	settings := ch.settings
	settings.RateLimit = domain.CloudRatePolicy{RequestsPerMinute: 60, Burst: 10, MaxConcurrent: 2}
	require.NoError(t, ch.records.UpsertCloudSettings(ch.ctx, settings))
	_, err = ch.ex.Execute(ch.ctx, ch.request(""))
	var second *ApprovalRequiredError
	require.ErrorAs(t, err, &second)
	require.NotEqual(t, first.Approval.InvocationHash, second.Approval.InvocationHash)

	// Changing the cloud rate invalidates an existing approval.
	ch.approve(first.ApprovalID)
	_, err = ch.ex.Execute(ch.ctx, ch.request(first.ApprovalID))
	require.ErrorIs(t, err, ErrApprovalInvalid)
	decrypts, uses := ch.counter.counts()
	require.Zero(t, decrypts)
	require.Zero(t, uses)
}

// --- Phase 3 ephemeral lab tooling tests -----------------------------------

type fakePhase3LabRunner struct {
	mu         sync.Mutex
	networks   []string
	profiles   []string
	specs      []sandbox.LabToolRunSpec
	result     sandbox.ToolRunResult
	runErr     error
	networkErr error
	runCalls   int
}

func (f *fakePhase3LabRunner) EnsureLabNetwork(_ context.Context, engagementID, profile string) (sandbox.NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.networks = append(f.networks, engagementID)
	f.profiles = append(f.profiles, profile)
	if f.networkErr != nil {
		return sandbox.NetworkInfo{}, f.networkErr
	}
	return sandbox.NetworkInfo{Name: "pwnix-lab-ephem-" + profile + "-" + engagementID}, nil
}

func (f *fakePhase3LabRunner) RunLabTool(_ context.Context, spec sandbox.LabToolRunSpec) (sandbox.ToolRunResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.specs = append(f.specs, spec)
	f.runCalls++
	res := f.result
	if res.ContainerID == "" {
		res.ContainerID = "lab-cid-1"
	}
	return res, f.runErr
}

func (f *fakePhase3LabRunner) snapshot() ([]string, []string, []sandbox.LabToolRunSpec, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.networks...), append([]string(nil), f.profiles...), append([]sandbox.LabToolRunSpec(nil), f.specs...), f.runCalls
}

type phase3Harness struct {
	*harness
	runner *fakePhase3LabRunner
}

func newPhase3Harness(t *testing.T) *phase3Harness {
	t.Helper()
	h := newHarness(t)
	h.policy.Phase3Enabled = true
	h.policy.LabProfiles = []string{"lab-isolated", "lab-windows"}
	require.NoError(t, h.records.UpsertLabSettings(h.ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-isolated", "lab-windows"},
		EnabledServices:    []string{"sliver"},
		UpdatedAt:          h.clock.Now(),
	}))
	runner := &fakePhase3LabRunner{
		result: sandbox.ToolRunResult{ExitCode: 0, Stdout: readPhase3Fixture(t, "metasploit.json")},
	}
	h.ex.LabRunner = runner
	h.ex.QEMURunner = labrunner.NewQEMURunnerAdapter()
	return &phase3Harness{harness: h, runner: runner}
}

func (ph *phase3Harness) request(approvalID, toolName string, args map[string]any) ExecuteRequest {
	ph.t.Helper()
	raw, err := json.Marshal(args)
	require.NoError(ph.t, err)
	return ExecuteRequest{
		Engagement:   ph.engagement,
		Policy:       ph.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), ph.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), ph.rateRules...),
		RateSettings: ph.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     toolName,
		Args:         raw,
		ApprovalID:   approvalID,
	}
}

func phase3RunEvents(h *phase3Harness) []domain.Event {
	evs, err := h.records.ListEvents(h.ctx, nil, 0, 1000)
	if err == nil {
		return evs
	}
	return nil
}

func TestM7Phase3MetasploitApprovalPreviewRunAndRedaction(t *testing.T) {
	ph := newPhase3Harness(t)
	args := map[string]any{
		"module_id": "auxiliary/scanner/http/http_version",
		"target":    "example.com",
	}
	are := ph.requireApproval(ph.request("", "metasploit_run", args))
	approval := are.Approval
	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(approval.ProposedActionJSON), &proposed))
	require.Equal(t, "metasploit_run", proposed["tool"])
	require.Equal(t, "pwnix-lab-tools:local", proposed["image"])
	require.Equal(t, "lab_isolated", proposed["network_mode"])
	require.Equal(t, "lab-isolated", proposed["lab_profile"])
	require.Equal(t, true, proposed["lab_only"])
	require.Equal(t, "exploit", proposed["approval_class"])
	require.NotNil(t, proposed["sandbox_limits"])
	argv, ok := proposed["argv"].([]any)
	require.True(t, ok)
	require.Equal(t, "/usr/local/bin/pwnix-msf", argv[0])
	_, _, _, runs := ph.runner.snapshot()
	require.Equal(t, 0, runs, "no lab container before approval")

	ph.approve(are.ApprovalID)
	res, err := ph.ex.Execute(ph.ctx, ph.request(are.ApprovalID, "metasploit_run", args))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Equal(t, 0, res.Invocation.ExitCode)
	require.Contains(t, res.Output, "[REDACTED]")
	require.NotContains(t, res.Output, "hunter2secret")
	require.NotContains(t, res.Output, "sk-evilsecret123456")
	require.NotEmpty(t, res.Artifacts)
	for _, art := range res.Artifacts {
		require.Equal(t, domain.ArtifactUntrusted, art.Trust)
	}

	networks, profiles, specs, runs := ph.runner.snapshot()
	require.Equal(t, 1, runs)
	require.Equal(t, []string{testEngagementID}, networks)
	require.Equal(t, []string{"lab-isolated"}, profiles)
	require.Len(t, specs, 1)
	spec := specs[0]
	require.Equal(t, "pwnix-lab-tools:local", spec.Image)
	require.Equal(t, "lab-isolated", spec.Profile)
	require.Equal(t, "/work/out", spec.CollectFiles[0])
	require.Equal(t, []string{
		"/usr/local/bin/pwnix-msf", "--module-id", "auxiliary/scanner/http/http_version",
		"--target", "example.com",
	}, spec.Cmd)
	require.NotNil(t, spec.Limits)
	require.Equal(t, 256, spec.Limits.PidsLimit)
	require.Equal(t, int64(512<<20), spec.Limits.MemoryBytes)
	require.Equal(t, 0.5, spec.Limits.NanoCPUs)

	// Single-use approval cannot be replayed.
	_, err = ph.ex.Execute(ph.ctx, ph.request(are.ApprovalID, "metasploit_run", args))
	require.ErrorIs(t, err, ErrApprovalInvalid)

	// Approval hash binds effective image ref/args; tampered args are denied.
	are2 := ph.requireApproval(ph.request("", "metasploit_run", args))
	ph.approve(are2.ApprovalID)
	tampered := map[string]any{
		"module_id": "auxiliary/scanner/ssh/ssh_version",
		"target":    "example.com",
	}
	_, err = ph.ex.Execute(ph.ctx, ph.request(are2.ApprovalID, "metasploit_run", tampered))
	require.ErrorIs(t, err, ErrApprovalInvalid)

	// Expired approval is denied.
	are3 := ph.requireApproval(ph.request("", "metasploit_run", args))
	ph.approve(are3.ApprovalID)
	ph.clock.t = ph.clock.t.Add(16 * time.Minute)
	_, err = ph.ex.Execute(ph.ctx, ph.request(are3.ApprovalID, "metasploit_run", args))
	require.ErrorIs(t, err, ErrApprovalInvalid)
}

func TestM7Phase3PolicyLabSettingsAndScopeGates(t *testing.T) {
	t.Run("phase3 disabled denies before approval", func(t *testing.T) {
		ph := newPhase3Harness(t)
		ph.policy.Phase3Enabled = false
		_, err := ph.ex.Execute(ph.ctx, ph.request("", "metasploit_run", map[string]any{
			"module_id": "auxiliary/scanner/http/http_version", "target": "example.com",
		}))
		require.ErrorIs(t, err, ErrDenied)
		approvals, _ := ph.records.ListApprovalsByRun(ph.ctx, testRunID)
		require.Empty(t, approvals)
		_, _, _, runs := ph.runner.snapshot()
		require.Zero(t, runs)
	})
	t.Run("lab profile not enabled for engagement denies", func(t *testing.T) {
		ph := newPhase3Harness(t)
		ph.policy.LabProfiles = []string{"lab-windows"}
		_, err := ph.ex.Execute(ph.ctx, ph.request("", "metasploit_run", map[string]any{
			"module_id": "auxiliary/scanner/http/http_version", "target": "example.com",
		}))
		require.ErrorIs(t, err, ErrDenied)
	})
	t.Run("global lab settings default deny before approval", func(t *testing.T) {
		ph := newPhase3Harness(t)
		require.NoError(t, ph.records.UpsertLabSettings(ph.ctx, domain.LabSettings{UpdatedAt: ph.clock.Now()}))
		_, err := ph.ex.Execute(ph.ctx, ph.request("", "metasploit_run", map[string]any{
			"module_id": "auxiliary/scanner/http/http_version", "target": "example.com",
		}))
		require.ErrorIs(t, err, ErrDenied)
		approvals, _ := ph.records.ListApprovalsByRun(ph.ctx, testRunID)
		require.Empty(t, approvals)
		_, _, _, runs := ph.runner.snapshot()
		require.Zero(t, runs)
	})
	t.Run("target out of scope denied before approval", func(t *testing.T) {
		ph := newPhase3Harness(t)
		_, err := ph.ex.Execute(ph.ctx, ph.request("", "metasploit_run", map[string]any{
			"module_id": "auxiliary/scanner/http/http_version", "target": "other.test",
		}))
		require.ErrorIs(t, err, ErrScopeDenied)
		approvals, _ := ph.records.ListApprovalsByRun(ph.ctx, testRunID)
		require.Empty(t, approvals)
		_, _, _, runs := ph.runner.snapshot()
		require.Zero(t, runs)
		evs := phase3RunEvents(ph)
		found := false
		for _, ev := range evs {
			if ev.Kind == "phase3_scope_denied" {
				found = true
			}
		}
		require.True(t, found)
	})
	t.Run("scope exclude wins over allow", func(t *testing.T) {
		ph := newPhase3Harness(t)
		ph.scopeRules = append(ph.scopeRules, domain.ScopeRule{
			ID: "exclude-1", EngagementID: testEngagementID, Type: domain.ScopeExclude,
			Value: "example.com", CreatedAt: ph.clock.Now(),
		})
		_, err := ph.ex.Execute(ph.ctx, ph.request("", "metasploit_run", map[string]any{
			"module_id": "auxiliary/scanner/http/http_version", "target": "example.com",
		}))
		require.ErrorIs(t, err, ErrScopeDenied)
	})
}

func TestM7Phase3AtomicLinuxAndWindowsWineFailClosed(t *testing.T) {
	t.Run("atomic linux runs on lab-isolated tools image", func(t *testing.T) {
		ph := newPhase3Harness(t)
		ph.runner.mu.Lock()
		ph.runner.result = sandbox.ToolRunResult{ExitCode: 0, Stdout: readPhase3Fixture(t, "atomic.json")}
		ph.runner.mu.Unlock()
		args := map[string]any{"technique_id": "T1082", "target_profile": "linux"}
		are := ph.requireApproval(ph.request("", "atomic_run", args))
		var proposed map[string]any
		require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
		require.Equal(t, "pwnix-lab-tools:local", proposed["image"])
		require.Equal(t, "lab_isolated", proposed["network_mode"])
		ph.approve(are.ApprovalID)
		res, err := ph.ex.Execute(ph.ctx, ph.request(are.ApprovalID, "atomic_run", args))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		require.NotContains(t, res.Output, "notleaked")
		_, _, specs, runs := ph.runner.snapshot()
		require.Equal(t, 1, runs)
		require.Equal(t, []string{"/usr/local/bin/pwnix-atomic", "--technique-id", "T1082", "--target-profile", "linux"}, specs[0].Cmd)
	})
	t.Run("atomic windows_wine skipped image fails closed before approval/container", func(t *testing.T) {
		ph := newPhase3Harness(t)
		args := map[string]any{"technique_id": "T1082", "target_profile": "windows_wine"}
		_, err := ph.ex.Execute(ph.ctx, ph.request("", "atomic_run", args))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.True(t, labservice.IsServiceUnavailable(err))
		require.True(t, labrunner.IsRunnerUnavailable(err))
		require.Contains(t, err.Error(), "pwnix-lab-wine")
		require.Contains(t, strings.ToLower(err.Error()), "skipped")
		approvals, _ := ph.records.ListApprovalsByRun(ph.ctx, testRunID)
		require.Empty(t, approvals)
		_, _, _, runs := ph.runner.snapshot()
		require.Zero(t, runs)
	})
}

func TestM7Phase3QEMUNotConfiguredAndCredentialResolverFailClosed(t *testing.T) {
	t.Run("qemu baseline notconfigured clear error before approval", func(t *testing.T) {
		ph := newPhase3Harness(t)
		base, ok := toolcatalog.Get("metasploit_run")
		require.True(t, ok)
		m := base
		m.Image = "pwnix-lab-qemu:local"
		ph.policy.LabProfiles = []string{"lab-isolated", "lab-windows"}
		req := ph.request("", "metasploit_run", map[string]any{
			"module_id": "auxiliary/scanner/http/http_version", "target": "example.com",
		})
		_, err := ph.ex.executePhase3(ph.ctx, req, m, ph.clock.Now())
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.True(t, labservice.IsServiceUnavailable(err))
		require.True(t, labrunner.IsRunnerUnavailable(err))
		require.Contains(t, strings.ToLower(err.Error()), "notconfigured")
		approvals, _ := ph.records.ListApprovalsByRun(ph.ctx, testRunID)
		require.Empty(t, approvals)
		_, _, _, runs := ph.runner.snapshot()
		require.Zero(t, runs)
	})
	t.Run("credentialed phase3 action fails closed with ErrCredentialResolverUnavailable", func(t *testing.T) {
		ph := newPhase3Harness(t)
		ph.scopeRules = append(ph.scopeRules,
			domain.ScopeRule{ID: "dc", EngagementID: testEngagementID, Type: domain.ScopeIP, Value: "10.0.0.5", CreatedAt: ph.clock.Now()},
		)
		ph.policy.LabProfiles = []string{"lab-isolated", "lab-windows"}
		require.NoError(t, ph.records.UpsertLabSettings(ph.ctx, domain.LabSettings{
			AllowedLabProfiles: []string{"lab-isolated", "lab-windows"}, UpdatedAt: ph.clock.Now(),
		}))
		m := toolcatalog.Manifest{
			Name: "rubeus_action", Description: "rubeus test", Pack: policy.PackPhase3,
			Class: string(policy.ClassWindowsNative), Image: phase3.ImageLabWine,
			Binary: "/usr/local/bin/rt-rubeus", ArgvPrefix: []string{"/usr/local/bin/rt-rubeus"},
			OutputParser: "rubeus-json", Version: "1", Risk: "high", NetworkMode: "lab_windows",
			AllowedRoles: []string{"exploit"}, TimeoutMaxS: 120, MaxOutputBytes: 262144,
			RequiresApproval: true, License: "BSD-3-Clause", LicenseNote: "test",
			ApprovalClass: "credential_dump", LabProfile: "lab-windows", LabOnly: true,
			UsesCredentials: true,
			InputSchema:     json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","enum":["asktgt"]},"domain":{"type":"string"},"dc":{"type":"string"},"credential_ref":{"type":"string"},"timeout_s":{"type":"integer","minimum":1,"maximum":120}},"required":["action","domain","dc","credential_ref"]}`),
			SandboxLimits:   &toolcatalog.SandboxLimits{MemoryBytes: 512 << 20, NanoCPUs: 0.5, PidsLimit: 256},
		}
		raw, err := json.Marshal(map[string]any{
			"action": "asktgt", "domain": "corp.example", "dc": "10.0.0.5", "credential_ref": "cred-1",
		})
		require.NoError(t, err)
		req := ph.request("", "rubeus_action", nil)
		req.Args = raw
		req.ScopeRules = append(req.ScopeRules,
			domain.ScopeRule{ID: "corp", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "corp.example", CreatedAt: ph.clock.Now()},
		)
		_, err = ph.ex.executePhase3(ph.ctx, req, m, ph.clock.Now())
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.ErrorIs(t, err, phase3.ErrCredentialResolverUnavailable)
		approvals, _ := ph.records.ListApprovalsByRun(ph.ctx, testRunID)
		require.Empty(t, approvals)
		_, _, _, runs := ph.runner.snapshot()
		require.Zero(t, runs)
	})
}

func TestM7Phase3EffectiveLimitsBoundsAndClamp(t *testing.T) {
	base := func(pids int) toolcatalog.Manifest {
		return toolcatalog.Manifest{SandboxLimits: &toolcatalog.SandboxLimits{
			MemoryBytes: 512 << 20, NanoCPUs: 0.5, PidsLimit: pids,
		}}
	}
	limits, err := effectiveLimitsForManifest(toolcatalog.Manifest{})
	require.NoError(t, err)
	require.Equal(t, 256, limits.PidsLimit)
	require.Equal(t, int64(512<<20), limits.MemoryBytes)
	require.Equal(t, 0.5, limits.NanoCPUs)

	limits, err = effectiveLimitsForManifest(base(2048))
	require.NoError(t, err)
	require.Equal(t, 1024, limits.PidsLimit)
	require.Equal(t, 2048, limits.PidsLimitRequested)
	require.True(t, limits.Clamped)
	for _, pids := range []int{31, 2049} {
		_, err := effectiveLimitsForManifest(base(pids))
		require.Error(t, err, pids)
	}
}

func TestM7Phase3CredentialResolverMaterialRedacted(t *testing.T) {
	ph := newPhase3Harness(t)
	resolver := &fakeCredentialResolver{materials: map[string]CredentialMaterial{"cred-1": {
		User: packCredUser, Domain: packCredDomain, Password: packCredPassword, NTHash: packCredNTHash,
	}}}
	ph.ex.CredentialResolver = resolver
	toolName := fmt.Sprintf("cred_lab_action_%d", time.Now().UnixNano())
	require.NoError(t, toolcatalog.RegisterArgBuilder(toolName, func(m toolcatalog.Manifest, args map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
		out := append([]string(nil), m.ArgvPrefix...)
		return append(out, "{{PWNIX_CRED_PASSWORD}}"), nil
	}))
	m := toolcatalog.Manifest{
		Name: toolName, Description: "cred lab test", Pack: policy.PackPhase3,
		Class: string(policy.ClassPhase3), Image: phase3.ImageLabTools,
		Binary: "/usr/local/bin/rt-helper", ArgvPrefix: []string{"/usr/local/bin/rt-helper"},
		OutputParser: "atomic-json", Version: "1", Risk: "high", NetworkMode: "lab_isolated",
		AllowedRoles: []string{"exploit"}, TimeoutMaxS: 120, MaxOutputBytes: 262144,
		RequiresApproval: true, License: "MIT", LicenseNote: "test",
		ApprovalClass: "exploit", LabProfile: "lab-isolated", LabOnly: true,
		UsesCredentials: true,
		InputSchema:     json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"credential_ref":{"type":"string"}},"required":["credential_ref"]}`),
		SandboxLimits:   &toolcatalog.SandboxLimits{MemoryBytes: 512 << 20, NanoCPUs: 0.5, PidsLimit: 256},
	}
	rawArgs, err := json.Marshal(map[string]any{"credential_ref": "cred-1"})
	require.NoError(t, err)
	req := ph.request("", m.Name, nil)
	req.Args = rawArgs
	_, err = ph.ex.executePhase3(ph.ctx, req, m, ph.clock.Now())
	var are *ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	ph.approve(are.ApprovalID)
	ph.runner.mu.Lock()
	ph.runner.result = sandbox.ToolRunResult{
		ExitCode: 0,
		Stdout: []byte(fmt.Sprintf("stderr-like output user=%s password=%s hash=%s",
			packCredUser, packCredPassword, packCredNTHash)),
	}
	ph.runner.mu.Unlock()
	req.ApprovalID = are.ApprovalID
	res, err := ph.ex.executePhase3(ph.ctx, req, m, ph.clock.Now())
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.NotContains(t, res.Output, packCredUser)
	require.NotContains(t, res.Output, packCredPassword)
	require.NotContains(t, res.Output, packCredNTHash)
	require.Contains(t, strings.ToLower(res.Output), "redacted")
	require.NotContains(t, res.Invocation.ArgsJSON, packCredPassword)
	require.NotContains(t, res.Invocation.NormalizedArgvJSON, packCredPassword)
	require.Equal(t, 1, len(resolver.callsSnapshot()))
}

var _ = labrunner.QEMUNotConfiguredReason
