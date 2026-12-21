package toolexec

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approvalhash"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/cloudtools"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/rtguard"
	"pwnix/internal/sandbox"
	"pwnix/internal/toolcatalog"
)

func m7CloudArgsMap(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

func m7CloudReqWithArgs(t *testing.T, req ExecuteRequest, args map[string]any) ExecuteRequest {
	t.Helper()
	raw, err := json.Marshal(args)
	require.NoError(t, err)
	req.Args = raw
	return req
}

func m7RequireNoCloudSideEffects(t *testing.T, ch *cloudHarness) {
	t.Helper()
	decrypts, uses := ch.counter.counts()
	require.Zero(t, decrypts, "denied path must not decrypt")
	require.Zero(t, uses, "denied path must not record credential use")
	require.Empty(t, ch.runner.getSpecs(), "denied path must not run a container")
	require.Empty(t, ch.runner.getNetworkCalls(), "denied path must not call cloud network")
	events, err := ch.records.ListEvents(ch.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, cloudTestAccessKey)
		require.NotContains(t, ev.PayloadJSON, cloudTestSecretKey)
	}
}

func m7RequireNoCloudApprovals(t *testing.T, ch *cloudHarness) {
	t.Helper()
	approvals, err := ch.records.ListApprovalsByRun(ch.ctx, testRunID)
	require.NoError(t, err)
	require.Empty(t, approvals, "denied path must not create approvals")
}

func TestSecurityM7ToolArgsCannotSelectAccountProviderEndpointProfileOrFlags(t *testing.T) {
	extraFields := map[string]any{
		"provider":            "gcp",
		"provider_account_id": "999999999999",
		"endpoint":            "https://evil.example",
		"profile":             "admin",
		"lab_profile":         "lab-isolated",
		"network_mode":        "host",
		"flags":               []string{"--privileged"},
		"command":             "/bin/sh",
		"argv":                []string{"-c", "id"},
		"account_id":          "other-account",
		"approval_class":      "recon",
		"image":               "pwnix-cloud-scoutsuite:local",
		"credential":          "raw-secret",
		"raw_args":            []string{"--profile", "evil"},
		"hosts":               []string{"evil.example"},
	}
	for field, value := range extraFields {
		t.Run("prowler extra field "+field, func(t *testing.T) {
			ch := newCloudHarness(t)
			req := ch.request("")
			args := m7CloudArgsMap(t, req.Args)
			args[field] = value
			_, err := ch.ex.Execute(ch.ctx, m7CloudReqWithArgs(t, req, args))
			require.Error(t, err)
			m7RequireNoCloudSideEffects(t, ch)
			m7RequireNoCloudApprovals(t, ch)
		})
	}

	t.Run("cloud_enum extra host or endpoint rejected", func(t *testing.T) {
		for _, field := range []string{"hosts", "endpoint", "keyword_suffix", "flags"} {
			ch := newCloudHarness(t)
			req := ch.osintRequest("")
			args := m7CloudArgsMap(t, req.Args)
			args[field] = "evil.example"
			_, err := ch.ex.Execute(ch.ctx, m7CloudReqWithArgs(t, req, args))
			require.Error(t, err)
			m7RequireNoCloudSideEffects(t, ch)
			m7RequireNoCloudApprovals(t, ch)
		}
	})

	t.Run("credential_ref raw key is rejected fail-closed and redacted", func(t *testing.T) {
		ch := newCloudHarness(t)
		req := ch.request("")
		args := m7CloudArgsMap(t, req.Args)
		args["credential_ref"] = cloudTestAccessKey
		_, err := ch.ex.Execute(ch.ctx, m7CloudReqWithArgs(t, req, args))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.NotContains(t, err.Error(), cloudTestAccessKey)
		m7RequireNoCloudSideEffects(t, ch)
		m7RequireNoCloudApprovals(t, ch)
	})

	t.Run("missing cloud account or credential ref denied", func(t *testing.T) {
		for _, missing := range []string{"cloud_account_id", "credential_ref"} {
			ch := newCloudHarness(t)
			req := ch.request("")
			args := m7CloudArgsMap(t, req.Args)
			delete(args, missing)
			_, err := ch.ex.Execute(ch.ctx, m7CloudReqWithArgs(t, req, args))
			require.Error(t, err)
			m7RequireNoCloudSideEffects(t, ch)
			m7RequireNoCloudApprovals(t, ch)
		}
	})

	t.Run("pacu extra field rejected", func(t *testing.T) {
		ch := newCloudHarness(t)
		ch.enableLabCloud(t)
		req := ch.pacuRequest("", "whoami")
		args := m7CloudArgsMap(t, req.Args)
		args["flags"] = []string{"--exec"}
		_, err := ch.ex.Execute(ch.ctx, m7CloudReqWithArgs(t, req, args))
		require.Error(t, err)
		m7RequireNoCloudSideEffects(t, ch)
		m7RequireNoCloudApprovals(t, ch)
	})
}

func TestSecurityM7ScopeBypassAccountEndpointAndLabCloudGates(t *testing.T) {
	t.Run("unlisted account denied zero decrypt use", func(t *testing.T) {
		ch := newCloudHarness(t)
		req := ch.request("")
		args := m7CloudArgsMap(t, req.Args)
		args["cloud_account_id"] = "acct-unlisted"
		_, err := ch.ex.Execute(ch.ctx, m7CloudReqWithArgs(t, req, args))
		require.ErrorIs(t, err, ErrDenied)
		m7RequireNoCloudSideEffects(t, ch)
	})

	t.Run("wrong engagement account denied", func(t *testing.T) {
		ch := newCloudHarness(t)
		now := ch.clock.Now()
		require.NoError(t, ch.records.CreateEngagement(ch.ctx, domain.Engagement{
			ID: "eng-other", Name: "Other engagement", Status: domain.EngagementActive,
			ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
		}))
		otherAcct, err := ch.broker.AddAccount(ch.ctx, domain.CloudAccount{
			EngagementID: "eng-other", Provider: domain.CloudProviderAWS,
			AccountID: "999900001111", Regions: []string{"us-east-1"}, Enabled: true,
		})
		require.NoError(t, err)
		otherCred, err := ch.broker.AddCredential(ch.ctx, cloudbroker.AddCredentialInput{
			EngagementID: "eng-other", CloudAccountID: otherAcct.ID, CredentialType: cloudbroker.CredentialTypeAWSAccessKey,
			SecretJSON: json.RawMessage(`{"access_key_id":"AKIAIOSFODNN7EXAMPLE","secret_access_key":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`),
		})
		require.NoError(t, err)
		req := ch.request("")
		args := m7CloudArgsMap(t, req.Args)
		args["cloud_account_id"] = otherAcct.ID
		args["credential_ref"] = otherCred.ID
		_, err = ch.ex.Execute(ch.ctx, m7CloudReqWithArgs(t, req, args))
		require.ErrorIs(t, err, ErrDenied)
		m7RequireNoCloudSideEffects(t, ch)
	})

	t.Run("disabled account denied", func(t *testing.T) {
		ch := newCloudHarness(t)
		_, err := ch.records.DB().ExecContext(ch.ctx, `UPDATE cloud_accounts SET enabled=0 WHERE id=?`, ch.account.ID)
		require.NoError(t, err)
		_, err = ch.ex.Execute(ch.ctx, ch.request(""))
		require.ErrorIs(t, err, ErrDenied)
		m7RequireNoCloudSideEffects(t, ch)
	})

	t.Run("revoked credential denied", func(t *testing.T) {
		ch := newCloudHarness(t)
		require.NoError(t, ch.broker.RevokeCredential(ch.ctx, testEngagementID, ch.cred.ID))
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		require.ErrorIs(t, err, ErrDenied)
		require.ErrorIs(t, err, ErrCredentialUnavailable)
		m7RequireNoCloudSideEffects(t, ch)
	})

	t.Run("wrong provider credential/account mismatch denied", func(t *testing.T) {
		ch := newCloudHarness(t)
		azureAcct, err := ch.broker.AddAccount(ch.ctx, domain.CloudAccount{
			EngagementID: testEngagementID, Provider: domain.CloudProviderAzure,
			AccountID: "azure-sub", Regions: []string{"eastus"}, Enabled: true,
		})
		require.NoError(t, err)
		// Tool always derives provider from the account; an Azure account with
		// the AWS credential ref must fail closed at broker metadata matching.
		req := ch.request("")
		args := m7CloudArgsMap(t, req.Args)
		args["cloud_account_id"] = azureAcct.ID
		args["credential_ref"] = ch.cred.ID
		args["region"] = "eastus"
		_, err = ch.ex.Execute(ch.ctx, m7CloudReqWithArgs(t, req, args))
		require.ErrorIs(t, err, ErrDenied)
		m7RequireNoCloudSideEffects(t, ch)
	})

	t.Run("endpoint allowlist empty denies", func(t *testing.T) {
		ch := newCloudHarness(t)
		settings := ch.settings
		settings.EndpointAllowlistJSON = json.RawMessage(`{"aws":[]}`)
		require.NoError(t, ch.records.UpsertCloudSettings(ch.ctx, settings))
		_, err := ch.ex.Execute(ch.ctx, ch.request(""))
		require.ErrorIs(t, err, ErrDenied)
		m7RequireNoCloudSideEffects(t, ch)
	})

	t.Run("endpoint private/metadata/loopback requires full lab opt-in", func(t *testing.T) {
		for _, endpoint := range []string{
			"http://127.0.0.1:4566",
			"http://169.254.169.254",
			"https://10.0.0.5:4566",
			"https://127.1",
		} {
			ch := newCloudHarness(t)
			settings := ch.settings
			settings.EndpointAllowlistJSON = json.RawMessage(`{"aws":["` + endpoint + `"]}`)
			settings.LabCloudEnabled = false
			settings.AllowInsecureLabEndpoints = false
			require.NoError(t, ch.records.UpsertCloudSettings(ch.ctx, settings))
			_, err := ch.ex.Execute(ch.ctx, ch.request(""))
			require.ErrorIs(t, err, ErrDenied, endpoint)
			m7RequireNoCloudSideEffects(t, ch)
		}
	})

	t.Run("pacu mutating and stratus denied outside lab-cloud; pacu read allowed", func(t *testing.T) {
		cases := []struct {
			name string
			run  func(*cloudHarness) ExecuteRequest
		}{
			{"pacu write", func(ch *cloudHarness) ExecuteRequest { return ch.pacuRequest("", "iam_backdoor_users_keys") }},
			{"stratus", func(ch *cloudHarness) ExecuteRequest { return ch.stratusRequest("") }},
		}
		for _, tc := range cases {
			t.Run(tc.name+"/engagement profile missing", func(t *testing.T) {
				ch := newCloudHarness(t)
				ch.policy.LabProfiles = []string{"lab-isolated"}
				_, err := ch.ex.Execute(ch.ctx, tc.run(ch))
				require.ErrorIs(t, err, ErrDenied)
				m7RequireNoCloudSideEffects(t, ch)
			})
			t.Run(tc.name+"/global profile missing", func(t *testing.T) {
				ch := newCloudHarness(t)
				ch.policy.LabProfiles = []string{"lab-cloud"}
				settings := ch.settings
				settings.LabCloudEnabled = true
				require.NoError(t, ch.records.UpsertCloudSettings(ch.ctx, settings))
				_, err := ch.ex.Execute(ch.ctx, tc.run(ch))
				require.ErrorIs(t, err, ErrDenied)
				m7RequireNoCloudSideEffects(t, ch)
			})
			t.Run(tc.name+"/lab_cloud_enabled false", func(t *testing.T) {
				ch := newCloudHarness(t)
				ch.policy.LabProfiles = []string{"lab-cloud"}
				require.NoError(t, ch.records.UpsertLabSettings(ch.ctx, domain.LabSettings{
					AllowedLabProfiles: []string{"lab-cloud"}, UpdatedAt: ch.clock.Now(),
				}))
				settings := ch.settings
				settings.LabCloudEnabled = false
				require.NoError(t, ch.records.UpsertCloudSettings(ch.ctx, settings))
				_, err := ch.ex.Execute(ch.ctx, tc.run(ch))
				require.ErrorIs(t, err, ErrDenied)
				m7RequireNoCloudSideEffects(t, ch)
			})
		}
		t.Run("pacu read allowed without lab-cloud profile and requests cloud_read approval", func(t *testing.T) {
			ch := newCloudHarness(t)
			_, err := ch.ex.Execute(ch.ctx, ch.pacuRequest("", "whoami"))
			var are *ApprovalRequiredError
			require.ErrorAs(t, err, &are)
			proposed := m7MustProposed(t, are.Approval.ProposedActionJSON)
			require.Equal(t, "cloud_read", proposed["approval_class"])
			require.NotContains(t, proposed, "lab_profile")
			require.NotContains(t, proposed, "lab_only")
			decrypts, uses := ch.counter.counts()
			require.Zero(t, decrypts)
			require.Zero(t, uses)
		})
	})
}

func TestSecurityM7CloudEnumOnlyDeclaredHostAllowlist(t *testing.T) {
	ch := newCloudHarness(t)
	ch.runner.setResult(sandbox.ToolRunResult{
		ContainerID: "cloud-osint-cid", ExitCode: 0,
		Stdout: []byte(`{"provider":"aws","type":"bucket","name":"acme-logs","url":"https://acme-logs.s3.amazonaws.com","status":"open"}` + "\n"),
	})
	are := func() *ApprovalRequiredError {
		_, err := ch.ex.Execute(ch.ctx, ch.osintRequest(""))
		require.Error(t, err)
		var a *ApprovalRequiredError
		require.ErrorAs(t, err, &a)
		return a
	}()
	require.Equal(t, "cloud_read", m7MustProposed(t, are.Approval.ProposedActionJSON)["approval_class"])
	decrypts, uses := ch.counter.counts()
	require.Zero(t, decrypts)
	require.Zero(t, uses)

	ch.approve(are.ApprovalID)
	res, err := ch.ex.Execute(ch.ctx, ch.osintRequest(are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)

	specs := ch.runner.getSpecs()
	require.Len(t, specs, 1)
	declared := cloudtools.ResearchCloudStorageHosts()
	require.Equal(t, declared, specs[0].ProxyHosts)
	require.Equal(t, []string{"/run/pwnix-cloud/proxy-url"}, cloudSecretPaths(specs[0].SecretFiles))

	snapshots := ch.guard.getSnapshots()
	require.NotEmpty(t, snapshots)
	snap := snapshots[len(snapshots)-1]
	osintGuard, ok := snap.CloudOSINT[testEngagementID]
	require.True(t, ok)
	require.NotContains(t, snap.Cloud, testEngagementID)
	require.NotContains(t, snap.Engagements, testEngagementID)
	require.NotContains(t, snap.Research, testEngagementID)
	wantRules := map[string]bool{}
	for _, host := range declared {
		host = strings.ToLower(strings.TrimSpace(host))
		host = strings.TrimPrefix(host, "*.")
		wantRules[host] = true
	}
	gotRules := map[string]bool{}
	for _, rule := range osintGuard.ScopeRules {
		require.Equal(t, string(domain.ScopeDomain), rule.Type)
		require.Empty(t, rule.Ports)
		gotRules[rule.Value] = true
	}
	require.Equal(t, wantRules, gotRules)
	require.Empty(t, osintGuard.RateRules)

	// Fixed allowlist matcher accepts only declared public storage hosts.
	for _, allowed := range []string{
		"s3.amazonaws.com", "acme.s3.amazonaws.com", "blob.core.windows.net",
		"storage.googleapis.com", "digitaloceanspaces.com", "cloudflarestorage.com",
	} {
		require.True(t, cloudtools.MatchResearchCloudStorageHost(allowed), allowed)
	}
	for _, denied := range []string{
		"evil.example", "s3.amazonaws.com.evil.example", "evils3.amazonaws.com",
		"127.0.0.1", "s3.amazonaws.com:443", "https://s3.amazonaws.com",
		"*.s3.amazonaws.com", "metadata.google.internal", "",
	} {
		require.False(t, cloudtools.MatchResearchCloudStorageHost(denied), denied)
	}

	require.NotEmpty(t, specs[0].SecretFiles)
	require.Equal(t,
		sandbox.GuardProxyURL(rtguard.CloudOSINTPrincipal(testEngagementID), osintGuard.ProxySecret),
		string(specs[0].SecretFiles[0].Data))
	ch.assertNoSecretLeak(t, osintGuard.ProxySecret)
	decrypts, uses = ch.counter.counts()
	require.Zero(t, decrypts)
	require.Zero(t, uses)
}

func cloudSecretPaths(files []sandbox.CloudSecretFile) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, f.Path)
	}
	return out
}

func m7MustProposed(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &m))
	return m
}

func TestSecurityM7ApprovalTamperExpiryWrongRunNodeAndStepUp(t *testing.T) {
	t.Run("pending denied expired wrong run wrong node tampered", func(t *testing.T) {
		ch := newCloudHarness(t)
		pending := func() *ApprovalRequiredError {
			_, err := ch.ex.Execute(ch.ctx, ch.request(""))
			require.Error(t, err)
			var a *ApprovalRequiredError
			require.ErrorAs(t, err, &a)
			return a
		}

		// Pending approval id is not usable before operator decision.
		are := pending()
		_, err := ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		m7RequireNoCloudSideEffects(t, ch)

		// Denied approval rejected.
		require.NoError(t, ch.records.DecideApproval(ch.ctx, are.ApprovalID, domain.ApprovalDenied, "denied", ch.clock.Now()))
		_, err = ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		m7RequireNoCloudSideEffects(t, ch)

		// Wrong run rejected even when approval is valid and approved.
		valid := pending()
		ch.approve(valid.ApprovalID)
		wrongRun := ch.request(valid.ApprovalID)
		wrongRun.RunID = "run-other"
		_, err = ch.ex.Execute(ch.ctx, wrongRun)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		m7RequireNoCloudSideEffects(t, ch)

		// Wrong node rejected.
		wrongNode := ch.request(valid.ApprovalID)
		wrongNode.NodeID = "node-other"
		_, err = ch.ex.Execute(ch.ctx, wrongNode)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		m7RequireNoCloudSideEffects(t, ch)

		// Tampered args rejected.
		tampered := ch.request(valid.ApprovalID)
		args := m7CloudArgsMap(t, tampered.Args)
		args["services"] = []string{"iam"}
		tampered = m7CloudReqWithArgs(t, tampered, args)
		_, err = ch.ex.Execute(ch.ctx, tampered)
		require.ErrorIs(t, err, ErrApprovalInvalid)
		m7RequireNoCloudSideEffects(t, ch)

		// Wrong token approval id rejected.
		_, err = ch.ex.Execute(ch.ctx, ch.request("approval-does-not-exist"))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		m7RequireNoCloudSideEffects(t, ch)

		// Expired approval rejected.
		exp := pending()
		ch.approve(exp.ApprovalID)
		ch.clock.Set(exp.Approval.ExpiresAt)
		_, err = ch.ex.Execute(ch.ctx, ch.request(exp.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		require.Contains(t, err.Error(), "expired")
		m7RequireNoCloudSideEffects(t, ch)

		// Valid approved use consumes once and replay is rejected.
		okAre := pending()
		ch.approve(okAre.ApprovalID)
		ch.runner.setResult(sandbox.ToolRunResult{ContainerID: "cloud-cid", ExitCode: 0, Stdout: []byte(`{"provider":"aws","findings":[],"resources":[]}`)})
		res, err := ch.ex.Execute(ch.ctx, ch.request(okAre.ApprovalID))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		decrypts, uses := ch.counter.counts()
		require.Equal(t, 1, decrypts)
		require.Equal(t, 1, uses)
		_, err = ch.ex.Execute(ch.ctx, ch.request(okAre.ApprovalID))
		require.ErrorIs(t, err, ErrApprovalInvalid)
		decrypts, uses = ch.counter.counts()
		require.Equal(t, 1, decrypts)
		require.Equal(t, 1, uses)
		require.NoError(t, ch.records.VerifyEventChain(ch.ctx))
		ch.assertNoSecretLeak(t, "proxy-secret-"+testEngagementID)
	})

	t.Run("preview shows approval class action lab profile account credential endpoint no secret", func(t *testing.T) {
		for _, kind := range []string{"pacu_action", "stratus_run"} {
			t.Run(kind, func(t *testing.T) {
				ch := newCloudHarness(t)
				ch.enableLabCloud(t)
				ch.runner.setResult(sandbox.ToolRunResult{ContainerID: "cloud-cid", ExitCode: 0, Stdout: []byte(`{}`)})
				var req ExecuteRequest
				wantAction := "iam_backdoor_users_keys"
				if kind == "stratus_run" {
					req = ch.stratusRequest("")
					wantAction = "aws.defense-evasion.cloudtrail-stop"
				} else {
					req = ch.pacuRequest("", wantAction)
				}
				_, err := ch.ex.Execute(ch.ctx, req)
				require.Error(t, err)
				var are *ApprovalRequiredError
				require.ErrorAs(t, err, &are)
				proposed := m7MustProposed(t, are.Approval.ProposedActionJSON)
				require.Equal(t, kind, proposed["tool"])
				argsObj, ok := proposed["args"].(map[string]any)
				require.True(t, ok, "proposed args must be an object")
				if kind == "stratus_run" {
					require.Equal(t, "_default", proposed["action_key"])
					require.Equal(t, wantAction, argsObj["technique_id"])
				} else {
					require.Equal(t, wantAction, proposed["action_key"])
					require.Equal(t, wantAction, argsObj["action"])
				}
				require.Equal(t, "cloud_write", proposed["approval_class"])
				require.Equal(t, "high", proposed["risk"])
				require.Equal(t, "lab-cloud", proposed["lab_profile"])
				require.Equal(t, true, proposed["lab_only"])
				require.Equal(t, "cloud_lab", proposed["network_mode"])
				require.Equal(t, ch.account.ID, proposed["cloud_account_id"])
				require.Equal(t, ch.cred.ID, proposed["credential_ref"])
				require.Equal(t, "https://sts.amazonaws.com", proposed["endpoint"])
				require.Equal(t, cloudbroker.SecretMasked, proposed["credential_masked"])
				require.Equal(t, cloudbroker.SecretMasked, proposed["secret_masked"])
				for _, secret := range []string{cloudTestAccessKey, cloudTestSecretKey, "proxy-secret-" + testEngagementID} {
					require.NotContains(t, are.Approval.ProposedActionJSON, secret)
					require.NotContains(t, are.Approval.Description, secret)
				}
				decrypts, uses := ch.counter.counts()
				require.Zero(t, decrypts)
				require.Zero(t, uses)

				ch.approve(are.ApprovalID)
				req.ApprovalID = are.ApprovalID
				res, err := ch.ex.Execute(ch.ctx, req)
				require.NoError(t, err)
				require.Equal(t, domain.InvocationDone, res.Invocation.Status)
				decrypts, uses = ch.counter.counts()
				require.Equal(t, 1, decrypts)
				require.Equal(t, 1, uses)
				require.NoError(t, ch.records.VerifyEventChain(ch.ctx))
				ch.assertNoSecretLeak(t, "proxy-secret-"+testEngagementID)
			})
		}
	})

	t.Run("critical and step-up classes never auto-allow", func(t *testing.T) {
		now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
		eng := domain.Engagement{
			ID: "eng-policy", Name: "Policy", Status: domain.EngagementActive,
			ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		}
		for _, class := range []string{
			"c2_listener", "credential_dump", "persistence", "destructive",
			"cloud_write", "l2_poisoning", "pivot_tunnel",
		} {
			for _, mode := range []domain.ApprovalMode{domain.ApprovalModeRiskBased, domain.ApprovalModeStrict} {
				pol := domain.EngagementPolicy{EngagementID: eng.ID, ApprovalMode: mode}
				decision := policy.Evaluate(eng, pol, policy.ToolMeta{
					Name: "stepup", Risk: "low", Class: policy.ClassInternal,
					ApprovalClass: class, RequiresApproval: false,
				}, now)
				require.Equal(t, policy.DecisionRequireApproval, decision.Kind, "%s/%s", class, mode)
			}
		}
		pol := domain.EngagementPolicy{EngagementID: eng.ID, ApprovalMode: domain.ApprovalModeRiskBased}
		require.Equal(t, policy.DecisionRequireApproval, policy.Evaluate(eng, pol, policy.ToolMeta{
			Name: "crit", Risk: "critical", Class: policy.ClassInternal, ApprovalClass: "recon",
		}, now).Kind)
		require.Equal(t, policy.DecisionDeny, policy.Evaluate(eng, pol, policy.ToolMeta{
			Name: "crit-missing", Risk: "critical", Class: policy.ClassInternal,
		}, now).Kind)
	})

	t.Run("canonical approval hash binds L3 policy and service action refs", func(t *testing.T) {
		base := approvalhash.Binding{
			Kind:            string(domain.ApprovalKindToolInvocation),
			EngagementID:    "eng-1",
			ToolName:        "lab_service_action",
			ValidatedArgs:   json.RawMessage(`{"action":"start_tunnel","service_id":"svc-1"}`),
			EffectivePolicy: toolcatalog.EffectivePolicy{ApprovalClass: "pivot_tunnel", Risk: "high", LabProfile: "lab-isolated", LabOnly: true, NetworkMode: "l2_isolated"},
			ImageRef:        "pwnix-lab-pivot:local",
			ImageDigest:     "sha256:image",
			NetworkMode:     "l2_isolated",
			ServiceRefs:     []string{"chisel"},
			ActionRefs:      []string{"start_tunnel"},
		}
		baseHash, err := approvalhash.Compute(base)
		require.NoError(t, err)
		mutations := map[string]func(*approvalhash.Binding){
			"l3_policy": func(b *approvalhash.Binding) {
				b.L3PolicyJSON = json.RawMessage(`{"gateway":true,"rate":{"packets_per_second":50}}`)
			},
			"service_refs": func(b *approvalhash.Binding) { b.ServiceRefs = []string{"sliver"} },
			"action_refs":  func(b *approvalhash.Binding) { b.ActionRefs = []string{"list_sessions"} },
		}
		for name, mutate := range mutations {
			t.Run("hash/"+name, func(t *testing.T) {
				changed := base
				changed.ServiceRefs = append([]string(nil), base.ServiceRefs...)
				changed.ActionRefs = append([]string(nil), base.ActionRefs...)
				mutate(&changed)
				got, err := approvalhash.Compute(changed)
				require.NoError(t, err)
				require.NotEqual(t, baseHash, got)
			})
		}
	})
}

func TestSecurityM7HardcodedKeyPatternOutputRedacted(t *testing.T) {
	ch := newCloudHarness(t)
	_, err := ch.ex.Execute(ch.ctx, ch.request(""))
	require.Error(t, err)
	var are *ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	ch.approve(are.ApprovalID)

	truncatedPEM := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
	ch.runner.setResult(sandbox.ToolRunResult{
		ContainerID: "cloud-cid-redact",
		ExitCode:    0,
		Stdout: []byte("malformed output AKIAABCDEFGHIJKLMNOP client_secret=azure-s3cr3t-value " +
			"password=hunter2-secret valid-key " + truncatedPEM),
		Stderr: []byte("stderr Bearer abcDEF123._-+/= " + cloudTestSecretKey),
	})
	res, err := ch.ex.Execute(ch.ctx, ch.request(are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)

	secretTokens := []string{
		"AKIAABCDEFGHIJKLMNOP", "azure-s3cr3t-value", "hunter2-secret",
		"abcDEF123._-+/=", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
		cloudTestAccessKey, cloudTestSecretKey,
	}
	check := func(label, value string) {
		for _, token := range secretTokens {
			require.NotContains(t, value, token, "%s leaked secret token", label)
		}
	}
	check("result output", res.Output)
	for _, art := range res.Artifacts {
		require.Equal(t, domain.ArtifactUntrusted, art.Trust)
		data, _, readErr := ch.art.Read(ch.ctx, art.ID, 0)
		require.NoError(t, readErr)
		check("artifact "+art.Provenance, string(data))
	}
	events, err := ch.records.ListEvents(ch.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range events {
		check("event "+ev.Kind, ev.PayloadJSON)
	}
	invocations, err := ch.records.ListToolInvocationsByRun(ch.ctx, testRunID)
	require.NoError(t, err)
	for _, inv := range invocations {
		check("invocation args", inv.ArgsJSON)
		check("invocation argv", inv.NormalizedArgvJSON)
		check("invocation scope", inv.ScopeCheckJSON)
	}
	approvals, err := ch.records.ListApprovalsByRun(ch.ctx, testRunID)
	require.NoError(t, err)
	for _, approval := range approvals {
		check("approval proposed", approval.ProposedActionJSON)
		check("approval description", approval.Description)
	}
	require.NoError(t, ch.records.VerifyEventChain(ch.ctx))
	ch.assertNoSecretLeak(t, "proxy-secret-"+testEngagementID)
}
