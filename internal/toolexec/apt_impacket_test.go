package toolexec

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/rtnet"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/secrets"
	"rtresearch/internal/toolcatalog"
	"rtresearch/internal/vault"
)

// impacketTestPreparer is a minimal CredentialPreparer because internal/
// credinject imports toolexec and cannot be used from this package's tests. It
// records the same invocation-linked secret-use audit row the vault injector
// writes and returns fixed material for argv substitution.
type impacketTestPreparer struct {
	vault      *vault.Service
	credential domain.Credential
	material   CredentialMaterial
}

func (p *impacketTestPreparer) ResolveCredential(context.Context, string, string) (CredentialMaterial, error) {
	return p.material, nil
}

func (p *impacketTestPreparer) Prepare(ctx context.Context, in CredentialPrepareInput) (CredentialPrepared, error) {
	redactor := vault.NewRedactor()
	for _, secret := range []string{p.material.User, p.material.Domain, p.material.Password, p.material.NTHash} {
		redactor.AddSecret(secret)
	}
	if err := p.vault.RecordUse(ctx, domain.SecretUse{
		CredentialID: p.credential.ID,
		EngagementID: p.credential.EngagementID,
		RunID:        in.RunID,
		NodeID:       in.NodeID,
		SessionID:    in.SessionID,
		InvocationID: in.InvocationID,
		Purpose:      "tool:" + in.Purpose,
		UsedAt:       time.Now().UTC(),
	}); err != nil {
		return CredentialPrepared{}, credentialUnavailable("credential_secret_use_failed")
	}
	return CredentialPrepared{
		Material: p.material,
		Files:    map[string][]byte{"/work/.rt/cred.json": []byte(`{"kind":"password"}`)},
		Env:      map[string]string{"RT_CRED_KIND": "password"},
		Redactor: redactor,
	}, nil
}

type impacketHarness struct {
	h        *harness
	vault    *vault.Service
	input    domain.Credential
	preparer *impacketTestPreparer
}

func newImpacketHarness(t *testing.T, brokenVault bool) *impacketHarness {
	t.Helper()
	h, _, _, _ := setupGatewayHarness(t)
	// Scope only the DC target and the exact TCP ports the action needs.
	h.scopeRules = []domain.ScopeRule{{
		ID: "rule-ip-dc", EngagementID: testEngagementID,
		Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "135,445",
		CreatedAt: h.clock.Now(),
	}}
	h.ex.DataStager = &fakeDataStager{data: map[string][]byte{"users-small": []byte("alice\njdoe\n")}}

	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	svc := &vault.Service{Store: h.records, Sealer: sealer, Now: h.clock.Now, Redactor: vault.NewRedactor()}
	input, err := svc.AddCredential(h.ctx, vault.AddCredentialInput{
		ID: "cred-input", EngagementID: testEngagementID, Kind: domain.CredentialPassword,
		Principal: "operator", Domain: "LAB", Secret: []byte("OperatorPass!"),
	})
	require.NoError(t, err)
	preparer := &impacketTestPreparer{
		vault: svc, credential: *input,
		material: CredentialMaterial{User: "operator", Domain: "LAB", Password: "OperatorPass!"},
	}
	h.ex.CredInjector = preparer
	if brokenVault {
		h.ex.Vault = &vault.Service{Store: h.records, Redactor: vault.NewRedactor()}
	} else {
		h.ex.Vault = svc
	}
	return &impacketHarness{h: h, vault: svc, input: *input, preparer: preparer}
}

func (ih *impacketHarness) request(approvalID string) ExecuteRequest {
	req := gatewayRequest(ih.h, approvalID, `{"action":"secretsdump","target":"10.20.30.40","credential_ref":"cred-input"}`)
	req.ToolName = "impacket_action"
	req.TargetHost = "10.20.30.40"
	return req
}

func TestParseImpacketSecretsDumpExtractsAndRedacts(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		ih := newImpacketHarness(t, false)
		h := ih.h
		h.sb.setRunResult(sandbox.ToolRunResult{
			ContainerID: "cid-impacket", ExitCode: 0,
			Stdout: readTestFixture(t, "impacket_secretsdump.txt"),
		})
		are := h.requireApproval(ih.request(""))
		h.approve(are.ApprovalID)
		res, err := h.ex.Execute(h.ctx, ih.request(are.ApprovalID))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		require.NotEmpty(t, res.Invocation.StdoutArtifactID)

		creds, err := h.records.ListCredentialsByEngagement(h.ctx, testEngagementID)
		require.NoError(t, err)
		var extracted []domain.Credential
		for _, cred := range creds {
			if cred.ProvenanceInvocationID == res.Invocation.ID {
				extracted = append(extracted, cred)
			}
		}
		require.NotEmpty(t, extracted)
		for _, cred := range extracted {
			require.Equal(t, domain.CredentialNTLMHash, cred.Kind)
		}
		var alice *domain.Credential
		for i := range extracted {
			if extracted[i].Kind == domain.CredentialNTLMHash && extracted[i].Principal == "alice" {
				alice = &extracted[i]
			}
		}
		require.NotNil(t, alice)
		require.Equal(t, "LAB", alice.Domain)
		require.InDelta(t, 0.8, alice.Confidence, 0.0001)
		require.Equal(t, "10.20.30.40", alice.Target)
		require.Equal(t, "10.20.30.40", alice.SourceHost)
		require.Equal(t, domain.CredentialStatusActive, alice.Status)
		require.Equal(t, res.Invocation.StdoutArtifactID, alice.ProvenanceArtifactID)
		require.Equal(t, res.Invocation.ID, alice.ProvenanceInvocationID)
		require.True(t, json.Valid([]byte(alice.MetadataJSON)))
		var metadata map[string]any
		require.NoError(t, json.Unmarshal([]byte(alice.MetadataJSON), &metadata))
		require.Equal(t, "secretsdump", metadata["source"])
		require.Equal(t, "secretsdump", metadata["action"])
		require.EqualValues(t, 1104, metadata["rid"])
		secret, err := ih.vault.Resolve(h.ctx, alice.ID, testEngagementID)
		require.NoError(t, err)
		require.Equal(t, "8846f7eaee8fb117ad06bdd830b7586c", string(secret))

		data, rec, err := h.art.Read(h.ctx, res.Invocation.StdoutArtifactID, 1<<20)
		require.NoError(t, err)
		require.Equal(t, rec.Size, int64(len(data)))
		for _, leaked := range []string{
			"8846f7eaee8fb117ad06bdd830b7586c", "31d6cfe0d16ae931b73c59d7e0c089c0",
			"aad3b435b51404eeaad3b435b51404ee", "PlainFixturePassword123", "FixtureCleartextSecret",
			"1234567890abcdef", "ServiceClearText!", "UnknownClearText:With:Colons",
			"AspNetClearText", "SqsaAnswer", "1234:abcd:efgh",
		} {
			require.NotContains(t, string(data), leaked)
			require.NotContains(t, res.Output, leaked)
			require.NotContains(t, res.Invocation.NormalizedArgvJSON, leaked)
		}
		require.NotContains(t, res.Output, "8846f7eaee8fb117ad06bdd830b7586c")
		require.NotContains(t, res.Invocation.ArgsJSON, "OperatorPass!")
		require.NotContains(t, res.Invocation.NormalizedArgvJSON, "OperatorPass!")

		uses, err := h.records.ListSecretUses(h.ctx, ih.input.ID)
		require.NoError(t, err)
		require.NotEmpty(t, uses)
		require.Equal(t, res.Invocation.ID, uses[0].InvocationID)

		events, err := h.records.ListEventsByKindAndActor(h.ctx, "secret_extraction_failed", testEngagementID)
		require.NoError(t, err)
		require.Empty(t, events)
		runID := testRunID
		allEvents, err := h.records.ListEvents(h.ctx, &runID, 0, 500)
		require.NoError(t, err)
		for _, event := range allEvents {
			for _, leaked := range []string{
				"8846f7eaee8fb117ad06bdd830b7586c", "OperatorPass!", "FixtureCleartextSecret",
				"PlainFixturePassword123", "ServiceClearText!", "UnknownClearText:With:Colons",
				"AspNetClearText", "SqsaAnswer", "1234:abcd:efgh",
			} {
				require.NotContains(t, event.PayloadJSON, leaked)
			}
		}
	})

	t.Run("vault add failure fails closed", func(t *testing.T) {
		ih := newImpacketHarness(t, true)
		h := ih.h
		h.sb.setRunResult(sandbox.ToolRunResult{
			ContainerID: "cid-impacket", ExitCode: 0,
			Stdout: readTestFixture(t, "impacket_secretsdump.txt"),
		})
		audit := &fakeNetAudit{}
		audit.setEntries(rtnet.AuditEntry{
			Seq: 7, EngagementID: testEngagementID, Segment: "internal",
			DstIP: "10.20.30.40", DstPort: "445", Protocol: "tcp",
			Action: "allow", Reason: "allow_rule", Rule: "10.20.30.40|tcp|445", Packets: 1, Bytes: 60,
		})
		h.ex.NetAudit = audit
		are := h.requireApproval(ih.request(""))
		h.approve(are.ApprovalID)
		res, err := h.ex.Execute(h.ctx, ih.request(are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrSecretExtraction)
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, res.Invocation.StdoutArtifactID)
		require.Empty(t, res.Artifacts)
		arts, err := h.records.ListArtifactsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, arts)
		cursor, err := h.records.GetRTNetAuditCursor(h.ctx, testEngagementID)
		require.NoError(t, err)
		require.Equal(t, int64(7), cursor)
		flows, err := h.records.ListEventsByKindAndActor(h.ctx, "network_flow_allowed", testEngagementID)
		require.NoError(t, err)
		require.Len(t, flows, 1)
		require.Contains(t, flows[0].PayloadJSON, `"dst_port":"445"`)

		creds, err := h.records.ListCredentialsByEngagement(h.ctx, testEngagementID)
		require.NoError(t, err)
		for _, cred := range creds {
			require.NotEqual(t, res.Invocation.ID, cred.ProvenanceInvocationID)
		}
		events, err := h.records.ListEventsByKindAndActor(h.ctx, "secret_extraction_failed", testEngagementID)
		require.NoError(t, err)
		require.Len(t, events, 1)
		require.Contains(t, events[0].PayloadJSON, `"reason":"vault_persist_failed"`)
		require.NotContains(t, events[0].PayloadJSON, "8846f7eaee8fb117ad06bdd830b7586c")
		require.NotContains(t, events[0].PayloadJSON, "FixtureCleartextSecret")
	})
}

func TestImpacketGatewayRequiresActionPortsAndScope(t *testing.T) {
	cases := []struct {
		name      string
		args      string
		ports     string
		wantError string
	}{
		{
			name:      "secretsdump missing all ports",
			args:      `{"action":"secretsdump","target":"10.20.30.40","credential_ref":"cred-input"}`,
			wantError: "explicit non-empty Ports",
		},
		{
			name:      "secretsdump missing 135",
			args:      `{"action":"secretsdump","target":"10.20.30.40","credential_ref":"cred-input"}`,
			ports:     "445",
			wantError: "missing required action port 135",
		},
		{
			name:      "GetUserSPNs missing 389",
			args:      `{"action":"GetUserSPNs","target":"10.20.30.40","domain":"corp.example","credential_ref":"cred-input"}`,
			ports:     "88,445",
			wantError: "missing required action port 389",
		},
		{
			name:      "GetNPUsers missing 88",
			args:      `{"action":"GetNPUsers","target":"10.20.30.40","domain":"corp.example"}`,
			ports:     "445",
			wantError: "missing required action port 88",
		},
		{
			name:      "GetNPUsers missing domain",
			args:      `{"action":"GetNPUsers","target":"10.20.30.40"}`,
			ports:     "88",
			wantError: "domain",
		},
		{
			name:      "GetUserSPNs missing domain",
			args:      `{"action":"GetUserSPNs","target":"10.20.30.40","credential_ref":"cred-input"}`,
			ports:     "445",
			wantError: "domain",
		},
		{
			name:      "wmiexec missing 135",
			args:      `{"action":"wmiexec","target":"10.20.30.40","credential_ref":"cred-input","command":"whoami"}`,
			ports:     "445",
			wantError: "missing required action port 135",
		},
		{
			name:      "lookupsid missing 445",
			args:      `{"action":"lookupsid","target":"10.20.30.40","credential_ref":"cred-input"}`,
			ports:     "135",
			wantError: "missing required action port 445",
		},
		{
			name:      "smbclient missing 445",
			args:      `{"action":"smbclient_ls","target":"10.20.30.40","credential_ref":"cred-input"}`,
			ports:     "135",
			wantError: "missing required action port 445",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ih := newImpacketHarness(t, false)
			h := ih.h
			if tc.name == "GetNPUsers missing 88" || tc.name == "GetNPUsers missing domain" {
				// GetNPUsers intentionally needs no credential; the harness
				// credential is otherwise unused.
				h.ex.CredInjector = nil
			}
			h.scopeRules = []domain.ScopeRule{{
				ID: "rule-ip-dc", EngagementID: testEngagementID,
				Type: domain.ScopeIP, Value: "10.20.30.40", Ports: tc.ports,
				CreatedAt: h.clock.Now(),
			}}
			req := gatewayRequest(h, "", tc.args)
			req.ToolName = "impacket_action"
			req.TargetHost = "10.20.30.40"
			_, err := h.ex.Execute(h.ctx, req)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantError)
			require.Empty(t, h.sb.getRunSpecs())
		})
	}

	for action, ports := range map[string][]int{
		"secretsdump": {135, 445}, "GetNPUsers": {88}, "GetUserSPNs": {88, 389, 445},
		"smbclient_ls": {445}, "wmiexec": {135, 445}, "lookupsid": {135, 445},
	} {
		require.ElementsMatch(t, ports, toolcatalog.ImpacketRequiredPorts(action), action)
	}
}

func TestGetUserSPNsProvenanceAndSPNsOutput(t *testing.T) {
	ih := newImpacketHarness(t, false)
	h := ih.h
	h.scopeRules = []domain.ScopeRule{
		{ID: "rule-ip-dc", EngagementID: testEngagementID, Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "88,389,445", CreatedAt: h.clock.Now()},
		{ID: "rule-domain", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "corp.example", Ports: "88,389,445", CreatedAt: h.clock.Now()},
	}
	tgs := readTestFixture(t, "apt/impacket_spns.txt")
	h.ex.DataStager = &fakeDataStager{data: map[string][]byte{"users-small": []byte("jdoe\n")}}
	if resolver, ok := h.ex.Resolver.(*fakeHostResolver); ok {
		resolver.ips["corp.example"] = []net.IPAddr{{IP: net.ParseIP("10.20.30.40")}}
	}
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID:    "cid-kerberoast",
		ExitCode:       0,
		Stderr:         []byte("Kerberoasting requested for corp.example\n"),
		CollectedFiles: []sandbox.CollectedFile{{Path: "/work/out/spns.txt", Data: tgs}},
	})
	args := `{"action":"GetUserSPNs","target":"10.20.30.40","domain":"corp.example","credential_ref":"cred-input"}`
	req := gatewayRequest(h, "", args)
	req.ToolName = "impacket_action"
	req.TargetHost = "10.20.30.40"
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)
	req.ApprovalID = are.ApprovalID
	res, err := h.ex.Execute(h.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Empty(t, res.Invocation.StdoutArtifactID)
	require.NotEmpty(t, res.Invocation.StderrArtifactID)
	require.Contains(t, res.Output, `"parser":"impacket-spns"`)
	require.Contains(t, res.Output, "svc_sql")
	require.NotContains(t, res.Output, "aabbccddeeff")
	require.NotContains(t, res.Output, "feedface")

	var spnsArtifactID string
	for _, art := range res.Artifacts {
		if strings.HasSuffix(art.Provenance, ":out:spns.txt") {
			spnsArtifactID = art.ID
		}
	}
	require.NotEmpty(t, spnsArtifactID)
	spnsData, _, err := h.art.Read(h.ctx, spnsArtifactID, 1<<20)
	require.NoError(t, err)
	require.NotContains(t, string(spnsData), "aabbccddeeff")
	require.NotContains(t, string(spnsData), "deadbeefdeadbeefdeadbeefdeadbeef")
	require.NotContains(t, string(spnsData), "feedface")
	creds, err := h.records.ListCredentialsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	var extracted []domain.Credential
	for _, cred := range creds {
		if cred.ProvenanceInvocationID == res.Invocation.ID {
			extracted = append(extracted, cred)
		}
	}
	require.Len(t, extracted, 2)
	for _, cred := range extracted {
		require.Equal(t, domain.CredentialKerberosTGS, cred.Kind)
		require.Equal(t, spnsArtifactID, cred.ProvenanceArtifactID)
		require.NotEqual(t, res.Invocation.StderrArtifactID, cred.ProvenanceArtifactID)
	}
}

func TestImpacketCCacheRequiresCCacheMaterial(t *testing.T) {
	h := newHarness(t)
	m, ok := toolcatalog.Get("impacket_action")
	require.True(t, ok)
	h.ex.DataStager = &fakeDataStager{data: map[string][]byte{"users-small": []byte("jdoe\n")}}
	h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
		"cred-password": {User: "operator", Domain: "CORP", Password: "PasswordOnly!"},
		"cred-ccache":   {User: "operator", Domain: "CORP", Files: map[string][]byte{"ccache": []byte("ccache-bytes")}},
	}}
	raw := json.RawMessage(`{"action":"secretsdump","target":"10.20.30.40","credential_ref":"cred-password","auth_kind":"ccache"}`)
	argv, err := m.BuildArgs(raw)
	require.NoError(t, err)
	var argsObj map[string]any
	require.NoError(t, json.Unmarshal(raw, &argsObj))
	_, err = h.ex.prepareRun(h.ctx, m, argsObj, argv, "cred-password", testEngagementID, domain.ToolInvocation{}, "")
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	require.Equal(t, "ccache_credential_required", credentialUnavailableReason(err))

	raw = json.RawMessage(`{"action":"secretsdump","target":"10.20.30.40","credential_ref":"cred-ccache","auth_kind":"ccache"}`)
	argv, err = m.BuildArgs(raw)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &argsObj))
	_, err = h.ex.prepareRun(h.ctx, m, argsObj, argv, "cred-ccache", testEngagementID, domain.ToolInvocation{}, "")
	require.NoError(t, err)
}

func TestGetNPUsersASREPAddsVaultCredentials(t *testing.T) {
	ih := newImpacketHarness(t, false)
	h := ih.h
	h.scopeRules = []domain.ScopeRule{
		{ID: "rule-ip-dc", EngagementID: testEngagementID, Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "88", CreatedAt: h.clock.Now()},
		{ID: "rule-domain", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "corp.example", Ports: "88", CreatedAt: h.clock.Now()},
	}
	if resolver, ok := h.ex.Resolver.(*fakeHostResolver); ok {
		resolver.ips["corp.example"] = []net.IPAddr{{IP: net.ParseIP("10.20.30.40")}}
	}
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-asrep", ExitCode: 0,
		Stdout: readTestFixture(t, "impacket_asrep.txt"),
	})
	args := `{"action":"GetNPUsers","target":"10.20.30.40","domain":"corp.example"}`
	req := gatewayRequest(h, "", args)
	req.ToolName = "impacket_action"
	req.TargetHost = "10.20.30.40"
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)
	req.ApprovalID = are.ApprovalID
	res, err := h.ex.Execute(h.ctx, req)
	require.NoError(t, err)
	creds, err := h.records.ListCredentialsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	var extracted []domain.Credential
	for _, cred := range creds {
		if cred.ProvenanceInvocationID == res.Invocation.ID {
			extracted = append(extracted, cred)
		}
	}
	require.Len(t, extracted, 2)
	for _, cred := range extracted {
		require.Equal(t, domain.CredentialKerberosTGT, cred.Kind)
		require.Equal(t, res.Invocation.StdoutArtifactID, cred.ProvenanceArtifactID)
	}
}

func TestImpacketVaultPartialWriteRollsBack(t *testing.T) {
	h := newHarness(t)
	sealer, err := secrets.New(bytes.Repeat([]byte{0x24}, 32))
	require.NoError(t, err)
	h.ex.Vault = &vault.Service{Store: h.records, Sealer: sealer, Now: h.clock.Now, Redactor: vault.NewRedactor()}
	extraction := impacketExtraction{Secrets: []impacketExtractedSecret{
		{
			Kind: domain.CredentialNTLMHash, Principal: "alice", Domain: "LAB",
			Secret: []byte("8846f7eaee8fb117ad06bdd830b7586c"), MetadataJSON: `{"source":"secretsdump"}`,
		},
		{
			Kind: domain.CredentialKind("unsupported-kind"), Principal: "bob", Domain: "LAB",
			Secret: []byte("deadbeefdeadbeefdeadbeefdeadbeef"), MetadataJSON: `{"source":"secretsdump"}`,
		},
	}}
	added, err := h.ex.persistImpacketSecrets(h.ctx, testEngagementID, "10.20.30.40", "inv-partial", "art-provenance", extraction)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrSecretExtraction)
	require.Len(t, added, 1)
	creds, err := h.records.ListCredentialsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Len(t, creds, 1)
	require.Equal(t, domain.CredentialStatusRevoked, creds[0].Status)
}

func TestImpacketFallbackRedactsBeforeSnippetTruncation(t *testing.T) {
	secret := "FallbackSecret_0123456789abcdef"
	stdout := strings.Repeat("A", 1990) + secret
	stderr := strings.Repeat("B", 1990) + secret
	ex := &Executor{}
	args := map[string]any{"action": "secretsdump", "target": "10.20.30.40", "credential_ref": "cred-input"}
	out, _, err := ex.formatOutputWithRedactor(context.Background(), "run-fallback", "impacket_action", args, sandbox.ToolRunResult{
		ExitCode: 1, Stdout: []byte(stdout), Stderr: []byte(stderr),
	}, nil, newRunRedactor(secret))
	require.NoError(t, err)
	require.NotContains(t, out, secret)
	require.NotContains(t, out, secret[:20])
}

func TestParseImpacketASREPAndTGSVaultKinds(t *testing.T) {
	prepare := func(t *testing.T, action, domainArg string, result sandbox.ToolRunResult) impacketExtraction {
		t.Helper()
		extracted, err := extractImpacketSecrets(action, "10.20.30.40", domainArg, result)
		require.NoError(t, err)
		require.NotEmpty(t, extracted.Secrets)
		for _, secret := range extracted.Secrets {
			require.NotEmpty(t, secret.Principal)
			require.NoError(t, json.Unmarshal([]byte(secret.MetadataJSON), &map[string]any{}))
		}
		return extracted
	}

	asrep := prepare(t, "GetNPUsers", "CORP.EXAMPLE", sandbox.ToolRunResult{
		Stdout: readTestFixture(t, "impacket_asrep.txt"),
	})
	require.Len(t, asrep.Secrets, 2)
	require.Equal(t, domain.CredentialKerberosTGT, asrep.Secrets[0].Kind)
	require.Equal(t, "jdoe", asrep.Secrets[0].Principal)
	require.Equal(t, "CORP.EXAMPLE", asrep.Secrets[0].Domain)
	var asrepMeta map[string]any
	require.NoError(t, json.Unmarshal([]byte(asrep.Secrets[0].MetadataJSON), &asrepMeta))
	require.Equal(t, "asrep", asrepMeta["hash_type"])
	require.NotContains(t, strings.Join(asrep.Redaction, ","), "xxxx")

	tgs := prepare(t, "GetUserSPNs", "CORP.EXAMPLE", sandbox.ToolRunResult{
		CollectedFiles: []sandbox.CollectedFile{{Path: "/work/out/spns.txt", Data: readTestFixture(t, "apt/impacket_spns.txt")}},
	})
	require.Len(t, tgs.Secrets, 2)
	require.Equal(t, domain.CredentialKerberosTGS, tgs.Secrets[0].Kind)
	require.Equal(t, "svc_sql", tgs.Secrets[0].Principal)
	require.Equal(t, "CORP.EXAMPLE", tgs.Secrets[0].Domain)
	var tgsMeta map[string]any
	require.NoError(t, json.Unmarshal([]byte(tgs.Secrets[0].MetadataJSON), &tgsMeta))
	require.Equal(t, "GetUserSPNs", tgsMeta["source"])
}
