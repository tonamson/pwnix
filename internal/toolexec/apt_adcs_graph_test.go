package toolexec

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/toolcatalog"
)

func TestCertipyFindParserFixtureAndAllowlist(t *testing.T) {
	m, ok := toolcatalog.Get("certipy_action")
	require.True(t, ok)
	require.NoError(t, toolcatalog.Validate(m))
	require.ElementsMatch(t, []string{"find", "enum_ca", "auth"}, certipyActionEnum(t, m))

	out, ok := ParseToolOutput("certipy-json", readTestFixture(t, "certipy.json"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	for _, leaked := range []string{
		"CertipyFixtureSecret",
		"-----BEGIN CERTIFICATE-----",
		"-----BEGIN PRIVATE KEY-----",
		"ca01.pfx",
		"ca01.ccache",
	} {
		require.NotContains(t, out, leaked)
	}
	require.Contains(t, out, "[REDACTED]")

	var parsed certipyParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "certipy-json", parsed.Parser)
	require.False(t, parsed.Truncated)
	require.NotEmpty(t, parsed.Findings)
	require.NotEmpty(t, parsed.Objects)

	var foundESC1, foundESC7, foundESC13 bool
	for _, finding := range parsed.Findings {
		switch finding.Vulnerability {
		case "ESC1":
			foundESC1 = true
			require.Equal(t, "certificate_template", finding.Category)
			require.Equal(t, "VulnTemplate", finding.Name)
		case "ESC7":
			foundESC7 = true
			require.Equal(t, "certificate_authority", finding.Category)
			require.NotContains(t, finding.Detail, "CertipyFixtureSecret")
		case "ESC13":
			foundESC13 = true
			require.Equal(t, "issuance_policy", finding.Category)
		}
	}
	require.True(t, foundESC1)
	require.True(t, foundESC7)
	require.True(t, foundESC13)

	categories := map[string]bool{}
	for _, object := range parsed.Objects {
		categories[object.Category] = true
		require.NotContains(t, object.Name, "-----BEGIN")
	}
	require.True(t, categories["certificate_authority"])
	require.True(t, categories["certificate_template"])
	require.True(t, categories["enrollment_service"])
}

func certipyActionEnum(t *testing.T, m toolcatalog.Manifest) []string {
	t.Helper()
	var schema struct {
		Properties map[string]struct {
			Enum []string `json:"enum"`
		} `json:"properties"`
	}
	require.NoError(t, json.Unmarshal(m.InputSchema, &schema))
	return schema.Properties["action"].Enum
}

func TestCertipyCAParserFixtureAndSanitization(t *testing.T) {
	res, err := ParseToolOutputFiles("certipy_action", []CollectedFile{{
		Path: "/work/out/certipy_Certipy.json",
		Data: readTestFixture(t, "apt/certipy_ca.json"),
	}})
	require.NoError(t, err)
	encoded, err := json.Marshal(res)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), ".pfx")
	require.NotContains(t, string(encoded), ".ccache")

	var parsed certipyParsed
	require.NoError(t, json.Unmarshal(encoded, &parsed))
	require.Len(t, parsed.Objects, 2)
	require.Equal(t, "certificate_authority", parsed.Objects[0].Category)
	require.Equal(t, "CORP-CA", parsed.Objects[0].Name)
	require.Equal(t, "ca01.corp.example", parsed.Objects[0].DNSName)
	require.Equal(t, "enrollment_service", parsed.Objects[1].Category)
}

func TestCertipyAuthParserFixtureAndSecretFree(t *testing.T) {
	raw := readTestFixture(t, "apt/certipy_auth.json")
	out, ok := ParseToolOutput("certipy-json", raw, parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	for _, leaked := range []string{
		"0123456789abcdef0123456789abcdef",
		"svc_adcs.ccache",
		"svc_adcs.pfx",
		"-----BEGIN PRIVATE KEY-----",
		"-----BEGIN CERTIFICATE-----",
		"QUFBQUFB",
		`"blob"`,
		`"pfx"`,
		`"ccache"`,
	} {
		require.NotContains(t, out, leaked)
	}
	var parsed certipyParsed
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "success", parsed.Status)
	require.Equal(t, "CORP\\svc_adcs", parsed.Account)
	require.Empty(t, parsed.Error)

	_, err := ParseToolOutputFiles("certipy_action", []CollectedFile{{
		Path: "/work/out/svc_adcs.pfx",
		Data: raw,
	}})
	require.Error(t, err)
	for _, path := range []string{"/work/out/svc_adcs.ccache", "/work/out/svc_adcs.key", "/work/out/svc_adcs.p12", "/work/out/svc_adcs.pem"} {
		_, err := ParseToolOutputFiles("certipy_action", []CollectedFile{{Path: path, Data: raw}})
		require.Error(t, err, path)
	}
}

func TestBloodHoundZipParserFixtureAndBounds(t *testing.T) {
	jsonFiles := []CollectedFile{
		{Path: "/work/out/bh/computers.json", Data: readTestFixture(t, "bloodhound/computers.json")},
		{Path: "/work/out/bh/domains.json", Data: readTestFixture(t, "bloodhound/domains.json")},
		{Path: "/work/out/bh/groups.json", Data: readTestFixture(t, "bloodhound/groups.json")},
		{Path: "/work/out/bh/users.json", Data: readTestFixture(t, "bloodhound/users.json")},
	}
	archive := bloodhoundZip(t, jsonFiles, map[string][]byte{"README.txt": []byte("not json")})
	res, err := ParseToolOutputFiles("bloodhound_collect", []CollectedFile{{Path: "/work/out/bh.zip", Data: archive}})
	require.NoError(t, err)
	encoded, err := json.Marshal(res)
	require.NoError(t, err)
	want := readTestFixture(t, "apt/bloodhound.zip.json")
	require.JSONEq(t, string(want), string(encoded))
	require.NotContains(t, string(encoded), "bhFixtureSecret")

	traversal := bloodhoundZip(t, nil, map[string][]byte{"../users.json": readTestFixture(t, "bloodhound/users.json")})
	_, err = ParseToolOutputFiles("bloodhound_collect", []CollectedFile{{Path: "/work/out/bh.zip", Data: traversal}})
	require.Error(t, err)

	symlink := bloodhoundZipWithMutation(t, []*zip.FileHeader{{
		Name:   "users.json",
		Method: zip.Store,
	}}, func(h *zip.FileHeader) { h.SetMode(os.ModeSymlink | 0o777) })
	_, err = ParseToolOutputFiles("bloodhound_collect", []CollectedFile{{Path: "/work/out/bh.zip", Data: symlink}})
	require.Error(t, err)

	tooMany := map[string][]byte{}
	for i := 0; i < maxBloodHoundFiles+1; i++ {
		tooMany[string(rune('a'+i))+".json"] = []byte(`{"data":[],"meta":{"type":"users"}}`)
	}
	_, err = ParseToolOutputFiles("bloodhound_collect", []CollectedFile{{Path: "/work/out/bh.zip", Data: bloodhoundZip(t, nil, tooMany)}})
	require.Error(t, err)

	duplicate := bloodhoundZipBuild(t, []*zip.FileHeader{
		{Name: "users.json", Method: zip.Deflate},
		{Name: "users.json", Method: zip.Deflate},
	}, nil, func(int, *zip.FileHeader) []byte { return readTestFixture(t, "bloodhound/users.json") })
	_, err = ParseToolOutputFiles("bloodhound_collect", []CollectedFile{{Path: "/work/out/bh.zip", Data: duplicate}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "duplicate")

	bomb := bloodhoundZip(t, nil, map[string][]byte{"users.json": bytes.Repeat([]byte("A"), maxBloodHoundZipFile+1)})
	_, err = parseBloodHoundFiles([]CollectedFile{{Path: "/work/out/bh.zip", Data: bomb}})
	require.ErrorIs(t, err, ErrOutputTooLarge)

	nonJSON := bloodhoundZip(t, nil, map[string][]byte{"README.txt": []byte("not json")})
	_, err = ParseToolOutputFiles("bloodhound_collect", []CollectedFile{{Path: "/work/out/bh.zip", Data: nonJSON}})
	require.Error(t, err)

	oversize := append([]byte(nil), archive...)
	oversize = append(oversize, bytes.Repeat([]byte("A"), maxBloodHoundZipBytes-len(oversize)+1)...)
	_, err = ParseToolOutputFiles("bloodhound_collect", []CollectedFile{{Path: "/work/out/bh.zip", Data: oversize}})
	require.ErrorIs(t, err, ErrOutputTooLarge)
}

func bloodhoundZip(t *testing.T, files []CollectedFile, extra map[string][]byte) []byte {
	t.Helper()
	headers := make([]*zip.FileHeader, 0, len(files)+len(extra))
	for _, file := range files {
		headers = append(headers, &zip.FileHeader{Name: file.Path[len("/work/out/bh/"):], Method: zip.Deflate})
	}
	for name := range extra {
		headers = append(headers, &zip.FileHeader{Name: name, Method: zip.Deflate})
	}
	return bloodhoundZipBuild(t, headers, nil, func(i int, h *zip.FileHeader) []byte {
		if i < len(files) {
			return files[i].Data
		}
		return extra[h.Name]
	})
}

func bloodhoundZipWithMutation(t *testing.T, headers []*zip.FileHeader, mutate func(*zip.FileHeader)) []byte {
	t.Helper()
	return bloodhoundZipBuild(t, headers, mutate, func(int, *zip.FileHeader) []byte { return nil })
}

func bloodhoundZipBuild(t *testing.T, headers []*zip.FileHeader, mutate func(*zip.FileHeader), data func(int, *zip.FileHeader) []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i, header := range headers {
		if mutate != nil {
			mutate(header)
		}
		writer, err := zw.CreateHeader(header)
		require.NoError(t, err)
		if data != nil {
			_, err = writer.Write(data(i, header))
			require.NoError(t, err)
		}
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestBloodHoundPasswordOnlyAndZipDefault(t *testing.T) {
	m, ok := toolcatalog.Get("bloodhound_collect")
	require.True(t, ok)
	argv, err := m.BuildArgs(json.RawMessage(`{"domain":"corp.example","credential_ref":"cred-1"}`))
	require.NoError(t, err)
	require.NotContains(t, argv, "--zip")
	require.ErrorIs(t, checkCredentialRequirements(CredentialMaterial{
		User: "analyst", Domain: "corp.example", NTHash: "0123456789abcdef0123456789abcdef",
	}, argv), ErrCredentialUnavailable)
	require.NoError(t, checkCredentialRequirements(CredentialMaterial{
		User: "analyst", Domain: "corp.example", Password: "fixture-pass",
	}, argv))
}

func TestCertipyAuthRequiresCertificateMaterialFailClosed(t *testing.T) {
	m, ok := toolcatalog.Get("certipy_action")
	require.True(t, ok)
	argv, err := m.BuildArgs(json.RawMessage(`{"action":"auth","target":"10.0.0.5","credential_ref":"cred-cert","auth_kind":"certificate"}`))
	require.NoError(t, err)
	require.Equal(t, []string{
		"/opt/rt/bin/rt-certipy-auth.py",
		"--target", "10.0.0.5",
		"--pfx", "/work/.rt/cert.pfx",
		"--cred-file", "/work/.rt/cred.json",
		"--json",
	}, argv)

	passwordOnly := CredentialMaterial{User: "analyst", Domain: "corp.example", Password: "fixture-pass"}
	err = checkCredentialRequirements(passwordOnly, argv)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	require.Contains(t, err.Error(), "certificate_required")
	require.NoError(t, checkCredentialRequirements(CredentialMaterial{
		Files: map[string][]byte{"cert.pfx": []byte("fixture-pfx")},
	}, argv))

	h := newHarness(t)
	h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
		"cred-cert": passwordOnly,
	}}
	var argsObj map[string]any
	require.NoError(t, json.Unmarshal([]byte(`{"action":"auth","target":"10.0.0.5","credential_ref":"cred-cert","auth_kind":"certificate"}`), &argsObj))
	_, err = h.ex.prepareRun(h.ctx, m, argsObj, argv, "cred-cert", testEngagementID, domain.ToolInvocation{}, "")
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	require.Contains(t, err.Error(), "certificate_required")
	require.Empty(t, h.sb.getRunSpecs())
}

func TestADCSGraphGatewayPortsFailClosed(t *testing.T) {
	addScope := func(t *testing.T, h *harness, id string, ruleType domain.ScopeRuleType, value, ports string) {
		t.Helper()
		rule := domain.ScopeRule{
			ID: id, EngagementID: testEngagementID,
			Type: ruleType, Value: value, Ports: ports,
			CreatedAt: h.clock.Now(),
		}
		require.NoError(t, h.records.AddScopeRule(h.ctx, rule))
		h.scopeRules = append(h.scopeRules, rule)
	}
	allowSet := func(admin *gatewayTestAdmin) map[string]bool {
		allowed := map[string]bool{}
		for _, rule := range admin.get().Engagements[testEngagementID].Allow {
			allowed[rule.IP+"|"+rule.Protocol+"|"+rule.Port] = true
		}
		return allowed
	}

	t.Run("bloodhound per-port protocols", func(t *testing.T) {
		m, ok := toolcatalog.Get("bloodhound_collect")
		require.True(t, ok)
		require.ElementsMatch(t, []string{"tcp", "udp"}, m.GatewayProtocols)
		withPackManifest(t, m)
		h, admin, _ := setupL3GatewayHarness(t)
		h.ex.L3.(*L3Gateway).Resolver = h.ex.Resolver
		h.ex.Resolver.(*fakeHostResolver).set("corp.example", "10.20.30.60")
		addScope(t, h, "r-bh-ports", domain.ScopeDomain, "corp.example", "88,389,445")
		h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
			"cred-1": {User: "analyst", Domain: "corp.example", Password: "fixture-pass"},
		}}
		request := func(approvalID string) ExecuteRequest {
			req := gatewayRequest(h, approvalID, `{"domain":"corp.example","credential_ref":"cred-1"}`)
			req.ToolName = m.Name
			req.SegmentID = "seg-1"
			req.TargetHost = "corp.example"
			return req
		}
		are := h.requireApproval(request(""))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-bh", ExitCode: 0, Stdout: []byte("INFO: Found 1 domains\n")})
		_, err := h.ex.Execute(h.ctx, request(are.ApprovalID))
		require.NoError(t, err)
		require.Len(t, admin.get().Engagements[testEngagementID].Allow, 4)
		allowed := allowSet(admin)
		for _, rule := range []string{
			"10.20.30.60|tcp|88", "10.20.30.60|udp|88",
			"10.20.30.60|tcp|389", "10.20.30.60|tcp|445",
		} {
			require.True(t, allowed[rule], rule)
		}
		for _, overgrant := range []string{"10.20.30.60|udp|389", "10.20.30.60|udp|445"} {
			require.False(t, allowed[overgrant], overgrant)
		}
	})

	t.Run("scope without explicit ports denied", func(t *testing.T) {
		m, ok := toolcatalog.Get("bloodhound_collect")
		require.True(t, ok)
		withPackManifest(t, m)
		h, admin, _ := setupL3GatewayHarness(t)
		h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
			"cred-1": {User: "analyst", Domain: "corp.example", Password: "fixture-pass"},
		}}
		addScope(t, h, "r-bh-noports", domain.ScopeDomain, "noport.example", "")
		req := gatewayRequest(h, "", `{"domain":"noport.example","credential_ref":"cred-1"}`)
		req.ToolName = m.Name
		req.SegmentID = "seg-1"
		req.TargetHost = "noport.example"
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Equal(t, int64(1), admin.get().Version)
	})

	t.Run("certipy find exact tcp ports", func(t *testing.T) {
		m, ok := toolcatalog.Get("certipy_action")
		require.True(t, ok)
		withPackManifest(t, m)
		h, admin, _ := setupL3GatewayHarness(t)
		addScope(t, h, "r-cert-find", domain.ScopeIP, "10.20.30.40", "88,389,636")
		h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
			"cred-1": {User: "analyst", Domain: "corp.example", Password: "fixture-pass"},
		}}
		request := func(approvalID string) ExecuteRequest {
			req := gatewayRequest(h, approvalID, `{"action":"find","target":"10.20.30.40","credential_ref":"cred-1"}`)
			req.ToolName = m.Name
			req.SegmentID = "seg-1"
			req.TargetHost = "10.20.30.40"
			return req
		}
		are := h.requireApproval(request(""))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-cert-find", ExitCode: 0})
		_, err := h.ex.Execute(h.ctx, request(are.ApprovalID))
		require.NoError(t, err)
		require.Len(t, admin.get().Engagements[testEngagementID].Allow, 2)
		allowed := allowSet(admin)
		require.True(t, allowed["10.20.30.40|tcp|389"])
		require.True(t, allowed["10.20.30.40|tcp|636"])
	})

	t.Run("certipy auth adds pktin ports", func(t *testing.T) {
		m, ok := toolcatalog.Get("certipy_action")
		require.True(t, ok)
		withPackManifest(t, m)
		h, admin, _ := setupL3GatewayHarness(t)
		addScope(t, h, "r-cert-auth", domain.ScopeIP, "10.20.30.40", "88,389,636")
		h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
			"cred-cert": {Files: map[string][]byte{"cert.pfx": []byte("fixture-pfx")}},
		}}
		request := func(approvalID string) ExecuteRequest {
			req := gatewayRequest(h, approvalID, `{"action":"auth","target":"10.20.30.40","credential_ref":"cred-cert","auth_kind":"certificate"}`)
			req.ToolName = m.Name
			req.SegmentID = "seg-1"
			req.TargetHost = "10.20.30.40"
			return req
		}
		are := h.requireApproval(request(""))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-cert-auth", ExitCode: 0, Stdout: []byte(`{"status":"success","account":"CORP\\svc_adcs","error":""}`)})
		_, err := h.ex.Execute(h.ctx, request(are.ApprovalID))
		require.NoError(t, err)
		require.Len(t, admin.get().Engagements[testEngagementID].Allow, 4)
		allowed := allowSet(admin)
		for _, rule := range []string{
			"10.20.30.40|tcp|88", "10.20.30.40|udp|88",
			"10.20.30.40|tcp|389", "10.20.30.40|tcp|636",
		} {
			require.True(t, allowed[rule], rule)
		}
		for _, overgrant := range []string{"10.20.30.40|udp|389", "10.20.30.40|udp|636"} {
			require.False(t, allowed[overgrant], overgrant)
		}
	})

	t.Run("certipy target outside scope denied", func(t *testing.T) {
		m, ok := toolcatalog.Get("certipy_action")
		require.True(t, ok)
		withPackManifest(t, m)
		h, admin, _ := setupL3GatewayHarness(t)
		h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
			"cred-1": {User: "analyst", Domain: "corp.example", Password: "fixture-pass"},
		}}
		req := gatewayRequest(h, "", `{"action":"find","target":"10.99.99.99","credential_ref":"cred-1"}`)
		req.ToolName = m.Name
		req.SegmentID = "seg-1"
		req.TargetHost = "10.99.99.99"
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Equal(t, int64(1), admin.get().Version)
	})
}

func TestCertipyRawJSONNeverPersistedAsArtifact(t *testing.T) {
	m, ok := toolcatalog.Get("certipy_action")
	require.True(t, ok)
	withPackManifest(t, m)
	h, _, _ := setupL3GatewayHarness(t)
	rule := domain.ScopeRule{
		ID: "r-cert-artifact", EngagementID: testEngagementID,
		Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "88,389,636",
		CreatedAt: h.clock.Now(),
	}
	require.NoError(t, h.records.AddScopeRule(h.ctx, rule))
	h.scopeRules = append(h.scopeRules, rule)
	h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
		"cred-1": {User: "analyst", Domain: "corp.example", Password: "fixture-pass"},
	}}
	request := func(approvalID string) ExecuteRequest {
		req := gatewayRequest(h, approvalID, `{"action":"find","target":"10.20.30.40","credential_ref":"cred-1"}`)
		req.ToolName = m.Name
		req.SegmentID = "seg-1"
		req.TargetHost = "10.20.30.40"
		return req
	}
	are := h.requireApproval(request(""))
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-cert-artifact", ExitCode: 0,
		CollectedFiles: []sandbox.CollectedFile{{
			Path: "/work/out/certipy_Certipy.json",
			Data: readTestFixture(t, "certipy.json"),
		}},
	})
	res, err := h.ex.Execute(h.ctx, request(are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Contains(t, res.Output, "ESC1")

	artifacts, err := h.records.ListArtifactsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.NotEmpty(t, artifacts)
	joined := ""
	for _, artifact := range artifacts {
		data, _, readErr := h.art.Read(h.ctx, artifact.ID, 0)
		require.NoError(t, readErr)
		joined += string(data)
	}
	for _, leaked := range []string{
		"CertipyFixtureSecret",
		"-----BEGIN CERTIFICATE-----",
		"-----BEGIN PRIVATE KEY-----",
		"ca01.pfx",
		"ca01.ccache",
		`"Certificate"`,
		`"Private Key"`,
		`"PFX"`,
	} {
		require.NotContains(t, joined, leaked)
	}
	require.Contains(t, joined, "certificate_authority")
	runID := testRunID
	events, err := h.records.ListEvents(h.ctx, &runID, 0, 1000)
	require.NoError(t, err)
	eventText := ""
	for _, event := range events {
		eventText += event.PayloadJSON
	}
	for _, leaked := range []string{"CertipyFixtureSecret", "-----BEGIN", "ca01.pfx", "ca01.ccache"} {
		require.NotContains(t, eventText, leaked)
	}
}

func TestBloodHoundOversizeCollectedOutputFailsClosed(t *testing.T) {
	m, ok := toolcatalog.Get("bloodhound_collect")
	require.True(t, ok)
	withPackManifest(t, m)
	h, _, _ := setupL3GatewayHarness(t)
	h.ex.L3.(*L3Gateway).Resolver = h.ex.Resolver
	h.ex.Resolver.(*fakeHostResolver).set("corp.example", "10.20.30.60")
	rule := domain.ScopeRule{
		ID: "r-bh-oversize", EngagementID: testEngagementID,
		Type: domain.ScopeDomain, Value: "corp.example", Ports: "88,389,445",
		CreatedAt: h.clock.Now(),
	}
	require.NoError(t, h.records.AddScopeRule(h.ctx, rule))
	h.scopeRules = append(h.scopeRules, rule)
	h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
		"cred-1": {User: "analyst", Domain: "corp.example", Password: "fixture-pass"},
	}}
	request := func(approvalID string) ExecuteRequest {
		req := gatewayRequest(h, approvalID, `{"domain":"corp.example","credential_ref":"cred-1","zip":true}`)
		req.ToolName = m.Name
		req.SegmentID = "seg-1"
		req.TargetHost = "corp.example"
		return req
	}
	are := h.requireApproval(request(""))
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-bh-oversize", ExitCode: 0,
		CollectedFiles: []sandbox.CollectedFile{{
			Path: "/work/out/bh.zip",
			Data: bytes.Repeat([]byte("A"), maxBloodHoundZipBytes+1),
		}},
	})
	res, err := h.ex.Execute(h.ctx, request(are.ApprovalID))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrOutputTooLarge)
	require.Contains(t, err.Error(), "output_too_large")
	require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
	events, listErr := h.records.ListEventsByKindAndActor(h.ctx, "tool_output_too_large", testEngagementID)
	require.NoError(t, listErr)
	require.NotEmpty(t, events)
	require.Contains(t, events[0].PayloadJSON, "output_too_large")
}
