package toolexec

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/toolcatalog"
)

const (
	packCredTool    = "pack_m6_cred_probe"
	packProxyTool   = "pack_m6_proxy_probe"
	packDataTool    = "pack_m6_data_probe"
	packDataThree   = "pack_m6_data_three_probe"
	packCollectTool = "pack_m6_collect_probe"
	packArchiveTool = "pack_m6_archive_probe"
	packLimitsTool  = "pack_m6_limits_probe"
)

const packEchoParser = "pack_m6_echo_parser"

func mustRegisterPackBuilder(name string, fn toolcatalog.ArgBuilder) {
	if err := toolcatalog.RegisterArgBuilder(name, fn); err != nil {
		panic(fmt.Sprintf("register test arg builder %s: %v", name, err))
	}
}

func mustRegisterPackParser(name string, fn ParserFunc) {
	if err := RegisterParser(name, fn); err != nil {
		panic(fmt.Sprintf("register test parser %s: %v", name, err))
	}
}

func init() {
	mustRegisterPackBuilder(packCredTool, func(m toolcatalog.Manifest, args map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
		if _, ok := args["credential_ref"].(string); !ok {
			return nil, fmt.Errorf("credential_ref is required")
		}
		return []string{
			m.Binary,
			"-u", "{{PWNIX_CRED_USER}}",
			"-d", "{{PWNIX_CRED_DOMAIN}}",
			"-p", "{{PWNIX_CRED_PASSWORD}}",
			"-H", "{{PWNIX_CRED_NTHASH}}",
		}, nil
	})
	mustRegisterPackBuilder(packProxyTool, func(m toolcatalog.Manifest, args map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
		target, ok := args["target"].(string)
		if !ok || strings.TrimSpace(target) == "" {
			return nil, fmt.Errorf("target is required")
		}
		return []string{m.Binary, "--proxy", "{{PWNIX_PROXY_URL}}", "--target", target}, nil
	})
	mustRegisterPackBuilder(packDataTool, func(m toolcatalog.Manifest, args map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
		id, ok := args["wordlist_id"].(string)
		if !ok || id == "" {
			return nil, fmt.Errorf("wordlist_id is required")
		}
		return []string{m.Binary, "--wordlist", "/work/data/" + id}, nil
	})
	mustRegisterPackBuilder(packDataThree, func(m toolcatalog.Manifest, args map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
		out := []string{m.Binary}
		for _, field := range []string{"a", "b", "c"} {
			id, ok := args[field].(string)
			if !ok || id == "" {
				return nil, fmt.Errorf("%s is required", field)
			}
			out = append(out, "--data-"+field, "/work/data/"+id)
		}
		return out, nil
	})
	mustRegisterPackBuilder(packCollectTool, func(m toolcatalog.Manifest, args map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
		return []string{m.Binary, "-u", "{{PWNIX_CRED_USER}}", "-p", "{{PWNIX_CRED_PASSWORD}}"}, nil
	})
	mustRegisterPackBuilder(packArchiveTool, func(m toolcatalog.Manifest, args map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
		return []string{m.Binary, "/work/input"}, nil
	})
	mustRegisterPackBuilder(packLimitsTool, func(m toolcatalog.Manifest, args map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
		query, ok := args["query"].(string)
		if !ok || strings.TrimSpace(query) == "" {
			return nil, fmt.Errorf("query is required")
		}
		return []string{m.Binary, query}, nil
	})

	mustRegisterPackParser(packEchoParser, func(input []byte, maxBytes int) (string, bool) {
		b, err := marshalJSONNoEscape(map[string]any{"echo": string(input), "max": maxBytes})
		if err != nil {
			return "", false
		}
		return string(b), true
	})
	if err := RegisterFileParser(packCollectTool, func(files []CollectedFile) (any, error) {
		out := make([]map[string]any, 0, len(files))
		for _, f := range files {
			out = append(out, map[string]any{"path": f.Path, "content": string(f.Data)})
		}
		return map[string]any{"files": out}, nil
	}); err != nil {
		panic(fmt.Sprintf("register test file parser: %v", err))
	}
	if err := RegisterCollectFiles(packCollectTool, func(m toolcatalog.Manifest, args map[string]any) ([]string, error) {
		return []string{"/work/out/report.json"}, nil
	}); err != nil {
		panic(fmt.Sprintf("register test collect files: %v", err))
	}
}

func packSchema(t *testing.T, properties map[string]any, required []string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties":           properties,
		"required":             required,
	})
	require.NoError(t, err)
	return raw
}

func packBaseManifest(t *testing.T, name, networkMode, class, risk, outputParser string, schema json.RawMessage) toolcatalog.Manifest {
	t.Helper()
	return toolcatalog.Manifest{
		Name:             name,
		Description:      "pack runtime plumbing test tool",
		Pack:             "web-mvp",
		Class:            class,
		Image:            "pwnix-tools-web2:local",
		Binary:           "/usr/bin/packprobe",
		ArgvPrefix:       []string{"/usr/bin/packprobe"},
		InputSchema:      schema,
		Risk:             risk,
		NetworkMode:      networkMode,
		OutputParser:     outputParser,
		AllowedRoles:     []string{"analyst", "recon", "exploit"},
		TimeoutMaxS:      30,
		MaxOutputBytes:   4096,
		RequiresApproval: risk == "high",
		Version:          "1",
	}
}

func packCredManifest(t *testing.T) toolcatalog.Manifest {
	t.Helper()
	schema := packSchema(t, map[string]any{
		"credential_ref": map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
	}, []string{"credential_ref"})
	m := packBaseManifest(t, packCredTool, "proxy", "active", "high", packEchoParser, schema)
	m.UsesCredentials = true
	return m
}

func packProxyManifest(t *testing.T, networkMode string) toolcatalog.Manifest {
	t.Helper()
	schema := packSchema(t, map[string]any{
		"target": map[string]any{"type": "string", "minLength": 1},
	}, []string{"target"})
	return packBaseManifest(t, packProxyTool, networkMode, "active", "high", "pack_m6_unused", schema)
}

func packDataManifest(t *testing.T) toolcatalog.Manifest {
	t.Helper()
	schema := packSchema(t, map[string]any{
		"wordlist_id": map[string]any{
			"type": "string",
			"enum": []string{"dir-small", "dir-medium", "dns-small", "users-small", "passwords-small", "payloads-index"},
		},
	}, []string{"wordlist_id"})
	m := packBaseManifest(t, packDataTool, "proxy", "active", "high", "pack_m6_unused", schema)
	m.DataInputs = []string{"wordlist_id"}
	return m
}

func packDataThreeManifest(t *testing.T) toolcatalog.Manifest {
	t.Helper()
	prop := map[string]any{"type": "string", "enum": []string{"dir-small", "users-small", "passwords-small"}}
	schema := packSchema(t, map[string]any{
		"a": prop, "b": prop, "c": prop,
	}, []string{"a", "b", "c"})
	m := packBaseManifest(t, packDataThree, "proxy", "active", "high", "pack_m6_unused", schema)
	m.DataInputs = []string{"a", "b", "c"}
	return m
}

func packCollectManifest(t *testing.T) toolcatalog.Manifest {
	t.Helper()
	schema := packSchema(t, map[string]any{
		"credential_ref": map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
	}, []string{"credential_ref"})
	m := packBaseManifest(t, packCollectTool, "proxy", "active", "high", packEchoParser, schema)
	m.UsesCredentials = true
	return m
}

func packArchiveManifest(t *testing.T) toolcatalog.Manifest {
	t.Helper()
	schema := packSchema(t, map[string]any{
		"input_artifact_id": map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
	}, []string{"input_artifact_id"})
	return packBaseManifest(t, packArchiveTool, "offline", "active", "high", "pack_m6_unused", schema)
}

func packLimitsManifest(t *testing.T, limits *toolcatalog.SandboxLimits) toolcatalog.Manifest {
	t.Helper()
	schema := packSchema(t, map[string]any{
		"query": map[string]any{"type": "string", "minLength": 1},
	}, []string{"query"})
	m := packBaseManifest(t, packLimitsTool, "proxy", "internal", "low", "pack_m6_unused", schema)
	m.RequiresApproval = false
	m.SandboxLimits = limits
	return m
}

func withPackManifest(t *testing.T, manifest toolcatalog.Manifest) {
	t.Helper()
	old := lookupManifest
	lookupManifest = func(name string) (toolcatalog.Manifest, bool) {
		if name == manifest.Name {
			return manifest, true
		}
		return old(name)
	}
	t.Cleanup(func() { lookupManifest = old })
}

func packRequest(h *harness, toolName, args, approvalID string) ExecuteRequest {
	return ExecuteRequest{
		Engagement:   h.engagement,
		Policy:       h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     toolName,
		Args:         json.RawMessage(args),
		ApprovalID:   approvalID,
	}
}

func allRunEvents(t *testing.T, h *harness) []domain.Event {
	t.Helper()
	events, err := h.records.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	return events
}

func eventsOfKind(events []domain.Event, kind string) []domain.Event {
	var out []domain.Event
	for _, ev := range events {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func requireNoSecretAnywhere(t *testing.T, h *harness, secrets ...string) {
	t.Helper()
	strs := append([]string{}, secrets...)
	check := func(label, s string) {
		for _, secret := range strs {
			if secret == "" {
				continue
			}
			require.NotContains(t, s, secret, "%s must not contain secret %q", label, secret)
		}
	}
	invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	for _, inv := range invs {
		check("invocation args", inv.ArgsJSON)
		check("invocation argv", inv.NormalizedArgvJSON)
		check("invocation scope", inv.ScopeCheckJSON)
	}
	approvals, err := h.records.ListApprovalsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	for _, ap := range approvals {
		check("approval proposed action", ap.ProposedActionJSON)
		check("approval description", ap.Description)
	}
	events := allRunEvents(t, h)
	for _, ev := range events {
		check("event payload", ev.PayloadJSON)
	}
	arts, err := h.records.ListArtifactsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	for _, art := range arts {
		if data, _, rerr := h.art.Read(h.ctx, art.ID, 0); rerr == nil {
			check("artifact content", string(data))
		}
	}
}

func TestPackSandboxLimitsDefaultsAndClamp(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		withPackManifest(t, packLimitsManifest(t, nil))
		h := newHarness(t)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-limits", ExitCode: 0, Stdout: []byte("ok")})
		res, err := h.ex.Execute(h.ctx, packRequest(h, packLimitsTool, `{"query":"q"}`, ""))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, int64(512<<20), specs[0].MemoryBytes)
		require.Equal(t, 0.5, specs[0].NanoCPUs)
		require.Equal(t, 256, specs[0].PidsLimit)
		evs := eventsOfKind(allRunEvents(t, h), "sandbox_limits")
		require.Len(t, evs, 1)
		require.Contains(t, evs[0].PayloadJSON, `"pids_limit":256`)
		require.Contains(t, evs[0].PayloadJSON, `"memory_bytes":536870912`)
	})

	t.Run("custom values and pids cap 1024", func(t *testing.T) {
		withPackManifest(t, packLimitsManifest(t, &toolcatalog.SandboxLimits{
			MemoryBytes: 128 << 20,
			NanoCPUs:    0.25,
			PidsLimit:   2048,
		}))
		h := newHarness(t)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-limits", ExitCode: 0, Stdout: []byte("ok")})
		_, err := h.ex.Execute(h.ctx, packRequest(h, packLimitsTool, `{"query":"q"}`, ""))
		require.NoError(t, err)
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, int64(128<<20), specs[0].MemoryBytes)
		require.Equal(t, 0.25, specs[0].NanoCPUs)
		require.Equal(t, 1024, specs[0].PidsLimit)
		evs := eventsOfKind(allRunEvents(t, h), "sandbox_limits")
		require.Len(t, evs, 1)
		require.Contains(t, evs[0].PayloadJSON, `"pids_limit":1024`)
		require.Contains(t, evs[0].PayloadJSON, `"pids_limit_requested":2048`)
		require.Contains(t, evs[0].PayloadJSON, `"clamped":true`)
	})

	t.Run("within bounds preserved", func(t *testing.T) {
		withPackManifest(t, packLimitsManifest(t, &toolcatalog.SandboxLimits{
			MemoryBytes: 512 << 20,
			NanoCPUs:    1.5,
			PidsLimit:   512,
		}))
		h := newHarness(t)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-limits", ExitCode: 0, Stdout: []byte("ok")})
		_, err := h.ex.Execute(h.ctx, packRequest(h, packLimitsTool, `{"query":"q"}`, ""))
		require.NoError(t, err)
		spec := h.sb.getRunSpecs()[0]
		require.Equal(t, int64(512<<20), spec.MemoryBytes)
		require.Equal(t, 1.5, spec.NanoCPUs)
		require.Equal(t, 512, spec.PidsLimit)
	})
}

func TestPackCollectedFilesRedactedAndParsed(t *testing.T) {
	withPackManifest(t, packCollectManifest(t))
	h := newHarness(t)
	h.ex.CredentialResolver = &fakeCredentialResolver{
		materials: map[string]CredentialMaterial{
			"cred-collect": {
				User:     packCredUser,
				Domain:   packCredDomain,
				Password: packCredPassword,
				NTHash:   packCredNTHash,
				Files:    map[string][]byte{"id.key": []byte(packCredFileContent)},
			},
		},
	}
	req := packRequest(h, packCollectTool, `{"credential_ref":"cred-collect"}`, "")
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)

	stdout := fmt.Sprintf(`{"token":"token=supersecret-built-in","password":"%s","user":"%s"}`, packCredPassword, packCredUser)
	stderr := fmt.Sprintf("stderr password=%s", packCredPassword)
	collected := fmt.Sprintf(`{"user":"%s","password":"%s","raw":"token=inline-secret-zzz"}`, packCredUser, packCredPassword)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-collect",
		ExitCode:    0,
		Stdout:      []byte(stdout),
		Stderr:      []byte(stderr),
		CollectedFiles: []sandbox.CollectedFile{
			{Path: "/work/out/report.json", Data: []byte(collected)},
		},
	})
	res, err := h.ex.Execute(h.ctx, packRequest(h, packCollectTool, `{"credential_ref":"cred-collect"}`, are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)

	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.Equal(t, []string{"/work/out/report.json"}, specs[0].CollectFiles)

	// Collected files are stored as untrusted artifacts with out provenance.
	var collectedArt *domain.Artifact
	for i := range res.Artifacts {
		if res.Artifacts[i].Provenance == "tool:"+packCollectTool+":out:report.json" {
			collectedArt = &res.Artifacts[i]
			break
		}
	}
	require.NotNil(t, collectedArt)
	require.Equal(t, domain.ArtifactUntrusted, collectedArt.Trust)
	collectedData, _, err := h.art.Read(h.ctx, collectedArt.ID, 0)
	require.NoError(t, err)
	require.Contains(t, string(collectedData), "<redacted>")
	require.NotContains(t, string(collectedData), packCredPassword)
	require.NotContains(t, string(collectedData), packCredUser)
	require.NotContains(t, string(collectedData), "inline-secret-zzz")
	require.Contains(t, string(collectedData), "[REDACTED]")

	// File parser runs on redacted collected files and its output is redacted.
	require.NotContains(t, res.Output, packCredPassword)
	require.NotContains(t, res.Output, packCredUser)
	require.NotContains(t, res.Output, "inline-secret-zzz")
	require.Contains(t, res.Output, "report.json")
	require.Contains(t, res.Output, "<redacted>")
	require.Contains(t, res.Output, "[REDACTED]")

	// Raw stdout/stderr artifacts are redacted too.
	require.NotEmpty(t, res.Invocation.StdoutArtifactID)
	stdoutData, _, err := h.art.Read(h.ctx, res.Invocation.StdoutArtifactID, 0)
	require.NoError(t, err)
	require.NotContains(t, string(stdoutData), packCredPassword)
	require.NotContains(t, string(stdoutData), packCredUser)
	require.NotContains(t, string(stdoutData), "supersecret-built-in")
	stderrData, _, err := h.art.Read(h.ctx, res.Invocation.StderrArtifactID, 0)
	require.NoError(t, err)
	require.NotContains(t, string(stderrData), packCredPassword)

	requireNoSecretAnywhere(t, h, packCredPassword, packCredUser, packCredDomain, packCredNTHash, packCredFileContent, "inline-secret-zzz", "supersecret-built-in")
}

func TestPackStdoutParserRedaction(t *testing.T) {
	withPackManifest(t, packCredManifest(t))
	h := newHarness(t)
	h.ex.CredentialResolver = &fakeCredentialResolver{
		materials: map[string]CredentialMaterial{
			"cred-parser": {User: "parseruser", Domain: "PARSERDOM", Password: "ParserSecret!42", NTHash: "parser-nthash-value"},
		},
	}
	are := h.requireApproval(packRequest(h, packCredTool, `{"credential_ref":"cred-parser"}`, ""))
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-parser",
		ExitCode:    0,
		Stdout:      []byte(`parser input password=ParserSecret!42 token=sk-live-abcdef123456`),
	})
	res, err := h.ex.Execute(h.ctx, packRequest(h, packCredTool, `{"credential_ref":"cred-parser"}`, are.ApprovalID))
	require.NoError(t, err)
	require.NotContains(t, res.Output, "ParserSecret!42")
	require.NotContains(t, res.Output, "sk-live-abcdef123456")
	require.Contains(t, res.Output, "[REDACTED]")
	require.Contains(t, res.Output, `"echo"`)
}

func buildSourceZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestPackCredentialEdgeCasesRedactedEverywhere(t *testing.T) {
	withPackManifest(t, packCollectManifest(t))
	h := newHarness(t)
	// "acted" is a substring of "<redacted>" but not of structural field
	// names, proving collision-free marker selection across the full pipeline.
	edgeUser := "acted"
	edgePassword := "p\"a\\ss\nword<&>"
	bigMarker := "PACK_LONG_CREDENTIAL_FILE_MARKER_7a1c"
	bigFile := bigMarker + strings.Repeat("0123456789abcdef", 300) + "\n\"quoted\\tail"
	binaryFile := []byte{0x00, 0xff, 0xfe, 0x01, 'b', 'i', 'n', '-', 'l', 'e', 'a', 'k', 0x80}
	h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
		"cred-edge": {
			User:     edgeUser,
			Domain:   "EDGEDOM",
			Password: edgePassword,
			NTHash:   "edgehash",
			Files: map[string][]byte{
				"big.key": []byte(bigFile),
				"bin.key": binaryFile,
			},
		},
	}}
	req := packRequest(h, packCollectTool, `{"credential_ref":"cred-edge"}`, "")
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)

	jsonEcho, err := json.Marshal(map[string]string{
		"user": edgeUser, "password": edgePassword, "file": bigFile,
	})
	require.NoError(t, err)
	stdout := append([]byte("raw="+bigFile+"\n"), jsonEcho...)
	stderr := append([]byte("stderr user="+edgeUser+" pass="+edgePassword+" bin="), binaryFile...)
	collected, err := json.Marshal(map[string]string{
		"user": edgeUser, "password": edgePassword, "file": bigFile,
	})
	require.NoError(t, err)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-edge",
		ExitCode:    0,
		Stdout:      stdout,
		Stderr:      stderr,
		CollectedFiles: []sandbox.CollectedFile{
			{Path: "/work/out/report.json", Data: collected},
		},
	})

	res, err := h.ex.Execute(h.ctx, packRequest(h, packCollectTool, `{"credential_ref":"cred-edge"}`, are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)

	escapedPassword := jsonEscapedInteriorForTest(t, edgePassword)
	requireNoSecretAnywhere(t, h, edgeUser, edgePassword, escapedPassword, bigMarker, bigFile)
	require.NotContains(t, res.Output, edgeUser)
	require.NotContains(t, res.Output, edgePassword)
	require.NotContains(t, res.Output, escapedPassword)
	require.NotContains(t, res.Output, bigMarker)
	require.Contains(t, res.Output, "report.json")

	stdoutData, _, err := h.art.Read(h.ctx, res.Invocation.StdoutArtifactID, 0)
	require.NoError(t, err)
	for _, secret := range []string{edgeUser, edgePassword, escapedPassword, bigMarker} {
		require.NotContains(t, string(stdoutData), secret)
	}
	stderrData, _, err := h.art.Read(h.ctx, res.Invocation.StderrArtifactID, 0)
	require.NoError(t, err)
	require.False(t, bytes.Contains(stderrData, binaryFile), "binary credential file bytes must be redacted")
	for _, secret := range []string{edgeUser, edgePassword, escapedPassword} {
		require.NotContains(t, string(stderrData), secret)
	}

	var collectedArt *domain.Artifact
	for i := range res.Artifacts {
		if res.Artifacts[i].Provenance == "tool:"+packCollectTool+":out:report.json" {
			collectedArt = &res.Artifacts[i]
			break
		}
	}
	require.NotNil(t, collectedArt)
	collectedData, _, err := h.art.Read(h.ctx, collectedArt.ID, 0)
	require.NoError(t, err)
	for _, secret := range []string{edgeUser, edgePassword, escapedPassword, bigMarker} {
		require.NotContains(t, string(collectedData), secret)
	}
}

func TestPackArchiveStagingForSourceScanner(t *testing.T) {
	t.Run("extracted readonly files staged", func(t *testing.T) {
		withPackManifest(t, packArchiveManifest(t))
		h := newHarness(t)
		zipBytes := buildSourceZip(t, map[string]string{
			"src/main.go": "package main\n",
			"README.md":   "readme\n",
		})
		art, err := h.art.Put(h.ctx, testRunID, "agent:archive", domain.ArtifactGenerated, "application/zip", zipBytes)
		require.NoError(t, err)
		args := fmt.Sprintf(`{"input_artifact_id":%q}`, art.ID)
		are := h.requireApproval(packRequest(h, packArchiveTool, args, ""))
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-archive", ExitCode: 0, Stdout: []byte("scan ok")})
		res, err := h.ex.Execute(h.ctx, packRequest(h, packArchiveTool, args, are.ApprovalID))
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		spec := specs[0]
		require.True(t, spec.Offline)
		require.Nil(t, spec.Files)
		require.Equal(t, map[string][]byte{
			"/work/input/src/main.go": []byte("package main\n"),
			"/work/input/README.md":   []byte("readme\n"),
		}, spec.ReadOnlyFiles)
		require.Empty(t, h.sb.getNetworkCalls())
		require.Len(t, h.sb.offlineNetworkCalls, 1)
		require.Empty(t, h.guard.getSnapshots())
	})

	t.Run("malicious archive fails before container", func(t *testing.T) {
		withPackManifest(t, packArchiveManifest(t))
		h := newHarness(t)
		zipBytes := buildSourceZip(t, map[string]string{"../escape": "evil"})
		art, err := h.art.Put(h.ctx, testRunID, "agent:archive", domain.ArtifactGenerated, "application/zip", zipBytes)
		require.NoError(t, err)
		args := fmt.Sprintf(`{"input_artifact_id":%q}`, art.ID)
		are := h.requireApproval(packRequest(h, packArchiveTool, args, ""))
		h.approve(are.ApprovalID)
		res, err := h.ex.Execute(h.ctx, packRequest(h, packArchiveTool, args, are.ApprovalID))
		require.Error(t, err)
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.sb.offlineNetworkCalls)
	})

	t.Run("missing artifact fails before container", func(t *testing.T) {
		withPackManifest(t, packArchiveManifest(t))
		h := newHarness(t)
		are := h.requireApproval(packRequest(h, packArchiveTool, `{"input_artifact_id":"missing-artifact"}`, ""))
		h.approve(are.ApprovalID)
		res, err := h.ex.Execute(h.ctx, packRequest(h, packArchiveTool, `{"input_artifact_id":"missing-artifact"}`, are.ApprovalID))
		require.Error(t, err)
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
	})
}
