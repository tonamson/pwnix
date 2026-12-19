package engine

import (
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
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/kb"
	"rtresearch/internal/kbtools"
	"rtresearch/internal/policy"
	"rtresearch/internal/toolexec"
)

type fakeKBExecutor struct {
	mu    sync.Mutex
	calls []kbtools.Request
	fn    func(ctx context.Context, req kbtools.Request, index int) (kbtools.Result, error)
}

func (f *fakeKBExecutor) IsInternalTool(name string) bool { return kbtools.IsTool(name) }

func (f *fakeKBExecutor) Execute(ctx context.Context, req kbtools.Request) (kbtools.Result, error) {
	f.mu.Lock()
	idx := len(f.calls)
	f.calls = append(f.calls, req)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req, idx)
	}
	return kbtools.Result{Output: `{"items":[],"total":0,"untrusted":true,"trust":"untrusted","freshness_note":"KB freshness: no matching KB entries; fallback to online tools recommended","citations":[]}`}, nil
}

func (f *fakeKBExecutor) snapshot() []kbtools.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]kbtools.Request, len(f.calls))
	copy(out, f.calls)
	return out
}

func seedKBPolicy(t *testing.T, h *harness, mutate func(*domain.EngagementPolicy)) {
	t.Helper()
	h.seedEngagement()
	h.seedScopeAndRates()
	eng := domain.EngagementPolicy{
		EngagementID:          testEngagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{},
		AllowedPacksTools:     []string{policy.PackCVEResearch, policy.PackCVEKnowledgeBase},
		AutoWebResearch:       false,
		UpdatedAt:             *h.now,
	}
	if mutate != nil {
		mutate(&eng)
	}
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, eng))
}

type seededKBEngine struct {
	h      *harness
	arts   *artifacts.Store
	svc    *kb.Service
	poc    domain.KBPOC
	marker string
}

func newSeededKBEngine(t *testing.T, mutate func(*domain.EngagementPolicy)) *seededKBEngine {
	t.Helper()
	h := newHarness(t)
	seedKBPolicy(t, h, mutate)
	arts := &artifacts.Store{
		Records: h.st,
		Dir:     filepath.Join(t.TempDir(), "artifacts"),
		Now:     func() time.Time { return *h.now },
	}
	now := *h.now
	checked := now.Add(-1 * time.Hour)
	mkCVE := func(cveID, title, product string) {
		_, err := h.st.UpsertKBCVE(h.ctx, domain.KBCVE{
			CVEID: cveID, Title: title, Summary: title + " summary",
			Description: "A command injection vulnerability in Apache HTTP Server " + cveID,
			CVSSScore:   9.8, Severity: "critical", CISAKEV: true, EPSSScore: 0.9,
			PublishedAt: now.Add(-48 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour),
			Status: domain.KBStatusReady, Confidence: 0.9, LastCheckedAt: checked,
			VulnClass: "rce", TagsJSON: `["rce","apache"]`, HasPOC: true, HasWriteup: true,
			SourcePrimary: "nvd",
		})
		require.NoError(t, err)
		_, err = h.st.UpsertKBProduct(h.ctx, domain.KBProduct{
			CVEID: cveID, Vendor: "Apache", Product: product,
			VersionsJSON:   `[">=2.4.49 <2.4.50"]`,
			CPEEntriesJSON: `["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"]`,
			Source:         "nvd",
		})
		require.NoError(t, err)
		src, err := h.st.UpsertKBSource(h.ctx, domain.KBSource{
			CVEID: cveID, Kind: "nvd", URL: "https://nvd.nist.gov/vuln/detail/" + cveID,
			Title: "NVD " + cveID, FetchedAt: checked, SHA256: "sha-" + cveID,
			LicenseNote: "public-domain",
		})
		require.NoError(t, err)
		_, err = h.st.UpsertKBWriteup(h.ctx, domain.KBWriteup{
			CVEID: cveID, SourceID: src.ID, Title: "Writeup " + cveID,
			Summary: "Explains exploitation", Language: "en",
			ExtractedStepsJSON: `["send payload"]`, SHA256: "sha-wr-" + cveID, CreatedAt: checked,
		})
		require.NoError(t, err)
	}
	mkCVE("CVE-2024-9001", "Apache HTTP Server RCE", "HTTP Server")
	mkCVE("CVE-2024-9002", "Apache HTTP Server second issue", "HTTP Server")
	marker := filepath.Join(t.TempDir(), "engine-kb-poc-executed")
	code := []byte("#!/bin/sh\r\nsh -c 'touch " + marker + "'\x00\x07\necho ok\tend\n")
	art, err := arts.Put(h.ctx, "", "kb-poc", domain.ArtifactUntrusted, "text/plain", code)
	require.NoError(t, err)
	poc, err := h.st.UpsertKBPOC(h.ctx, domain.KBPOC{
		CVEID: "CVE-2024-9001", RepoURL: "https://github.com/example/poc",
		FileURL:  "https://raw.githubusercontent.com/example/poc/main/exploit.sh",
		Language: "bash", ArtifactID: art.ID, SHA256: art.SHA256,
		LicenseNote: "MIT", Summary: "PoC shell script", CreatedAt: checked,
	})
	require.NoError(t, err)
	svc := kb.NewService(h.st, arts, func() time.Time { return *h.now })
	return &seededKBEngine{h: h, arts: arts, svc: svc, poc: poc, marker: marker}
}

func TestKBToolsLowRiskAutoWithoutApprovalNoSandbox(t *testing.T) {
	env := newSeededKBEngine(t, nil)
	h := env.h
	h.eng.KBTools = kbtools.New(env.svc)
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, errors.New("sandbox must not be called for kb tools")
	}
	run, node := newInternalRunNode(h, agents.RoleRecon)

	calls := []struct {
		name, args string
		check      func(t *testing.T, out string)
	}{
		{
			kbtools.ToolKBSearch, `{"query":"apache"}`,
			func(t *testing.T, out string) {
				require.Contains(t, out, `"cve_id":"CVE-2024-9001"`)
				require.Contains(t, out, `"citations"`)
				require.Contains(t, out, `"untrusted":true`)
				require.Contains(t, out, `"trust":"untrusted"`)
				require.Contains(t, out, `"freshness_note"`)
				require.Contains(t, out, `"license_note":"public-domain"`)
			},
		},
		{
			kbtools.ToolKBGet, `{"cve_id":"CVE-2024-9001"}`,
			func(t *testing.T, out string) {
				require.Contains(t, out, `"cve_id":"CVE-2024-9001"`)
				require.Contains(t, out, `"products"`)
				require.Contains(t, out, `"pocs"`)
				require.Contains(t, out, `"freshness_note"`)
				require.Contains(t, out, `"license_note":"MIT"`)
			},
		},
		{
			kbtools.ToolKBPOCGet, fmt.Sprintf(`{"poc_id":%q}`, env.poc.ID),
			func(t *testing.T, out string) {
				require.Contains(t, out, `"code_text"`)
				require.Contains(t, out, `"untrusted":true`)
				require.Contains(t, out, `"text_only":true`)
				require.Contains(t, out, `"executed":false`)
				require.Contains(t, out, `"license_note":"MIT"`)
				require.NotContains(t, out, "\x00")
			},
		},
		{
			kbtools.ToolKBTechLookup, `{"technologies":[{"name":"Apache HTTP Server","vendor":"Apache","version":"2.4.49"}]}`,
			func(t *testing.T, out string) {
				require.Contains(t, out, `"candidates"`)
				require.Contains(t, out, `"confidence":"high"`)
				require.Contains(t, out, `"candidate_status":"candidate"`)
				require.Contains(t, out, `"verified":false`)
				require.Contains(t, out, `"freshness_note"`)
			},
		},
		{
			kbtools.ToolKBRecent, `{}`,
			func(t *testing.T, out string) {
				require.Contains(t, out, `"items"`)
				require.Contains(t, out, `"cve_id":"CVE-2024-9001"`)
				require.Contains(t, out, `"untrusted":true`)
			},
		},
		{
			kbtools.ToolKBRelated, `{"cve_id":"CVE-2024-9001","limit":5}`,
			func(t *testing.T, out string) {
				require.Contains(t, out, `"items"`)
				require.Contains(t, out, `"cve_id":"CVE-2024-9002"`)
				require.Contains(t, out, `"citations"`)
			},
		},
	}
	for _, tc := range calls {
		call := internalToolCall(tc.name, tc.args)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce-kb", "")
		require.NoError(t, err, tc.name)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, tc.name+": "+outcome.Error)
		require.Empty(t, outcome.Error)
		require.True(t, json.Valid([]byte(outcome.Output)), tc.name)
		require.LessOrEqual(t, len(outcome.Output), maxInternalToolOutputBytes, tc.name)
		tc.check(t, outcome.Output)
		// Agent tool_result message wraps output in per-run untrusted delimiters.
		msg := toolResultMessageFromOutcome(call, outcome, "nonce-kb")
		content := msg.Content[0].Output
		require.Contains(t, content, "<<<UNTRUSTED:nonce-kb:tool_result>>>")
		require.Contains(t, content, "<<<END:nonce-kb>>>")
		require.Contains(t, content, "citations")
	}

	require.Empty(t, h.tools.snapshot(), "sandbox Tools.Execute must not be called for kb tools")
	invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, invocations, 6)
	for _, inv := range invocations {
		require.Equal(t, domain.InvocationDone, inv.Status)
		require.Equal(t, "low", inv.Risk)
		require.Equal(t, run.ID, inv.RunID)
		require.Equal(t, node.ID, inv.NodeID)
		require.Empty(t, inv.ApprovalID)
	}
	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, approvals)
	evs := h.events(run.ID)
	require.Equal(t, 6, eventCount(evs, "tool_call"))
	require.Equal(t, 6, eventCount(evs, "tool_result"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
	_, statErr := os.Stat(env.marker)
	require.True(t, os.IsNotExist(statErr), "kb_poc_get must never execute PoC code")
}

func TestKBToolsRoleAllowlistAndToolSpecs(t *testing.T) {
	specs := kbtools.List()
	require.Len(t, specs, 6)
	names := map[string]bool{}
	for _, s := range specs {
		names[s.Name] = true
		require.Equal(t, kbtools.PackKB, s.Pack)
		require.Equal(t, "kb", s.Class)
		require.Equal(t, "low", s.Risk)
		require.Equal(t, "local", s.NetworkMode)
		require.False(t, s.PolicyMeta().RequiresApproval)
		require.Equal(t, policy.ClassKB, s.PolicyMeta().Class)
		require.NotEmpty(t, s.Description)
		require.NotEmpty(t, s.InputSchema)
		require.ElementsMatch(t, agents.KBToolRoles(), s.AllowedRoles)
		var schema map[string]any
		require.NoError(t, json.Unmarshal(s.InputSchema, &schema))
		require.Equal(t, "object", schema["type"])
		require.Equal(t, false, schema["additionalProperties"])
	}
	require.ElementsMatch(t, []string{
		kbtools.ToolKBSearch, kbtools.ToolKBGet, kbtools.ToolKBPOCGet,
		kbtools.ToolKBTechLookup, kbtools.ToolKBRecent, kbtools.ToolKBRelated,
	}, mapKeysBool(names))

	kbNames := func(role string) []string {
		var out []string
		for _, spec := range toolSpecsForRole(role) {
			if kbtools.IsTool(spec.Name) {
				out = append(out, spec.Name)
				require.NotEmpty(t, spec.Description)
				require.NotEmpty(t, spec.InputSchema)
			}
		}
		return out
	}
	allKB := []string{
		kbtools.ToolKBSearch, kbtools.ToolKBGet, kbtools.ToolKBPOCGet,
		kbtools.ToolKBTechLookup, kbtools.ToolKBRecent, kbtools.ToolKBRelated,
	}
	for _, role := range []string{agents.RoleRecon, agents.RoleAnalyst, agents.RoleExploit, agents.RoleVerifier} {
		require.ElementsMatch(t, allKB, kbNames(role), role)
	}
	for _, role := range []string{agents.RoleReporter, agents.RolePlanner, agents.RoleSupervisor, "curator"} {
		require.Empty(t, kbNames(role), role)
	}

	cases := []struct {
		name       string
		role       string
		wantStatus string
	}{
		{"recon allowed", agents.RoleRecon, agents.ToolStatusDone},
		{"analyst allowed", agents.RoleAnalyst, agents.ToolStatusDone},
		{"exploit allowed", agents.RoleExploit, agents.ToolStatusDone},
		{"verifier allowed", agents.RoleVerifier, agents.ToolStatusDone},
		{"reporter denied", agents.RoleReporter, agents.ToolStatusDenied},
		{"planner denied", agents.RolePlanner, agents.ToolStatusDenied},
		{"supervisor denied", agents.RoleSupervisor, agents.ToolStatusDenied},
		{"curator denied", "curator", agents.ToolStatusDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			seedKBPolicy(t, h, nil)
			fake := &fakeKBExecutor{}
			h.eng.KBTools = fake
			h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
				return toolexec.ExecuteResult{}, errors.New("sandbox must not be called")
			}
			run, node := newInternalRunNode(h, tc.role)
			outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(kbtools.ToolKBSearch, `{"query":"apache"}`), "nonce", "")
			require.NoError(t, err)
			require.Equal(t, tc.wantStatus, outcome.Status)
			if tc.wantStatus == agents.ToolStatusDenied {
				require.Contains(t, outcome.Error, "not allowed for role")
				require.Empty(t, fake.snapshot())
				approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
				require.NoError(t, err)
				require.Empty(t, approvals)
				invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
				require.NoError(t, err)
				require.Empty(t, invocations)
			} else {
				require.Len(t, fake.snapshot(), 1)
			}
			require.Empty(t, h.tools.snapshot())
			evs := h.events(run.ID)
			require.Equal(t, 1, eventCount(evs, "tool_result"))
			b, err := json.Marshal(evs)
			require.NoError(t, err)
			require.Contains(t, string(b), tc.wantStatus)
		})
	}
}

func mapKeysBool(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		if v {
			out = append(out, k)
		}
	}
	return out
}

func TestKBToolsStrictArgsRejectNoInvocation(t *testing.T) {
	h := newHarness(t)
	seedKBPolicy(t, h, nil)
	fake := &fakeKBExecutor{}
	h.eng.KBTools = fake
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, errors.New("sandbox must not be called")
	}
	run, node := newInternalRunNode(h, agents.RoleAnalyst)
	cases := []struct {
		name string
		tool string
		args string
	}{
		{"kb_search malformed", kbtools.ToolKBSearch, `{"query":`},
		{"kb_search missing query/filters", kbtools.ToolKBSearch, `{}`},
		{"kb_search empty query", kbtools.ToolKBSearch, `{"query":""}`},
		{"kb_search empty filters", kbtools.ToolKBSearch, `{"query":"apache","filters":{}}`},
		{"kb_search unknown field", kbtools.ToolKBSearch, `{"query":"apache","bogus":true}`},
		{"kb_search filters unknown field", kbtools.ToolKBSearch, `{"filters":{"bogus":1}}`},
		{"kb_search limit over max", kbtools.ToolKBSearch, `{"query":"apache","limit":21}`},
		{"kb_search bad sort", kbtools.ToolKBSearch, `{"query":"apache","sort":"bogus"}`},
		{"kb_search bad until", kbtools.ToolKBSearch, `{"filters":{"until":"not-a-date"}}`},
		{"kb_search wrong type", kbtools.ToolKBSearch, `{"query":123}`},
		{"kb_get missing cve_id", kbtools.ToolKBGet, `{}`},
		{"kb_get invalid cve_id", kbtools.ToolKBGet, `{"cve_id":"not-a-cve"}`},
		{"kb_get unknown field", kbtools.ToolKBGet, `{"cve_id":"CVE-2024-9001","extra":1}`},
		{"kb_poc_get missing poc_id", kbtools.ToolKBPOCGet, `{}`},
		{"kb_poc_get invalid poc_id", kbtools.ToolKBPOCGet, `{"poc_id":"bad id!"}`},
		{"kb_tech_lookup missing technologies", kbtools.ToolKBTechLookup, `{}`},
		{"kb_tech_lookup empty technologies", kbtools.ToolKBTechLookup, `{"technologies":[]}`},
		{"kb_tech_lookup item unknown field", kbtools.ToolKBTechLookup, `{"technologies":[{"name":"apache","extra":1}]}`},
		{"kb_recent since_days too low", kbtools.ToolKBRecent, `{"since_days":0}`},
		{"kb_recent bad severity", kbtools.ToolKBRecent, `{"severity":"bogus"}`},
		{"kb_recent limit over max", kbtools.ToolKBRecent, `{"limit":21}`},
		{"kb_recent unknown field", kbtools.ToolKBRecent, `{"bogus":true}`},
		{"kb_related missing cve_id", kbtools.ToolKBRelated, `{}`},
		{"kb_related invalid cve_id", kbtools.ToolKBRelated, `{"cve_id":"x"}`},
		{"kb_related limit over max", kbtools.ToolKBRelated, `{"cve_id":"CVE-2024-9001","limit":21}`},
		{"trailing content", kbtools.ToolKBGet, `{"cve_id":"CVE-2024-9001"} trailing`},
		{"non object", kbtools.ToolKBSearch, `[]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(tc.tool, tc.args), "nonce", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusFailed, outcome.Status)
			require.Contains(t, outcome.Error, "invalid arguments")
			require.Equal(t, "{}", outcome.SanitizedArguments)
			require.NotEmpty(t, outcome.Output)
			var errOut map[string]any
			require.NoError(t, json.Unmarshal([]byte(outcome.Output), &errOut))
			require.Equal(t, "failed", errOut["status"])
			require.Equal(t, tc.tool, errOut["tool"])
		})
	}
	require.Empty(t, fake.snapshot())
	require.Empty(t, h.tools.snapshot())
	invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, invocations, "strict args must reject before creating invocations")
	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, approvals)
	for _, ev := range h.events(run.ID) {
		if ev.Kind == "tool_result" {
			require.Equal(t, "failed", eventPayload(t, ev)["status"])
		}
	}
}

func TestKBToolsPolicyPacksStrictApprovalAndResume(t *testing.T) {
	t.Run("allowed packs restriction denies kb tools before execution", func(t *testing.T) {
		h := newHarness(t)
		seedKBPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.AllowedPacksTools = []string{"web-mvp"}
		})
		fake := &fakeKBExecutor{}
		h.eng.KBTools = fake
		run, node := newInternalRunNode(h, agents.RoleAnalyst)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(kbtools.ToolKBSearch, `{"query":"apache"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "not in allowed")
		require.Empty(t, fake.snapshot())
		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, invocations)
		approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, approvals)
	})

	t.Run("strict mode requires approval then executes on approve", func(t *testing.T) {
		env := newSeededKBEngine(t, func(p *domain.EngagementPolicy) {
			p.ApprovalMode = domain.ApprovalModeStrict
		})
		h := env.h
		h.eng.KBTools = kbtools.New(env.svc)
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			return toolexec.ExecuteResult{}, errors.New("sandbox must not be called for kb tools")
		}
		run, node := newInternalRunNode(h, agents.RoleAnalyst)
		call := internalToolCall(kbtools.ToolKBGet, `{"cve_id":"CVE-2024-9001"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
		require.NotEmpty(t, outcome.ApprovalID)

		approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, approvals, 1)
		approval := approvals[0]
		require.Equal(t, domain.ApprovalPending, approval.Status)
		require.Equal(t, "low", approval.Risk)
		require.Equal(t, run.ID, approval.RunID)
		require.Contains(t, approval.Description, kbtools.ToolKBGet)
		var proposed struct {
			Tool string         `json:"tool"`
			Args map[string]any `json:"args"`
		}
		require.NoError(t, json.Unmarshal([]byte(approval.ProposedActionJSON), &proposed))
		require.Equal(t, kbtools.ToolKBGet, proposed.Tool)
		require.Equal(t, "CVE-2024-9001", proposed.Args["cve_id"])

		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, invocations, 1)
		inv := invocations[0]
		require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
		require.Equal(t, "low", inv.Risk)
		require.Equal(t, approval.ID, inv.ApprovalID)
		require.Equal(t, kbtools.ToolKBGet, inv.ToolName)
		require.Equal(t, computeInternalInvocationHash(testEngagementID, kbtools.ToolKBGet, inv.ArgsJSON), approval.InvocationHash)
		require.Empty(t, h.tools.snapshot())

		require.NoError(t, h.st.DecideApproval(h.ctx, approval.ID, domain.ApprovalApproved, "", *h.now))
		resumed, err := h.eng.executeApprovedToolCall(h.ctx, run, node, call, approval.ID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, resumed.Status, resumed.Error)
		require.Contains(t, resumed.Output, `"cve_id":"CVE-2024-9001"`)
		require.Contains(t, resumed.Output, `"citations"`)
		require.Contains(t, resumed.Output, `"untrusted":true`)

		invocations, err = h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, invocations, 1)
		require.Equal(t, domain.InvocationDone, invocations[0].Status)
		require.Empty(t, h.tools.snapshot(), "approved kb tool must not hit the sandbox")
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("args are control-char sanitized and secret redacted before persist/execution", func(t *testing.T) {
		h := newHarness(t)
		seedKBPolicy(t, h, nil)
		fake := &fakeKBExecutor{}
		h.eng.KBTools = fake
		run, node := newInternalRunNode(h, agents.RoleAnalyst)
		call := internalToolCall(kbtools.ToolKBSearch, `{"query":"apache password=supersecret sk-live-abcdef123456\u0000"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Len(t, fake.snapshot(), 1)
		req := fake.snapshot()[0]
		require.NotContains(t, string(req.Args), "supersecret")
		require.NotContains(t, string(req.Args), "sk-live")
		require.NotContains(t, string(req.Args), `\u0000`)
		require.Contains(t, string(req.Args), "password=[REDACTED]")
		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, invocations, 1)
		require.JSONEq(t, string(req.Args), invocations[0].ArgsJSON)
		require.NotContains(t, invocations[0].ArgsJSON, "supersecret")
		require.NotContains(t, invocations[0].ArgsJSON, "sk-live")
		require.NotContains(t, outcome.SanitizedArguments, "supersecret")
		require.Contains(t, outcome.SanitizedArguments, "password=[REDACTED]")
		for _, ev := range h.events(run.ID) {
			require.NotContains(t, ev.PayloadJSON, "supersecret")
			require.NotContains(t, ev.PayloadJSON, "sk-live")
		}
	})
}

func TestKBToolsServiceErrorsAndMissingRunnerStructuredFailure(t *testing.T) {
	h := newHarness(t)
	seedKBPolicy(t, h, nil)
	fake := &fakeKBExecutor{
		fn: func(ctx context.Context, req kbtools.Request, _ int) (kbtools.Result, error) {
			return kbtools.Result{}, fmt.Errorf("kb backend error sk-live-abcdef123456 password=supersecret")
		},
	}
	h.eng.KBTools = fake
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, errors.New("sandbox must not be called")
	}
	run, node := newInternalRunNode(h, agents.RoleAnalyst)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(kbtools.ToolKBSearch, `{"query":"apache"}`), "nonce", "")
	require.NoError(t, err, "service errors must not fail the run call")
	require.Equal(t, agents.ToolStatusFailed, outcome.Status)
	require.Contains(t, outcome.Error, "kb backend error")
	require.NotContains(t, outcome.Error, "sk-live")
	require.NotContains(t, outcome.Error, "supersecret")
	require.NotContains(t, outcome.Output, "sk-live")
	require.NotContains(t, outcome.Output, "supersecret")
	require.True(t, json.Valid([]byte(outcome.Output)))
	var errOut map[string]any
	require.NoError(t, json.Unmarshal([]byte(outcome.Output), &errOut))
	require.Equal(t, "failed", errOut["status"])
	require.Equal(t, kbtools.ToolKBSearch, errOut["tool"])

	invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, invocations, 1)
	require.Equal(t, domain.InvocationFailed, invocations[0].Status)
	current, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunRunning, current.Status)
	evs := h.events(run.ID)
	resultEv := evs[len(evs)-1]
	require.Equal(t, "tool_result", resultEv.Kind)
	payload := eventPayload(t, resultEv)
	require.Equal(t, "failed", payload["status"])
	require.NotContains(t, resultEv.PayloadJSON, "sk-live")
	require.NotContains(t, resultEv.PayloadJSON, "supersecret")

	// Nil KB executor is also a structured failure and never reaches the sandbox.
	h.eng.KBTools = nil
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, internalToolCall(kbtools.ToolKBGet, `{"cve_id":"CVE-2024-9001"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, outcome.Status)
	require.Contains(t, outcome.Error, "not configured")
	require.Empty(t, h.tools.snapshot())
}

func TestKBToolsOutputCap(t *testing.T) {
	t.Run("fake executor oversized JSON is capped to valid JSON wrapper", func(t *testing.T) {
		h := newHarness(t)
		seedKBPolicy(t, h, nil)
		huge := `{"items":[{"summary":"` + strings.Repeat("A", 100000) + `"}],"untrusted":true}`
		fake := &fakeKBExecutor{
			fn: func(ctx context.Context, req kbtools.Request, _ int) (kbtools.Result, error) {
				return kbtools.Result{Output: huge}, nil
			},
		}
		h.eng.KBTools = fake
		run, node := newInternalRunNode(h, agents.RoleAnalyst)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(kbtools.ToolKBSearch, `{"query":"apache"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status)
		require.LessOrEqual(t, len(outcome.Output), maxInternalToolOutputBytes)
		require.True(t, utf8.ValidString(outcome.Output))
		require.True(t, json.Valid([]byte(outcome.Output)))
		var wrapper struct {
			Truncated bool   `json:"truncated"`
			Partial   string `json:"partial"`
		}
		require.NoError(t, json.Unmarshal([]byte(outcome.Output), &wrapper))
		require.True(t, wrapper.Truncated)
		require.NotEmpty(t, wrapper.Partial)
	})

	t.Run("real kb_poc_get output cap via executor", func(t *testing.T) {
		env := newSeededKBEngine(t, nil)
		h := env.h
		now := *h.now
		big := []byte(strings.Repeat("A", 120*1024))
		art, err := env.arts.Put(h.ctx, "", "kb-poc-big", domain.ArtifactUntrusted, "text/plain", big)
		require.NoError(t, err)
		poc, err := h.st.UpsertKBPOC(h.ctx, domain.KBPOC{
			CVEID: "CVE-2024-9001", Language: "text", ArtifactID: art.ID, SHA256: art.SHA256,
			LicenseNote: "MIT", RepoURL: "https://example.invalid/big", CreatedAt: now,
		})
		require.NoError(t, err)
		h.eng.KBTools = kbtools.New(env.svc)
		run, node := newInternalRunNode(h, agents.RoleAnalyst)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(kbtools.ToolKBPOCGet, fmt.Sprintf(`{"poc_id":%q}`, poc.ID)), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.LessOrEqual(t, len(outcome.Output), maxInternalToolOutputBytes)
		require.True(t, json.Valid([]byte(outcome.Output)))
		var wrapper struct {
			Truncated bool `json:"truncated"`
		}
		require.NoError(t, json.Unmarshal([]byte(outcome.Output), &wrapper))
		require.True(t, wrapper.Truncated)
	})
}

type fakeKBService struct{}

func (f *fakeKBService) Search(context.Context, kb.SearchQuery) (kb.SearchResult, error) {
	return kb.SearchResult{
		Items: []kb.Hit{}, Total: 0, Limit: 10, Offset: 0, Sort: "relevance",
		FreshnessNote: "KB freshness: test", Untrusted: true, Trust: "derived",
	}, nil
}
func (f *fakeKBService) Get(context.Context, string) (kb.Entry, error) { return kb.Entry{}, nil }
func (f *fakeKBService) POCGet(context.Context, string) (kb.POCResult, error) {
	return kb.POCResult{}, nil
}
func (f *fakeKBService) TechLookup(context.Context, []kb.TechSpec) (kb.TechLookupResult, error) {
	return kb.TechLookupResult{}, nil
}
func (f *fakeKBService) Recent(context.Context, kb.RecentQuery) (kb.RecentResult, error) {
	return kb.RecentResult{}, nil
}
func (f *fakeKBService) Related(context.Context, string, int) (kb.RelatedResult, error) {
	return kb.RelatedResult{}, nil
}

type fakeKnowledgeSearcher struct {
	calls []string
	items []domain.KnowledgeItem
}

func (f *fakeKnowledgeSearcher) SearchByKind(_ context.Context, query, kind string, limit int) ([]domain.KnowledgeItem, error) {
	f.calls = append(f.calls, kind+"|"+query)
	return append([]domain.KnowledgeItem(nil), f.items...), nil
}

func TestKBSearchKindKnowledgeBackwardCompatible(t *testing.T) {
	ctx := context.Background()
	ex := kbtools.New(&fakeKBService{})

	legacy, err := ex.Execute(ctx, kbtools.Request{
		ToolName: kbtools.ToolKBSearch,
		Args:     json.RawMessage(`{"query":"apache"}`),
	})
	require.NoError(t, err)
	typed, err := ex.Execute(ctx, kbtools.Request{
		ToolName: kbtools.ToolKBSearch,
		Args:     json.RawMessage(`{"query":"apache","kind":"cve"}`),
	})
	require.NoError(t, err)
	require.JSONEq(t, legacy.Output, typed.Output, "kind=cve must keep the legacy response shape")
	var legacyBody struct {
		Items     []any  `json:"items"`
		Untrusted bool   `json:"untrusted"`
		Trust     string `json:"trust"`
	}
	require.NoError(t, json.Unmarshal([]byte(legacy.Output), &legacyBody))
	require.NotNil(t, legacyBody.Items)
	require.True(t, legacyBody.Untrusted)
	require.Equal(t, "derived", legacyBody.Trust)

	searcher := &fakeKnowledgeSearcher{items: []domain.KnowledgeItem{
		{
			ID: "ki_pub", Kind: domain.KnowledgeKindKBCVE, Title: "Distilled CVE",
			SourceRef: "cve_distill:CVE-2025-1234:v1", Version: 2,
			Trust:          domain.KnowledgeTrustDerived,
			ProvenanceJSON: `{"source":"distill","url":"https://nvd.test/CVE-2025-1234"}`,
			UpdatedAt:      time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC),
			Visibility:     domain.KnowledgeVisibilityPublished,
		},
		{
			ID: "ki_prov", Kind: domain.KnowledgeKindTechniqueNote, Title: "Provisional idea",
			Trust:      domain.KnowledgeTrustDerived,
			Visibility: domain.KnowledgeVisibilityProvisional,
		},
		{
			ID: "ki_badurl", Kind: domain.KnowledgeKindWriteup, Title: "Bad URL",
			Trust:          domain.KnowledgeTrustDerived,
			ProvenanceJSON: `{"url":"javascript:alert(1)"}`,
			Visibility:     domain.KnowledgeVisibilityPublished,
		},
	}}
	ex.SetKnowledge(searcher)
	out, err := ex.Execute(ctx, kbtools.Request{
		ToolName: kbtools.ToolKBSearch,
		Args:     json.RawMessage(`{"query":"distilled","kind":"knowledge","limit":20}`),
	})
	require.NoError(t, err)
	require.NotEmpty(t, searcher.calls)
	require.Equal(t, "kb_cve|distilled", searcher.calls[0])
	var body struct {
		Items []struct {
			ID       string `json:"id"`
			Kind     string `json:"kind"`
			Trust    string `json:"trust"`
			Citation struct {
				Type      string `json:"type"`
				ID        string `json:"id"`
				Title     string `json:"title"`
				SourceRef string `json:"source_ref"`
				Trust     string `json:"trust"`
				URL       string `json:"url"`
			} `json:"citation"`
		} `json:"items"`
		Untrusted bool `json:"untrusted"`
		NoSecrets bool `json:"no_secrets"`
	}
	require.NoError(t, json.Unmarshal([]byte(out.Output), &body))
	require.True(t, body.Untrusted)
	require.True(t, body.NoSecrets)
	require.Len(t, body.Items, 2, "provisional rows are hidden")
	require.Equal(t, "ki_pub", body.Items[0].ID)
	require.Equal(t, "knowledge_item", body.Items[0].Citation.Type)
	require.Equal(t, "ki_pub", body.Items[0].Citation.ID)
	require.Equal(t, "Distilled CVE", body.Items[0].Citation.Title)
	require.Equal(t, "cve_distill:CVE-2025-1234:v1", body.Items[0].Citation.SourceRef)
	require.Equal(t, "derived", body.Items[0].Citation.Trust)
	require.Equal(t, "https://nvd.test/CVE-2025-1234", body.Items[0].Citation.URL)
	require.Empty(t, body.Items[1].Citation.URL, "invalid provenance URLs are not fabricated")

	for _, args := range []string{
		`{"query":"x","kind":"knowledge","filters":{"cve_id":"CVE-2025-1234"}}`,
		`{"query":"x","kind":"knowledge","sort":"recent"}`,
		`{"query":"x","kind":"knowledge","offset":1}`,
	} {
		_, err := ex.Execute(ctx, kbtools.Request{ToolName: kbtools.ToolKBSearch, Args: json.RawMessage(args)})
		require.Error(t, err, args)
		require.Contains(t, err.Error(), "kind=knowledge", args)
	}
	_, err = ex.Execute(ctx, kbtools.Request{
		ToolName: kbtools.ToolKBSearch,
		Args:     json.RawMessage(`{"kind":"knowledge","query":"   "}`),
	})
	require.Error(t, err)

	// Roles remain worker-only; supervisor/planner get no kb_search escalation.
	spec, ok := kbtools.Get(kbtools.ToolKBSearch)
	require.True(t, ok)
	require.ElementsMatch(t, agents.KBToolRoles(), spec.AllowedRoles)
	require.NotContains(t, spec.AllowedRoles, agents.RoleSupervisor)
	require.NotContains(t, spec.AllowedRoles, agents.RolePlanner)

	nilKB := kbtools.New(nil)
	_, err = nilKB.Execute(ctx, kbtools.Request{
		ToolName: kbtools.ToolKBSearch,
		Args:     json.RawMessage(`{"query":"apache"}`),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "kb service is not configured")

	nilKnowledge, err := kbtools.New(&fakeKBService{}).Execute(ctx, kbtools.Request{
		ToolName: kbtools.ToolKBSearch,
		Args:     json.RawMessage(`{"query":"x","kind":"knowledge"}`),
	})
	require.NoError(t, err)
	require.Contains(t, nilKnowledge.Output, `"knowledge_unavailable"`)
	require.True(t, json.Valid([]byte(nilKnowledge.Output)))
}
