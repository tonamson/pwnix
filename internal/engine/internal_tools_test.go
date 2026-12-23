package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/attackkb"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/inteltools"
	"pwnix/internal/kbtools"
	"pwnix/internal/policy"
	"pwnix/internal/researchtools"
	"pwnix/internal/toolexec"
)

var internalToolTestSeq atomic.Int64

const internalToolTestSchema = `{
	"type":"object",
	"additionalProperties":false,
	"properties":{"note":{"type":"string","minLength":1,"maxLength":128}},
	"required":["note"]
}`

func validateInternalTestArgs(raw json.RawMessage) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var v struct {
		Note string `json:"note"`
	}
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("args: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("args: trailing content")
	}
	if strings.TrimSpace(v.Note) == "" {
		return nil, errors.New("note is required")
	}
	if len(v.Note) > 128 {
		return nil, errors.New("note is too long")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

func sanitizeInternalTestArgs(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(canonical))
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if note, ok := v["note"].(string); ok {
		note = strings.ReplaceAll(note, "supersecret", "[REDACTED]")
		if redactor != nil {
			note = redactor.RedactString(note)
		}
		v["note"] = note
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

func testInternalToolSpec(name string, meta policy.ToolMeta, extra func(string, json.RawMessage, policy.ToolMeta) (string, error), execute func(context.Context, InternalToolRequest) (InternalToolResult, error)) InternalToolSpec {
	networkMode := meta.NetworkMode
	if networkMode == "" {
		networkMode = "research"
	}
	return InternalToolSpec{
		Name:              name,
		Description:       "test internal tool " + name,
		Roles:             []string{"recon", "analyst"},
		Schema:            json.RawMessage(internalToolTestSchema),
		GateMode:          GateModeGated,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		TargetExtractor:   NoTargetExtractor(),
		NetworkMode:       networkMode,
		CapMetric:         domain.CapMetricActions,
		PlannerSelectable: true,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			m := meta
			m.Name = name
			return m, nil
		},
		Validate:     validateInternalTestArgs,
		Sanitize:     sanitizeInternalTestArgs,
		ApprovalHash: extra,
		Execute:      execute,
	}
}

func TestInternalToolRegistryRegisterLookupListDuplicate(t *testing.T) {
	// Built-in intel/kb specs are adapted into the shared registry.
	for _, name := range []string{"web_search", "kb_search"} {
		spec, ok := LookupInternalTool(name)
		require.True(t, ok, name)
		require.Equal(t, name, spec.Name)
		require.NotEmpty(t, spec.Description)
		require.NotEmpty(t, spec.Roles)
		require.NotEmpty(t, spec.Schema)
	}
	all := ListInternalTools("")
	names := map[string]bool{}
	for _, spec := range all {
		names[spec.Name] = true
	}
	for _, name := range []string{
		inteltools.ToolTechToCVE, inteltools.ToolCVESearch, inteltools.ToolWebSearch,
		"kb_search", "kb_get", "kb_poc_get", "kb_tech_lookup", "kb_recent", "kb_related",
	} {
		require.True(t, names[name], "missing builtin registry tool %s", name)
	}
	reporterSpecs := ListInternalTools("reporter")
	reporterNames := make([]string, 0, len(reporterSpecs))
	for _, spec := range reporterSpecs {
		reporterNames = append(reporterNames, spec.Name)
	}
	require.ElementsMatch(t, []string{ToolListAvailableTools, ToolReportStatus, ToolPOCPackageStatus, ToolChainList, ToolChainGet, researchtools.ToolReportRead, researchtools.ToolCaseRead, researchtools.ToolResearchCandidateReport}, reporterNames, "reporter internal tools are the additive H1 catalog plus safe U4/U8 reads and bounded research report/case/candidate reads")
	analystSpecs := ListInternalTools("analyst")
	require.NotEmpty(t, analystSpecs)
	for _, spec := range analystSpecs {
		require.Contains(t, spec.Roles, "analyst")
	}
	for _, spec := range InternalToolSpecsForRole("recon") {
		require.NotEmpty(t, spec.Name)
		require.NotEmpty(t, spec.Description)
		require.NotEmpty(t, spec.InputSchema)
	}
	require.Empty(t, InternalToolSpecsForRole("no-such-role"))

	name := fmt.Sprintf("m6_internal_test_tool_%d", internalToolTestSeq.Add(1))
	meta := policy.ToolMeta{
		Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
		Risk: "low", RequiresApproval: false, NetworkMode: "research",
	}
	spec := testInternalToolSpec(name, meta, nil, func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
		return InternalToolResult{Output: `{"ok":true}`}, nil
	})
	require.NoError(t, RegisterInternalTool(spec))
	require.Error(t, RegisterInternalTool(spec), "duplicate internal tool must be rejected")

	got, ok := LookupInternalTool(name)
	require.True(t, ok)
	require.Equal(t, name, got.Name)
	require.Equal(t, spec.Description, got.Description)
	// Returned specs are copies.
	got.Roles[0] = "tampered"
	got.Schema[0] = 'x'
	fresh, ok := LookupInternalTool(name)
	require.True(t, ok)
	require.Equal(t, "recon", fresh.Roles[0])
	require.Equal(t, byte('{'), fresh.Schema[0])

	found := false
	for _, listed := range ListInternalTools("recon") {
		if listed.Name == name {
			found = true
		}
	}
	require.True(t, found)
	require.False(t, func() bool {
		for _, listed := range ListInternalTools("reporter") {
			if listed.Name == name {
				return true
			}
		}
		return false
	}())

	// Validation failures.
	require.Error(t, RegisterInternalTool(InternalToolSpec{}))
	require.Error(t, RegisterInternalTool(InternalToolSpec{Name: "  "}))
	bad := testInternalToolSpec(fmt.Sprintf("m6_internal_bad_%d", internalToolTestSeq.Add(1)), meta, nil, nil)
	bad.Execute = nil
	require.Error(t, RegisterInternalTool(bad))
	bad = testInternalToolSpec(fmt.Sprintf("m6_internal_bad_%d", internalToolTestSeq.Add(1)), meta, nil, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
		return InternalToolResult{}, nil
	})
	bad.PolicyMeta = nil
	require.Error(t, RegisterInternalTool(bad))
	bad = testInternalToolSpec(fmt.Sprintf("m6_internal_bad_%d", internalToolTestSeq.Add(1)), meta, nil, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
		return InternalToolResult{}, nil
	})
	bad.Validate = nil
	require.Error(t, RegisterInternalTool(bad))
	bad = testInternalToolSpec(fmt.Sprintf("m6_internal_bad_%d", internalToolTestSeq.Add(1)), meta, nil, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
		return InternalToolResult{}, nil
	})
	bad.Sanitize = nil
	require.Error(t, RegisterInternalTool(bad))
	bad = testInternalToolSpec(fmt.Sprintf("m6_internal_bad_%d", internalToolTestSeq.Add(1)), meta, nil, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
		return InternalToolResult{}, nil
	})
	bad.Schema = json.RawMessage(`{"type":"object","additionalProperties":true}`)
	require.Error(t, RegisterInternalTool(bad))
	bad = testInternalToolSpec(fmt.Sprintf("m6_internal_bad_%d", internalToolTestSeq.Add(1)), meta, nil, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
		return InternalToolResult{}, nil
	})
	bad.Roles = nil
	require.Error(t, RegisterInternalTool(bad))
}

func TestInternalToolRegistryDispatchAndApprovalHash(t *testing.T) {
	t.Run("low-risk custom tool executes through registry with sanitize and artifacts", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			return toolexec.ExecuteResult{}, errors.New("sandbox must not be called for internal tools")
		}
		name := fmt.Sprintf("m6_internal_low_%d", internalToolTestSeq.Add(1))
		meta := policy.ToolMeta{
			Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
			Risk: "low", RequiresApproval: false, NetworkMode: "research",
		}
		var gotReq InternalToolRequest
		spec := testInternalToolSpec(name, meta, nil, func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			gotReq = req
			return InternalToolResult{Output: `{"status":"ok","note":"` + req.CanonicalArgs + `"}`, ArtifactIDs: []string{"art-1"}}, nil
		})
		require.NoError(t, RegisterInternalTool(spec))
		run, node := newInternalRunNode(h, agents.RoleRecon)
		call := internalToolCall(name, `{"note":"supersecret value"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Equal(t, testEngagementID, gotReq.EngagementID)
		require.Equal(t, run.ID, gotReq.RunID)
		require.Equal(t, node.ID, gotReq.NodeID)
		require.Equal(t, name, gotReq.ToolName)
		require.Empty(t, gotReq.ApprovalID)
		require.JSONEq(t, `{"note":"[REDACTED] value"}`, gotReq.CanonicalArgs)
		require.Equal(t, []string{"art-1"}, outcome.ArtifactIDs)
		require.Empty(t, h.tools.snapshot())
		require.NotContains(t, outcome.Output, "supersecret")
		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, invocations, 1)
		require.Equal(t, domain.InvocationDone, invocations[0].Status)
		require.JSONEq(t, `{"note":"[REDACTED] value"}`, invocations[0].ArgsJSON)
	})

	t.Run("approval hash uses canonical approvalhash plus spec extra", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			return toolexec.ExecuteResult{}, errors.New("sandbox must not be called for internal tools")
		}
		name := fmt.Sprintf("m6_internal_approval_%d", internalToolTestSeq.Add(1))
		meta := policy.ToolMeta{
			Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
			Risk: "low", RequiresApproval: true, NetworkMode: "research",
			ApprovalClass: "research", ActionKey: "_default",
		}
		extra := atomic.Value{}
		extra.Store("v1")
		var calls atomic.Int64
		spec := testInternalToolSpec(name, meta, func(engagementID string, validatedArgs json.RawMessage, m policy.ToolMeta) (string, error) {
			return extra.Load().(string), nil
		}, func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			calls.Add(1)
			return InternalToolResult{Output: `{"ok":true}`}, nil
		})
		require.NoError(t, RegisterInternalTool(spec))

		run, node := newInternalRunNode(h, agents.RoleRecon)
		call := internalToolCall(name, `{"note":"approval value"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
		require.NotEmpty(t, outcome.ApprovalID)
		approval, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
		require.NoError(t, err)
		require.Len(t, approval.InvocationHash, 64)
		invocation, err := h.st.GetToolInvocation(h.ctx, approval.ToolInvocationID)
		require.NoError(t, err)
		require.Equal(t, computeInternalInvocationHash(testEngagementID, name, invocation.ArgsJSON), approval.InvocationHash)
		require.Equal(t, int64(0), calls.Load())

		require.NoError(t, h.st.DecideApproval(h.ctx, approval.ID, domain.ApprovalApproved, "", *h.now))
		// Changing the spec approval-hash extra invalidates the approval.
		extra.Store("v2")
		outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, approval.ID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "does not match")
		require.Equal(t, int64(0), calls.Load())

		// A fresh approval under v2 can be approved and executed once.
		outcome, err = h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
		approval2, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
		require.NoError(t, err)
		require.NotEqual(t, approval.InvocationHash, approval2.InvocationHash)
		require.NoError(t, h.st.DecideApproval(h.ctx, approval2.ID, domain.ApprovalApproved, "", *h.now))
		outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, approval2.ID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Equal(t, int64(1), calls.Load())

		// Single-use remains enforced.
		outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, approval2.ID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "already used")
		require.Equal(t, int64(1), calls.Load())
	})

	t.Run("approval hash extra error fails closed before approval", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		name := fmt.Sprintf("m6_internal_hash_err_%d", internalToolTestSeq.Add(1))
		meta := policy.ToolMeta{
			Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
			Risk: "low", RequiresApproval: true, NetworkMode: "research",
		}
		spec := testInternalToolSpec(name, meta, func(string, json.RawMessage, policy.ToolMeta) (string, error) {
			return "", errors.New("hash state unavailable")
		}, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: `{}`}, nil
		})
		require.NoError(t, RegisterInternalTool(spec))
		run, node := newInternalRunNode(h, agents.RoleRecon)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"x"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusFailed, outcome.Status)
		require.Contains(t, outcome.Error, "approval hash")
		approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, approvals)
		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, invocations)
	})

	t.Run("builtin registry adapter still dispatches intel and kb executors", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		fake := &fakeInternalTools{}
		h.eng.InternalTools = fake
		run, node := newInternalRunNode(h, agents.RoleRecon)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolTechToCVE, `{"technologies":[{"name":"apache"}]}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Len(t, fake.snapshot(), 1)
		require.Equal(t, inteltools.ToolTechToCVE, fake.snapshot()[0].ToolName)
	})
}

func TestInternalToolRegistryToolSpecsAndRoles(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	name := fmt.Sprintf("m6_internal_role_%d", internalToolTestSeq.Add(1))
	meta := policy.ToolMeta{
		Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
		Risk: "low", RequiresApproval: false, NetworkMode: "research",
	}
	spec := testInternalToolSpec(name, meta, nil, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
		return InternalToolResult{Output: `{}`}, nil
	})
	spec.Roles = []string{"verifier"}
	require.NoError(t, RegisterInternalTool(spec))
	run, node := newInternalRunNode(h, agents.RoleAnalyst)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"x"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "not allowed for role")

	// Tool specs for verifier include the registered tool.
	found := false
	for _, ts := range toolSpecsForRole(agents.RoleVerifier) {
		if ts.Name == name {
			found = true
			require.NotEmpty(t, ts.InputSchema)
		}
	}
	require.True(t, found)
	// And for another role it is absent.
	for _, ts := range toolSpecsForRole(agents.RoleAnalyst) {
		require.NotEqual(t, name, ts.Name)
	}
}

func TestPolicyV2InternalToolApprovalPayloadParity(t *testing.T) {
	name := fmt.Sprintf("m6_internal_payload_%d", internalToolTestSeq.Add(1))
	meta := policy.ToolMeta{
		Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
		Risk: "low", RequiresApproval: true, NetworkMode: "research",
		ApprovalClass: "research", ActionKey: "_default",
		ActionClasses: map[string]string{"_default": "recon"},
	}
	canonical := json.RawMessage(`{"note":"payload parity"}`)
	extra := atomic.Value{}
	extra.Store("spec-v1")
	spec := testInternalToolSpec(name, meta, func(string, json.RawMessage, policy.ToolMeta) (string, error) {
		return extra.Load().(string), nil
	}, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
		return InternalToolResult{Output: `{}`}, nil
	})
	spec.ApprovalPayload = func(_ context.Context, _ string, _ json.RawMessage, _ policy.ToolMeta) (map[string]any, error) {
		return map[string]any{
			"payload_digest": "sha256:pinned",
			"nested":         map[string]any{"b": 2, "a": 1},
		}, nil
	}
	require.NoError(t, RegisterInternalTool(spec))

	got, err := computeInternalApprovalHash(spec, testEngagementID, name, canonical, meta)
	require.NoError(t, err)
	require.Len(t, got, 64)

	// Expected value uses the shared U2 approval.ComputeInvocationHash with the
	// exact canonical payload fields exposed by InternalToolSpec.ApprovalPayload,
	// matching the sandbox invocation hash builder.
	want, err := approval.ComputeInvocationHash(string(domain.ApprovalKindToolInvocation), approval.InvocationPayload{
		EngagementID:         testEngagementID,
		ToolName:             name,
		ResolvedActionPolicy: internalEffectivePolicyFromMeta(meta),
		ValidatedArgs:        map[string]any{"note": "payload parity"},
		ImageRef:             "",
		ImageDigest:          "",
		NetworkMode:          meta.NetworkMode,
		L3Policy:             map[string]any{},
		CredentialScope:      []any{},
		AccountScope:         "",
		ServiceActionRefs: map[string]any{
			"action_refs":  []string{},
			"service_refs": []string{},
		},
		Extra: map[string]any{
			"spec_approval_hash": "spec-v1",
			"payload_digest":     "sha256:pinned",
			"nested":             map[string]any{"b": 2, "a": 1},
		},
	})
	require.NoError(t, err)
	require.Equal(t, want, got)

	// Changing either the canonical payload fields or spec approval hash
	// invalidates the approval binding.
	extra.Store("spec-v2")
	changed, err := computeInternalApprovalHash(spec, testEngagementID, name, canonical, meta)
	require.NoError(t, err)
	require.NotEqual(t, got, changed)
}

func TestEngineInternalToolRegistryIncludesAttackTools(t *testing.T) {
	all := ListInternalTools("")
	names := map[string]InternalToolSpec{}
	for _, spec := range all {
		names[spec.Name] = spec
	}
	for _, name := range []string{
		attackkb.ToolKnowledgeAttackSearch,
		attackkb.ToolKnowledgeAttackGet,
	} {
		spec, ok := names[name]
		require.True(t, ok, "missing internal tool %s", name)
		require.NotEmpty(t, spec.Description)
		require.NotEmpty(t, spec.Schema)
		require.Len(t, spec.Roles, 6)
		require.Contains(t, spec.Roles, agents.RoleSupervisor)
		require.Contains(t, spec.Roles, agents.RolePlanner)
		require.Contains(t, spec.Roles, agents.RoleExploit)
		require.NotContains(t, spec.Roles, agents.RoleReporter)
		require.NotContains(t, spec.Roles, agents.RoleCurator)
		meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
		require.NoError(t, err)
		require.Equal(t, policy.PackCVEKnowledgeBase, meta.Pack)
		require.Equal(t, policy.ClassKB, meta.Class)
		require.Equal(t, "low", meta.Risk)
		require.Equal(t, "local", meta.NetworkMode)
		require.False(t, meta.RequiresApproval)
		validated, err := spec.Validate(json.RawMessage(`{"query":"path traversal"}`))
		if name == attackkb.ToolKnowledgeAttackGet {
			validated, err = spec.Validate(json.RawMessage(`{"id":"idea_12345678"}`))
		}
		require.NoError(t, err)
		require.True(t, json.Valid(validated))
		sanitized, err := spec.Sanitize(validated, domain.Engagement{}, nil, nil)
		require.NoError(t, err)
		require.True(t, json.Valid(sanitized))
	}

	// Role visibility: supervisor/planner see the attack corpus but still not
	// kb_poc_get or sandbox/http tools; reporter/curator see none.
	supervisor := toolSpecsForRole(agents.RoleSupervisor)
	names = map[string]InternalToolSpec{}
	for _, spec := range supervisor {
		names[spec.Name] = InternalToolSpec{Name: spec.Name}
	}
	require.Contains(t, names, attackkb.ToolKnowledgeAttackSearch)
	require.Contains(t, names, attackkb.ToolKnowledgeAttackGet)
	require.NotContains(t, names, kbtools.ToolKBPOCGet)
	require.NotContains(t, names, "http_fetch")
	require.NotContains(t, names, "poc_runner")
	require.NotContains(t, names, "kb_search")

	planner := toolSpecsForRole(agents.RolePlanner)
	plannerNames := map[string]bool{}
	for _, spec := range planner {
		plannerNames[spec.Name] = true
	}
	require.True(t, plannerNames[attackkb.ToolKnowledgeAttackSearch])
	require.True(t, plannerNames[attackkb.ToolKnowledgeAttackGet])

	for _, role := range []string{agents.RoleReporter, agents.RoleCurator} {
		specs := ListInternalTools(role)
		for _, spec := range specs {
			require.NotEqual(t, attackkb.ToolKnowledgeAttackSearch, spec.Name, role)
			require.NotEqual(t, attackkb.ToolKnowledgeAttackGet, spec.Name, role)
		}
		for _, spec := range toolSpecsForRole(role) {
			require.NotEqual(t, kbtools.ToolKBSearch, spec.Name, role)
		}
	}

	// A registered attack tool with no executor fails closed and never reaches
	// the sandbox.
	h := newHarness(t)
	h.seedEngagement()
	h.eng.AttackKB = nil
	run, node := newInternalRunNode(h, agents.RoleSupervisor)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(attackkb.ToolKnowledgeAttackSearch, `{"query":"x"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, outcome.Status)
	require.Contains(t, outcome.Error, "not configured")
	require.Empty(t, h.tools.snapshot())
}

type fakeAttackKBExecutor struct {
	mu    sync.Mutex
	calls []attackkb.Request
}

func (f *fakeAttackKBExecutor) IsInternalTool(name string) bool { return attackkb.IsTool(name) }

func (f *fakeAttackKBExecutor) Execute(_ context.Context, req attackkb.Request) (attackkb.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	return attackkb.Result{Output: `{"schema_version":"knowledge_attack_v1","items":[],"total":0,"limit":10,"offset":0,"truncated":false,"untrusted":true,"trust":"derived","no_secrets":true}`}, nil
}

func TestEngineDispatchesAttackKnowledgeTools(t *testing.T) {
	h := newHarness(t)
	seedKBPolicy(t, h, nil)
	fake := &fakeAttackKBExecutor{}
	h.eng.AttackKB = fake
	run, node := newInternalRunNode(h, agents.RoleAnalyst)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node,
		internalToolCall(attackkb.ToolKnowledgeAttackSearch, `{"query":"path traversal"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.True(t, json.Valid([]byte(outcome.Output)))
	require.Contains(t, outcome.Output, `"schema_version":"knowledge_attack_v1"`)
	fake.mu.Lock()
	calls := append([]attackkb.Request(nil), fake.calls...)
	fake.mu.Unlock()
	require.Len(t, calls, 1)
	require.Equal(t, attackkb.ToolKnowledgeAttackSearch, calls[0].ToolName)
	require.Equal(t, run.ID, calls[0].RunID)
	require.Equal(t, node.ID, calls[0].NodeID)
	require.Empty(t, h.tools.snapshot(), "sandbox Tools.Execute must not be called")
	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, approvals)
}
