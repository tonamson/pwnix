package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/attackkb"
	"pwnix/internal/datatools"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/inteltools"
	"pwnix/internal/kbtools"
	"pwnix/internal/oasttools"
	"pwnix/internal/policy"
	"pwnix/internal/researchtools"
)

const gateTestCredentialSchema = `{
	"type":"object",
	"additionalProperties":false,
	"properties":{
		"note":{"type":"string","minLength":1,"maxLength":128},
		"credential_ref":{"type":"string","minLength":1,"maxLength":128},
		"password":{"type":"string","minLength":1,"maxLength":128}
	},
	"required":["note"]
}`

func gateTestTargetExtractor(canonical json.RawMessage) ([]InternalToolTarget, error) {
	var args struct {
		Target string `json:"target"`
		URL    string `json:"url"`
	}
	if err := json.Unmarshal(canonical, &args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.URL) != "" {
		return []InternalToolTarget{{URL: strings.TrimSpace(args.URL)}}, nil
	}
	if strings.TrimSpace(args.Target) != "" {
		return []InternalToolTarget{{Host: strings.TrimSpace(args.Target)}}, nil
	}
	return nil, nil
}

func gateTestCredentialValidator(raw json.RawMessage) (json.RawMessage, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var args struct {
		Note          string `json:"note"`
		CredentialRef string `json:"credential_ref,omitempty"`
		Password      string `json:"password,omitempty"`
	}
	if err := dec.Decode(&args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.Note) == "" {
		return nil, errors.New("note is required")
	}
	return json.Marshal(args)
}

func newGateTestSpec(name string, meta policy.ToolMeta, extractor TargetExtractor, execute func(context.Context, InternalToolRequest) (InternalToolResult, error)) InternalToolSpec {
	networkMode := meta.NetworkMode
	if networkMode == "" {
		networkMode = "local"
	}
	return InternalToolSpec{
		Name:              name,
		Description:       "gate test tool " + name,
		Roles:             []string{agents.RoleRecon, agents.RoleAnalyst},
		AllowedRoles:      []string{agents.RoleRecon, agents.RoleAnalyst},
		Schema:            json.RawMessage(internalToolTestSchema),
		GateMode:          GateModeGated,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		TargetExtractor:   extractor,
		NetworkMode:       networkMode,
		CapMetric:         domain.CapMetricActions,
		PlannerSelectable: true,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			m := meta
			if m.Name == "" {
				m.Name = name
			}
			return m, nil
		},
		Validate: validateInternalTestArgs,
		Sanitize: sanitizeInternalTestArgs,
		Execute:  execute,
	}
}

func TestInternalToolGateAuditRegistryMetadata(t *testing.T) {
	// Every registered internal tool must declare complete gate metadata and
	// use an explicit gate mode. No undeclared bypass is allowed.
	specs := ListInternalTools("")
	require.NotEmpty(t, specs)
	seen := map[string]bool{}
	expectedBuiltins := []string{
		inteltools.ToolTechToCVE, inteltools.ToolCVESearch, inteltools.ToolCVEFresh,
		inteltools.ToolCVEEnrich, inteltools.ToolAdvisorySearch, inteltools.ToolWebSearch,
		inteltools.ToolWebFetch,
		kbtools.ToolKBSearch, kbtools.ToolKBGet, kbtools.ToolKBPOCGet,
		kbtools.ToolKBTechLookup, kbtools.ToolKBRecent, kbtools.ToolKBRelated,
		attackkb.ToolKnowledgeAttackSearch, attackkb.ToolKnowledgeAttackGet,
		oasttools.ToolName, datatools.ToolName, ToolListAvailableTools,
		ToolReportStatus, ToolPOCPackageStatus, ToolChainList, ToolChainGet,
		"rea_analyze_artifact", "rea_query_evidence", "app_capability_status",
		"coverage_import", "evidence_import",
		PlatformToolEvidenceCapture, PlatformToolImpactProof, PlatformToolLabPlan,
		agents.ToolRunPlaybook,
	}
	for _, spec := range researchtools.AllSpecs() {
		expectedBuiltins = append(expectedBuiltins, spec.Name)
	}
	byName := map[string]InternalToolSpec{}
	for _, spec := range specs {
		require.False(t, seen[spec.Name], "duplicate internal tool %q", spec.Name)
		seen[spec.Name] = true
		byName[spec.Name] = spec
		require.NoError(t, ValidateInternalToolGateMetadata(spec), "spec %q must pass gate metadata audit", spec.Name)
		require.Contains(t, []GateMode{GateModeReadonlyLocal, GateModeGated}, spec.GateMode, spec.Name)
		if spec.GateMode == GateModeGated {
			require.NotNil(t, spec.TargetExtractor, "%s gated tool must declare TargetExtractor", spec.Name)
			require.NotEmpty(t, spec.NetworkMode, "%s gated tool must declare NetworkMode", spec.Name)
			require.NotEmpty(t, spec.CapMetric, "%s gated tool must declare CapMetric", spec.Name)
			require.True(t, domain.ValidCapMetric(spec.CapMetric), "%s invalid CapMetric %q", spec.Name, spec.CapMetric)
			require.True(t, domain.ApprovalKind(spec.ApprovalKind).Valid(), "%s invalid ApprovalKind %q", spec.Name, spec.ApprovalKind)
		} else {
			rationale, ok := ReadonlyLocalToolRationale(spec.Name)
			require.True(t, ok, "%s readonly_local must be explicitly listed with rationale", spec.Name)
			require.NotEmpty(t, rationale)
			require.Contains(t, []string{"local", "offline", "none"}, spec.NetworkMode, spec.Name)
			require.Nil(t, spec.TargetExtractor, "%s readonly_local must not declare a target extractor", spec.Name)
		}
		// Model schemas must not accept approval ids/hashes as model args,
		// except the preserved accepted V5 crypto_sweep_execute contract.
		m9ApprovalArgs := map[string]bool{
			"session_collect": true, "defense_impairment": true, "impact_simulate": true,
			"phishing_simulate": true, "remote_access_check": true, "supply_chain_simulate": true,
			"exfil_c2_send": true, "coverage_validate": true,
		}
		if schemaDeclaresApprovalArgs(spec.Schema) {
			require.True(t, spec.Name == "crypto_sweep_execute" || m9ApprovalArgs[spec.Name],
				"schema for %s must not accept approval_id/approval_hash", spec.Name)
		}
		require.False(t, spec.OperatorOnly, "registered tool %s must not be operator-only", spec.Name)
	}
	for _, name := range expectedBuiltins {
		require.True(t, seen[name], "missing audited internal tool %q", name)
	}

	// Every gated/network built-in must be gated, while explicitly listed
	// read-only local tools may use readonly_local.
	for _, name := range []string{inteltools.ToolWebSearch, inteltools.ToolWebFetch, oasttools.ToolName,
		"rea_analyze_artifact", PlatformToolEvidenceCapture, PlatformToolImpactProof, PlatformToolLabPlan,
		researchtools.ToolExperimentRecord, researchtools.ToolHarnessWrite} {
		spec, ok := byName[name]
		require.True(t, ok, name)
		require.Equal(t, GateModeGated, spec.GateMode, "%s must be gated", name)
	}
	for _, name := range []string{kbtools.ToolKBSearch, attackkb.ToolKnowledgeAttackSearch, datatools.ToolName,
		ToolListAvailableTools, ToolReportStatus, ToolPOCPackageStatus, ToolChainList, ToolChainGet, researchtools.ToolSourceSearch,
		researchtools.ToolExperimentStatus, researchtools.ToolCaseRead} {
		spec, ok := byName[name]
		require.True(t, ok, name)
		require.Equal(t, GateModeReadonlyLocal, spec.GateMode, "%s must be readonly_local", name)
	}

	// Negative metadata validation and registration fail closed.
	baseMeta := policy.ToolMeta{
		Pack: policy.PackCVEResearch, Class: policy.ClassInternal, Risk: "low",
		NetworkMode: "research", ApprovalClass: "recon",
	}
	mk := func(name string) InternalToolSpec {
		return newGateTestSpec(name, baseMeta, NoTargetExtractor(), func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: `{}`}, nil
		})
	}
	missingMode := mk(fmt.Sprintf("gate_audit_missing_mode_%d", internalToolTestSeq.Add(1)))
	missingMode.GateMode = ""
	require.Error(t, ValidateInternalToolGateMetadata(missingMode))
	require.Error(t, RegisterInternalTool(missingMode))

	unknownMode := mk(fmt.Sprintf("gate_audit_unknown_mode_%d", internalToolTestSeq.Add(1)))
	unknownMode.GateMode = GateMode("bypass")
	require.Error(t, ValidateInternalToolGateMetadata(unknownMode))
	require.Error(t, RegisterInternalTool(unknownMode))

	noExtractor := mk(fmt.Sprintf("gate_audit_no_extractor_%d", internalToolTestSeq.Add(1)))
	noExtractor.TargetExtractor = nil
	require.Error(t, ValidateInternalToolGateMetadata(noExtractor))
	require.Error(t, RegisterInternalTool(noExtractor))

	noNetwork := mk(fmt.Sprintf("gate_audit_no_network_%d", internalToolTestSeq.Add(1)))
	noNetwork.NetworkMode = ""
	require.Error(t, ValidateInternalToolGateMetadata(noNetwork))

	noCap := mk(fmt.Sprintf("gate_audit_no_cap_%d", internalToolTestSeq.Add(1)))
	noCap.CapMetric = ""
	require.Error(t, ValidateInternalToolGateMetadata(noCap))

	badReadonlyName := mk(fmt.Sprintf("gate_audit_readonly_network_%d", internalToolTestSeq.Add(1)))
	badReadonlyName.GateMode = GateModeReadonlyLocal
	badReadonlyName.TargetExtractor = nil
	badReadonlyName.NetworkMode = "proxy"
	require.Error(t, ValidateInternalToolGateMetadata(badReadonlyName))
	require.Error(t, RegisterInternalTool(badReadonlyName))

	// A network-style tool cannot claim readonly_local even with local network
	// mode unless it is explicitly listed.
	notListed := mk(fmt.Sprintf("gate_audit_not_listed_readonly_%d", internalToolTestSeq.Add(1)))
	notListed.GateMode = GateModeReadonlyLocal
	notListed.TargetExtractor = nil
	notListed.NetworkMode = "local"
	require.Error(t, ValidateInternalToolGateMetadata(notListed))
	require.Error(t, RegisterInternalTool(notListed))

	approvalArgsSpec := mk(fmt.Sprintf("gate_audit_approval_args_%d", internalToolTestSeq.Add(1)))
	approvalArgsSpec.Schema = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["approval_id"],"properties":{"approval_id":{"type":"string"}}}`)
	require.Error(t, ValidateInternalToolGateMetadata(approvalArgsSpec))
	require.Error(t, RegisterInternalTool(approvalArgsSpec))
	// The existing accepted V5 tool name is explicitly exempt.
	exempt := approvalArgsSpec
	exempt.Name = "crypto_sweep_execute"
	require.NoError(t, ValidateInternalToolGateMetadata(exempt))

	// Unknown gate mode / incomplete metadata never reached the registry.
	for _, spec := range []InternalToolSpec{missingMode, unknownMode, noExtractor, badReadonlyName, notListed, approvalArgsSpec} {
		_, ok := LookupInternalTool(spec.Name)
		require.False(t, ok, "%s must not be registered", spec.Name)
	}
}

func TestInternalToolGateOutOfScopeDeniedBeforeSideEffect(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	name := fmt.Sprintf("gate_scope_tool_%d", internalToolTestSeq.Add(1))
	var calls atomic.Int64
	schema := json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"target":{"type":"string","minLength":1,"maxLength":128},"url":{"type":"string","minLength":1,"maxLength":256}},"required":["target"]}`)
	meta := policy.ToolMeta{
		Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
		Risk: "low", RequiresApproval: false, NetworkMode: "proxy",
		ApprovalClass: "recon", ActionKey: "_default",
	}
	spec := InternalToolSpec{
		Name:              name,
		Description:       "scope gate test tool",
		Roles:             []string{agents.RoleRecon},
		AllowedRoles:      []string{agents.RoleRecon},
		Schema:            schema,
		GateMode:          GateModeGated,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		TargetExtractor:   gateTestTargetExtractor,
		NetworkMode:       "proxy",
		CapMetric:         domain.CapMetricActions,
		PlannerSelectable: true,
		PolicyMeta:        func(json.RawMessage) (policy.ToolMeta, error) { return meta, nil },
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			var in struct {
				Target string `json:"target"`
				URL    string `json:"url,omitempty"`
			}
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&in); err != nil {
				return nil, err
			}
			if strings.TrimSpace(in.Target) == "" && strings.TrimSpace(in.URL) == "" {
				return nil, errors.New("target or url is required")
			}
			return json.Marshal(in)
		},
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			return append(json.RawMessage(nil), canonical...), nil
		},
		Execute: func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			calls.Add(1)
			return InternalToolResult{Output: `{"ok":true}`}, nil
		},
	}
	require.NoError(t, RegisterInternalTool(spec))

	run, node := newInternalRunNode(h, agents.RoleRecon)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"target":"evil.example"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status, outcome.Error)
	require.Contains(t, outcome.Error, "scope")
	require.Equal(t, "scope_denied", outcome.ErrorCode)
	require.False(t, outcome.Retryable)
	require.Equal(t, int64(0), calls.Load(), "out-of-scope internal tool must be denied before side effect")
	require.Empty(t, h.tools.snapshot(), "internal tool must never reach sandbox tools")
	invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, invocations, "scope denial must happen before tool invocation side effects")
	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, approvals)

	// In-scope target is allowed and executes once with an audited scope check.
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"target":"example.com"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.Equal(t, int64(1), calls.Load())
	invocations, err = h.st.ListToolInvocationsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, invocations, 1)
	require.Contains(t, invocations[0].ScopeCheckJSON, "internal tool handled in control plane")
	require.Contains(t, invocations[0].ScopeCheckJSON, "gate_mode")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	// URL scope checks also fail closed before side effects.
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"target":"example.com","url":"https://evil.example/x"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status, outcome.Error)
	require.Equal(t, int64(1), calls.Load())

	// Direct gate call with a gated spec missing an extractor fails closed.
	gate := &InternalToolGate{Store: h.st, Now: func() time.Time { return *h.now }}
	badSpec := spec
	badSpec.TargetExtractor = nil
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	pol, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)
	res, err := gate.Authorize(h.ctx, InternalToolGateRequest{
		Engagement: *eng, Policy: *pol, ScopeRules: []domain.ScopeRule{{
			ID: "scope-1", EngagementID: testEngagementID, Type: domain.ScopeDomain,
			Value: "example.com", Ports: "80,443",
		}},
		RunID: run.ID, NodeID: node.ID, Role: agents.RoleRecon,
		Args: json.RawMessage(`{"target":"example.com"}`), Spec: badSpec,
	})
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.NotEqual(t, GateDecisionAllow, res.Decision)
	require.Contains(t, strings.ToLower(res.Reason), "target extractor")
	require.Equal(t, "missing_target_extractor", res.ErrorCode)
}

func TestInternalToolGateCredentialStagingRefOnly(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	name := fmt.Sprintf("gate_cred_tool_%d", internalToolTestSeq.Add(1))
	meta := policy.ToolMeta{
		Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
		Risk: "low", RequiresApproval: false, NetworkMode: "local",
		ApprovalClass: "recon", ActionKey: "_default",
	}
	var gotReq InternalToolRequest
	var calls atomic.Int64
	spec := InternalToolSpec{
		Name:              name,
		Description:       "credential staging test tool",
		Roles:             []string{agents.RoleRecon},
		AllowedRoles:      []string{agents.RoleRecon},
		Schema:            json.RawMessage(gateTestCredentialSchema),
		GateMode:          GateModeGated,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		TargetExtractor:   NoTargetExtractor(),
		NetworkMode:       "local",
		CapMetric:         domain.CapMetricActions,
		PlannerSelectable: true,
		PolicyMeta:        func(json.RawMessage) (policy.ToolMeta, error) { return meta, nil },
		Validate:          gateTestCredentialValidator,
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			return append(json.RawMessage(nil), canonical...), nil
		},
		Execute: func(_ context.Context, req InternalToolRequest) (InternalToolResult, error) {
			calls.Add(1)
			gotReq = req
			return InternalToolResult{Output: `{"ok":true}`}, nil
		},
	}
	require.NoError(t, RegisterInternalTool(spec))
	run, node := newInternalRunNode(h, agents.RoleRecon)

	// Raw secret arguments fail closed before side effects.
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"x","password":"hunter2"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status, outcome.Error)
	require.Equal(t, "raw_secret_argument", outcome.ErrorCode)
	require.NotContains(t, outcome.Error, "hunter2")
	require.Equal(t, int64(0), calls.Load())
	require.Empty(t, gotReq.CanonicalArgs)

	// credential_ref is accepted and passed to the spec without resolving raw
	// secrets in the gate.
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"x","credential_ref":"cred-1"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.Equal(t, int64(1), calls.Load())
	require.Equal(t, []string{"cred-1"}, gotReq.CredentialRefs)
	require.NotContains(t, gotReq.CanonicalArgs, "hunter2")
}

func TestInternalToolGatePolicyV2RateCapsAuditHook(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	now := *h.now
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-1", EngagementID: testEngagementID, Type: domain.ScopeDomain,
		Value: "example.com", Ports: "80,443", CreatedAt: now,
	}))
	scopeRules, err := h.st.ListScopeRules(h.ctx, testEngagementID)
	require.NoError(t, err)
	name := fmt.Sprintf("gate_policy_tool_%d", internalToolTestSeq.Add(1))
	meta := policy.ToolMeta{
		Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
		Risk: "low", RequiresApproval: false, NetworkMode: "local",
		ApprovalClass: "recon", ActionKey: "_default",
	}
	spec := InternalToolSpec{
		Name:              name,
		Description:       "policy gate test tool",
		Roles:             []string{agents.RoleRecon},
		AllowedRoles:      []string{agents.RoleRecon},
		Schema:            json.RawMessage(internalToolTestSchema),
		GateMode:          GateModeGated,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		TargetExtractor:   NoTargetExtractor(),
		NetworkMode:       "local",
		CapMetric:         domain.CapMetricActions,
		PlannerSelectable: true,
		PolicyMeta:        func(json.RawMessage) (policy.ToolMeta, error) { return meta, nil },
		Validate:          validateInternalTestArgs,
		Sanitize:          sanitizeInternalTestArgs,
		Execute: func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: `{}`}, nil
		},
	}
	baseReq := func(pol domain.EngagementPolicy) InternalToolGateRequest {
		return InternalToolGateRequest{
			Engagement: *eng, Policy: pol, ScopeRules: scopeRules,
			RunID: "run-gate", NodeID: "node-gate", Role: agents.RoleRecon,
			Args: json.RawMessage(`{"note":"x"}`), Spec: spec, Meta: meta,
		}
	}

	basePolicy := domain.EngagementPolicy{
		EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{policy.PackCVEResearch}, UpdatedAt: now,
	}

	// Explicit EvaluateV2 deny rule wins.
	denyPol := basePolicy
	denyPol.CampaignRulesJSON = `[{"id":"deny-gate-tool","tool":"` + name + `","decision":"deny"}]`
	gate := &InternalToolGate{Store: h.st, Now: func() time.Time { return now }}
	res, err := gate.Authorize(h.ctx, baseReq(denyPol))
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, GateDecisionDeny, res.Decision)
	require.Contains(t, res.Reason, "campaign rule")
	require.Equal(t, "policy_denied", res.ErrorCode)

	// Explicit EvaluateV2 step-up rule requires approval.
	stepPol := basePolicy
	stepPol.CampaignRulesJSON = `[{"id":"step-gate-tool","tool":"` + name + `","decision":"step_up"}]`
	res, err = gate.Authorize(h.ctx, baseReq(stepPol))
	require.NoError(t, err)
	require.True(t, res.Allowed)
	require.True(t, res.RequiresApproval)
	require.True(t, res.ApprovalRequired)
	require.Equal(t, domain.ApprovalKindToolInvocation, res.ApprovalKind)
	require.Equal(t, "require_approval", string(res.Decision))

	// Rate rule denial is structured and retryable.
	ratePol := basePolicy
	rateGate := &InternalToolGate{
		Store: h.st, Now: func() time.Time { return now },
		RateWaitLimit: 5 * time.Millisecond,
	}
	rateReq := baseReq(ratePol)
	rateReq.RateRules = []domain.RateLimitRule{{
		ID: "rule-1", Pattern: "example.com", RequestsPerMinute: 1, Burst: 1,
		MaxConcurrent: 1, Enabled: true, UpdatedAt: now,
	}}
	rateReq.RateSettings = domain.RateLimitSettings{
		DefaultRequestsPerMinute: 1, DefaultBurst: 1, DefaultMaxConcurrent: 1,
		UpdatedAt: now,
	}
	// First call consumes the single token.
	res, err = rateGate.Authorize(h.ctx, rateReq)
	require.NoError(t, err)
	require.True(t, res.Allowed, res.Reason)
	// Second call on unchanged clock has no token left.
	res, err = rateGate.Authorize(h.ctx, rateReq)
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, GateDecisionDeny, res.Decision)
	require.Equal(t, "rate_limited", res.ErrorCode)
	require.True(t, res.Retryable)
	require.NotEmpty(t, res.Hint)
	require.NotEmpty(t, res.RateLimitSnapshotJSON)

	// Caps enforcement occurs before returning allow; emit structured denial.
	capTracker := &policy.CapTracker{Store: h.st, Now: func() time.Time { return now }}
	// Pre-seed the actions counter to the finite max so the next increment fails.
	require.NoError(t, capTracker.Increment(h.ctx, testEngagementID, "run-cap-gate", domain.CapMetricActions, 2))
	capPol := basePolicy
	capPol.CapsJSON = `{"max_actions":2}`
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, capPol))
	capGate := &InternalToolGate{Store: h.st, Caps: capTracker, Now: func() time.Time { return now }}
	capReq := baseReq(capPol)
	capReq.RunID = "run-cap-gate"
	capReq.ActionsReserved = false
	res, err = capGate.Authorize(h.ctx, capReq)
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, "cap_exceeded", res.ErrorCode)
	require.False(t, res.Retryable)

	// Audit hook is invoked exactly once with the decision; hook failures fail
	// closed rather than bypassing the gate.
	auditCalls := 0
	auditGate := &InternalToolGate{
		Store: h.st, Now: func() time.Time { return now },
		Audit: func(_ context.Context, _ InternalToolGateRequest, result GateResult) error {
			auditCalls++
			require.True(t, result.Allowed)
			return nil
		},
	}
	res, err = auditGate.Authorize(h.ctx, baseReq(basePolicy))
	require.NoError(t, err)
	require.True(t, res.Allowed)
	require.Equal(t, 1, auditCalls)
	failingAudit := &InternalToolGate{
		Store: h.st, Now: func() time.Time { return now },
		Audit: func(context.Context, InternalToolGateRequest, GateResult) error {
			return errors.New("audit unavailable")
		},
	}
	res, err = failingAudit.Authorize(h.ctx, baseReq(basePolicy))
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, "audit_failed", res.ErrorCode)

	// Research action policy mapping applies to U5 research action classes.
	researchSpec := spec
	researchSpec.Name = "source_gate_test"
	researchMeta := meta
	researchMeta.Pack = "research"
	researchMeta.ActionKey = "source_query"
	researchMeta.ActionClasses = map[string]string{"source_query": "recon"}
	researchReq := baseReq(basePolicy)
	researchReq.Spec = researchSpec
	researchReq.Meta = researchMeta
	researchPol := basePolicy
	researchPol.AllowedPacksTools = []string{"research"}
	researchReq.Policy = researchPol
	res, err = gate.Authorize(h.ctx, researchReq)
	require.NoError(t, err)
	require.True(t, res.Allowed, res.Reason)
	unknownMeta := researchMeta
	unknownMeta.ActionKey = "not_a_research_action"
	researchReq.Meta = unknownMeta
	res, err = gate.Authorize(h.ctx, researchReq)
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Contains(t, res.Reason, "unknown research action")
}

func TestInternalToolGateRejectsModelApprovalArgsExceptV5Contract(t *testing.T) {
	if _, err, code := stageCredentialRefs(json.RawMessage(`{"approval_id":"apr-1","note":"x"}`), "web_search"); err == nil || code != "raw_secret_argument" {
		t.Fatalf("expected model approval_id argument rejection, got err=%v code=%q", err, code)
	}
	if _, err, code := stageCredentialRefs(json.RawMessage(`{"approval_hash":"`+strings.Repeat("a", 64)+`"}`), "source_search"); err == nil || code != "raw_secret_argument" {
		t.Fatalf("expected model approval_hash argument rejection, got err=%v code=%q", err, code)
	}
	if refs, err, code := stageCredentialRefs(json.RawMessage(`{"note":"x","approval_id":"apr-1","approval_hash":"`+strings.Repeat("b", 64)+`","confirmation_approval_id":"apr-2","confirmation_hash":"`+strings.Repeat("c", 64)+`"}`), "crypto_sweep_execute"); err != nil || code != "" || len(refs) != 0 {
		t.Fatalf("crypto_sweep_execute approval contract must be preserved: refs=%v err=%v code=%q", refs, err, code)
	}
	if refs, err, code := stageCredentialRefs(json.RawMessage(`{"note":"x","credential_ref":"cred-9"}`), "web_search"); err != nil || code != "" || len(refs) != 1 || refs[0] != "cred-9" {
		t.Fatalf("credential_ref staging failed: refs=%v err=%v code=%q", refs, err, code)
	}
}

func TestInternalToolGateAuditHookInvokedForEveryDecisionPath(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	now := *h.now
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	pol, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)
	scopeRules, err := h.st.ListScopeRules(h.ctx, testEngagementID)
	require.NoError(t, err)
	name := fmt.Sprintf("gate_audit_paths_%d", internalToolTestSeq.Add(1))
	baseMeta := policy.ToolMeta{
		Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
		Risk: "low", RequiresApproval: false, NetworkMode: "local",
		ApprovalClass: "recon", ActionKey: "_default", ActionClasses: map[string]string{"_default": "recon"},
	}
	mkSpec := func(mut func(*InternalToolSpec)) InternalToolSpec {
		spec := newGateTestSpec(name, baseMeta, gateTestTargetExtractor, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: `{}`}, nil
		})
		if mut != nil {
			mut(&spec)
		}
		return spec
	}
	mkReq := func(spec InternalToolSpec, args string, polMut func(*domain.EngagementPolicy), engMut func(*domain.Engagement)) InternalToolGateRequest {
		p := *pol
		if polMut != nil {
			polMut(&p)
		}
		e := *eng
		if engMut != nil {
			engMut(&e)
		}
		return InternalToolGateRequest{
			Engagement: e, Policy: p, ScopeRules: scopeRules,
			RunID: "run-audit-paths", NodeID: "node-audit-paths", Role: agents.RoleRecon,
			Args: json.RawMessage(args), Spec: spec, Meta: baseMeta,
		}
	}
	check := func(t *testing.T, req InternalToolGateRequest, wantAllowed bool, wantCode string) {
		t.Helper()
		auditCalls := 0
		var audited GateResult
		gate := &InternalToolGate{
			Store: h.st, Now: func() time.Time { return now },
			Audit: func(_ context.Context, _ InternalToolGateRequest, result GateResult) error {
				auditCalls++
				audited = result
				return nil
			},
		}
		res, err := gate.Authorize(h.ctx, req)
		require.NoError(t, err)
		require.Equal(t, 1, auditCalls, "audit hook must run for every allow/deny decision path")
		require.Equal(t, res.Allowed, audited.Allowed)
		require.Equal(t, res.Decision, audited.Decision)
		require.Equal(t, res.ErrorCode, audited.ErrorCode)
		require.Equal(t, wantAllowed, res.Allowed)
		if wantCode != "" {
			require.Equal(t, wantCode, res.ErrorCode)
		}
	}
	t.Run("allow", func(t *testing.T) {
		check(t, mkReq(mkSpec(nil), `{"target":"example.com"}`, nil, nil), true, "")
	})
	t.Run("policy deny", func(t *testing.T) {
		req := mkReq(mkSpec(nil), `{"target":"example.com"}`, func(p *domain.EngagementPolicy) {
			p.CampaignRulesJSON = `[{"id":"deny-audit-tool","tool":"` + name + `","decision":"deny"}]`
		}, nil)
		check(t, req, false, "policy_denied")
	})
	t.Run("scope deny", func(t *testing.T) {
		check(t, mkReq(mkSpec(nil), `{"target":"evil.example"}`, nil, nil), false, "scope_denied")
	})
	t.Run("network deny", func(t *testing.T) {
		spec := mkSpec(func(s *InternalToolSpec) { s.NetworkMode = "gateway" })
		meta := baseMeta
		meta.NetworkMode = "gateway"
		req := mkReq(spec, `{"target":"example.com"}`, func(p *domain.EngagementPolicy) { p.L3GatewayEnabled = false }, nil)
		req.Meta = meta
		check(t, req, false, "l3_gateway_disabled")
	})
	t.Run("metadata deny", func(t *testing.T) {
		spec := mkSpec(func(s *InternalToolSpec) { s.GateMode = "" })
		check(t, mkReq(spec, `{"target":"example.com"}`, nil, nil), false, "invalid_gate_metadata")
	})
	t.Run("missing extractor deny", func(t *testing.T) {
		spec := mkSpec(func(s *InternalToolSpec) { s.TargetExtractor = nil })
		check(t, mkReq(spec, `{"target":"example.com"}`, nil, nil), false, "missing_target_extractor")
	})
	t.Run("operator only deny", func(t *testing.T) {
		spec := mkSpec(func(s *InternalToolSpec) { s.OperatorOnly = true; s.PlannerSelectable = false })
		check(t, mkReq(spec, `{"target":"example.com"}`, nil, nil), false, "operator_only")
	})
	t.Run("engagement not authorized deny", func(t *testing.T) {
		req := mkReq(mkSpec(nil), `{"target":"example.com"}`, nil, func(e *domain.Engagement) {
			e.ValidFrom = now.Add(time.Hour)
		})
		check(t, req, false, "engagement_not_authorized")
	})
	t.Run("credential raw secret deny", func(t *testing.T) {
		check(t, mkReq(mkSpec(nil), `{"target":"example.com","password":"hunter2"}`, nil, nil), false, "raw_secret_argument")
	})
}

func TestInternalToolGateReadonlyLocalRejectsRawSecretsAndModelApprovalArgs(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	now := *h.now
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	pol, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)
	spec, ok := LookupInternalTool(ToolListAvailableTools)
	require.True(t, ok)
	require.Equal(t, GateModeReadonlyLocal, spec.GateMode)
	for _, args := range []string{
		`{"engagement_id":"eng-1","password":"hunter2"}`,
		`{"engagement_id":"eng-1","nested":{"approval_id":"apr-1"}}`,
		`{"engagement_id":"eng-1","nested":{"approval_hash":"` + strings.Repeat("a", 64) + `"}}`,
		`{"engagement_id":"eng-1","nested":{"secret":"vaultvalue"}}`,
	} {
		gate := &InternalToolGate{Store: h.st, Now: func() time.Time { return now }}
		res, err := gate.Authorize(h.ctx, InternalToolGateRequest{
			Engagement: *eng, Policy: *pol, RunID: "run-readonly-secret", NodeID: "node-readonly-secret",
			Role: agents.RoleRecon, Args: json.RawMessage(args), Spec: spec,
		})
		require.NoError(t, err)
		require.False(t, res.Allowed, "readonly_local must reject raw secret/approval args: %s", args)
		require.Equal(t, "raw_secret_argument", res.ErrorCode)
		require.NotContains(t, res.Reason, "hunter2")
		require.NotContains(t, res.Reason, "vaultvalue")
	}
	// Nested future schema approval properties fail registration metadata audit.
	nestedSpec := newGateTestSpec(fmt.Sprintf("gate_nested_approval_%d", internalToolTestSeq.Add(1)), policy.ToolMeta{
		Pack: policy.PackCVEResearch, Class: policy.ClassInternal, Risk: "low", NetworkMode: "local", ApprovalClass: "recon",
	}, NoTargetExtractor(), func(context.Context, InternalToolRequest) (InternalToolResult, error) {
		return InternalToolResult{Output: `{}`}, nil
	})
	nestedSpec.Schema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"nested":{"type":"object","additionalProperties":false,"properties":{"approval_id":{"type":"string"},"approval_hash":{"type":"string"}}}}}`)
	require.Error(t, ValidateInternalToolGateMetadata(nestedSpec))
}

func TestInternalToolGateNilReceiverRateLimitFailClosed(t *testing.T) {
	now := time.Now().UTC()
	name := fmt.Sprintf("gate_nil_receiver_%d", internalToolTestSeq.Add(1))
	meta := policy.ToolMeta{
		Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
		Risk: "low", NetworkMode: "local", ApprovalClass: "recon", ActionKey: "_default",
	}
	spec := newGateTestSpec(name, meta, NoTargetExtractor(), func(context.Context, InternalToolRequest) (InternalToolResult, error) {
		return InternalToolResult{Output: `{}`}, nil
	})
	req := InternalToolGateRequest{
		Engagement: domain.Engagement{
			ID: "eng-nil-gate", Status: domain.EngagementActive,
			ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		},
		Policy: domain.EngagementPolicy{
			EngagementID: "eng-nil-gate", ApprovalMode: domain.ApprovalModeRiskBased,
			AllowedPacksTools: []string{policy.PackCVEResearch}, UpdatedAt: now,
		},
		RateRules: []domain.RateLimitRule{{
			ID: "nil-gate-rule", Pattern: "example.com", RequestsPerMinute: 1, Burst: 1,
			MaxConcurrent: 1, Enabled: true, UpdatedAt: now,
		}},
		RunID: "run-nil-gate", NodeID: "node-nil-gate", Role: agents.RoleRecon,
		Args: json.RawMessage(`{"note":"nil gate"}`), Spec: spec, Meta: meta,
	}
	var gate *InternalToolGate
	res, err := gate.Authorize(context.Background(), req)
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, GateDecisionDeny, res.Decision)
	require.Equal(t, "rate_limit_error", res.ErrorCode)
	require.Nil(t, gate.effectiveLimiter(req))
}

func TestInternalToolGateScopeRefAndAnalysisExtractors(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = []string{policy.PackCVEResearch, "v4-platform"}
	})
	now := *h.now
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	pol, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)
	scopeRules, err := h.st.ListScopeRules(h.ctx, testEngagementID)
	require.NoError(t, err)

	// Platform scope_ref tools extract and verify the scope binding, propagate
	// target host to policy/rate and emit an accurate scope_ref check.
	platformSpec, ok := LookupInternalTool(PlatformToolEvidenceCapture)
	require.True(t, ok)
	platformArgs := `{"capture_source":"iap_fixture","kind":"ledger_state","scope_ref":"scope-1","artifact_id":"app-1"}`
	gate := &InternalToolGate{Store: h.st, Now: func() time.Time { return now }, RateWaitLimit: 5 * time.Millisecond}
	res, err := gate.Authorize(h.ctx, InternalToolGateRequest{
		Engagement: *eng, Policy: *pol, ScopeRules: scopeRules,
		RunID: "run-scope-ref", NodeID: "node-scope-ref", Role: agents.RoleExploit,
		Args: json.RawMessage(platformArgs), Spec: platformSpec,
	})
	require.NoError(t, err)
	require.True(t, res.Allowed, res.Reason)
	require.True(t, res.RequiresApproval)
	require.Equal(t, "example.com", res.TargetHost)
	require.Len(t, res.Targets, 1)
	require.Equal(t, "scope-1", res.Targets[0].ScopeRef)
	require.Contains(t, res.ScopeCheckJSON, `"scope":"scope_ref"`)
	require.Contains(t, res.ScopeCheckJSON, `"matched_rule_ids":["scope-1"]`)

	// Foreign scope_ref is denied before approval/side effects.
	foreignArgs := strings.Replace(platformArgs, `"scope-1"`, `"scope-foreign"`, 1)
	gate = &InternalToolGate{Store: h.st, Now: func() time.Time { return now }}
	res, err = gate.Authorize(h.ctx, InternalToolGateRequest{
		Engagement: *eng, Policy: *pol, ScopeRules: scopeRules,
		RunID: "run-scope-ref-foreign", NodeID: "node-scope-ref-foreign", Role: agents.RoleExploit,
		Args: json.RawMessage(foreignArgs), Spec: platformSpec,
	})
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, GateDecisionDeny, res.Decision)
	require.Equal(t, "scope_denied", res.ErrorCode)

	// REA analysis_id mutation tools bind to an existing engagement analysis
	// row and resolve its scope_ref target host without claiming scope:none.
	sha := sha256.Sum256([]byte("gate-scope-artifact"))
	hexSHA := hex.EncodeToString(sha[:])
	require.NoError(t, h.st.CreateArtifact(h.ctx, domain.Artifact{
		ID: "artifact-gate-scope", Path: "/tmp/gate-scope-artifact.bin",
		MediaType: "application/octet-stream", Size: 8, SHA256: hexSHA,
		Provenance: "test", Trust: "untrusted", CreatedAt: now,
	}))
	require.NoError(t, h.st.CreateValidatedAppArtifact(h.ctx, domain.AppArtifact{
		ID: "app-gate-scope", EngagementID: testEngagementID, ArtifactID: "artifact-gate-scope",
		Kind: "apk", TargetKind: domain.AppTargetGameIAP, Filename: "fixture.apk",
		SHA256: hexSHA, SizeBytes: 8, Version: "1", Trust: "untrusted",
		Status: domain.AppArtifactValidated, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateREAProvider(h.ctx, domain.REAProvider{
		ID: "prov-1", Name: "rea", Kind: "cli/mcp", Version: "1.0.0", NodeVersion: "20.0.0",
		ImageRef: "pwnix-tools-rea:local", Status: domain.REAProviderUnverified,
		CapabilitiesJSON: "[]", LicenseJSON: "{}",
		VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateREAAnalysis(h.ctx, domain.REAAnalysis{
		ID: "an-gate-scope", EngagementID: testEngagementID, ArtifactID: "app-gate-scope",
		ProviderID: "prov-1", TargetKind: domain.AppTargetGameIAP,
		Status: domain.REAAnalysisQueued, RequestJSON: `{"scope_ref":"scope-1"}`,
		CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	coverageSpec, ok := LookupInternalTool(reaToolCoverageImport)
	require.True(t, ok)
	gate = &InternalToolGate{Store: h.st, Now: func() time.Time { return now }, RateWaitLimit: 5 * time.Millisecond}
	res, err = gate.Authorize(h.ctx, InternalToolGateRequest{
		Engagement: *eng, Policy: *pol, ScopeRules: scopeRules,
		RunID: "run-analysis-scope", NodeID: "node-analysis-scope", Role: agents.RoleREAAnalyst,
		Args: json.RawMessage(`{"analysis_id":"an-gate-scope"}`), Spec: coverageSpec,
	})
	require.NoError(t, err)
	require.True(t, res.Allowed, res.Reason)
	require.True(t, res.RequiresApproval)
	require.Equal(t, "example.com", res.TargetHost)
	require.Len(t, res.Targets, 1)
	require.Equal(t, "an-gate-scope", res.Targets[0].AnalysisID)
	require.Contains(t, res.ScopeCheckJSON, `"scope":"analysis"`)
	require.Contains(t, res.ScopeCheckJSON, `"matched_rule_ids":["scope-1"]`)

	// Empty request scope rules fall back to persisted engagement scope rules.
	gate = &InternalToolGate{Store: h.st, Now: func() time.Time { return now }, RateWaitLimit: 5 * time.Millisecond}
	res, err = gate.Authorize(h.ctx, InternalToolGateRequest{
		Engagement: *eng, Policy: *pol, ScopeRules: nil,
		RunID: "run-analysis-store-fallback", NodeID: "node-analysis-store-fallback", Role: agents.RoleREAAnalyst,
		Args: json.RawMessage(`{"analysis_id":"an-gate-scope"}`), Spec: coverageSpec,
	})
	require.NoError(t, err)
	require.True(t, res.Allowed, res.Reason)
	require.True(t, res.RequiresApproval)
	require.Contains(t, res.ScopeCheckJSON, `"scope":"analysis"`)
	require.Contains(t, res.ScopeCheckJSON, `"matched_rule_ids":["scope-1"]`)

	createAnalysis := func(id, requestJSON string) {
		t.Helper()
		require.NoError(t, h.st.CreateREAAnalysis(h.ctx, domain.REAAnalysis{
			ID: id, EngagementID: testEngagementID, ArtifactID: "app-gate-scope",
			ProviderID: "prov-1", TargetKind: domain.AppTargetGameIAP,
			Status: domain.REAAnalysisQueued, RequestJSON: requestJSON,
			CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}))
	}
	authorizeAnalysis := func(analysisID string, rules []domain.ScopeRule) (GateResult, error) {
		t.Helper()
		gate := &InternalToolGate{Store: h.st, Now: func() time.Time { return now }}
		return gate.Authorize(h.ctx, InternalToolGateRequest{
			Engagement: *eng, Policy: *pol, ScopeRules: rules,
			RunID: "run-analysis-" + analysisID, NodeID: "node-analysis-" + analysisID, Role: agents.RoleREAAnalyst,
			Args: json.RawMessage(`{"analysis_id":"` + analysisID + `"}`), Spec: coverageSpec,
		})
	}

	// Excluded scope_ref rules are rejected fail-closed before approval or any
	// coverage/evidence mutation side effect.
	excludeRule := domain.ScopeRule{
		ID: "scope-excluded", EngagementID: testEngagementID, Type: domain.ScopeExclude,
		Value: "10.0.0.9", CreatedAt: now,
	}
	require.NoError(t, h.st.AddScopeRule(h.ctx, excludeRule))
	scopeRules, err = h.st.ListScopeRules(h.ctx, testEngagementID)
	require.NoError(t, err)
	createAnalysis("an-gate-excluded", `{"scope_ref":"scope-excluded"}`)
	res, err = authorizeAnalysis("an-gate-excluded", scopeRules)
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, GateDecisionDeny, res.Decision)
	require.Equal(t, "scope_denied", res.ErrorCode)
	require.False(t, res.RequiresApproval)
	h.eng.WorkerRoleContexts = fakeWorkerRoleContextProvider{ctx: WorkerRoleContext{HasREAProvider: true}}
	for _, toolName := range []string{reaToolCoverageImport, reaToolEvidenceImport} {
		run, node := newInternalRunNode(h, agents.RoleREAAnalyst)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(toolName, `{"analysis_id":"an-gate-excluded"}`), "nonce-excluded", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status, outcome.Error)
		require.Equal(t, "scope_denied", outcome.ErrorCode)
		approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, approvals, "excluded scope_ref analysis must not create approval")
		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, invocations, "excluded scope_ref analysis must not create invocation/side effect")
	}
	coverageItems, err := h.st.ListCampaignCoverageItems(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Empty(t, coverageItems, "excluded scope_ref analysis must not write coverage")
	excludedAnalysis, err := h.st.GetREAAnalysis(h.ctx, "an-gate-excluded")
	require.NoError(t, err)
	require.Empty(t, excludedAnalysis.EvidenceIDs)

	// Analysis missing a scope_ref binding, missing a rule, or referring to a
	// deleted rule is denied scope_denied.
	createAnalysis("an-gate-no-ref", `{}`)
	res, err = authorizeAnalysis("an-gate-no-ref", scopeRules)
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, "scope_denied", res.ErrorCode)
	createAnalysis("an-gate-missing-rule", `{"scope_ref":"scope-missing-rule"}`)
	res, err = authorizeAnalysis("an-gate-missing-rule", scopeRules)
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, "scope_denied", res.ErrorCode)
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-deleted", EngagementID: testEngagementID, Type: domain.ScopeDomain,
		Value: "example.com", CreatedAt: now,
	}))
	createAnalysis("an-gate-deleted-rule", `{"scope_ref":"scope-deleted"}`)
	require.NoError(t, h.st.DeleteScopeRule(h.ctx, "scope-deleted"))
	scopeRules, err = h.st.ListScopeRules(h.ctx, testEngagementID)
	require.NoError(t, err)
	res, err = authorizeAnalysis("an-gate-deleted-rule", scopeRules)
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, "scope_denied", res.ErrorCode)

	// A foreign rule with the same ID supplied in request scope rules is denied.
	createAnalysis("an-gate-foreign-rule", `{"scope_ref":"scope-foreign-same"}`)
	foreignRules := append([]domain.ScopeRule(nil), scopeRules...)
	foreignRules = append(foreignRules, domain.ScopeRule{
		ID: "scope-foreign-same", EngagementID: "other-engagement", Type: domain.ScopeDomain,
		Value: "example.com", CreatedAt: now,
	})
	res, err = authorizeAnalysis("an-gate-foreign-rule", foreignRules)
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, "scope_denied", res.ErrorCode)

	// Foreign/missing analysis binding fails closed.
	gate = &InternalToolGate{Store: h.st, Now: func() time.Time { return now }}
	res, err = gate.Authorize(h.ctx, InternalToolGateRequest{
		Engagement: *eng, Policy: *pol, ScopeRules: scopeRules,
		RunID: "run-analysis-foreign", NodeID: "node-analysis-foreign", Role: agents.RoleREAAnalyst,
		Args: json.RawMessage(`{"analysis_id":"an-missing"}`), Spec: coverageSpec,
	})
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, "scope_denied", res.ErrorCode)
}
