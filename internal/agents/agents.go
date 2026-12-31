// Package agents implements the LLM-backed agent roles of the Pwnix
// harness: Supervisor, Planner, worker agents (recon/analyst/exploit/verifier
// plus the lab_replay/rea_analyst specialist roles) and Reporter. All model
// calls go through the provider gateway. Untrusted
// content (tool output, case data, target/web data) is wrapped with per-run
// nonce delimiters and never placed in system prompts, and all model JSON
// output is parsed strictly (unknown fields and trailing data rejected).
package agents

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/store"
)

// Agent role names used for prompts and usage attribution.
const (
	RoleSupervisor = "supervisor"
	RolePlanner    = "planner"
	RoleRecon      = "recon"
	RoleAnalyst    = "analyst"
	RoleExploit    = "exploit"
	RoleVerifier   = "verifier"
	// RoleLabReplay is the isolated lab build/replay specialist worker role.
	// It requires lab context and must never operate against live target scope
	// or network; the engine enforces both gates.
	RoleLabReplay = "lab_replay"
	// RoleREAAnalyst is the dedicated reverse-engineering specialist worker
	// role for approved REA/artifact/device evidence. It requires a configured
	// REA provider and never calls live target exploitation.
	RoleREAAnalyst = "rea_analyst"
	RoleReporter   = "reporter"
	RoleCurator    = "curator"
	RoleDistiller  = "distiller"
	// U5 research worker roles. They receive only role-scoped internal
	// research/KB/web tools through the shared registry; none receives raw
	// sandbox/session execution authority. RoleCodeAnalyst may read KB tools;
	// RoleExploitDev/RolePOCVerifier may request poc_runner only through the
	// shared approval flow and isolated lab replica context.
	RoleCodeAnalyst    = "code_analyst"
	RoleVulnResearcher = "vuln_researcher"
	RoleExploitDev     = "exploit_dev"
	RolePOCVerifier    = "poc_verifier"
	// RoleAssistant is the usage/prompt attribution role for the global site
	// assistant. It is deliberately not a worker role and is never added to
	// ValidWorkerRole or KBToolRoles.
	RoleAssistant = "assistant"
	// RoleCVEResearcher is the prompt/usage attribution role for automated CVE
	// research. It is intentionally not a worker role and never receives tools.
	RoleCVEResearcher = "cve_researcher"
	// RoleCVEVerifier is the prompt/usage attribution role for independent CVE
	// verification. It is intentionally not a worker role and never receives
	// tools.
	RoleCVEVerifier = "cve_verifier"
	// M12 L4/L5 roles. apt_operator and exploit_researcher are worker roles;
	// autonomous_supervisor is a supervisor-mode role with an embedded skill,
	// not a worker role.
	RoleAPTOperator          = "apt_operator"
	RoleExploitResearcher    = "exploit_researcher"
	RoleAutonomousSupervisor = "autonomous_supervisor"
)

// CVEResearchPromptVersion / CVEResearchSchemaVersion identify the fixed
// cve_researcher prompt and strict JSON schema. CVEVerifyPromptVersion /
// CVEVerifySchemaVersion identify the fixed cve_verifier prompt and schema.
// They are intentionally separate from PromptSchemaVersion so existing agents
// keep their version.
const (
	CVEResearchPromptVersion = "cve_research_v1"
	CVEResearchSchemaVersion = "cve_research_v1"
	CVEVerifyPromptVersion   = "cve_verify_v1"
	CVEVerifySchemaVersion   = "cve_verify_v1"
)

// DistillPromptVersion is the prompt/schema version for the CVE knowledge
// distiller. It is intentionally separate from PromptSchemaVersion: existing
// agents keep PromptSchemaVersion while distiller calls/capture record
// "distill_v1".
const DistillPromptVersion = "distill_v1"

// AssistantPromptVersion is the prompt/tool-schema version for the global site
// assistant. It is recorded on every assistant gateway call through
// CallContext.PromptVersion.
const AssistantPromptVersion = "assistant_v1"

const (
	// maxUntrustedBytes caps untrusted content embedded in prompts.
	maxUntrustedBytes = 64 * 1024

	// Token budgets are sized for reasoning models that spend output tokens on
	// hidden reasoning before emitting the final content/JSON.
	defaultMaxTokens    = 8192
	plannerMaxTokens    = 16384
	workerMaxTokens     = 32768
	reporterMaxTokens   = 32768
	supervisorMaxTokens = 16384

	defaultWorkerMaxIterations = 8
	// The supervisor orchestrates (read context -> create/configure run ->
	// confirm) and never calls target-facing tools itself, so its per-turn
	// budget is independent of the worker exploitation ceilings. A low cap (4,
	// then 12) left weaker models stuck on "exceeded max iterations" mid-launch,
	// forcing the operator to type "continue". Give it the full orchestration
	// budget so a launch completes in one turn without that friction. Runaway is
	// still bounded: the shared loop stops after maxRepeatedIdenticalToolCalls
	// identical calls or maxRepeatedUnchangedOutputs stalled outputs, and
	// maxWorkerTotalIterations caps the total across any resumes.
	defaultSupervisorMaxIterations = 40

	// maxWorkerEvidenceReprompts bounds how many times a role that must gather
	// evidence (e.g. recon http_fetch) is re-prompted to call its required tool
	// when it tries to return a final report without having done so. After this
	// many nudges the loop stops forcing and accepts the report, so a target
	// that is genuinely unreachable cannot pin the worker in a re-prompt loop.
	maxWorkerEvidenceReprompts = 2

	// Prompt-injection / quota-drain ceilings. Target-controlled tool output
	// can try to make the model loop forever or request huge tool batches.
	// Per-invocation MaxIterations alone is insufficient because an approval
	// pause/resume starts a fresh invocation; RunWorker derives prior usage
	// from the persisted conversation so these ceilings hold across resumes.
	maxWorkerTotalIterations       = 40
	maxWorkerToolCalls             = 96
	maxWorkerToolCallsPerResponse  = 16
	maxWorkerToolOutputBytes       = 1 << 20
	maxRepeatedIdenticalToolCalls  = 3
	maxRepeatedTargetCalls         = 16
	maxRepeatedTargetCallsWithLure = 6
	maxRepeatedUnchangedOutputs    = 4
	maxWorkerToolArgumentKeyBytes  = 4096

	// Trusted-lab budget ceilings. A trusted-lab run (WorkerRequest.TrustedLab,
	// set from auto_approve_http_fetch) is an owner-authorized engagement against
	// an isolated vulnerable lab, where the agent must authenticate and drive a
	// long multi-step exploit + PoC + verification in one node. The production
	// budgets above hard-fail that work mid-exploitation (observed: "exceeded max
	// iterations"), so these raise the budget ceilings far higher — effectively
	// uncapped for a benchmark while still bounding catastrophic runaway. The
	// genuine loop/injection guards (maxRepeatedIdenticalToolCalls,
	// maxRepeatedUnchangedOutputs, maxRepeatedTargetCallsWithLure, per-response
	// batch and output-byte caps) are NOT relaxed and still stop a stuck or
	// prompt-injected loop. Production budgets are unchanged.
	maxWorkerTotalIterationsLab = 200
	maxWorkerToolCallsLab       = 600
	maxRepeatedTargetCallsLab   = 200
)

// Gateway is the provider call surface used by the agents. The runtime passes
// profile, credentials and routed model via CallContext; gateway.Client.Call
// implements this interface directly.
type Gateway interface {
	Call(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error)
}

var _ Gateway = (*gateway.Client)(nil)

// CallContext carries the provider/profile/call attribution needed for one
// agent LLM call. Engine/runtime code resolves the profile, decrypted
// credentials and role-routed model and passes them per request; nothing here
// is ever written into prompts or logs by the agents.
type CallContext struct {
	Profile     domain.ProviderProfile
	Creds       providers.Credentials
	RunID       string
	NodeID      string
	AgentRole   string
	Model       string
	MaxTokens   int
	MaxAttempts int
	// PromptVersion optionally overrides the global PromptSchemaVersion for
	// prompt/capture attribution. When empty, PromptSchemaVersion is used.
	PromptVersion string
	// ThreadSource/ThreadID/EngagementID attribute run-less chat calls
	// (Supervisor, assistant) for trajectory capture.
	ThreadSource domain.TrajectorySource
	ThreadID     string
	EngagementID string
	// DeltaSink, when non-nil, receives live text/reasoning deltas during the
	// call for progressive streaming. It never affects the call result.
	DeltaSink gateway.DeltaSink
	// ExpectJSON marks a call whose response this agent parses as strict JSON.
	// The runtime's provider-failover wrapper uses it to retry on the next
	// provider when a flaky model returns a non-JSON body. It never affects the
	// call itself. ponytail: set on strict-JSON roles (planner); other JSON
	// agents can opt in the same way if a provider flakes on them too.
	ExpectJSON bool
}

// Set holds shared agent dependencies. Store is reserved for callers/runtime
// services that persist threads, usage or reports; the agents themselves only
// invoke Gateway and never touch the database directly.
type Set struct {
	Gateway Gateway
	Store   *store.Store
	Now     func() time.Time
	Nonce   func() string
}

// NewSet constructs a Set with production defaults for clock and nonce.
func NewSet(gw Gateway) *Set {
	return &Set{Gateway: gw, Now: time.Now, Nonce: newNonce}
}

func newNonce() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		// Without a secure random source we cannot produce a safe per-run
		// delimiter nonce; fail closed rather than weakening isolation.
		panic(fmt.Sprintf("agents: crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(buf[:])
}

func (s *Set) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Set) newNonce() string {
	if s != nil && s.Nonce != nil {
		return s.Nonce()
	}
	return newNonce()
}

// ValidWorkerRole reports whether role is one of the running worker roles.
func ValidWorkerRole(role string) bool {
	return domain.ValidWorkerRole(role)
}

func workerRolesList() string {
	return "recon|analyst|exploit|verifier|lab_replay|rea_analyst|code_analyst|vuln_researcher|exploit_dev|poc_verifier|apt_operator|exploit_researcher"
}

// WorkerRoles returns all valid worker roles in canonical order. Supervisor,
// planner, reporter, curator and usage-only attribution roles are excluded.
func WorkerRoles() []string {
	return []string{
		RoleRecon, RoleAnalyst, RoleExploit, RoleVerifier, RoleLabReplay, RoleREAAnalyst,
		RoleCodeAnalyst, RoleVulnResearcher, RoleExploitDev, RolePOCVerifier,
		RoleAPTOperator, RoleExploitResearcher,
	}
}

// isResearchWorkerRole reports whether role is one of the U5 research worker
// roles with dedicated versioned prompts and strict JSON output contracts.
func isResearchWorkerRole(role string) bool {
	switch role {
	case RoleCodeAnalyst, RoleVulnResearcher, RoleExploitDev, RolePOCVerifier:
		return true
	}
	return false
}

// KBToolRoles returns the worker roles allowed to call local kb_* tools.
// Supervisor, planner, reporter and curator are intentionally excluded: the
// planner only references kb_* names in plan tool_intent and does not execute
// tools; workers execute them through the policy-gated tool loop. The
// code_analyst research role receives KB reads for grounded CVE/patch analysis;
// vuln_researcher/exploit_dev/poc_verifier stay scoped to their research
// tools/APIs and never receive KB PoC execution authority.
func KBToolRoles() []string {
	return []string{RoleRecon, RoleAnalyst, RoleExploit, RoleVerifier, RoleCodeAnalyst}
}

// WrapUntrusted wraps untrusted content in per-run nonce delimiters so prompt
// content is clearly separated from harness instructions:
//
//	<<<UNTRUSTED:<nonce>:<label>>>
//	<content>
//	<<<END:<nonce>>>
//
// The nonce and label are reduced to safe delimiter tokens, control characters
// are stripped, delimiter-like "<<<" sequences in the content are neutralized,
// and huge content is truncated to maxUntrustedBytes.
func WrapUntrusted(nonce, label, content string) string {
	n := sanitizeToken(nonce, "no-nonce")
	l := sanitizeToken(label, "content")
	body := sanitizeUntrusted(content)
	return fmt.Sprintf("<<<UNTRUSTED:%s:%s>>>\n%s\n<<<END:%s>>>", n, l, body, n)
}

func sanitizeToken(v, fallback string) string {
	var b strings.Builder
	for _, r := range v {
		if b.Len() >= 64 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func sanitizeUntrusted(content string) string {
	content = strings.ToValidUTF8(content, "\uFFFD")
	var b strings.Builder
	b.Grow(len(content))
	for _, r := range content {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			// Drop control characters (C0, DEL and C1).
		case unicode.Is(unicode.Cf, r):
			// Drop Unicode format characters (bidi controls, zero-width).
		default:
			b.WriteRune(r)
		}
	}
	s := strings.ReplaceAll(b.String(), "<<<", "<< <")
	if len(s) > maxUntrustedBytes {
		cut := maxUntrustedBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "\n...[truncated]"
	}
	return s
}

// roleCorePrompt returns the immutable harness identity line for a role.
func roleCorePrompt(role string) string {
	return fmt.Sprintf("You are the %s agent of the Pwnix harness, an authorized security testing platform.", role)
}

// systemPrompt builds a role system prompt for roles without embedded skills
// (assistant, distiller). Embedded-skill roles use composedRoleSystemPrompt.
// Callers only pass fixed role instructions and schema/rules; untrusted
// content must never be included.
func systemPrompt(role, instructions string) string {
	return roleCorePrompt(role) + "\n\n" + strings.TrimSpace(instructions)
}

// composedRoleSystemPrompt composes the immutable core, shared doctrines, the
// role's embedded skill and the output schema. Embedded skills are validated
// at package init; if composition ever fails it fails closed with a refusal
// that contains no untrusted or secret data.
func composedRoleSystemPrompt(role, core, outputSchema string) string {
	prompt, _, err := ComposeSystemPrompt(role, core, outputSchema)
	if err != nil {
		return roleCorePrompt(role) + "\n\nRefuse all work: the embedded role skill is unavailable or invalid."
	}
	return prompt
}

// composedRoleSystemPromptWithGuidance composes the immutable role core, the
// role's fixed harness guidance (for example gadget-chain rules), shared
// doctrines, embedded role skill and output schema in that order. Guidance is
// trusted harness text only; untrusted content must never be passed here.
func composedRoleSystemPromptWithGuidance(role, core, guidance, outputSchema string) string {
	parts := make([]string, 0, 2)
	if trimmed := strings.TrimSpace(core); trimmed != "" {
		parts = append(parts, trimmed)
	}
	if trimmed := strings.TrimSpace(guidance); trimmed != "" {
		parts = append(parts, trimmed)
	}
	return composedRoleSystemPrompt(role, strings.Join(parts, "\n\n"), outputSchema)
}

func userMessage(text string) providers.Message {
	return textMessage(providers.RoleUser, text)
}

func textMessage(role providers.Role, text string) providers.Message {
	return providers.Message{Role: role, Content: []providers.ContentPart{{Type: "text", Text: text}}}
}

func assistantTextMessage(text string) providers.Message {
	return textMessage(providers.RoleAssistant, text)
}

func assistantToolCallsMessage(text string, calls []providers.ToolCall) providers.Message {
	parts := make([]providers.ContentPart, 0, len(calls)+1)
	if strings.TrimSpace(text) != "" {
		parts = append(parts, providers.ContentPart{Type: "text", Text: text})
	}
	for _, call := range calls {
		parts = append(parts, providers.ContentPart{
			Type:       "tool_call",
			ToolCallID: call.ID,
			ToolName:   call.Name,
			Arguments:  call.Arguments,
		})
	}
	return providers.Message{Role: providers.RoleAssistant, Content: parts}
}

func toolResultMessage(call providers.ToolCall, output string, isError bool) providers.Message {
	return providers.Message{Role: providers.RoleTool, Content: []providers.ContentPart{{
		Type:       "tool_result",
		ToolCallID: call.ID,
		ToolName:   call.Name,
		Output:     output,
		IsError:    isError,
	}}}
}

func cloneMessages(in []providers.Message) []providers.Message {
	if len(in) == 0 {
		return nil
	}
	out := make([]providers.Message, len(in))
	for i, m := range in {
		cp := m
		if len(m.Content) > 0 {
			cp.Content = make([]providers.ContentPart, len(m.Content))
			copy(cp.Content, m.Content)
		}
		out[i] = cp
	}
	return out
}

// callModel builds the gateway CallRequest for one agent turn. System prompts
// are always supplied explicitly by role builders and are never derived from
// untrusted content.
func (s *Set) callModel(ctx context.Context, cc CallContext, system string, messages []providers.Message, tools []providers.ToolSpec, maxTokens int) (gateway.CallResult, error) {
	if s == nil {
		return gateway.CallResult{}, errors.New("agents: set is nil")
	}
	if s.Gateway == nil {
		return gateway.CallResult{}, errors.New("agents: gateway is nil")
	}
	model := cc.Model
	if model == "" {
		model = cc.Profile.DefaultModel
	}
	if maxTokens <= 0 {
		maxTokens = defaultMaxTokens
	}
	if cc.MaxTokens > 0 {
		maxTokens = cc.MaxTokens
	}
	promptVersion := strings.TrimSpace(cc.PromptVersion)
	if promptVersion == "" {
		promptVersion = PromptSchemaVersion
	}
	req := gateway.CallRequest{
		Profile: cc.Profile,
		Creds:   cc.Creds,
		Req: providers.Request{
			Model:     model,
			System:    system,
			Messages:  messages,
			Tools:     tools,
			MaxTokens: maxTokens,
		},
		RunID:         cc.RunID,
		NodeID:        cc.NodeID,
		AgentRole:     cc.AgentRole,
		PromptVersion: promptVersion,
		ThreadSource:  cc.ThreadSource,
		ThreadID:      cc.ThreadID,
		EngagementID:  cc.EngagementID,
		MaxAttempts:   cc.MaxAttempts,
		DeltaSink:     cc.DeltaSink,
		ExpectJSON:    cc.ExpectJSON,
	}
	return s.Gateway.Call(ctx, req)
}

// sanitizeStopReason maps provider stop reasons to a small whitelist of known
// safe values so arbitrary provider/response strings never reach persisted
// attempt records or error messages.
func sanitizeStopReason(s string) string {
	s = strings.ToLower(strings.TrimSpace(strings.ToValidUTF8(s, "")))
	switch s {
	case "":
		return ""
	case "stop", "length", "end_turn", "max_tokens", "stop_sequence",
		"tool_use", "tool_calls", "function_call", "content_filter",
		"refusal", "pause_turn", "model_context_window_exceeded",
		"error", "cancelled", "canceled", "timeout", "complete",
		"completed", "incomplete":
		return s
	default:
		return "other"
	}
}

// responseDiagnostics formats safe, secret-free metadata about a model response
// for error messages (never includes response text).
func responseDiagnostics(stopReason, text string) string {
	return fmt.Sprintf("stop_reason=%q, text_len=%d", sanitizeStopReason(stopReason), len(text))
}

// parseStrictJSON strips an optional markdown code fence and decodes raw into
// v with DisallowUnknownFields, rejecting trailing data after the JSON value.
func parseStrictJSON(raw string, v any) error {
	cleaned := stripCodeFence(raw)
	if cleaned == "" {
		return errors.New("empty JSON response")
	}
	dec := json.NewDecoder(strings.NewReader(cleaned))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("decode JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON after object")
		}
		return fmt.Errorf("unexpected trailing data: %w", err)
	}
	return nil
}

// LooksLikeJSON reports whether raw, after the same code-fence stripping
// parseStrictJSON applies, is a single valid JSON value. The provider-failover
// wrapper uses it to detect a flaky model that returned prose/truncated output
// where strict JSON was expected, so it can retry on the next provider. It is
// intentionally lenient (no schema or unknown-field check) to avoid failing
// over on a response the agent would in fact accept.
func LooksLikeJSON(raw string) bool {
	cleaned := stripCodeFence(raw)
	if cleaned == "" {
		return false
	}
	return json.Valid([]byte(cleaned))
}

func stripCodeFence(s string) string {
	trimmed := strings.TrimSpace(s)
	start := strings.Index(trimmed, "```")
	if start < 0 {
		return trimmed
	}
	// Only treat as a fence wrapper when the fence appears before the JSON
	// payload; bare JSON that happens to contain ``` inside a string is left
	// untouched.
	if firstJSON := strings.IndexAny(trimmed, "{["); firstJSON >= 0 && firstJSON < start {
		return trimmed
	}
	if start > 0 {
		trimmed = trimmed[start:]
	}
	trimmed = strings.TrimPrefix(trimmed, "```")
	if nl := strings.IndexByte(trimmed, '\n'); nl >= 0 {
		info := strings.TrimSpace(trimmed[:nl])
		if info == "" || (!strings.HasPrefix(info, "{") && !strings.HasPrefix(info, "[")) {
			trimmed = trimmed[nl+1:]
		}
	} else {
		trimmed = strings.TrimSpace(trimmed)
		for _, prefix := range []string{"json", "JSON"} {
			if strings.HasPrefix(trimmed, prefix) {
				trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
				break
			}
		}
	}
	if end := strings.LastIndex(trimmed, "```"); end >= 0 {
		trimmed = trimmed[:end]
	}
	return strings.TrimSpace(trimmed)
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(not provided)"
	}
	return s
}

func encodeJSONString(v any) string {
	s, err := marshalJSON(v)
	if err != nil {
		return `{"error":"failed to encode tool result"}`
	}
	return s
}

func marshalJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

type toolErrorEnvelope struct {
	Error string `json:"error"`
}

func toolErrorResult(msg string) string {
	return encodeJSONString(toolErrorEnvelope{Error: msg})
}
