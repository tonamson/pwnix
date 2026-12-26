package engine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/anon"
	"pwnix/internal/domain"
	"pwnix/internal/inteltools"
	"pwnix/internal/vault"
)

const (
	// ToolResultTrustUntrusted is the trust marker on every tool result.
	ToolResultTrustUntrusted = "untrusted"
	// DefaultToolResultMaxBytes bounds tool result output returned to models.
	DefaultToolResultMaxBytes = 64 * 1024
	// defaultToolDuplicateRetryBudget is the number of identical retries allowed
	// beyond the first attempt on unchanged durable state.
	defaultToolDuplicateRetryBudget = 1
)

// ToolResultEnvelope is the structured untrusted result metadata mapped from
// the authoritative ToolCallOutcome statuses (done|failed|needs_approval|denied).
type ToolResultEnvelope struct {
	Status           string   `json:"status"`
	Trust            string   `json:"trust"`
	ErrorCode        string   `json:"error_code,omitempty"`
	Retryable        bool     `json:"retryable"`
	Hint             string   `json:"hint,omitempty"`
	Truncated        bool     `json:"truncated"`
	ArtifactRefs     []string `json:"artifact_refs,omitempty"`
	EvidenceRefs     []string `json:"evidence_refs,omitempty"`
	ApprovalRequired bool     `json:"approval_required"`
	ApprovalID       string   `json:"approval_id,omitempty"`
	ApprovalKind     string   `json:"approval_kind,omitempty"`
	ApprovalHash     string   `json:"approval_hash,omitempty"`
}

// ToolResultEnvelopeFromOutcome builds the canonical envelope from an outcome.
func ToolResultEnvelopeFromOutcome(outcome agents.ToolCallOutcome) ToolResultEnvelope {
	trust := strings.TrimSpace(outcome.Trust)
	if trust == "" {
		trust = ToolResultTrustUntrusted
	}
	approvalRequired := outcome.ApprovalRequired || outcome.Status == agents.ToolStatusNeedsApproval
	env := ToolResultEnvelope{
		Status:           outcome.Status,
		Trust:            trust,
		ErrorCode:        inteltools.RedactText(outcome.ErrorCode),
		Retryable:        outcome.Retryable,
		Hint:             inteltools.RedactText(outcome.Hint),
		Truncated:        outcome.Truncated,
		ArtifactRefs:     mergeUniqueRefs(outcome.ArtifactRefs, outcome.ArtifactIDs),
		EvidenceRefs:     append([]string(nil), outcome.EvidenceRefs...),
		ApprovalRequired: approvalRequired,
	}
	if approvalRequired || strings.TrimSpace(outcome.ApprovalID) != "" {
		env.ApprovalID = outcome.ApprovalID
		env.ApprovalKind = outcome.ApprovalKind
		env.ApprovalHash = outcome.ApprovalHash
	}
	return env
}

// ToolResultEnvelopeJSON renders the envelope as compact JSON.
func ToolResultEnvelopeJSON(outcome agents.ToolCallOutcome) string {
	b, err := json.Marshal(ToolResultEnvelopeFromOutcome(outcome))
	if err != nil {
		return `{"trust":"untrusted","status":"failed","error_code":"encode_failed"}`
	}
	return string(b)
}

func toolResultEnvelopeLine(outcome agents.ToolCallOutcome) string {
	return "[tool_result_envelope] " + ToolResultEnvelopeJSON(outcome)
}

func mergeUniqueRefs(lists ...[]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, list := range lists {
		for _, raw := range list {
			v := strings.TrimSpace(raw)
			if v == "" || seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// ClassifyToolError maps a status/error text to a structured error code,
// retryability and bounded operator/model hint. It never echoes secret values
// and treats policy/role/scope/approval/validation failures as non-retryable.
func ClassifyToolError(status, message string) (code string, retryable bool, hint string) {
	lower := strings.ToLower(strings.TrimSpace(message))
	has := func(subs ...string) bool {
		for _, sub := range subs {
			if strings.Contains(lower, sub) {
				return true
			}
		}
		return false
	}
	switch {
	case has("operator-only"):
		return "operator_only", false, "operator-only actions require the operator API"
	case has("approval") && has("expired"):
		return "approval_expired", false, "request a fresh approval"
	case has("approval") && (has("already used") || has("consumed")):
		return "approval_consumed", false, "approvals are single-use; request a fresh approval"
	case has("approval") && has("does not match", "hash", "not found"):
		return "approval_invalid", false, "approval does not match this invocation"
	case has("approval") && has("pending"):
		return "approval_pending", false, "wait for operator approval and resume"
	case has("approval") && has("required"):
		return "approval_required", false, "request operator approval"
	case has("not allowed for role", "role denied", "forbidden for role"):
		return "role_denied", false, "use a tool allowed for your role"
	case has("scope", "out of scope", "not in allowed packs"):
		return "scope_denied", false, "target must be in the engagement scope and allowed policy"
	case has("cap exceeded", "cap_exceeded", "cap reached"):
		return "cap_exceeded", false, "increase the engagement cap or wait for the operator"
	case has("quota_exceeded"):
		return "quota_exceeded", false, "per-run domain quota exhausted"
	case has("rate limit", "rate_limited"):
		return "rate_limited", true, "retry after the rate limit window refills"
	case has("timeout", "timed out", "deadline exceeded"):
		return "timeout", true, "the tool timed out; retry if the target is reachable"
	case has("invalid arguments", "invalid args", "args schema", "malformed args"):
		return "invalid_args", false, "fix the tool arguments"
	case has("duplicate tool call", "duplicate_tool_call"):
		return "duplicate_tool_call", false, "change arguments or wait for durable state to change"
	case has("not configured", "unavailable", "disabled", "not found"):
		return "unavailable", false, "the tool or dependency is unavailable"
	case status == agents.ToolStatusDenied:
		return "policy_denied", false, "the call was denied by policy or operator"
	case has("temporary", "connection reset", "connection refused"):
		return "tool_error", true, "the tool failed transiently; retry with backoff"
	default:
		if status == agents.ToolStatusFailed {
			return "tool_error", false, "the tool call failed"
		}
		return "", false, ""
	}
}

func redactOutcomeText(red *vault.Redactor, raw string) string {
	out := inteltools.RedactText(raw)
	if red != nil {
		out = red.RedactString(out)
	}
	return out
}

// NormalizeToolOutcome applies the result protocol (trust marker, structured
// error classification, exact/static secret redaction, and bounded Error/
// Hint/Output fields) without changing the authoritative status. It never
// dereferences storage: when Artifacts is unavailable, oversized fields are
// bounded and marked Truncated=true with no artifact_refs (nil-safe).
func NormalizeToolOutcome(outcome *agents.ToolCallOutcome, redactor *vault.Redactor) {
	if outcome == nil {
		return
	}
	outcome.Trust = ToolResultTrustUntrusted
	outcome.Error = redactOutcomeText(redactor, outcome.Error)
	outcome.Hint = redactOutcomeText(redactor, outcome.Hint)
	outcome.Output = redactFullToolText(outcome.Output, redactor)
	if outcome.Status == agents.ToolStatusNeedsApproval {
		outcome.ApprovalRequired = true
		if outcome.ErrorCode == "" {
			outcome.ErrorCode = "approval_required"
		}
		if outcome.Hint == "" {
			outcome.Hint = "wait for operator approval and resume"
		}
	} else if outcome.ErrorCode == "" && (outcome.Status == agents.ToolStatusFailed || outcome.Status == agents.ToolStatusDenied || outcome.Error != "") {
		code, retryable, hint := ClassifyToolError(outcome.Status, outcome.Error)
		if code != "" {
			outcome.ErrorCode = code
			outcome.Retryable = retryable
			if outcome.Hint == "" {
				outcome.Hint = hint
			}
		}
	}
	if outcome.ErrorCode != "" && outcome.Hint == "" {
		_, retryable, hint := ClassifyToolError(outcome.Status, outcome.ErrorCode+" "+outcome.Error)
		outcome.Hint = hint
		outcome.Retryable = outcome.Retryable || retryable
	}
	outcome.ErrorCode = truncateRunes(redactOutcomeText(redactor, outcome.ErrorCode), 256)
	// Final defense-in-depth bounds. Artifact-backed finalization runs before
	// this for execution paths; direct Normalize callers get bounded fields
	// with Truncated=true and no artifact refs when storage is unavailable.
	if capped, truncated, _ := boundToolOutput(outcome.Output, DefaultToolResultMaxBytes, redactor); truncated {
		outcome.Output = capped
		outcome.Truncated = true
	} else {
		outcome.Output = capped
	}
	if capped, truncated, _ := boundToolOutput(outcome.Error, DefaultToolResultMaxBytes, redactor); truncated {
		outcome.Error = capped
		outcome.Truncated = true
	} else {
		outcome.Error = capped
	}
	if capped, truncated, _ := boundToolOutput(outcome.Hint, DefaultToolResultMaxBytes, redactor); truncated {
		outcome.Hint = capped
		outcome.Truncated = true
	} else {
		outcome.Hint = capped
	}
	outcome.ArtifactRefs = mergeUniqueRefs(outcome.ArtifactRefs, outcome.ArtifactIDs)
	outcome.EvidenceRefs = mergeUniqueRefs(outcome.EvidenceRefs)
}

func redactFullToolText(raw string, redactor *vault.Redactor) string {
	if raw == "" {
		return ""
	}
	// First apply the static JSON-aware redactor without truncation, then
	// apply exact operator/vault secrets (idempotent markers preserved).
	out := inteltools.RedactAndCap(raw, len(raw)*4+1024)
	if redactor != nil {
		out = redactor.RedactString(out)
	}
	return out
}

func (e *Engine) exemptBaseRedactor(redactor *vault.Redactor) func(string) string {
	if e != nil && e.BaseRedactor != nil {
		return e.BaseRedactor
	}
	if e != nil && e.FlagExemption != nil {
		return func(v string) string {
			out := inteltools.RedactAndCap(v, len(v)*4+1024)
			if redactor != nil {
				out = redactor.RedactString(out)
			}
			return out
		}
	}
	return nil
}

func (e *Engine) boundToolOutputExempt(raw string, maxBytes int, redactor *vault.Redactor) (capped string, truncated bool, redactedFull string) {
	if maxBytes <= 0 {
		maxBytes = DefaultToolResultMaxBytes
	}
	if raw == "" {
		return "", false, ""
	}
	base := e.exemptBaseRedactor(redactor)
	redactedFull = anon.RedactAndCapExempt(raw, 0, e.FlagExemption, base)
	if len(redactedFull) <= maxBytes {
		return redactedFull, false, redactedFull
	}
	capped = anon.RedactAndCapExempt(redactedFull, maxBytes, nil, nil)
	return capped, true, redactedFull
}

func boundToolOutput(raw string, maxBytes int, redactor *vault.Redactor) (capped string, truncated bool, redactedFull string) {
	if maxBytes <= 0 {
		maxBytes = DefaultToolResultMaxBytes
	}
	if raw == "" {
		return "", false, ""
	}
	redactedFull = redactFullToolText(raw, redactor)
	if len(redactedFull) <= maxBytes {
		return redactedFull, false, redactedFull
	}
	capped = inteltools.RedactAndCap(redactedFull, maxBytes)
	if redactor != nil {
		capped = redactor.RedactString(capped)
	}
	if len(capped) > maxBytes {
		// Extremely defensive; redaction markers are protected and should not
		// expand past the cap, but keep the byte bound absolute.
		capped = inteltools.RedactAndCap(capped, maxBytes)
	}
	return capped, true, redactedFull
}

func toolOutputMediaType(output string) string {
	if json.Valid([]byte(output)) {
		return "application/json"
	}
	return "text/plain; charset=utf-8"
}

func prependUniqueArtifactID(ids []string, id string) []string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ids
	}
	out := []string{id}
	for _, existing := range ids {
		existing = strings.TrimSpace(existing)
		if existing != "" && existing != id {
			out = append(out, existing)
		}
	}
	return out
}

// finalizeToolResultProtocol is the single bounded/redacted/artifact-backed
// finalization for all internal and manifest tool outcomes (success, failure,
// denied, approval and cancellation). Oversized Output/Error/Hint fields are
// redacted, capped at DefaultToolResultMaxBytes and their full redacted values
// are stored as untrusted artifacts when Engine.Artifacts is configured. When
// Artifacts is nil the fields remain bounded and Truncated=true with no
// artifact_refs (nil-safe fail-closed without storage).
func (e *Engine) finalizeToolResultProtocol(ctx context.Context, runID, toolName string, outcome *agents.ToolCallOutcome) error {
	if outcome == nil {
		return nil
	}
	redactor := e.effectiveRedactor()
	outcome.Trust = ToolResultTrustUntrusted
	type artifactContent struct {
		full string
	}
	var artifactsToStore []artifactContent
	useExempt := e.FlagExemption != nil || e.BaseRedactor != nil
	bound := func(raw string) (string, bool, string) {
		if useExempt {
			return e.boundToolOutputExempt(raw, DefaultToolResultMaxBytes, redactor)
		}
		return boundToolOutput(raw, DefaultToolResultMaxBytes, redactor)
	}
	if capped, truncated, full := bound(outcome.Output); truncated {
		outcome.Output = capped
		outcome.Truncated = true
		artifactsToStore = append(artifactsToStore, artifactContent{full: full})
	} else {
		outcome.Output = capped
	}
	if capped, truncated, full := bound(outcome.Error); truncated {
		outcome.Error = capped
		outcome.Truncated = true
		artifactsToStore = append(artifactsToStore, artifactContent{full: full})
	} else {
		outcome.Error = capped
	}
	if capped, truncated, full := bound(outcome.Hint); truncated {
		outcome.Hint = capped
		outcome.Truncated = true
		artifactsToStore = append(artifactsToStore, artifactContent{full: full})
	} else {
		outcome.Hint = capped
	}
	var storeErr error
	for _, content := range artifactsToStore {
		if e == nil || e.Artifacts == nil {
			continue
		}
		art, err := e.Artifacts.Put(ctx, runID, "tool_result:"+toolName, domain.ArtifactUntrusted, toolOutputMediaType(content.full), []byte(content.full))
		if err != nil {
			storeErr = fmt.Errorf("engine: store truncated tool result artifact: %w", err)
			break
		}
		if art != nil && art.ID != "" {
			outcome.ArtifactIDs = prependUniqueArtifactID(outcome.ArtifactIDs, art.ID)
		}
	}
	outcome.ArtifactRefs = mergeUniqueRefs(outcome.ArtifactIDs, outcome.ArtifactRefs)
	NormalizeToolOutcome(outcome, redactor)
	return storeErr
}

// finalizeInternalToolSuccess bounds, redacts and stores oversized internal
// tool output as an untrusted artifact, updating the outcome protocol fields.
func (e *Engine) finalizeInternalToolSuccess(ctx context.Context, runID, toolName string, result InternalToolResult, outcome *agents.ToolCallOutcome) error {
	outcome.Output = result.Output
	outcome.ArtifactIDs = mergeUniqueRefs(result.ArtifactIDs, outcome.ArtifactIDs)
	outcome.ArtifactRefs = mergeUniqueRefs(outcome.ArtifactIDs, outcome.ArtifactRefs)
	outcome.EvidenceRefs = mergeUniqueRefs(result.EvidenceIDs, outcome.EvidenceRefs)
	return e.finalizeToolResultProtocol(ctx, runID, toolName, outcome)
}

// applyManifestToolResultProtocol bounds/redacts manifest outcomes additively
// without changing existing manifest provenance strings or statuses.
func (e *Engine) applyManifestToolResultProtocol(ctx context.Context, runID, toolName string, outcome *agents.ToolCallOutcome) {
	if outcome == nil {
		return
	}
	_ = e.finalizeToolResultProtocol(ctx, runID, toolName, outcome)
}

// --- duplicate canonical tool-call guard ----------------------------------

type toolLoopGuard struct {
	mu       sync.Mutex
	attempts map[string]int
}

var defaultToolLoopGuard = &toolLoopGuard{attempts: map[string]int{}}

func (g *toolLoopGuard) check(key string, budget int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.attempts == nil {
		g.attempts = map[string]int{}
	}
	return g.attempts[key] <= budget
}

func (g *toolLoopGuard) record(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.attempts == nil {
		g.attempts = map[string]int{}
	}
	g.attempts[key]++
}

func (g *toolLoopGuard) reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.attempts = map[string]int{}
}

func canonicalToolCallArgs(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "{}"
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return trimmed
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return trimmed
	}
	b, err := json.Marshal(value)
	if err != nil {
		return trimmed
	}
	return string(b)
}

func (e *Engine) toolCallStateHash(ctx context.Context, run *domain.Run, node *domain.Node) string {
	h := sha256.New()
	write := func(parts ...string) {
		for _, p := range parts {
			_, _ = h.Write([]byte(p))
			_, _ = h.Write([]byte{0})
		}
	}
	if run != nil {
		write("run", run.ID, string(run.Status))
		if e != nil && e.Store != nil {
			if fresh, err := e.Store.GetRun(ctx, run.ID); err == nil && fresh != nil {
				write("runrow", string(fresh.Status), fresh.StartedAt.UTC().Format(time.RFC3339Nano), fresh.EndedAt.UTC().Format(time.RFC3339Nano), fresh.CheckpointID, fmt.Sprint(fresh.PauseRequested), fmt.Sprint(fresh.StopRequested))
			} else if err != nil {
				write("runerr", err.Error())
			}
		}
	}
	if node != nil {
		write("node", node.ID, string(node.Status), fmt.Sprint(node.Attempts), node.OutputJSON)
		if e != nil && e.Store != nil {
			if fresh, err := e.Store.GetNode(ctx, node.ID); err == nil && fresh != nil {
				write("noderow", string(fresh.Status), fmt.Sprint(fresh.Attempts), fresh.UpdatedAt.UTC().Format(time.RFC3339Nano), fresh.OutputJSON)
			} else if err != nil {
				write("nodeerr", err.Error())
			}
		}
	}
	if e != nil && e.Store != nil && run != nil {
		if eng, err := e.Store.GetEngagement(ctx, run.EngagementID); err == nil && eng != nil {
			write("engagement", string(eng.Status), eng.UpdatedAt.UTC().Format(time.RFC3339Nano))
		} else if err != nil {
			write("engagementerr", err.Error())
		}
		if pol, err := e.Store.GetEngagementPolicy(ctx, run.EngagementID); err == nil && pol != nil {
			write("policy", string(pol.ApprovalMode), pol.CapsJSON, pol.CampaignRulesJSON, pol.StepUpClassesJSON, strings.Join(pol.AllowedPacksTools, ","), pol.UpdatedAt.UTC().Format(time.RFC3339Nano))
		} else if err != nil {
			write("policyerr", err.Error())
		}
		if items, err := e.Store.ListCaseItemsByRun(ctx, run.ID); err == nil {
			write("case", fmt.Sprint(len(items)))
			for _, item := range items {
				write(item.ID, string(item.Status), item.ContentJSON, item.UpdatedAt.UTC().Format(time.RFC3339Nano))
			}
		} else {
			write("caseerr", err.Error())
		}
		if findings, err := e.Store.ListFindingsByRun(ctx, run.ID); err == nil {
			write("findings", fmt.Sprint(len(findings)))
			for _, f := range findings {
				write(f.ID, string(f.Status), string(f.Severity), f.UpdatedAt.UTC().Format(time.RFC3339Nano))
			}
		} else {
			write("findingserr", err.Error())
		}
		if artifacts, err := e.Store.ListArtifactsByRun(ctx, run.ID); err == nil {
			write("artifacts", fmt.Sprint(len(artifacts)))
			for _, art := range artifacts {
				write(art.ID, art.SHA256)
			}
		} else {
			write("artifactserr", err.Error())
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func (e *Engine) toolLoopGuardKey(ctx context.Context, run *domain.Run, node *domain.Node, toolName, canonicalArgs string) string {
	runID, nodeID := "", ""
	if run != nil {
		runID = run.ID
	}
	if node != nil {
		nodeID = node.ID
	}
	scope := fmt.Sprintf("%p\x00%s\x00%s", e, runID, nodeID)
	state := e.toolCallStateHash(ctx, run, node)
	argsHash := sha256.Sum256([]byte(canonicalArgs))
	return scope + "\x00" + toolName + "\x00" + fmt.Sprintf("%x", argsHash) + "\x00" + state
}

func (e *Engine) toolLoopGuardDenies(ctx context.Context, run *domain.Run, node *domain.Node, toolName, canonicalArgs string) (bool, string) {
	key := e.toolLoopGuardKey(ctx, run, node, toolName, canonicalArgs)
	if !defaultToolLoopGuard.check(key, defaultToolDuplicateRetryBudget) {
		return true, key
	}
	return false, key
}

func (e *Engine) toolLoopGuardRecord(key string) {
	if key == "" {
		return
	}
	defaultToolLoopGuard.record(key)
}

// renderToolResultContent mirrors the worker tool_result message body for
// persisted/resumed engine results and appends the structured envelope.
func renderToolResultContent(outcome agents.ToolCallOutcome) (string, bool) {
	body := ""
	isError := false
	switch outcome.Status {
	case agents.ToolStatusDenied:
		msg := outcome.Error
		if strings.TrimSpace(msg) == "" {
			msg = "tool call denied by policy or operator"
		}
		body = msg
		isError = true
	case agents.ToolStatusFailed:
		msg := outcome.Error
		if strings.TrimSpace(msg) == "" {
			msg = "tool call failed"
		}
		if strings.TrimSpace(outcome.Output) != "" {
			msg += "\n" + outcome.Output
		}
		body = msg
		isError = true
	default:
		body = outcome.Output
		if outcome.Error != "" {
			if body != "" {
				body = "error: " + outcome.Error + "\n" + body
			} else {
				body = "error: " + outcome.Error
			}
		}
		if len(outcome.ArtifactIDs) > 0 {
			body += "\n[artifact_ids: " + strings.Join(outcome.ArtifactIDs, ", ") + "]"
		}
		isError = outcome.Error != ""
	}
	envelope := toolResultEnvelopeLine(outcome)
	budget := DefaultToolResultMaxBytes - len(envelope) - 1
	if budget < 0 {
		budget = 0
	}
	body = inteltools.RedactAndCap(body, budget)
	content := envelope
	if body != "" {
		content += "\n" + body
	}
	return content, isError
}
