// Package toolexec orchestrates sandboxed tool execution: manifest argument
// validation, scope pre-checks, policy evaluation, approval handling, guard
// policy snapshot publication, sandbox execution, and artifact storage.
package toolexec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/ratelimit"
	"rtresearch/internal/rtguard"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/scope"
	"rtresearch/internal/store"
	"rtresearch/internal/toolcatalog"
)

const (
	// ApprovalTTL is how long a pending approval remains usable.
	ApprovalTTL = 15 * time.Minute

	snippetMaxChars       = 2000
	maxScriptArtifactSize = 1 << 20
	defaultToolTimeout    = 30 * time.Second
)

var (
	// ErrDenied is returned when policy denies a tool invocation (including
	// unknown tools).
	ErrDenied = errors.New("toolexec: denied")
	// ErrScopeDenied is returned when the pre-execution scope check rejects the
	// explicit tool target.
	ErrScopeDenied = errors.New("toolexec: scope denied")
	// ErrApprovalInvalid is returned when an approval is missing, not
	// approved, expired, does not match the invocation hash, or was already
	// consumed.
	ErrApprovalInvalid = errors.New("toolexec: approval invalid")
)

// SandboxRunner abstracts the sandbox manager for testability.
type SandboxRunner interface {
	ImageID(ctx context.Context, imageRef string) (string, error)
	EnsureEngagementNetwork(ctx context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error)
	RunTool(ctx context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error)
}

// GuardPusher abstracts the rtguard admin client for testability.
type GuardPusher interface {
	PushPolicy(ctx context.Context, snapshot rtguard.PolicySnapshot) (int64, error)
}

var (
	_ SandboxRunner = (*sandbox.Manager)(nil)
	_ GuardPusher   = (*rtguard.AdminClient)(nil)
)

// ApprovalRequiredError reports that a tool invocation requires explicit
// approval before it can execute. The pending approval and its linked
// needs_approval tool invocation have already been persisted.
type ApprovalRequiredError struct {
	ApprovalID string
	Approval   domain.Approval
}

func (e *ApprovalRequiredError) Error() string {
	if e == nil {
		return "toolexec: approval required"
	}
	return fmt.Sprintf("toolexec: approval required: %s", e.ApprovalID)
}

// ExecuteRequest is the full policy/scope/rate context for one tool call.
type ExecuteRequest struct {
	Engagement   domain.Engagement
	Policy       domain.EngagementPolicy
	ScopeRules   []domain.ScopeRule
	RateRules    []domain.RateLimitRule
	RateSettings domain.RateLimitSettings
	RunID        string
	NodeID       string
	ToolName     string
	Args         json.RawMessage
	ApprovalID   string
}

// ExecuteResult reports the persisted invocation, sanitized output snippet,
// and artifacts created during the call.
type ExecuteResult struct {
	Invocation domain.ToolInvocation
	Output     string
	Artifacts  []domain.Artifact
}

// Executor performs the complete tool execution pipeline.
type Executor struct {
	Store       *store.Store
	Artifacts   *artifacts.Store
	Sandbox     SandboxRunner
	Guard       GuardPusher
	Now         func() time.Time
	ProxySecret func(engagementID string) string

	mu      sync.Mutex
	known   map[string]rtguard.EngagementGuard
	version int64
}

func (e *Executor) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Executor) validate() error {
	switch {
	case e.Store == nil:
		return errors.New("toolexec: store is not configured")
	case e.Artifacts == nil:
		return errors.New("toolexec: artifacts store is not configured")
	case e.Sandbox == nil:
		return errors.New("toolexec: sandbox runner is not configured")
	case e.Guard == nil:
		return errors.New("toolexec: guard pusher is not configured")
	case e.ProxySecret == nil:
		return errors.New("toolexec: proxy secret provider is not configured")
	}
	return nil
}

// Execute runs the full tool pipeline for req.
//
// Outcome conventions:
//   - policy/scope/approval rejections return ErrDenied, ErrScopeDenied, or
//     ErrApprovalInvalid;
//   - approval-required calls return *ApprovalRequiredError after persisting a
//     pending approval and a needs_approval invocation;
//   - non-zero tool exit codes are normal tool failures: result.Invocation is
//     failed and the returned error is nil;
//   - sandbox RunTool errors mark the invocation failed and return both a
//     populated result and the error;
//   - infrastructure errors after an invocation exists mark it failed.
func (e *Executor) Execute(ctx context.Context, req ExecuteRequest) (ExecuteResult, error) {
	if err := e.validate(); err != nil {
		return ExecuteResult{}, err
	}
	secret := e.ProxySecret(req.Engagement.ID)
	if strings.TrimSpace(secret) == "" {
		return ExecuteResult{}, errors.New("toolexec: proxy secret is required")
	}
	now := e.now()

	manifest, ok := toolcatalog.Get(req.ToolName)
	if !ok {
		return ExecuteResult{}, fmt.Errorf("%w: unknown tool %q", ErrDenied, req.ToolName)
	}

	argv, err := manifest.BuildArgs(req.Args)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
	}
	canonicalArgs, argsObj, err := canonicalizeArgs(req.Args)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
	}
	argvJSON, err := json.Marshal(argv)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode argv: %w", err)
	}

	matcher, err := scope.Compile(req.ScopeRules)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: compile scope rules: %w", err)
	}
	scopeCheckJSON, err := buildScopeCheck(manifest.Name, matcher, argsObj)
	if err != nil {
		return ExecuteResult{}, err
	}

	meta := policy.ToolMeta{
		Name:             manifest.Name,
		Risk:             manifest.Risk,
		Pack:             manifest.Pack,
		RequiresApproval: manifest.RequiresApproval,
		Class:            policy.ToolClass(manifest.Class),
		NetworkMode:      manifest.NetworkMode,
	}
	decision := policy.Evaluate(req.Engagement, req.Policy, meta, now)
	switch decision.Kind {
	case policy.DecisionDeny:
		return ExecuteResult{}, fmt.Errorf("%w: %s", ErrDenied, decision.Reason)
	case policy.DecisionAllow, policy.DecisionRequireApproval:
	default:
		return ExecuteResult{}, fmt.Errorf("%w: unknown policy decision %q", ErrDenied, decision.Kind)
	}

	imageID, err := e.Sandbox.ImageID(ctx, manifest.Image)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: resolve image id for %q: %w", manifest.Image, err)
	}
	scopeHashJSON, err := canonicalScopeRulesJSON(req.ScopeRules)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode scope rules: %w", err)
	}
	invocationHash := computeInvocationHash(req.Engagement.ID, manifest.Name, canonicalArgs, scopeHashJSON, manifest.Image, imageID)

	var inv domain.ToolInvocation
	approvalID := strings.TrimSpace(req.ApprovalID)
	if decision.Kind == policy.DecisionRequireApproval {
		if approvalID == "" {
			return e.requestApproval(ctx, req, manifest, now, canonicalArgs, string(argvJSON), scopeCheckJSON, invocationHash, imageID)
		}
		inv, err = e.resolveApprovedInvocation(ctx, req, manifest, approvalID, now, canonicalArgs, string(argvJSON), scopeCheckJSON, invocationHash)
		if err != nil {
			return ExecuteResult{}, err
		}
	} else {
		inv = domain.ToolInvocation{
			ID:                    uuid.NewString(),
			RunID:                 req.RunID,
			NodeID:                req.NodeID,
			ToolName:              manifest.Name,
			ArgsJSON:              canonicalArgs,
			NormalizedArgvJSON:    string(argvJSON),
			Status:                domain.InvocationApproved,
			Risk:                  manifest.Risk,
			ScopeCheckJSON:        scopeCheckJSON,
			RateLimitSnapshotJSON: "{}",
			CreatedAt:             now,
			UpdatedAt:             now,
		}
		if err := e.Store.CreateToolInvocation(ctx, inv); err != nil {
			return ExecuteResult{}, fmt.Errorf("toolexec: create invocation: %w", err)
		}
	}

	files, timeout, err := e.prepareRun(ctx, manifest, argsObj)
	if err != nil {
		failedInv, updErr := e.markFailed(ctx, inv)
		if updErr != nil {
			err = errors.Join(err, updErr)
		}
		return ExecuteResult{Invocation: failedInv}, err
	}

	guard := rtguard.EngagementGuard{
		ScopeRules:   rtguard.ScopeRulesFromDomain(req.ScopeRules),
		ProxySecret:  secret,
		RateSettings: rateSettingsFromDomain(req.RateSettings),
		RateRules:    rateRulesFromDomain(req.RateRules),
	}
	network, err := e.Sandbox.EnsureEngagementNetwork(ctx, req.Engagement.ID, secret)
	if err != nil {
		failedInv, updErr := e.markFailed(ctx, inv)
		wrapped := fmt.Errorf("toolexec: ensure engagement network: %w", err)
		if updErr != nil {
			wrapped = errors.Join(wrapped, updErr)
		}
		return ExecuteResult{Invocation: failedInv}, wrapped
	}
	if err := e.pushSnapshot(ctx, req.Engagement.ID, guard); err != nil {
		failedInv, updErr := e.markFailed(ctx, inv)
		if updErr != nil {
			err = errors.Join(err, updErr)
		}
		return ExecuteResult{Invocation: failedInv}, err
	}

	inv.Status = domain.InvocationRunning
	inv.UpdatedAt = e.now()
	if err := e.Store.UpdateToolInvocation(ctx, inv); err != nil {
		failedInv, updErr := e.markFailed(ctx, inv)
		wrapped := fmt.Errorf("toolexec: mark invocation running: %w", err)
		if updErr != nil {
			wrapped = errors.Join(wrapped, updErr)
		}
		return ExecuteResult{Invocation: failedInv}, wrapped
	}

	spec := sandbox.ToolRunSpec{
		EngagementID:   req.Engagement.ID,
		RunID:          inv.RunID,
		ContainerName:  "rt-tool-" + shortID(inv.ID),
		Image:          manifest.Image,
		NetworkName:    network.Name,
		ProxyURL:       network.ProxyURL,
		Cmd:            append([]string(nil), argv...),
		Env:            nil,
		MaxOutputBytes: int64(manifest.MaxOutputBytes),
		Timeout:        timeout,
		Files:          files,
	}
	started := e.now()
	result, runErr := e.Sandbox.RunTool(ctx, spec)
	duration := result.Duration
	if duration <= 0 {
		duration = e.now().Sub(started)
	}
	durationMS := int(duration / time.Millisecond)
	if durationMS < 0 {
		durationMS = 0
	}
	inv.ContainerID = result.ContainerID
	inv.ExitCode = result.ExitCode
	inv.DurationMS = durationMS

	if runErr != nil {
		inv.Status = domain.InvocationFailed
		inv.UpdatedAt = e.now()
		created, artErr := e.attachRawArtifacts(ctx, &inv, manifest.Name, result.Stdout, result.Stderr)
		if artErr != nil {
			runErr = errors.Join(runErr, artErr)
		}
		if updErr := e.Store.UpdateToolInvocation(ctx, inv); updErr != nil {
			runErr = errors.Join(runErr, fmt.Errorf("toolexec: update failed invocation: %w", updErr))
		}
		output := artifacts.SanitizeSnippet([]byte(runErr.Error()), snippetMaxChars)
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: created}, runErr
	}

	if result.ExitCode == 0 {
		inv.Status = domain.InvocationDone
	} else {
		inv.Status = domain.InvocationFailed
	}
	created, artErr := e.attachRawArtifacts(ctx, &inv, manifest.Name, result.Stdout, result.Stderr)
	if artErr != nil {
		failedInv, updErr := e.markFailed(ctx, inv)
		if updErr != nil {
			artErr = errors.Join(artErr, updErr)
		}
		return ExecuteResult{
			Invocation: failedInv,
			Output:     artifacts.SanitizeSnippet([]byte(artErr.Error()), snippetMaxChars),
			Artifacts:  nonNilArtifacts(created),
		}, artErr
	}
	output, extra, err := e.formatOutput(ctx, inv.RunID, manifest.Name, argsObj, result, &inv)
	if err != nil {
		failedInv, updErr := e.markFailed(ctx, inv)
		if updErr != nil {
			err = errors.Join(err, updErr)
		}
		return ExecuteResult{Invocation: failedInv, Artifacts: nonNilArtifacts(created)}, err
	}
	created = append(created, extra...)
	inv.UpdatedAt = e.now()
	if err := e.Store.UpdateToolInvocation(ctx, inv); err != nil {
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, fmt.Errorf("toolexec: update invocation: %w", err)
	}
	return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, nil
}

func nonNilArtifacts(in []domain.Artifact) []domain.Artifact {
	if in == nil {
		return []domain.Artifact{}
	}
	return in
}

func (e *Executor) requestApproval(
	ctx context.Context,
	req ExecuteRequest,
	manifest toolcatalog.Manifest,
	now time.Time,
	canonicalArgs, argvJSON, scopeCheckJSON, invocationHash, imageID string,
) (ExecuteResult, error) {
	approvalID := uuid.NewString()
	invocationID := uuid.NewString()
	proposed := proposedAction{
		Tool:           manifest.Name,
		Args:           json.RawMessage(canonicalArgs),
		Image:          manifest.Image,
		ImageID:        imageID,
		ScopeRuleCount: len(req.ScopeRules),
	}
	proposedJSON, err := json.Marshal(proposed)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode proposed action: %w", err)
	}
	inv := domain.ToolInvocation{
		ID:                    invocationID,
		RunID:                 req.RunID,
		NodeID:                req.NodeID,
		ToolName:              manifest.Name,
		ArgsJSON:              canonicalArgs,
		NormalizedArgvJSON:    argvJSON,
		Status:                domain.InvocationNeedsApproval,
		Risk:                  manifest.Risk,
		ScopeCheckJSON:        scopeCheckJSON,
		ApprovalID:            approvalID,
		RateLimitSnapshotJSON: "{}",
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	if err := e.Store.CreateToolInvocation(ctx, inv); err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: create invocation: %w", err)
	}
	approval := domain.Approval{
		ID:                 approvalID,
		RunID:              req.RunID,
		NodeID:             req.NodeID,
		ToolInvocationID:   invocationID,
		Description:        fmt.Sprintf("%s tool %s: %s", manifest.Risk, manifest.Name, manifest.Description),
		Risk:               manifest.Risk,
		ProposedActionJSON: string(proposedJSON),
		InvocationHash:     invocationHash,
		Status:             domain.ApprovalPending,
		RequestedAt:        now,
		ExpiresAt:          now.Add(ApprovalTTL),
	}
	if err := e.Store.CreateApproval(ctx, approval); err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: create approval: %w", err)
	}
	return ExecuteResult{}, &ApprovalRequiredError{ApprovalID: approvalID, Approval: approval}
}

func (e *Executor) resolveApprovedInvocation(
	ctx context.Context,
	req ExecuteRequest,
	manifest toolcatalog.Manifest,
	approvalID string,
	now time.Time,
	canonicalArgs, argvJSON, scopeCheckJSON, invocationHash string,
) (domain.ToolInvocation, error) {
	var zero domain.ToolInvocation
	approval, err := e.Store.GetApproval(ctx, approvalID)
	if errors.Is(err, store.ErrNotFound) {
		return zero, fmt.Errorf("%w: approval %q not found", ErrApprovalInvalid, approvalID)
	}
	if err != nil {
		return zero, fmt.Errorf("toolexec: load approval %q: %w", approvalID, err)
	}
	if approval.Status != domain.ApprovalApproved {
		return zero, fmt.Errorf("%w: approval %q is %s", ErrApprovalInvalid, approvalID, approval.Status)
	}
	if approval.RunID != req.RunID {
		return zero, fmt.Errorf("%w: approval %q belongs to run %q", ErrApprovalInvalid, approvalID, approval.RunID)
	}
	if approval.NodeID != req.NodeID {
		return zero, fmt.Errorf("%w: approval %q belongs to node %q", ErrApprovalInvalid, approvalID, approval.NodeID)
	}
	if approval.InvocationHash != invocationHash {
		return zero, fmt.Errorf("%w: approval %q does not match invocation", ErrApprovalInvalid, approvalID)
	}
	if !now.Before(approval.ExpiresAt) {
		return zero, fmt.Errorf("%w: approval %q expired", ErrApprovalInvalid, approvalID)
	}
	if strings.TrimSpace(approval.ToolInvocationID) == "" {
		return zero, fmt.Errorf("%w: approval %q has no linked invocation", ErrApprovalInvalid, approvalID)
	}
	invPtr, err := e.Store.GetToolInvocation(ctx, approval.ToolInvocationID)
	if errors.Is(err, store.ErrNotFound) {
		return zero, fmt.Errorf("%w: approval %q linked invocation not found", ErrApprovalInvalid, approvalID)
	}
	if err != nil {
		return zero, fmt.Errorf("toolexec: load linked invocation: %w", err)
	}
	inv := *invPtr
	if inv.ID != approval.ToolInvocationID {
		return zero, fmt.Errorf("%w: approval %q linked invocation mismatch", ErrApprovalInvalid, approvalID)
	}
	if inv.RunID != req.RunID {
		return zero, fmt.Errorf("%w: invocation %q belongs to run %q", ErrApprovalInvalid, inv.ID, inv.RunID)
	}
	if inv.NodeID != req.NodeID {
		return zero, fmt.Errorf("%w: invocation %q belongs to node %q", ErrApprovalInvalid, inv.ID, inv.NodeID)
	}
	if inv.Status != domain.InvocationNeedsApproval {
		return zero, fmt.Errorf("%w: invocation %q is already %s", ErrApprovalInvalid, inv.ID, inv.Status)
	}
	if inv.ApprovalID != "" && inv.ApprovalID != approval.ID {
		return zero, fmt.Errorf("%w: invocation %q is linked to another approval", ErrApprovalInvalid, inv.ID)
	}
	if inv.ToolName != manifest.Name {
		return zero, fmt.Errorf("%w: invocation %q tool does not match approval", ErrApprovalInvalid, inv.ID)
	}
	claimed, err := e.Store.ClaimToolInvocation(ctx, inv.ID, domain.InvocationNeedsApproval, domain.InvocationApproved, now)
	if err != nil {
		return zero, fmt.Errorf("toolexec: claim invocation approved: %w", err)
	}
	if !claimed {
		return zero, fmt.Errorf("%w: invocation %q was already claimed", ErrApprovalInvalid, inv.ID)
	}
	inv.ToolName = manifest.Name
	inv.ArgsJSON = canonicalArgs
	inv.NormalizedArgvJSON = argvJSON
	inv.ScopeCheckJSON = scopeCheckJSON
	inv.Risk = manifest.Risk
	inv.ApprovalID = approval.ID
	inv.Status = domain.InvocationApproved
	inv.UpdatedAt = now
	if err := e.Store.UpdateToolInvocation(ctx, inv); err != nil {
		wrapped := fmt.Errorf("toolexec: mark invocation approved: %w", err)
		if _, updErr := e.markFailed(ctx, inv); updErr != nil {
			wrapped = errors.Join(wrapped, updErr)
		}
		return zero, wrapped
	}
	return inv, nil
}

func (e *Executor) prepareRun(ctx context.Context, manifest toolcatalog.Manifest, argsObj map[string]any) (map[string][]byte, time.Duration, error) {
	timeout := time.Duration(manifest.TimeoutMaxS) * time.Second
	if timeout <= 0 {
		timeout = defaultToolTimeout
	}
	if raw, ok := argsObj["timeout_s"]; ok {
		secs, err := toolcatalog.JSONIntValue(raw)
		if err != nil {
			return nil, 0, fmt.Errorf("toolexec: invalid timeout_s: %w", err)
		}
		if secs > 0 {
			t := time.Duration(secs) * time.Second
			if t > timeout {
				t = timeout
			}
			timeout = t
		}
	}
	if manifest.Name != "poc_runner" {
		return nil, timeout, nil
	}
	artifactID, ok := argsObj["script_artifact_id"].(string)
	if !ok || strings.TrimSpace(artifactID) == "" {
		return nil, 0, errors.New("toolexec: script_artifact_id is required")
	}
	data, rec, err := e.Artifacts.Read(ctx, artifactID, maxScriptArtifactSize)
	if err != nil {
		return nil, 0, fmt.Errorf("toolexec: load script artifact %q: %w", artifactID, err)
	}
	if rec.Size > int64(len(data)) || int64(len(data)) != rec.Size {
		return nil, 0, fmt.Errorf("toolexec: script artifact %q exceeds %d bytes", artifactID, maxScriptArtifactSize)
	}
	return map[string][]byte{"/work/poc": data}, timeout, nil
}

func (e *Executor) pushSnapshot(ctx context.Context, engagementID string, guard rtguard.EngagementGuard) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.known == nil {
		e.known = make(map[string]rtguard.EngagementGuard)
	}
	nextVersion := e.version + 1
	engagements := make(map[string]rtguard.EngagementGuard, len(e.known)+1)
	for id, knownGuard := range e.known {
		engagements[id] = knownGuard
	}
	engagements[engagementID] = guard
	snapshot := rtguard.PolicySnapshot{Version: nextVersion, Engagements: engagements}
	returnedVersion, err := e.Guard.PushPolicy(ctx, snapshot)
	if err != nil {
		return fmt.Errorf("toolexec: push guard policy snapshot: %w", err)
	}
	e.known[engagementID] = guard
	e.version = nextVersion
	if returnedVersion > e.version {
		e.version = returnedVersion
	}
	return nil
}

func (e *Executor) markFailed(ctx context.Context, inv domain.ToolInvocation) (domain.ToolInvocation, error) {
	inv.Status = domain.InvocationFailed
	inv.UpdatedAt = e.now()
	if err := e.Store.UpdateToolInvocation(ctx, inv); err != nil {
		return inv, fmt.Errorf("toolexec: mark invocation failed: %w", err)
	}
	return inv, nil
}

func (e *Executor) attachRawArtifacts(ctx context.Context, inv *domain.ToolInvocation, toolName string, stdout, stderr []byte) ([]domain.Artifact, error) {
	created := make([]domain.Artifact, 0, 2)
	if len(stdout) > 0 {
		art, err := e.Artifacts.Put(ctx, inv.RunID, "tool:"+toolName, domain.ArtifactUntrusted, "text/plain", stdout)
		if err != nil {
			return created, fmt.Errorf("toolexec: store stdout artifact: %w", err)
		}
		created = append(created, *art)
		inv.StdoutArtifactID = art.ID
	}
	if len(stderr) > 0 {
		art, err := e.Artifacts.Put(ctx, inv.RunID, "tool:"+toolName, domain.ArtifactUntrusted, "text/plain", stderr)
		if err != nil {
			return created, fmt.Errorf("toolexec: store stderr artifact: %w", err)
		}
		created = append(created, *art)
		inv.StderrArtifactID = art.ID
	}
	return created, nil
}

func (e *Executor) formatOutput(
	ctx context.Context,
	runID string,
	toolName string,
	argsObj map[string]any,
	result sandbox.ToolRunResult,
	inv *domain.ToolInvocation,
) (string, []domain.Artifact, error) {
	if parserName := outputParserForTool(toolName); parserName != "" {
		if result.ExitCode == 0 {
			maxBytes := parsedOutputDefaultMaxBytes
			if m, ok := toolcatalog.Get(toolName); ok && m.MaxOutputBytes > 0 && m.MaxOutputBytes < maxBytes {
				maxBytes = m.MaxOutputBytes
			}
			if out, ok := ParseToolOutput(parserName, result.Stdout, maxBytes); ok {
				return out, nil, nil
			}
		}
		out := artifacts.SanitizeSnippet(result.Stdout, snippetMaxChars)
		if len(bytes.TrimSpace(result.Stderr)) > 0 {
			out += "\n" + artifacts.SanitizeSnippet(result.Stderr, snippetMaxChars)
		}
		return fmt.Sprintf("exit_code: %d\n%s", result.ExitCode, out), nil, nil
	}
	switch toolName {
	case "http_fetch":
		if parsed, ok := parseHTTPFetchOutput(result.Stdout); ok {
			rawURL, _ := argsObj["url"].(string)
			bodyBytes := []byte(parsed.Body)
			bodyArt, err := e.Artifacts.Put(ctx, runID, "http_fetch:"+rawURL, domain.ArtifactUntrusted, bodyMediaType(parsed.ContentType), bodyBytes)
			if err != nil {
				return "", nil, fmt.Errorf("toolexec: store http_fetch body artifact: %w", err)
			}
			inv.StdoutArtifactID = bodyArt.ID
			output := fmt.Sprintf(
				"status: %d\ncontent_type: %s\nsha256: %s\ntruncated: %t\n\n%s",
				parsed.Status,
				parsed.ContentType,
				bodyArt.SHA256,
				parsed.Truncated,
				artifacts.SanitizeSnippet(bodyBytes, snippetMaxChars),
			)
			return output, []domain.Artifact{*bodyArt}, nil
		}
		raw := result.Stdout
		if len(bytes.TrimSpace(raw)) == 0 {
			raw = result.Stderr
		}
		return artifacts.SanitizeSnippet(raw, snippetMaxChars), nil, nil
	case "poc_runner":
		output := fmt.Sprintf(
			"exit_code: %d\n\nstdout:\n%s\n\nstderr:\n%s",
			result.ExitCode,
			artifacts.SanitizeSnippet(result.Stdout, snippetMaxChars),
			artifacts.SanitizeSnippet(result.Stderr, snippetMaxChars),
		)
		return output, nil, nil
	default:
		out := artifacts.SanitizeSnippet(result.Stdout, snippetMaxChars)
		if len(bytes.TrimSpace(result.Stderr)) > 0 {
			out += "\n" + artifacts.SanitizeSnippet(result.Stderr, snippetMaxChars)
		}
		return fmt.Sprintf("exit_code: %d\n%s", result.ExitCode, out), nil, nil
	}
}

type httpFetchOutput struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Truncated   bool   `json:"truncated"`
}

func parseHTTPFetchOutput(stdout []byte) (httpFetchOutput, bool) {
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 {
		return httpFetchOutput{}, false
	}
	var out httpFetchOutput
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return httpFetchOutput{}, false
	}
	if out.Status <= 0 {
		return httpFetchOutput{}, false
	}
	return out, true
}

func bodyMediaType(contentType string) string {
	if strings.TrimSpace(contentType) == "" {
		return "text/plain"
	}
	return contentType
}

type scopeCheckRecord struct {
	Allowed          bool   `json:"allowed"`
	Reason           string `json:"reason,omitempty"`
	MatchedRuleID    string `json:"matched_rule_id,omitempty"`
	MatchedRuleKind  string `json:"matched_rule_kind,omitempty"`
	TargetURL        string `json:"target_url,omitempty"`
	DelegatedToGuard bool   `json:"delegated_to_guard,omitempty"`
}

func buildScopeCheck(toolName string, matcher *scope.Matcher, argsObj map[string]any) (string, error) {
	record := scopeCheckRecord{Allowed: true}
	switch toolName {
	case "http_fetch":
		rawURL, ok := argsObj["url"].(string)
		if !ok || strings.TrimSpace(rawURL) == "" {
			return "", errors.New("toolexec: url is required")
		}
		match := matcher.CheckURL(rawURL)
		if !match.Allowed {
			reason := match.Reason
			if strings.TrimSpace(reason) == "" {
				reason = "target is not allowed by scope"
			}
			return "", fmt.Errorf("%w: %s", ErrScopeDenied, reason)
		}
		record.Allowed = true
		record.Reason = match.Reason
		record.MatchedRuleID = match.MatchedRuleID
		record.MatchedRuleKind = match.MatchedRuleKind
		record.TargetURL = rawURL
	case "poc_runner":
		record.Allowed = true
		record.Reason = "scope enforced by rtguard at egress"
		record.DelegatedToGuard = true
	default:
		record.Allowed = true
		record.Reason = "scope enforced by rtguard at egress"
		record.DelegatedToGuard = true
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return "", fmt.Errorf("toolexec: encode scope check: %w", err)
	}
	return string(encoded), nil
}

type proposedAction struct {
	Tool           string          `json:"tool"`
	Args           json.RawMessage `json:"args"`
	Image          string          `json:"image"`
	ImageID        string          `json:"image_id"`
	ScopeRuleCount int             `json:"scope_rule_count"`
}

func canonicalizeArgs(raw json.RawMessage) (string, map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", nil, errors.New("empty args")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return "", nil, fmt.Errorf("invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return "", nil, fmt.Errorf("must be a single JSON value: %w", err)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return "", nil, errors.New("args must be a JSON object")
	}
	canonical, err := json.Marshal(obj)
	if err != nil {
		return "", nil, fmt.Errorf("encode args: %w", err)
	}
	return string(canonical), obj, nil
}

func canonicalScopeRulesJSON(rules []domain.ScopeRule) (string, error) {
	converted := rtguard.ScopeRulesFromDomain(rules)
	if converted == nil {
		converted = []rtguard.ScopeRule{}
	}
	sort.SliceStable(converted, func(i, j int) bool {
		if converted[i].Type != converted[j].Type {
			return converted[i].Type < converted[j].Type
		}
		if converted[i].Value != converted[j].Value {
			return converted[i].Value < converted[j].Value
		}
		return converted[i].Ports < converted[j].Ports
	})
	encoded, err := json.Marshal(converted)
	if err != nil {
		return "", fmt.Errorf("encode scope rules: %w", err)
	}
	return string(encoded), nil
}

func computeInvocationHash(engagementID, toolName, canonicalArgs, sortedScopeRulesJSON, imageRef, imageID string) string {
	payload := strings.Join([]string{engagementID, toolName, canonicalArgs, sortedScopeRulesJSON, imageRef, imageID}, "\n")
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

func rateSettingsFromDomain(in domain.RateLimitSettings) ratelimit.Settings {
	return ratelimit.Settings{
		DefaultRequestsPerMinute:          in.DefaultRequestsPerMinute,
		DefaultBurst:                      in.DefaultBurst,
		DefaultMaxConcurrent:              in.DefaultMaxConcurrent,
		DefaultDNSQueriesPerMinute:        in.DefaultDNSQueriesPerMinute,
		DefaultMaxRequestsPerRunPerDomain: in.DefaultMaxRequestsPerRunPerDomain,
	}
}

func rateRulesFromDomain(in []domain.RateLimitRule) []ratelimit.Rule {
	if len(in) == 0 {
		return nil
	}
	out := make([]ratelimit.Rule, 0, len(in))
	for _, rule := range in {
		out = append(out, ratelimit.Rule{
			Pattern:                    rule.Pattern,
			RequestsPerMinute:          rule.RequestsPerMinute,
			Burst:                      rule.Burst,
			MaxConcurrent:              rule.MaxConcurrent,
			DNSQueriesPerMinute:        rule.DNSQueriesPerMinute,
			MaxRequestsPerRunPerDomain: rule.MaxRequestsPerRunPerDomain,
			Enabled:                    rule.Enabled,
		})
	}
	return out
}

func shortID(id string) string {
	cleaned := strings.ReplaceAll(id, "-", "")
	if len(cleaned) > 12 {
		cleaned = cleaned[:12]
	}
	if cleaned == "" {
		return "unknown"
	}
	return cleaned
}
