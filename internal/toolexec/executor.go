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
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"rtresearch/internal/approvalhash"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
	"rtresearch/internal/l3policy"
	"rtresearch/internal/policy"
	"rtresearch/internal/ratelimit"
	"rtresearch/internal/rtguard"
	"rtresearch/internal/rtnet"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/scope"
	"rtresearch/internal/store"
	"rtresearch/internal/toolcatalog"
)

// lookupManifest is a seam for catalog lookups (tests may inject additional
// manifests without editing the embedded catalog).
var lookupManifest = toolcatalog.Get

const (
	// ApprovalTTL is how long a pending approval remains usable.
	ApprovalTTL = 15 * time.Minute

	snippetMaxChars       = 2000
	maxScriptArtifactSize = 1 << 20
	maxScanArtifactSize   = 8 << 20
	defaultToolTimeout    = 30 * time.Second
	workInputFile         = "/work/input"
	// Separate defaults for the research egress principal so research tools
	// never consume target-domain rate-limit buckets.
	researchDefaultRPM        = 120
	researchDefaultBurst      = 20
	researchDefaultMaxConc    = 4
	researchDefaultDNSQueries = 120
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
	EnsureResearchNetwork(ctx context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error)
	EnsureOfflineNetwork(ctx context.Context, engagementID string) (sandbox.NetworkInfo, error)
	EnsureL3Network(ctx context.Context, engagementID string) (sandbox.L3NetworkInfo, error)
	ListL3Networks(ctx context.Context) ([]sandbox.L3NetworkInfo, error)
	RunTool(ctx context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error)
}

// NetGuard abstracts the rtnet admin policy push API.
type NetGuard interface {
	PushPolicy(ctx context.Context, snapshot rtnet.PolicySnapshot) (int64, error)
}

// NetAudit abstracts the rtnet admin audit API.
type NetAudit interface {
	AuditSince(ctx context.Context, since int64) ([]rtnet.AuditEntry, int64, error)
}

// RTNetAuditStore persists gateway audit events and the per-engagement cursor
// atomically.
type RTNetAuditStore interface {
	GetRTNetAuditCursor(ctx context.Context, engagementID string) (int64, error)
	AppendEventsAndAdvanceRTNetCursor(ctx context.Context, engagementID string, events []domain.Event, nextSeq int64) error
}

// HostResolver resolves domain targets at gateway execution time.
type HostResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// ToolImageEnsurer is implemented by sandbox managers that can lazily build
// optional tool images (for example the pinned CLI intel-tools image) before
// resolving the runtime ImageID used in approval hashes.
type ToolImageEnsurer interface {
	EnsureToolImage(ctx context.Context, imageRef string) error
}

// GuardPusher abstracts the rtguard admin client for testability.
type GuardPusher interface {
	PushPolicy(ctx context.Context, snapshot rtguard.PolicySnapshot) (int64, error)
}

var (
	_ SandboxRunner   = (*sandbox.Manager)(nil)
	_ GuardPusher     = (*rtguard.AdminClient)(nil)
	_ NetGuard        = (*rtnet.AdminClient)(nil)
	_ NetAudit        = (*rtnet.AdminClient)(nil)
	_ RTNetAuditStore = (*store.Store)(nil)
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
	NetGuard    NetGuard
	NetAudit    NetAudit
	AuditStore  RTNetAuditStore
	Resolver    HostResolver
	Now         func() time.Time
	ProxySecret func(engagementID string) string
	// RTNetAdminToken is passed to the lazily provisioned rtnet container on
	// the first gateway invocation (wired from cmd/rtw). It is never logged.
	RTNetAdminToken string

	mu            sync.Mutex
	known         map[string]rtguard.EngagementGuard
	knownResearch map[string]rtguard.EngagementGuard
	version       int64

	l3Mu       sync.Mutex
	l3Version  int64
	l3Known    map[string]sandbox.L3NetworkInfo
	auditLocks sync.Map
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
	now := e.now()

	manifest, ok := lookupManifest(req.ToolName)
	if !ok {
		return ExecuteResult{}, fmt.Errorf("%w: unknown tool %q", ErrDenied, req.ToolName)
	}
	gatewayMode := strings.EqualFold(strings.TrimSpace(manifest.NetworkMode), "gateway")
	if gatewayMode {
		if _, err := normalizeGatewayProtocols(manifest.GatewayProtocols); err != nil {
			return ExecuteResult{}, fmt.Errorf("%w: manifest %s: %v", ErrDenied, manifest.Name, err)
		}
	}

	argv, err := manifest.BuildArgs(req.Args)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
	}
	canonicalArgs, argsObj, err := canonicalizeArgs(req.Args)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
	}
	effective, err := toolcatalog.ActionPolicyForManifest(manifest, argsObj)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("%w: invalid action policy for %s: %v", ErrDenied, manifest.Name, err)
	}
	argvJSON, err := json.Marshal(argv)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode argv: %w", err)
	}

	matcher, err := scope.Compile(req.ScopeRules)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: compile scope rules: %w", err)
	}
	var scopeCheckJSON string
	if !gatewayMode {
		scopeCheckJSON, err = buildScopeCheck(manifest.Name, matcher, argsObj)
		if err != nil {
			return ExecuteResult{}, err
		}
	}

	meta := policy.ToolMeta{
		Name:             manifest.Name,
		Risk:             effective.Risk,
		Pack:             manifest.Pack,
		RequiresApproval: effective.RequiresApproval,
		Class:            policy.ToolClass(effective.Class),
		NetworkMode:      effective.NetworkMode,
		ApprovalClass:    effective.ApprovalClass,
		ActionKey:        effective.ActionKey,
		LabProfile:       effective.LabProfile,
		LabOnly:          effective.LabOnly,
	}
	decision := policy.Evaluate(req.Engagement, req.Policy, meta, now)
	switch decision.Kind {
	case policy.DecisionDeny:
		return ExecuteResult{}, fmt.Errorf("%w: %s", ErrDenied, decision.Reason)
	case policy.DecisionAllow, policy.DecisionRequireApproval:
	default:
		return ExecuteResult{}, fmt.Errorf("%w: unknown policy decision %q", ErrDenied, decision.Kind)
	}

	secret := ""
	var gatewayPlanRes *gatewayPlan
	if gatewayMode {
		if !req.Policy.L3GatewayEnabled {
			if strings.TrimSpace(req.ApprovalID) != "" {
				return ExecuteResult{}, fmt.Errorf("%w: L3 gateway is disabled for this engagement", ErrApprovalInvalid)
			}
			return ExecuteResult{}, fmt.Errorf("%w: L3 gateway is disabled for this engagement", ErrDenied)
		}
		if e.NetGuard == nil || e.NetAudit == nil || e.AuditStore == nil {
			_ = e.appendGatewayEvent(ctx, req, nil, "l3_gateway_unavailable", map[string]any{
				"tool": manifest.Name, "reason": "rtnet gateway interfaces are not configured",
			})
			return ExecuteResult{}, fmt.Errorf("%w: L3 gateway is unavailable", ErrDenied)
		}
		if err := e.ensureRTNet(ctx); err != nil {
			_ = e.appendGatewayEvent(ctx, req, nil, "l3_gateway_unavailable", map[string]any{
				"tool": manifest.Name, "reason": err.Error(),
			})
			return ExecuteResult{}, fmt.Errorf("%w: ensure rtnet: %v", ErrDenied, err)
		}
		info, err := e.Sandbox.EnsureL3Network(ctx, req.Engagement.ID)
		if err != nil {
			_ = e.appendGatewayEvent(ctx, req, nil, "l3_gateway_unavailable", map[string]any{
				"tool": manifest.Name, "reason": err.Error(),
			})
			return ExecuteResult{}, fmt.Errorf("%w: ensure L3 network: %v", ErrDenied, err)
		}
		plan, err := e.compileGatewayPlan(ctx, req, manifest, argsObj, info)
		if err != nil {
			return ExecuteResult{}, fmt.Errorf("%w: %w: gateway policy denied: %v", ErrDenied, ErrScopeDenied, err)
		}
		gatewayPlanRes = plan
		e.rememberGatewayPlan(req.Engagement.ID, info)
		record := map[string]any{
			"allowed":                true,
			"reason":                 "scope enforced by rtnet L3 gateway",
			"delegated_to_guard":     false,
			"matched_scope_rule_ids": plan.MatchedScopeRuleIDs,
			"resolved_ips":           plan.ResolvedIPs,
		}
		encoded, err := json.Marshal(record)
		if err != nil {
			return ExecuteResult{}, fmt.Errorf("toolexec: encode gateway scope check: %w", err)
		}
		scopeCheckJSON = string(encoded)
	} else {
		if e.Guard == nil {
			return ExecuteResult{}, errors.New("toolexec: guard pusher is not configured")
		}
		if e.ProxySecret == nil {
			return ExecuteResult{}, errors.New("toolexec: proxy secret provider is not configured")
		}
		secret = e.ProxySecret(req.Engagement.ID)
		if strings.TrimSpace(secret) == "" {
			return ExecuteResult{}, errors.New("toolexec: proxy secret is required")
		}
	}

	if ensurer, ok := e.Sandbox.(ToolImageEnsurer); ok {
		if err := ensurer.EnsureToolImage(ctx, manifest.Image); err != nil {
			return ExecuteResult{}, fmt.Errorf("toolexec: ensure image for tool %s: %w", manifest.Name, err)
		}
	}
	imageID, err := e.Sandbox.ImageID(ctx, manifest.Image)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: resolve image id for %q: %w", manifest.Image, err)
	}
	scopeHashJSON, err := canonicalScopeRulesJSON(req.ScopeRules)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode scope rules: %w", err)
	}
	var l3HashJSON json.RawMessage
	if gatewayPlanRes != nil {
		l3HashJSON = gatewayPlanRes.L3PolicyJSON
	}
	invocationHash, err := computeInvocationHash(req.Engagement.ID, manifest, canonicalArgs, argsObj, effective, scopeHashJSON, imageID, l3HashJSON)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: compute approval hash for %s: %w", manifest.Name, err)
	}

	var inv domain.ToolInvocation
	approvalID := strings.TrimSpace(req.ApprovalID)
	if decision.Kind == policy.DecisionRequireApproval {
		if approvalID == "" {
			return e.requestApproval(ctx, req, manifest, effective, now, canonicalArgs, string(argvJSON), argv, scopeCheckJSON, invocationHash, imageID, gatewayPlanRes)
		}
		inv, err = e.resolveApprovedInvocation(ctx, req, manifest, effective, approvalID, now, canonicalArgs, string(argvJSON), scopeCheckJSON, invocationHash)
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
			Risk:                  effective.Risk,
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

	var (
		network sandbox.NetworkInfo
		offline bool
	)
	networkMode := strings.ToLower(strings.TrimSpace(manifest.NetworkMode))
	switch networkMode {
	case "research":
		allowlist, allowErr := intel.LoadResearchAllowlist(ctx, e.Store)
		if allowErr != nil {
			failedInv, updErr := e.markFailed(ctx, inv)
			wrapped := fmt.Errorf("toolexec: load research allowlist: %w", allowErr)
			if updErr != nil {
				wrapped = errors.Join(wrapped, updErr)
			}
			return ExecuteResult{Invocation: failedInv}, wrapped
		}
		researchSecret := deriveResearchProxySecret(req.Engagement.ID, secret)
		researchGuard := rtguard.EngagementGuard{
			ScopeRules:   researchScopeRules(allowlist),
			ProxySecret:  researchSecret,
			RateSettings: researchRateSettings(),
		}
		network, err = e.Sandbox.EnsureResearchNetwork(ctx, req.Engagement.ID, researchSecret)
		if err != nil {
			failedInv, updErr := e.markFailed(ctx, inv)
			wrapped := fmt.Errorf("toolexec: ensure research network: %w", err)
			if updErr != nil {
				wrapped = errors.Join(wrapped, updErr)
			}
			return ExecuteResult{Invocation: failedInv}, wrapped
		}
		if err := e.pushResearchSnapshot(ctx, req.Engagement.ID, researchGuard); err != nil {
			failedInv, updErr := e.markFailed(ctx, inv)
			if updErr != nil {
				err = errors.Join(err, updErr)
			}
			return ExecuteResult{Invocation: failedInv}, err
		}
	case "none", "offline":
		offline = true
		network, err = e.Sandbox.EnsureOfflineNetwork(ctx, req.Engagement.ID)
		if err != nil {
			failedInv, updErr := e.markFailed(ctx, inv)
			wrapped := fmt.Errorf("toolexec: ensure offline network: %w", err)
			if updErr != nil {
				wrapped = errors.Join(wrapped, updErr)
			}
			return ExecuteResult{Invocation: failedInv}, wrapped
		}
	case "proxy", "local":
		guard := rtguard.EngagementGuard{
			ScopeRules:   rtguard.ScopeRulesFromDomain(req.ScopeRules),
			ProxySecret:  secret,
			RateSettings: rateSettingsFromDomain(req.RateSettings),
			RateRules:    rateRulesFromDomain(req.RateRules),
		}
		network, err = e.Sandbox.EnsureEngagementNetwork(ctx, req.Engagement.ID, secret)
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
	case "gateway":
		if gatewayPlanRes == nil {
			failedInv, updErr := e.markFailed(ctx, inv)
			wrapped := fmt.Errorf("%w: gateway policy was not prepared", ErrDenied)
			if updErr != nil {
				wrapped = errors.Join(wrapped, updErr)
			}
			return ExecuteResult{Invocation: failedInv}, wrapped
		}
		if err := e.pushL3Snapshot(ctx, req, gatewayPlanRes); err != nil {
			_ = e.appendGatewayEvent(ctx, req, nil, "l3_gateway_policy_failed", map[string]any{
				"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
			})
			failedInv, updErr := e.markFailed(ctx, inv)
			if updErr != nil {
				err = errors.Join(err, updErr)
			}
			return ExecuteResult{Invocation: failedInv}, err
		}
		network = sandbox.NetworkInfo{Name: gatewayPlanRes.Info.Name}
	default:
		failedInv, updErr := e.markFailed(ctx, inv)
		err := fmt.Errorf("toolexec: unsupported network mode %q for tool %s", manifest.NetworkMode, manifest.Name)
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
		Offline:        offline,
		Gateway:        gatewayMode,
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
		if gatewayMode && result.ContainerID != "" {
			if auditErr := e.drainGatewayAudit(ctx, req, &inv, manifest.Name); auditErr != nil {
				runErr = errors.Join(runErr, auditErr)
			}
		}
		if updErr := e.Store.UpdateToolInvocation(ctx, inv); updErr != nil {
			runErr = errors.Join(runErr, fmt.Errorf("toolexec: update failed invocation: %w", updErr))
		}
		output := artifacts.SanitizeSnippet([]byte(runErr.Error()), snippetMaxChars)
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, runErr
	}

	if result.ExitCode == 0 {
		inv.Status = domain.InvocationDone
	} else {
		inv.Status = domain.InvocationFailed
	}
	created, artErr := e.attachRawArtifacts(ctx, &inv, manifest.Name, result.Stdout, result.Stderr)
	var output string
	var extra []domain.Artifact
	var formatErr error
	if artErr == nil {
		output, extra, formatErr = e.formatOutput(ctx, inv.RunID, manifest.Name, argsObj, result, &inv)
		created = append(created, extra...)
	}
	// Gateway audit draining must always happen whenever a tool container
	// executed, even if artifact persistence or output formatting failed.
	var auditErr error
	if gatewayMode && result.ContainerID != "" {
		auditErr = e.drainGatewayAudit(ctx, req, &inv, manifest.Name)
	}
	postErr := errors.Join(artErr, formatErr, auditErr)
	if postErr != nil {
		inv.Status = domain.InvocationFailed
		inv.UpdatedAt = e.now()
		if artErr != nil && output == "" {
			output = artifacts.SanitizeSnippet([]byte(artErr.Error()), snippetMaxChars)
		}
		if updErr := e.Store.UpdateToolInvocation(ctx, inv); updErr != nil {
			postErr = errors.Join(postErr, fmt.Errorf("toolexec: update failed invocation: %w", updErr))
		}
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, postErr
	}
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
	effective toolcatalog.EffectivePolicy,
	now time.Time,
	canonicalArgs, argvJSON string,
	argv []string,
	scopeCheckJSON, invocationHash, imageID string,
	plan *gatewayPlan,
) (ExecuteResult, error) {
	approvalID := uuid.NewString()
	invocationID := uuid.NewString()
	proposed := proposedAction{
		Tool:             manifest.Name,
		Args:             json.RawMessage(canonicalArgs),
		NormalizedArgv:   append([]string(nil), argv...),
		Argv:             append([]string(nil), argv...),
		Image:            manifest.Image,
		ImageID:          imageID,
		ScopeRuleCount:   len(req.ScopeRules),
		NetworkMode:      effective.NetworkMode,
		Risk:             effective.Risk,
		Class:            effective.Class,
		ApprovalClass:    effective.ApprovalClass,
		ActionKey:        effective.ActionKey,
		LabProfile:       effective.LabProfile,
		LabOnly:          effective.LabOnly,
		RequiresApproval: effective.RequiresApproval,
	}
	if plan != nil {
		proposed.L3Policy = json.RawMessage(append([]byte(nil), plan.L3PolicyJSON...))
		proposed.EffectiveL3Caps = &plan.EffectiveCaps
		proposed.ResolvedIPs = append([]string(nil), plan.ResolvedIPs...)
		proposed.MatchedScopeRuleIDs = append([]string(nil), plan.MatchedScopeRuleIDs...)
		proposed.GatewayProtocols = append([]string(nil), plan.Protocols...)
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
		Risk:                  effective.Risk,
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
		Description:        fmt.Sprintf("%s tool %s: %s", effective.Risk, manifest.Name, manifest.Description),
		Risk:               effective.Risk,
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
	effective toolcatalog.EffectivePolicy,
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
	inv.Risk = effective.Risk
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
		if isCLIScanTool(manifest.Name) {
			return e.prepareScanInput(ctx, argsObj, timeout)
		}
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

func isCLIScanTool(name string) bool {
	switch name {
	case "osv_scanner", "trivy_scan", "vulnx_scan":
		return true
	}
	return false
}

func (e *Executor) prepareScanInput(ctx context.Context, argsObj map[string]any, timeout time.Duration) (map[string][]byte, time.Duration, error) {
	artifactID, ok := argsObj["input_artifact_id"].(string)
	if !ok || strings.TrimSpace(artifactID) == "" {
		return nil, 0, errors.New("toolexec: input_artifact_id is required")
	}
	data, rec, err := e.Artifacts.Read(ctx, artifactID, maxScanArtifactSize)
	if err != nil {
		return nil, 0, fmt.Errorf("toolexec: load input artifact %q: %w", artifactID, err)
	}
	if rec.Size > maxScanArtifactSize || int64(len(data)) != rec.Size {
		return nil, 0, fmt.Errorf("toolexec: input artifact %q exceeds %d bytes", artifactID, maxScanArtifactSize)
	}
	if len(data) == 0 {
		return nil, 0, fmt.Errorf("toolexec: input artifact %q is empty", artifactID)
	}
	return map[string][]byte{workInputFile: data}, timeout, nil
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
	research := make(map[string]rtguard.EngagementGuard, len(e.knownResearch))
	for id, knownGuard := range e.knownResearch {
		research[id] = knownGuard
	}
	snapshot := rtguard.PolicySnapshot{Version: nextVersion, Engagements: engagements, Research: research}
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

func (e *Executor) pushResearchSnapshot(ctx context.Context, engagementID string, guard rtguard.EngagementGuard) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.knownResearch == nil {
		e.knownResearch = make(map[string]rtguard.EngagementGuard)
	}
	nextVersion := e.version + 1
	engagements := make(map[string]rtguard.EngagementGuard, len(e.known))
	for id, knownGuard := range e.known {
		engagements[id] = knownGuard
	}
	research := make(map[string]rtguard.EngagementGuard, len(e.knownResearch)+1)
	for id, knownGuard := range e.knownResearch {
		research[id] = knownGuard
	}
	research[engagementID] = guard
	snapshot := rtguard.PolicySnapshot{Version: nextVersion, Engagements: engagements, Research: research}
	returnedVersion, err := e.Guard.PushPolicy(ctx, snapshot)
	if err != nil {
		return fmt.Errorf("toolexec: push research guard policy snapshot: %w", err)
	}
	e.knownResearch[engagementID] = guard
	e.version = nextVersion
	if returnedVersion > e.version {
		e.version = returnedVersion
	}
	return nil
}

func deriveResearchProxySecret(engagementID, targetSecret string) string {
	sum := sha256.Sum256([]byte("rtguard-research-v1\n" + engagementID + "\n" + targetSecret))
	return hex.EncodeToString(sum[:])
}

func researchScopeRules(allowlist []string) []rtguard.ScopeRule {
	seen := make(map[string]bool, len(allowlist))
	rules := make([]rtguard.ScopeRule, 0, len(allowlist))
	for _, raw := range allowlist {
		host := strings.ToLower(strings.TrimSpace(raw))
		host = strings.TrimPrefix(host, "*.")
		host = strings.TrimSuffix(host, ".")
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		rules = append(rules, rtguard.ScopeRule{Type: string(domain.ScopeDomain), Value: host})
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Value < rules[j].Value })
	return rules
}

func researchRateSettings() ratelimit.Settings {
	return ratelimit.Settings{
		DefaultRequestsPerMinute:   researchDefaultRPM,
		DefaultBurst:               researchDefaultBurst,
		DefaultMaxConcurrent:       researchDefaultMaxConc,
		DefaultDNSQueriesPerMinute: researchDefaultDNSQueries,
	}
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
	Tool                string             `json:"tool"`
	Args                json.RawMessage    `json:"args"`
	NormalizedArgv      []string           `json:"normalized_argv,omitempty"`
	Argv                []string           `json:"argv,omitempty"`
	Image               string             `json:"image"`
	ImageID             string             `json:"image_id"`
	ScopeRuleCount      int                `json:"scope_rule_count"`
	NetworkMode         string             `json:"network_mode,omitempty"`
	Risk                string             `json:"risk,omitempty"`
	Class               string             `json:"class,omitempty"`
	ApprovalClass       string             `json:"approval_class,omitempty"`
	ActionKey           string             `json:"action_key,omitempty"`
	LabProfile          string             `json:"lab_profile,omitempty"`
	LabOnly             bool               `json:"lab_only,omitempty"`
	RequiresApproval    bool               `json:"requires_approval,omitempty"`
	L3Policy            json.RawMessage    `json:"l3_policy,omitempty"`
	EffectiveL3Caps     *l3policy.RateCaps `json:"effective_l3_caps,omitempty"`
	ResolvedIPs         []string           `json:"resolved_ips,omitempty"`
	MatchedScopeRuleIDs []string           `json:"matched_scope_rule_ids,omitempty"`
	GatewayProtocols    []string           `json:"gateway_protocols,omitempty"`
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

func computeInvocationHash(engagementID string, manifest toolcatalog.Manifest, canonicalArgs string, argsObj map[string]any, effective toolcatalog.EffectivePolicy, sortedScopeRulesJSON, imageID string, l3PolicyJSON json.RawMessage) (string, error) {
	extra := map[string]string{}
	if sortedScopeRulesJSON != "" {
		extra["scope_rules"] = sortedScopeRulesJSON
	}
	credentialScope := ""
	if ref, ok := argsObj["credential_ref"].(string); ok {
		credentialScope = ref
	}
	return approvalhash.Compute(approvalhash.Binding{
		EngagementID:    engagementID,
		ToolName:        manifest.Name,
		ValidatedArgs:   json.RawMessage(canonicalArgs),
		EffectivePolicy: effective,
		ImageRef:        manifest.Image,
		ImageDigest:     imageID,
		NetworkMode:     effective.NetworkMode,
		L3PolicyJSON:    l3PolicyJSON,
		CredentialScope: credentialScope,
		Extra:           extra,
	})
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

type netEnsurerWithToken interface {
	EnsureNet(ctx context.Context, adminToken string) (sandbox.GuardEndpoint, error)
}

type netEnsurerNoToken interface {
	EnsureNet(ctx context.Context) (sandbox.GuardEndpoint, error)
}

func (e *Executor) ensureRTNet(ctx context.Context) error {
	switch runner := e.Sandbox.(type) {
	case netEnsurerWithToken:
		_, err := runner.EnsureNet(ctx, e.RTNetAdminToken)
		return err
	case netEnsurerNoToken:
		_, err := runner.EnsureNet(ctx)
		return err
	default:
		return errors.New("sandbox runner does not support EnsureNet provisioning")
	}
}

func (e *Executor) rememberGatewayPlan(engagementID string, info sandbox.L3NetworkInfo) {
	e.l3Mu.Lock()
	defer e.l3Mu.Unlock()
	if e.l3Known == nil {
		e.l3Known = map[string]sandbox.L3NetworkInfo{}
	}
	e.l3Known[engagementID] = info
}

func (e *Executor) pushL3Snapshot(ctx context.Context, req ExecuteRequest, plan *gatewayPlan) error {
	e.l3Mu.Lock()
	defer e.l3Mu.Unlock()
	if e.l3Known == nil {
		e.l3Known = map[string]sandbox.L3NetworkInfo{}
	}
	e.l3Known[req.Engagement.ID] = plan.Info

	listed, err := e.Sandbox.ListL3Networks(ctx)
	if err != nil {
		return fmt.Errorf("toolexec: list L3 networks for rtnet snapshot: %w", err)
	}
	infos := map[string]sandbox.L3NetworkInfo{}
	for _, info := range listed {
		if strings.TrimSpace(info.EngagementID) == "" {
			continue
		}
		if existing, ok := infos[info.EngagementID]; ok {
			if existing.Name != info.Name || existing.SegmentCIDR != info.SegmentCIDR {
				return fmt.Errorf("toolexec: conflicting L3 network info for engagement %q", info.EngagementID)
			}
			continue
		}
		infos[info.EngagementID] = info
	}
	for id, info := range e.l3Known {
		if _, ok := infos[id]; !ok {
			infos[id] = info
		}
	}
	infos[req.Engagement.ID] = plan.Info

	engagements := make(map[string]rtnet.EngagementNetPolicy, len(infos))
	ids := make([]string, 0, len(infos))
	for id := range infos {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if id == req.Engagement.ID {
			engagements[id] = plan.Policy
			continue
		}
		info := infos[id]
		policy, err := e.compileStoredEngagementPolicy(ctx, id, info)
		if err != nil {
			return fmt.Errorf("toolexec: load stored compiled L3 policy for engagement %q: %w", id, err)
		}
		engagements[id] = policy
	}

	nowNano := e.now().UnixNano()
	nextVersion := e.l3Version + 1
	if nowNano > nextVersion {
		nextVersion = nowNano
	}
	snapshot := rtnet.PolicySnapshot{Version: nextVersion, Engagements: engagements}
	if err := rtnet.ValidateSnapshot(snapshot); err != nil {
		return fmt.Errorf("toolexec: invalid rtnet policy snapshot: %w", err)
	}
	returned, err := e.NetGuard.PushPolicy(ctx, snapshot)
	if err != nil {
		return fmt.Errorf("toolexec: push rtnet policy snapshot: %w", err)
	}
	// The new snapshot is published in rtnet; advance the local version even if
	// persistence subsequently fails so later pushes stay strictly monotonic.
	e.l3Version = nextVersion
	if returned > e.l3Version {
		e.l3Version = returned
	}
	if err := e.persistGatewayPolicy(ctx, req.Engagement.ID, plan.Protocols, plan.Policy, req.ScopeRules, req.Policy); err != nil {
		cleanupCtx := context.Background()
		if ctx != nil {
			cleanupCtx = context.WithoutCancel(ctx)
		}
		if cleanupErr := e.invalidateStoredGatewayPolicy(cleanupCtx, req.Engagement.ID); cleanupErr != nil {
			return fmt.Errorf("toolexec: persist L3 gateway policy after push: %w", errors.Join(err, cleanupErr))
		}
		return fmt.Errorf("toolexec: persist L3 gateway policy after push (previous stored policy invalidated): %w", err)
	}
	return nil
}

type networkFlowSummary struct {
	EngagementID string `json:"engagement_id"`
	Tool         string `json:"tool,omitempty"`
	InvocationID string `json:"invocation_id,omitempty"`
	RunID        string `json:"run_id,omitempty"`
	Segment      string `json:"segment,omitempty"`
	SrcIP        string `json:"src_ip,omitempty"`
	DstIP        string `json:"dst_ip,omitempty"`
	DstPort      string `json:"dst_port,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
	Action       string `json:"action"`
	Reason       string `json:"reason,omitempty"`
	Rule         string `json:"rule,omitempty"`
	AuditSeq     int64  `json:"audit_seq"`
	Packets      int64  `json:"packets,omitempty"`
	Bytes        int64  `json:"bytes,omitempty"`
}

func boundedSummaryString(v string) string {
	if len(v) > 256 {
		return v[:256]
	}
	return v
}

func (e *Executor) appendGatewayEvent(ctx context.Context, req ExecuteRequest, inv *domain.ToolInvocation, kind string, payload any) error {
	if e.Store == nil {
		return errors.New("toolexec: store is not configured")
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	runID := strings.TrimSpace(req.RunID)
	nodeID := strings.TrimSpace(req.NodeID)
	actorID := req.Engagement.ID
	if inv != nil {
		if strings.TrimSpace(inv.RunID) != "" {
			runID = inv.RunID
		}
		if strings.TrimSpace(inv.NodeID) != "" {
			nodeID = inv.NodeID
		}
	}
	var runPtr *string
	if runID != "" {
		r := runID
		runPtr = &r
	}
	eventCtx := ctx
	if eventCtx == nil {
		eventCtx = context.Background()
	}
	_, err = e.Store.AppendEvent(eventCtx, domain.Event{
		RunID:       runPtr,
		Ts:          e.now(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     actorID,
		NodeID:      nodeID,
		PayloadJSON: string(encoded),
	})
	if err != nil {
		return fmt.Errorf("toolexec: append %s event: %w", kind, err)
	}
	return nil
}

func (e *Executor) appendAuditFailureEvent(ctx context.Context, req ExecuteRequest, inv *domain.ToolInvocation, toolName string, cause error) {
	eventCtx := context.Background()
	if ctx != nil {
		eventCtx = context.WithoutCancel(ctx)
	}
	payload := map[string]any{
		"engagement_id": req.Engagement.ID,
		"tool":          toolName,
		"reason":        boundedSummaryString(cause.Error()),
	}
	if inv != nil {
		payload["invocation_id"] = inv.ID
		payload["run_id"] = inv.RunID
	}
	_ = e.appendGatewayEvent(eventCtx, req, inv, "l3_audit_read_failed", payload)
}

func (e *Executor) drainGatewayAudit(ctx context.Context, req ExecuteRequest, inv *domain.ToolInvocation, toolName string) error {
	if e.AuditStore == nil || e.NetAudit == nil {
		err := errors.New("rtnet audit interfaces are not configured")
		e.appendAuditFailureEvent(ctx, req, inv, toolName, err)
		return err
	}
	lockAny, _ := e.auditLocks.LoadOrStore(req.Engagement.ID, &sync.Mutex{})
	lock := lockAny.(*sync.Mutex)
	lock.Lock()
	defer lock.Unlock()

	cursor, err := e.AuditStore.GetRTNetAuditCursor(ctx, req.Engagement.ID)
	if err != nil {
		wrapped := fmt.Errorf("toolexec: load rtnet audit cursor for %s: %w", req.Engagement.ID, err)
		e.appendAuditFailureEvent(ctx, req, inv, toolName, wrapped)
		return wrapped
	}
	entries, nextSeq, err := e.NetAudit.AuditSince(ctx, cursor)
	if err != nil {
		wrapped := fmt.Errorf("toolexec: read rtnet audit entries for %s: %w", req.Engagement.ID, err)
		e.appendAuditFailureEvent(ctx, req, inv, toolName, wrapped)
		return wrapped
	}
	maxSeq := cursor
	events := make([]domain.Event, 0, len(entries))
	for _, entry := range entries {
		if entry.Seq <= cursor {
			// Defensively ignore duplicate/already-drained audit entries even
			// if the server returns a stale sequence.
			continue
		}
		if entry.Seq > maxSeq {
			maxSeq = entry.Seq
		}
		if entry.EngagementID != req.Engagement.ID {
			continue
		}
		kind := "network_flow_denied"
		if entry.Action == "allow" {
			kind = "network_flow_allowed"
		}
		summary := networkFlowSummary{
			EngagementID: entry.EngagementID,
			Tool:         toolName,
			InvocationID: inv.ID,
			RunID:        inv.RunID,
			Segment:      boundedSummaryString(entry.Segment),
			SrcIP:        boundedSummaryString(entry.SrcIP),
			DstIP:        boundedSummaryString(entry.DstIP),
			DstPort:      boundedSummaryString(entry.DstPort),
			Protocol:     boundedSummaryString(entry.Protocol),
			Action:       boundedSummaryString(entry.Action),
			Reason:       boundedSummaryString(entry.Reason),
			Rule:         boundedSummaryString(entry.Rule),
			AuditSeq:     entry.Seq,
			Packets:      entry.Packets,
			Bytes:        entry.Bytes,
		}
		payload, marshalErr := json.Marshal(summary)
		if marshalErr != nil {
			wrapped := fmt.Errorf("toolexec: encode network flow audit event: %w", marshalErr)
			e.appendAuditFailureEvent(ctx, req, inv, toolName, wrapped)
			return wrapped
		}
		var runPtr *string
		if strings.TrimSpace(req.RunID) != "" {
			r := req.RunID
			runPtr = &r
		}
		events = append(events, domain.Event{
			RunID:       runPtr,
			Ts:          e.now(),
			Kind:        kind,
			ActorType:   domain.EventActorSystem,
			ActorID:     req.Engagement.ID,
			NodeID:      req.NodeID,
			PayloadJSON: string(payload),
		})
	}
	advanceSeq := nextSeq
	if advanceSeq < cursor {
		advanceSeq = cursor
	}
	if maxSeq > advanceSeq {
		advanceSeq = maxSeq
	}
	if err := e.AuditStore.AppendEventsAndAdvanceRTNetCursor(ctx, req.Engagement.ID, events, advanceSeq); err != nil {
		wrapped := fmt.Errorf("toolexec: append rtnet audit events/advance cursor for %s: %w", req.Engagement.ID, err)
		e.appendAuditFailureEvent(ctx, req, inv, toolName, wrapped)
		return wrapped
	}
	return nil
}
