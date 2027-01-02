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
	"math"
	"net"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/anon"
	"pwnix/internal/approval"
	"pwnix/internal/approvalhash"
	"pwnix/internal/argvgate"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/intel"
	"pwnix/internal/l3policy"
	"pwnix/internal/labrunner"
	"pwnix/internal/platform"
	"pwnix/internal/policy"
	"pwnix/internal/ratelimit"
	"pwnix/internal/rtguard"
	"pwnix/internal/rtnet"
	"pwnix/internal/sandbox"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/tor"
	"pwnix/internal/vault"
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
	// maxRawInputArtifactBytes bounds raw (non-extracted) desktop input
	// staging for asar/native artifacts, mirroring the 128 MiB lab input cap.
	maxRawInputArtifactBytes = 128 << 20
	// maxPcapAnalyzeArtifactBytes bounds the staged offline PCAP input (8 MiB).
	maxPcapAnalyzeArtifactBytes = 8 << 20
	// maxGatedBashInputArtifactBytes bounds gated_bash read-only input staging.
	maxGatedBashInputArtifactBytes = 1 << 20
	// gatedBashSandboxTimeoutMargin lets the runner enforce the plan timeout
	// and emit its deterministic timeout status/logs before the sandbox
	// manager's hard container timeout backstop fires.
	gatedBashSandboxTimeoutMargin = 2 * time.Second
	defaultToolTimeout            = 30 * time.Second
	workInputFile                 = "/work/input"
	// Separate defaults for the research egress principal so research tools
	// never consume target-domain rate-limit buckets.
	researchDefaultRPM        = 120
	researchDefaultBurst      = 20
	researchDefaultMaxConc    = 4
	researchDefaultDNSQueries = 120

	defaultSandboxMemoryBytes int64   = 512 << 20
	defaultSandboxNanoCPUs    float64 = 0.5
	defaultSandboxPidsLimit   int     = 256
	minSandboxMemoryBytes     int64   = 64 << 20
	maxSandboxMemoryBytes     int64   = 4 << 30
	minSandboxNanoCPUs        float64 = 0.05
	maxSandboxNanoCPUs        float64 = 2.0
	minSandboxPidsLimit       int     = 32
	maxSchemaSandboxPidsLimit int     = 2048
	maxEffectivePidsLimit     int     = 1024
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
	EnsureL3Network(ctx context.Context, st *store.Store, engagementID, segmentID string) (sandbox.L3NetworkInfo, error)
	ListL3Networks(ctx context.Context) ([]sandbox.L3NetworkInfo, error)
	RunTool(ctx context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error)
}

// engagementL3Provider is the M6/U1 per-engagement L3 compatibility surface.
// Gateway execution prefers GatewayController (per U2 segment) when wired and
// otherwise falls back to this path for legacy callers/tests.
type engagementL3Provider interface {
	EnsureEngagementL3Network(ctx context.Context, engagementID string) (sandbox.L3NetworkInfo, error)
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
	ApprovalID      string
	Approval        domain.Approval
	ApprovalHash    string
	RequiredClasses []string
}

func (e *ApprovalRequiredError) Error() string {
	if e == nil {
		return "toolexec: approval required"
	}
	return fmt.Sprintf("toolexec: approval required: %s", e.ApprovalID)
}

// CapChecker enforces V2 blast-radius caps. *policy.CapTracker satisfies this
// interface; U2 Task 11 wires it into the executor dispatch path.
type CapChecker interface {
	Check(ctx context.Context, engagementID, runID string) error
	IncrementAndCheck(ctx context.Context, engagementID, runID, metric string, delta int) error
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
	SessionID    string
	ToolName     string
	Args         json.RawMessage
	// ValidatedArgs is an optional schema-validated argument map used when
	// Args is empty (validation still runs again in the executor).
	ValidatedArgs map[string]any
	ApprovalID    string
	ApprovalHash  string
	// SegmentID and TargetHost carry engagement topology/scope context for
	// policy v2 evaluation and approval hashing where available.
	SegmentID  string
	TargetHost string
	// CapsActionsReserved is set by callers that already incremented the
	// actions cap (the engine does this before dispatch). The executor still
	// increments hosts/accounts once at execution time but must not double
	// count actions for that attempt.
	CapsActionsReserved bool
	// Resolved is the caller-visible resolved policy; the executor always
	// recomputes it via toolcatalog.ActionPolicyForManifest from Args.
	Resolved toolcatalog.ResolvedActionPolicy
}

// ExecuteResult reports the persisted invocation, sanitized output snippet,
// and artifacts created during the call.
type ExecuteResult struct {
	Invocation     domain.ToolInvocation
	Output         string
	Artifacts      []domain.Artifact
	CredentialRefs []string
}

// Executor performs the complete tool execution pipeline.
type Executor struct {
	Store      *store.Store
	Artifacts  *artifacts.Store
	Sandbox    SandboxRunner
	Guard      GuardPusher
	NetGuard   NetGuard
	NetAudit   NetAudit
	AuditStore RTNetAuditStore
	Resolver   HostResolver
	// L3 is the U2 per-segment gateway controller. When nil, gateway
	// manifests use the legacy M6/U1 per-engagement L3 path.
	L3          GatewayController
	Now         func() time.Time
	ProxySecret func(engagementID string) string
	// CredentialResolver resolves credential_ref to runtime-only secret
	// material. Production M6 wires nil so credential tools fail closed until
	// V2 U1 vault integration.
	CredentialResolver CredentialResolver
	// CredInjector is the V2 vault-backed credential resolver/injector
	// (implements CredentialResolver; Task 2 extends preparation).
	CredInjector CredentialResolver
	// Vault and Redactor expose the shared U1 vault service and exact-secret
	// redactor for U2 credential/redaction wiring.
	Vault        *vault.Service
	Redactor     *vault.Redactor
	Exempt       *anon.ExemptionRegistry
	BaseRedactor anon.BaseRedactor
	// Approvals is the shared U1 approval service. Nil defaults to a service
	// backed by Store so legacy callers keep the durable shared workflow.
	Approvals *approval.Service
	// Caps enforces V2 blast-radius caps (Task 11 wiring).
	Caps CapChecker
	// ManifestLookup is an additive test/embedding seam for catalog lookups.
	// Nil uses the embedded toolcatalog.
	ManifestLookup func(name string) (toolcatalog.Manifest, bool)
	// PolicyV2Enabled selects V2 policy evaluation per manifest. Nil defaults
	// to len(manifest.ActionClasses) > 0, keeping non-APT manifests legacy.
	PolicyV2Enabled func(domain.Engagement, toolcatalog.Manifest) bool
	// CloudBroker resolves non-secret cloud scope previews and (only after
	// approval consumption) decrypts/records single-use leases.
	CloudBroker CloudBroker
	// CloudRunner runs hardened cloud containers with post-start injection.
	// When nil, the sandbox runner is asserted to CloudRunner.
	CloudRunner CloudRunner
	// CloudSettings reads global cloud settings (fail-closed when unavailable).
	// When nil, the executor store is used.
	CloudSettings CloudSettingsReader
	// CloudFindings persists canonical findings/evidence/cloud_resources/ATT&CK
	// steps from normalized cloud output. Nil fails closed after a successful
	// cloud tool run.
	CloudFindings CloudFindingsRecorder
	// LabRunner runs hardened ephemeral Phase 3 lab tool containers on
	// internal lab networks. When nil, the sandbox runner is asserted to
	// Phase3ToolRunner.
	LabRunner Phase3ToolRunner
	// WineRunner executes ephemeral lab-windows Wine tools. Nil fails closed
	// for uncompiled Wine variants.
	WineRunner labrunner.Runner
	// WindowsRunner executes windows_native manifests (Rubeus/Mimikatz/
	// SharpHound) through the WindowsRunner/WinRM/QEMU Windows VM path.
	WindowsRunner WindowsNativeRunner
	// QEMURunner is the explicit notconfigured QEMU adapter seam. Nil uses the
	// baseline labrunner notconfigured adapter (always unavailable).
	QEMURunner labrunner.Runner
	// DataStager stages bounded curated dataset bytes for /work/data/<id>.
	DataStager DataStager
	// CapabilitySource resolves persisted V4 capability_registry rows for
	// desktop manifest preflight (nil falls back to Store).
	CapabilitySource platform.CapabilitySource
	// IAPEndpoint optionally configures the isolated lab profile endpoint for
	// host-side iap_server_replay; empty reads PWNIX_IAP_ENDPOINT and fails
	// closed when unset/unreachable (no hardcoded container-unreachable default).
	IAPEndpoint string
	// EvidenceStore captures authorized target proof for host-side IAP replay
	// directly into the encrypted Task 5 store.
	EvidenceStore *evidence.Store
	// DesktopLab verifies a lab-launched Electron/CEF CDP namespace for
	// electron_cdp_probe (nil fails closed with capability_skip).
	DesktopLab DesktopLabNamespaceVerifier
	// RTNetAdminToken is passed to the lazily provisioned rtnet container on
	// the first gateway invocation (wired from cmd/pwnixw). It is never logged.
	RTNetAdminToken string
	// ArgvGateRegistry optionally overrides the closed gated_bash rule registry
	// (tests/embedding seam). Nil uses argvgate.DefaultRegistry.
	ArgvGateRegistry *argvgate.Registry
	// InputPrepDeps supplies dependencies to registered M10 InputPreparers.
	InputPrepDeps InputPrepDeps
	// AttackStepHook records mapped ATT&CK steps once after a successful run.
	AttackStepHook AttackStepHook
	// CredentialSink seals bounded /work/secret-out tool output. Nil fails
	// closed whenever a tool produces credential output files.
	CredentialSink CredentialSink
	// Profiles resolves per-engagement sealed Tor SOCKS credentials (M11).
	Profiles *tor.ProfileService
	// TorProvider ensures the pwnix-tor endpoint before anonymous execution (M11).
	TorProvider TorEndpointProvider
	// BrowserImageVerified reports whether the pinned browser runtime image is
	// available and verified. Unverified browser tools are denied (M11).
	BrowserImageVerified bool

	mu              sync.Mutex
	known           map[string]rtguard.EngagementGuard
	knownResearch   map[string]rtguard.EngagementGuard
	knownCloud      map[string]rtguard.EngagementGuard
	knownCloudOSINT map[string]rtguard.EngagementGuard
	version         int64

	l3Mu         sync.Mutex
	l3Version    int64
	l3Known      map[string]sandbox.L3NetworkInfo
	auditLocks   sync.Map
	gatewayLocks sync.Map
}

func (e *Executor) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

type effectiveSandboxLimits struct {
	MemoryBytes        int64   `json:"memory_bytes"`
	NanoCPUs           float64 `json:"nano_cpus"`
	PidsLimit          int     `json:"pids_limit"`
	PidsLimitRequested int     `json:"pids_limit_requested"`
	Clamped            bool    `json:"clamped,omitempty"`
}

func effectiveLimitsForManifest(manifest toolcatalog.Manifest) (effectiveSandboxLimits, error) {
	limits := effectiveSandboxLimits{
		MemoryBytes:        defaultSandboxMemoryBytes,
		NanoCPUs:           defaultSandboxNanoCPUs,
		PidsLimit:          defaultSandboxPidsLimit,
		PidsLimitRequested: defaultSandboxPidsLimit,
	}
	if manifest.SandboxLimits != nil {
		req := manifest.SandboxLimits
		if req.MemoryBytes < minSandboxMemoryBytes || req.MemoryBytes > maxSandboxMemoryBytes {
			return effectiveSandboxLimits{}, fmt.Errorf("memory_bytes %d out of bounds", req.MemoryBytes)
		}
		if math.IsNaN(req.NanoCPUs) || math.IsInf(req.NanoCPUs, 0) ||
			req.NanoCPUs < minSandboxNanoCPUs || req.NanoCPUs > maxSandboxNanoCPUs {
			return effectiveSandboxLimits{}, fmt.Errorf("nano_cpus %v out of bounds", req.NanoCPUs)
		}
		if req.PidsLimit < minSandboxPidsLimit || req.PidsLimit > maxSchemaSandboxPidsLimit {
			return effectiveSandboxLimits{}, fmt.Errorf("pids_limit %d out of bounds", req.PidsLimit)
		}
		limits.MemoryBytes = req.MemoryBytes
		limits.NanoCPUs = req.NanoCPUs
		limits.PidsLimitRequested = req.PidsLimit
		limits.PidsLimit = req.PidsLimit
	}
	if limits.PidsLimit > maxEffectivePidsLimit {
		limits.PidsLimit = maxEffectivePidsLimit
		limits.Clamped = true
	}
	return limits, nil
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

	manifest, ok := e.manifestLookup(req.ToolName)
	if !ok {
		return ExecuteResult{}, fmt.Errorf("%w: unknown tool %q", ErrDenied, req.ToolName)
	}
	if err := damagingPayload(manifest, req); err != nil {
		return ExecuteResult{}, err
	}
	if isCloudToolManifest(manifest) {
		return e.executeCloud(ctx, req, manifest, now)
	}
	if isPhase3ToolManifest(manifest) {
		return e.executePhase3(ctx, req, manifest, now)
	}
	rawArgs := req.Args
	if len(bytes.TrimSpace(rawArgs)) == 0 && len(req.ValidatedArgs) > 0 {
		encoded, merr := marshalJSONNoEscape(req.ValidatedArgs)
		if merr != nil {
			return ExecuteResult{}, fmt.Errorf("toolexec: encode validated args for %s: %w", manifest.Name, merr)
		}
		rawArgs = encoded
	}
	canonicalArgs, argsObj, err := canonicalizeArgs(rawArgs)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
	}
	policyManifest := manifest
	var gateRes *argvgate.GateResult
	var gatedInput *gatedBashInput
	if manifest.Name == argvgate.ToolName {
		if _, err := manifest.ValidateArgs(rawArgs); err != nil {
			return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
		}
		command, _ := argsObj["command"].(string)
		var gateInputBinding *argvgate.InputArtifact
		var inputErr error
		gatedInput, inputErr = e.resolveGatedBashInputArtifact(ctx, req, argsObj)
		if inputErr != nil {
			if strings.TrimSpace(req.ApprovalID) != "" {
				return ExecuteResult{}, fmt.Errorf("%w: gated_bash input artifact validation failed for approved invocation: %v", ErrApprovalInvalid, inputErr)
			}
			return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, inputErr)
		}
		if gatedInput != nil {
			gateInputBinding = &argvgate.InputArtifact{
				ID:     gatedInput.ID,
				Name:   gatedInput.Name,
				SHA256: gatedInput.SHA256,
				Size:   gatedInput.Size,
			}
		}
		res, gerr := argvgate.Gate(argvgate.GateContext{
			Engagement:    req.Engagement,
			Policy:        req.Policy,
			ScopeRules:    req.ScopeRules,
			RateRules:     req.RateRules,
			Manifest:      manifest,
			Registry:      e.argvGateRegistry(),
			InputArtifact: gateInputBinding,
			Now:           now,
		}, command, argsObj)
		if gerr != nil {
			if strings.TrimSpace(req.ApprovalID) != "" {
				// A supplied approval cannot match a command whose plan no
				// longer validates; fail closed as an invalid approval rather
				// than exposing a generic denial on the resume path.
				return ExecuteResult{}, fmt.Errorf("%w: gated_bash plan validation failed for approved invocation: %v", ErrApprovalInvalid, gerr)
			}
			if errors.Is(gerr, argvgate.ErrScopeDenied) {
				return ExecuteResult{}, fmt.Errorf("%w: %v", ErrScopeDenied, gerr)
			}
			return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, gerr)
		}
		gateRes = &res
		// Apply the Gate-resolved effective network mode to the local manifest
		// copy so the existing gateway/proxy/offline pipeline provisions exactly
		// the validated mode and never a more privileged one.
		if res.EffectiveNetworkMode == argvgate.NetworkGateway {
			manifest.NetworkMode = "gateway"
			manifest.GatewayProtocols = append([]string(nil), res.GatewayProtocols...)
			manifest.GatewayPorts = append([]int(nil), res.GatewayPorts...)
			manifest.GatewayPortProtocols = nil
			manifest.GatewayTargetArgs = nil
			argsObj["target"] = res.GatewayTarget
			argsObj["targets"] = []string{res.GatewayTarget}
		} else {
			manifest.NetworkMode = res.EffectiveNetworkMode
			manifest.GatewayProtocols = nil
			manifest.GatewayPorts = nil
			manifest.GatewayPortProtocols = nil
			manifest.GatewayTargetArgs = nil
			if len(res.Targets) > 0 {
				hosts := make([]string, 0, len(res.Targets))
				seenHosts := map[string]bool{}
				for _, rawTarget := range res.Targets {
					target, perr := argvgate.ParseTarget(rawTarget)
					if perr != nil || target.Host == "" {
						return ExecuteResult{}, fmt.Errorf("%w: invalid validated target", ErrDenied)
					}
					if !seenHosts[target.Host] {
						seenHosts[target.Host] = true
						hosts = append(hosts, target.Host)
					}
				}
				argsObj["targets"] = hosts
				if len(hosts) > 0 {
					argsObj["target"] = hosts[0]
				}
			}
		}
	}
	gatewayMode := strings.EqualFold(strings.TrimSpace(manifest.NetworkMode), "gateway")
	if gatewayMode {
		if _, err := normalizeGatewayProtocols(manifest.GatewayProtocols); err != nil {
			_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
				"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
			})
			return ExecuteResult{}, fmt.Errorf("%w: manifest %s: %v", ErrDenied, manifest.Name, err)
		}
	}
	var argv []string
	if gateRes != nil {
		argv = gateRes.RunnerArgv()
	} else if manifest.Name == "exfil_send" {
		buildCtx, berr := e.resolveExfilArgContext(ctx, req.Engagement.ID, argsObj)
		if berr != nil {
			return ExecuteResult{}, fmt.Errorf("%w: exfil_send destination: %v", ErrDenied, berr)
		}
		argv, err = manifest.BuildArgs(rawArgs, buildCtx)
		if err != nil {
			return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
		}
	} else {
		argv, err = manifest.BuildArgs(rawArgs)
		if err != nil {
			return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
		}
	}
	effective, err := toolcatalog.ActionPolicyForManifest(policyManifest, argsObj)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("%w: invalid action policy for %s: %v", ErrDenied, manifest.Name, err)
	}
	if gateRes != nil {
		effective.Risk = gateRes.Risk
		effective.ApprovalClass = gateRes.ApprovalClass
		effective.ActionClass = gateRes.ApprovalClass
		effective.NetworkMode = gateRes.EffectiveNetworkMode
		effective.RequiresApproval = gateRes.RequiresApproval
		effective.LabProfile = gateRes.Plan.LabProfile
		effective.LabOnly = gateRes.Plan.LabOnly
		if gateRes.EffectiveImage != "" {
			effective.ImageRef = gateRes.EffectiveImage
		}
	}
	limits, err := effectiveLimitsForManifest(manifest)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("%w: invalid sandbox limits for %s: %v", ErrDenied, manifest.Name, err)
	}
	var torDNS []string
	var torAnonHash string
	var browserFlags []string
	if isBrowserManifest(manifest) && !browserLabExempt(req, manifest) {
		profile := anon.BrowserProfileFor(e.BrowserImageVerified)
		if !profile.Allowed {
			return ExecuteResult{}, fmt.Errorf("%w: browser_image_unverified: %s", ErrDenied, profile.SkipReason)
		}
		browserFlags = profile.Flags
	}
	needsAnonymity := e.toolRequiresAnonymity(ctx, req.Engagement, manifest)
	var anonCreds tor.Credentials
	var anonEndpoint sandbox.TorEndpoint
	if needsAnonymity {
		if e.isPartnerEngagement(ctx, req.Engagement.ID) && strings.EqualFold(strings.TrimSpace(manifest.NetworkMode), "gateway") {
			return ExecuteResult{}, fmt.Errorf("%w: tor_unsupported_network_mode", ErrDenied)
		}
		creds, ep, terr := e.resolveAnonymityEndpoint(ctx, req.Engagement.ID)
		if terr != nil {
			return ExecuteResult{}, fmt.Errorf("%w: tor_profile_required: %v", ErrDenied, terr)
		}
		anonCreds, anonEndpoint = creds, ep
		torDNS = []string{"127.0.0.1"}
		torAnonHash = torAnonymityBinding(creds, torDNS)
	}
	prepRes, err := PrepareToolInput(ctx, PrepareRequest{
		EngagementID: req.Engagement.ID,
		RunID:        req.RunID,
		NodeID:       req.NodeID,
		ToolName:     manifest.Name,
		Args:         rawArgs,
		Manifest:     manifest,
		Engagement:   req.Engagement,
		ScopeRules:   req.ScopeRules,
		Deps:         e.InputPrepDeps,
	})
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("%w: prepare %s: %v", ErrDenied, manifest.Name, err)
	}
	prepared := buildPreparedBinding(prepRes)
	preparedHash, err := preparedBindingHash(prepared)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode prepared binding for %s: %w", manifest.Name, err)
	}
	if torAnonHash != "" {
		preparedHash = torAnonHash
	}
	applyPreparedTargets(argsObj, prepRes.Targets)
	mobileEnv, err := e.preflightMobileManifest(ctx, req, manifest, argsObj)
	if err != nil {
		return ExecuteResult{}, err
	}
	if err := e.preflightDesktopCapabilities(ctx, req, manifest, argsObj); err != nil {
		return ExecuteResult{}, err
	}
	iapEnv, err := e.preflightIAPManifest(ctx, req, manifest, argsObj)
	if err != nil {
		return ExecuteResult{}, err
	}
	storedArgv := sanitizeStoredArgv(argv)
	argvJSON, err := marshalJSONNoEscape(storedArgv)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode argv: %w", err)
	}
	credentialRef, _ := argsObj["credential_ref"].(string)
	for _, ref := range credentialRefFields(argsObj) {
		if err := validateCredentialRefID(ref.Value); err != nil {
			_ = e.appendGatewayEvent(ctx, req, nil, "credential_denied", map[string]any{
				"tool": manifest.Name, "field": ref.Field, "reason": credentialUnavailableReason(err),
			})
			return ExecuteResult{}, err
		}
	}
	hasCredentialPlaceholder := argvUsesCredentialPlaceholder(argv)
	if hasCredentialPlaceholder && !manifest.UsesCredentials {
		return ExecuteResult{}, fmt.Errorf("%w: credential placeholders require uses_credentials manifest", ErrCredentialUnavailable)
	}
	needsCredential := manifest.UsesCredentials && (strings.TrimSpace(credentialRef) != "" || hasCredentialPlaceholder)

	matcher, err := scope.Compile(req.ScopeRules)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: compile scope rules: %w", err)
	}
	var scopeCheckJSON string
	if gateRes != nil {
		scopeCheckJSON = string(gateRes.ScopeCheckJSON)
	} else if !gatewayMode {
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
		PassiveSource:    passiveSourceForManifest(manifest),
	}
	usePolicyV2 := e.policyV2Enabled(req.Engagement, manifest)
	requireApproval := false
	targetHost := strings.TrimSpace(req.TargetHost)
	if targetHost == "" {
		targetHost = deriveTargetHost(argsObj)
	}
	if targetHost == "" {
		for _, t := range prepRes.Targets {
			if h := strings.TrimSpace(t.Host); h != "" {
				targetHost = h
				break
			}
		}
	}
	if gateRes != nil && gatewayMode && gateRes.GatewayTarget != "" {
		if targetHost != "" && !strings.EqualFold(normalizeGatewayHost(targetHost), normalizeGatewayHost(gateRes.GatewayTarget)) {
			return ExecuteResult{}, fmt.Errorf("%w: gateway target does not match validated plan", ErrDenied)
		}
		targetHost = gateRes.GatewayTarget
	}
	if usePolicyV2 {
		caps, _ := policy.EffectiveCaps(req.Policy)
		v2Decision := policy.EvaluateToolV2(policy.ToolV2Context{
			Tool:             manifest.Name,
			Pack:             manifest.Pack,
			ActionClass:      effective.ActionClass,
			ApprovalClass:    effective.ApprovalClass,
			Risk:             effective.Risk,
			LabProfile:       effective.LabProfile,
			LabOnly:          effective.LabOnly,
			NetworkMode:      effective.NetworkMode,
			RequiresApproval: effective.RequiresApproval,
			PassiveSource:    passiveSourceForManifest(manifest),
			Engagement:       req.Engagement,
			Policy:           req.Policy,
			TargetHost:       targetHost,
			SegmentID:        req.SegmentID,
			Caps:             caps,
			Now:              now,
		})
		switch v2Decision.Decision {
		case policy.DecisionDeny:
			return ExecuteResult{}, fmt.Errorf("%w: %s", ErrDenied, v2Decision.Reason)
		case policy.DecisionStepUp:
			requireApproval = true
		case policy.DecisionAutoAllow:
			// Defense in depth: EvaluateToolV2 already forces step-up when
			// RequiresApproval is true, but never auto-allow it here.
			requireApproval = effective.RequiresApproval
		default:
			return ExecuteResult{}, fmt.Errorf("%w: unknown policy decision %q", ErrDenied, v2Decision.Decision)
		}
	} else {
		decision := policy.Evaluate(req.Engagement, req.Policy, meta, now)
		switch decision.Kind {
		case policy.DecisionDeny:
			return ExecuteResult{}, fmt.Errorf("%w: %s", ErrDenied, decision.Reason)
		case policy.DecisionAllow:
			requireApproval = false
		case policy.DecisionRequireApproval:
			requireApproval = true
		default:
			return ExecuteResult{}, fmt.Errorf("%w: unknown policy decision %q", ErrDenied, decision.Kind)
		}
	}

	// V2 cap precheck (Task 4 hook; Task 11 wires the production tracker).
	// Read-only: the durable increment happens once after scope/credential/
	// approval resolution in incrementCaps, before any container work.
	if err := e.precheckCaps(ctx, req, manifest); err != nil {
		return ExecuteResult{}, err
	}

	if needsCredential && strings.TrimSpace(credentialRef) == "" {
		_ = e.appendGatewayEvent(ctx, req, nil, "credential_unavailable", map[string]any{
			"tool": manifest.Name, "run_id": req.RunID, "reason": "credential_ref_missing",
		})
		return ExecuteResult{}, fmt.Errorf("%w: credential_ref is required", ErrCredentialUnavailable)
	}
	if needsCredential && e.effectiveCredentialResolver() == nil {
		_ = e.appendGatewayEvent(ctx, req, nil, "credential_unavailable", map[string]any{
			"tool": manifest.Name, "run_id": req.RunID, "reason": "resolver_not_configured",
		})
		return ExecuteResult{}, fmt.Errorf("%w: credential_unavailable: resolver is not configured", ErrCredentialUnavailable)
	}

	secret := ""
	var gatewayPlanRes *gatewayPlan
	var preparedGateway *PreparedGateway
	var gatewayUnlock func()
	defer func() {
		if gatewayUnlock != nil {
			gatewayUnlock()
		}
	}()
	if gatewayMode {
		// Gateway plans bind the rtnet L3 policy (segment name/id/CIDR) into
		// the canonical approval hash and proposed action, so the network must
		// be ensured before requestApprovalV2 returns a pending approval.
		// Deferring provisioning until after approval would either drop that
		// binding or compute a different hash on resume; step-up for
		// non-gateway manifests never reaches this block and provisions no L3
		// network.
		if !req.Policy.L3GatewayEnabled {
			_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
				"tool": manifest.Name, "reason": "l3_gateway_disabled",
			})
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
		if isReconGatewayManifest(manifest) {
			if e.L3 == nil {
				_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
					"tool": manifest.Name, "reason": "gateway_controller_required",
				})
				return ExecuteResult{}, fmt.Errorf("%w: recon gateway tool %s requires the per-segment gateway controller", ErrDenied, manifest.Name)
			}
			planReq := req
			if strings.TrimSpace(planReq.SegmentID) == "" {
				segID, segErr := e.resolveSoleGatewaySegment(ctx, req.Engagement.ID)
				if segErr != nil {
					_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
						"tool": manifest.Name, "reason": "gateway_segment_required",
					})
					return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, segErr)
				}
				planReq.SegmentID = segID
			}
			targets, reconPorts, reconProtocols, planSegment, planErr := reconGatewayPlan(manifest, matcher, argsObj, planReq, e.L3)
			if planErr != nil {
				_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
					"tool": manifest.Name, "reason": boundedSummaryString(planErr.Error()),
				})
				if errors.Is(planErr, ErrScopeDenied) {
					return ExecuteResult{}, fmt.Errorf("%w: %w: %v", ErrDenied, ErrScopeDenied, planErr)
				}
				return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, planErr)
			}
			req.SegmentID = planSegment
			var prepared PreparedGateway
			if len(targets) > 1 {
				controller, ok := e.L3.(GatewayTargetsController)
				if !ok {
					_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
						"tool": manifest.Name, "reason": "multi_target_gateway_unsupported",
					})
					return ExecuteResult{}, fmt.Errorf("%w: multi_target_gateway_unsupported: gateway controller lacks multi-target support", ErrDenied)
				}
				prepared, err = controller.PrepareGatewayTargets(ctx, req.Engagement.ID, planSegment, targets, reconPorts, reconProtocols)
			} else {
				prepared, err = e.L3.PrepareGateway(ctx, req.Engagement.ID, planSegment, targets[0], reconPorts, reconProtocols)
			}
			if err != nil {
				_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
					"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
				})
				return ExecuteResult{}, fmt.Errorf("%w: gateway policy denied: %v", ErrDenied, err)
			}
			preparedGateway = &prepared
			plan, perr := gatewayPlanFromPrepared(prepared)
			if perr != nil {
				return ExecuteResult{}, fmt.Errorf("%w: gateway policy denied: %v", ErrDenied, perr)
			}
			gatewayPlanRes = plan
			if strings.TrimSpace(targetHost) == "" && len(targets) > 0 {
				targetHost = targets[0]
			}
			record := map[string]any{
				"allowed":                true,
				"reason":                 "scope enforced by rtnet per-segment L3 gateway",
				"delegated_to_guard":     false,
				"matched_scope_rule_ids": plan.MatchedScopeRuleIDs,
				"resolved_ips":           plan.ResolvedIPs,
			}
			encoded, jerr := json.Marshal(record)
			if jerr != nil {
				return ExecuteResult{}, fmt.Errorf("toolexec: encode gateway scope check: %w", jerr)
			}
			scopeCheckJSON = string(encoded)
		} else {
			// Array target fields must be single-valued on the legacy
			// (non-controller) path too. Task 9's optional scalar companion DC
			// remains allowed for manifests that do not narrow gateway_target_args.
			if err := gatewayArrayTargetArgError(argsObj, gatewayTargetArgKeysForManifest(manifest)); err != nil {
				_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
					"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
				})
				return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, err)
			}
			if len(manifest.GatewayTargetArgs) > 0 {
				if err := gatewayArgsTargetHost(manifest, argsObj, targetHost); err != nil {
					_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
						"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
					})
					return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, err)
				}
			}
			if e.L3 != nil {
				if err := gatewayArgsTargetHost(manifest, argsObj, targetHost); err != nil {
					_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
						"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
					})
					return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, err)
				}
				if strings.TrimSpace(req.SegmentID) == "" {
					_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
						"tool": manifest.Name, "reason": "gateway_segment_required",
					})
					return ExecuteResult{}, fmt.Errorf("%w: gateway requires a verified segment", ErrDenied)
				}
				if err := gatewayArgsTargetHost(manifest, argsObj, targetHost); err != nil {
					_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
						"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
					})
					return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, err)
				}
				if err := toolcatalog.ValidateAPTRequiredGatewayProtocols(manifest.Name, manifest.GatewayProtocols); err != nil {
					_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
						"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
					})
					return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, err)
				}

				argPorts, err := gatewayArgPorts(manifest, argsObj)
				if err != nil {
					_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
						"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
					})
					return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, err)
				}
				portProtocols, err := gatewayPortProtocolsForArgs(manifest, argsObj)
				if err != nil {
					_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
						"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
					})
					return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, err)
				}
				var prepared PreparedGateway
				if controller, ok := e.L3.(GatewayPortProtocolController); ok && len(portProtocols) > 0 {
					prepared, err = controller.PrepareGatewayWithPortProtocols(ctx, req.Engagement.ID, req.SegmentID, targetHost, argPorts, manifest.GatewayProtocols, portProtocols)
				} else {
					prepared, err = e.L3.PrepareGateway(ctx, req.Engagement.ID, req.SegmentID, targetHost, argPorts, manifest.GatewayProtocols)
				}
				if err != nil {
					_ = e.appendGatewayEvent(ctx, req, nil, "gateway_denied", map[string]any{
						"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
					})
					return ExecuteResult{}, fmt.Errorf("%w: gateway policy denied: %v", ErrDenied, err)
				}
				preparedGateway = &prepared
				plan, err := gatewayPlanFromPrepared(prepared)
				if err != nil {
					return ExecuteResult{}, fmt.Errorf("%w: gateway policy denied: %v", ErrDenied, err)
				}
				gatewayPlanRes = plan
				record := map[string]any{
					"allowed":                true,
					"reason":                 "scope enforced by rtnet per-segment L3 gateway",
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
				provider, ok := e.Sandbox.(engagementL3Provider)
				if !ok {
					_ = e.appendGatewayEvent(ctx, req, nil, "l3_gateway_unavailable", map[string]any{
						"tool": manifest.Name, "reason": "sandbox runner does not support L3 network provisioning",
					})
					return ExecuteResult{}, fmt.Errorf("%w: L3 gateway is unavailable", ErrDenied)
				}
				info, err := provider.EnsureEngagementL3Network(ctx, req.Engagement.ID)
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
			}
		}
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
	var invocationHash string
	if usePolicyV2 {
		invocationHash, err = e.computeInvocationHashV2(ctx, req.Engagement.ID, manifest, canonicalArgs, argsObj, effective, scopeHashJSON, imageID, l3HashJSON, preparedHash, gateRes)
	} else {
		invocationHash, err = computeInvocationHashPrepared(req.Engagement.ID, manifest, canonicalArgs, argsObj, effective, scopeHashJSON, imageID, l3HashJSON, preparedHash, gateRes)
	}
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: compute approval hash for %s: %w", manifest.Name, err)
	}

	var inv domain.ToolInvocation
	approvalID := strings.TrimSpace(req.ApprovalID)
	if requireApproval {
		if approvalID == "" {
			if usePolicyV2 {
				return e.requestApprovalV2(ctx, req, manifest, effective, now, canonicalArgs, string(argvJSON), storedArgv, scopeCheckJSON, invocationHash, imageID, gatewayPlanRes, limits, argsObj, targetHost, gateRes, prepared)
			}
			return e.requestApproval(ctx, req, manifest, effective, now, canonicalArgs, string(argvJSON), storedArgv, scopeCheckJSON, invocationHash, imageID, gatewayPlanRes, limits, gateRes, prepared)
		}
		if usePolicyV2 {
			inv, err = e.resolveApprovedInvocationV2(ctx, req, manifest, effective, approvalID, now, canonicalArgs, string(argvJSON), scopeCheckJSON, invocationHash)
		} else {
			inv, err = e.resolveApprovedInvocation(ctx, req, manifest, effective, approvalID, now, canonicalArgs, string(argvJSON), scopeCheckJSON, invocationHash)
		}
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

	approvalIDForIAP := strings.TrimSpace(inv.ApprovalID)
	if approvalIDForIAP == "" {
		approvalIDForIAP = strings.TrimSpace(req.ApprovalID)
	}
	if isIAPManifest(manifest) {
		if approvalIDForIAP == "" {
			return ExecuteResult{}, platform.Wrap(platform.CodeApprovalRequired, ErrDenied,
				"iap_server_replay requires an approved iap_replay approval")
		}
		artifactID, _ := argsObj["artifact_id"].(string)
		scopeRef, _ := argsObj["scope_ref"].(string)
		binder := evidence.NewScopeCaptureBinder(e.Store)
		binder.Now = e.now
		preflightCapture := evidence.Capture{
			EngagementID: req.Engagement.ID, RunID: req.RunID, NodeID: req.NodeID,
			ArtifactID: artifactID, CaptureSource: "iap_fixture:preflight",
			ScopeRef: scopeRef, ApprovalID: approvalIDForIAP,
			Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindLedgerState,
			Encoding: "utf-8", Raw: []byte("iap-replay-binding-preflight"),
		}
		if err := binder.ValidateCaptureBinding(ctx, preflightCapture); err != nil {
			return ExecuteResult{}, err
		}
		if iapEnv == nil {
			iapEnv = map[string]string{}
		}
		iapEnv["PWNIX_IAP_APPROVAL_ID"] = approvalIDForIAP
		return e.executeIAPHostReplay(ctx, req, manifest, inv, argsObj, iapEnv)
	}

	prep, err := e.prepareRun(ctx, manifest, argsObj, argv, credentialRef, req.Engagement.ID, inv, req.SessionID)
	if err != nil {
		if errors.Is(err, ErrCredentialUnavailable) || errors.Is(err, ErrCredentialKindUnsupported) {
			reason := credentialUnavailableReason(err)
			_ = e.appendGatewayEvent(ctx, req, &inv, "credential_unavailable", map[string]any{
				"tool": manifest.Name, "reason": reason,
			})
			_ = e.appendGatewayEvent(ctx, req, &inv, "credential_denied", map[string]any{
				"tool": manifest.Name, "invocation_id": inv.ID, "reason": reason,
			})
			err = redactError(err, e.Redactor)
		} else if len(manifest.DataInputs) > 0 {
			_ = e.appendGatewayEvent(ctx, req, &inv, "data_stage_failed", map[string]any{
				"tool": manifest.Name, "reason": "dataset_staging_failed",
			})
		}
		failedInv, updErr := e.markFailed(ctx, inv)
		if updErr != nil {
			err = errors.Join(err, updErr)
		}
		return ExecuteResult{Invocation: failedInv}, err
	}
	if mergeErr := mergePreparedIntoRun(prep, prepRes); mergeErr != nil {
		failedInv, updErr := e.markFailed(ctx, inv)
		if updErr != nil {
			mergeErr = errors.Join(mergeErr, updErr)
		}
		return ExecuteResult{Invocation: failedInv}, mergeErr
	}
	credentialOutFiles, credOutErr := mergeCredentialOutFiles(nil, prepRes.CredentialOutFiles)
	if credOutErr != nil {
		failedInv, updErr := e.markFailed(ctx, inv)
		if updErr != nil {
			credOutErr = errors.Join(credOutErr, updErr)
		}
		return ExecuteResult{Invocation: failedInv}, credOutErr
	}
	if gateRes != nil {
		if prep.readOnlyFiles == nil {
			prep.readOnlyFiles = map[string][]byte{}
		}
		if _, exists := prep.readOnlyFiles[argvgate.PlanPath]; exists {
			planErr := fmt.Errorf("%w: gated_bash plan path collides with staged input", ErrDenied)
			failedInv, updErr := e.markFailed(ctx, inv)
			if updErr != nil {
				planErr = errors.Join(planErr, updErr)
			}
			return ExecuteResult{Invocation: failedInv}, planErr
		}
		prep.readOnlyFiles[argvgate.PlanPath] = append([]byte(nil), gateRes.CanonicalJSON...)
		if gateRes.Plan.InputArtifact != nil {
			binding := gateRes.Plan.InputArtifact
			if gatedInput == nil || gatedInput.ID != binding.ID || gatedInput.Name != binding.Name ||
				gatedInput.SHA256 != binding.SHA256 || gatedInput.Size != binding.Size || len(gatedInput.Data) == 0 {
				planErr := fmt.Errorf("%w: gated_bash input artifact binding does not match resolved artifact", ErrDenied)
				failedInv, updErr := e.markFailed(ctx, inv)
				if updErr != nil {
					planErr = errors.Join(planErr, updErr)
				}
				return ExecuteResult{Invocation: failedInv}, planErr
			}
			stagedPath := "/work/input/" + binding.Name
			if _, exists := prep.readOnlyFiles[stagedPath]; exists {
				planErr := fmt.Errorf("%w: gated_bash input path collides with staged input", ErrDenied)
				failedInv, updErr := e.markFailed(ctx, inv)
				if updErr != nil {
					planErr = errors.Join(planErr, updErr)
				}
				return ExecuteResult{Invocation: failedInv}, planErr
			}
			prep.readOnlyFiles[stagedPath] = append([]byte(nil), gatedInput.Data...)
		} else if gatedInput != nil {
			planErr := fmt.Errorf("%w: gated_bash resolved input artifact missing from plan", ErrDenied)
			failedInv, updErr := e.markFailed(ctx, inv)
			if updErr != nil {
				planErr = errors.Join(planErr, updErr)
			}
			return ExecuteResult{Invocation: failedInv}, planErr
		}
		for _, redir := range gateRes.Redirects {
			if redir.Target == "/dev/null" || !strings.HasPrefix(redir.Target, "/work/out/") {
				continue
			}
			// Redirect outputs may be skipped by sequence short-circuiting, so
			// they are optional collect files for gated_bash only. Manifest
			// tools keep mandatory fail-closed collection.
			for _, existing := range prep.collectFiles {
				if existing == redir.Target {
					planErr := fmt.Errorf("%w: gated_bash redirect collect path collides with mandatory collect", ErrDenied)
					failedInv, updErr := e.markFailed(ctx, inv)
					if updErr != nil {
						planErr = errors.Join(planErr, updErr)
					}
					return ExecuteResult{Invocation: failedInv}, planErr
				}
			}
			seen := false
			for _, existing := range prep.optionalCollectFiles {
				if existing == redir.Target {
					seen = true
					break
				}
			}
			if !seen {
				prep.optionalCollectFiles = append(prep.optionalCollectFiles, redir.Target)
			}
		}
		if len(prep.collectFiles)+len(prep.optionalCollectFiles) > maxCollectedFiles {
			planErr := fmt.Errorf("%w: gated_bash redirect collect files exceed limit", ErrDenied)
			failedInv, updErr := e.markFailed(ctx, inv)
			if updErr != nil {
				planErr = errors.Join(planErr, updErr)
			}
			return ExecuteResult{Invocation: failedInv}, planErr
		}
		prep.timeout = time.Duration(gateRes.TimeoutSeconds)*time.Second + gatedBashSandboxTimeoutMargin
	}
	if len(prep.stagedDatasetIDs) > 0 {
		_ = e.appendGatewayEvent(ctx, req, &inv, "data_staged", map[string]any{
			"tool":          manifest.Name,
			"invocation_id": inv.ID,
			"run_id":        inv.RunID,
			"dataset_ids":   prep.stagedDatasetIDs,
		})
	}

	var preSecrets []string
	if prep.credential != nil {
		preSecrets = append(preSecrets, credentialSecretValues(*prep.credential)...)
	}
	preSecrets = append(preSecrets, proxySecretValues("", secret)...)
	if strings.TrimSpace(secret) != "" {
		preSecrets = append(preSecrets, deriveResearchProxySecret(req.Engagement.ID, secret))
	}
	preRedactor := chainRedactors(newRunRedactor(preSecrets...), prep.credentialRedactor)
	failPrepared := func(err error) (ExecuteResult, error) {
		failedInv, updErr := e.markFailed(ctx, inv)
		if updErr != nil {
			err = errors.Join(err, updErr)
		}
		return ExecuteResult{Invocation: failedInv}, redactError(err, preRedactor)
	}

	// One durable cap increment per invocation, after approval/credential/scope
	// resolution and before network/container provisioning. Never increments on
	// approval-request calls or on credential/scope denials.
	if err := e.incrementCaps(ctx, req, manifest, argsObj, &inv); err != nil {
		return failPrepared(err)
	}

	var (
		network sandbox.NetworkInfo
		offline bool
	)
	networkMode := strings.ToLower(strings.TrimSpace(manifest.NetworkMode))
	switch networkMode {
	case "lab_isolated":
		if !isIAPManifest(manifest) {
			return failPrepared(fmt.Errorf("%w: lab_isolated network mode is only supported for iap_server_replay", ErrDenied))
		}
		offline = true
		network, err = e.Sandbox.EnsureOfflineNetwork(ctx, req.Engagement.ID)
		if err != nil {
			return failPrepared(fmt.Errorf("toolexec: ensure isolated IAP lab network: %w", err))
		}
	case "research":
		allowlist, allowErr := intel.LoadResearchAllowlist(ctx, e.Store)
		if allowErr != nil {
			return failPrepared(fmt.Errorf("toolexec: load research allowlist: %w", allowErr))
		}
		researchSecret := deriveResearchProxySecret(req.Engagement.ID, secret)
		researchGuard := rtguard.EngagementGuard{
			ScopeRules:   researchScopeRules(allowlist),
			ProxySecret:  researchSecret,
			RateSettings: researchRateSettings(),
		}
		network, err = e.Sandbox.EnsureResearchNetwork(ctx, req.Engagement.ID, researchSecret)
		if err != nil {
			return failPrepared(fmt.Errorf("toolexec: ensure research network: %w", err))
		}
		if err := e.pushResearchSnapshot(ctx, req.Engagement.ID, researchGuard); err != nil {
			return failPrepared(err)
		}
	case "none", "offline":
		offline = true
		network, err = e.Sandbox.EnsureOfflineNetwork(ctx, req.Engagement.ID)
		if err != nil {
			return failPrepared(fmt.Errorf("toolexec: ensure offline network: %w", err))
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
			return failPrepared(fmt.Errorf("toolexec: ensure engagement network: %w", err))
		}
		if err := e.pushSnapshot(ctx, req.Engagement.ID, guard); err != nil {
			return failPrepared(err)
		}
	case "gateway":
		if gatewayPlanRes == nil {
			return failPrepared(fmt.Errorf("%w: gateway policy was not prepared", ErrDenied))
		}
		if gatewayPlanRes.Controller {
			if preparedGateway == nil {
				return failPrepared(fmt.Errorf("%w: prepared gateway policy is missing", ErrDenied))
			}
			segmentLock := e.gatewaySegmentLock(req.Engagement.ID, req.SegmentID)
			segmentLock.Lock()
			gatewayUnlock = segmentLock.Unlock
			if _, err := e.L3.PushGateway(ctx, req.Engagement.ID, req.SegmentID, *preparedGateway); err != nil {
				_ = e.appendGatewayEventRedacted(ctx, req, nil, "gateway_denied", map[string]any{
					"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
				}, preRedactor)
				return failPrepared(err)
			}
		} else {
			if err := e.pushL3Snapshot(ctx, req, gatewayPlanRes); err != nil {
				_ = e.appendGatewayEventRedacted(ctx, req, nil, "l3_gateway_policy_failed", map[string]any{
					"tool": manifest.Name, "reason": boundedSummaryString(err.Error()),
				}, preRedactor)
				return failPrepared(err)
			}
		}
		network = sandbox.NetworkInfo{Name: gatewayPlanRes.Info.Name}
	default:
		return failPrepared(fmt.Errorf("toolexec: unsupported network mode %q for tool %s", manifest.NetworkMode, manifest.Name))
	}

	// Pin the Tor-only anonymity profile in rtguard before any target request
	// when this run is internet-facing (partner engagements, and production
	// proxy/research tools). Failing here fails closed: no container is started
	// without the anonymity profile installed.
	if needsAnonymity {
		if err := e.pushGuardAnonymity(ctx, req.Engagement.ID, anonCreds, anonEndpoint); err != nil {
			return failPrepared(fmt.Errorf("toolexec: push anonymity profile: %w", err))
		}
	}

	runtimeArgv, err := substituteRuntimeArgv(argv, prep.credential, network.ProxyURL)
	if err != nil {
		_ = e.appendGatewayEvent(ctx, req, &inv, "credential_unavailable", map[string]any{
			"tool": manifest.Name, "reason": "runtime_placeholder_unavailable",
		})
		_ = e.appendGatewayEvent(ctx, req, &inv, "credential_denied", map[string]any{
			"tool": manifest.Name, "invocation_id": inv.ID, "reason": "runtime_placeholder_unavailable",
		})
		failedInv, updErr := e.markFailed(ctx, inv)
		if updErr != nil {
			err = errors.Join(err, updErr)
		}
		return ExecuteResult{Invocation: failedInv}, err
	}
	credentialFiles := cloneByteMap(prep.credentialFiles)
	if !prep.credentialPrepared {
		substituted, subErr := substituteCredentialFileData(prep.credentialFiles, prep.credential, network.ProxyURL)
		if subErr != nil {
			_ = e.appendGatewayEvent(ctx, req, &inv, "credential_unavailable", map[string]any{
				"tool": manifest.Name, "reason": "credential_file_substitution_failed",
			})
			_ = e.appendGatewayEvent(ctx, req, &inv, "credential_denied", map[string]any{
				"tool": manifest.Name, "invocation_id": inv.ID, "reason": "credential_file_substitution_failed",
			})
			failedInv, updErr := e.markFailed(ctx, inv)
			if updErr != nil {
				err = errors.Join(err, updErr)
			}
			return ExecuteResult{Invocation: failedInv}, err
		}
		credentialFiles = substituted
	}
	runtimeEnv, err := substituteRuntimeEnv(prep.credentialEnv, prep.credential, network.ProxyURL)
	if err != nil {
		_ = e.appendGatewayEvent(ctx, req, &inv, "credential_unavailable", map[string]any{
			"tool": manifest.Name, "reason": "credential_env_substitution_failed",
		})
		_ = e.appendGatewayEvent(ctx, req, &inv, "credential_denied", map[string]any{
			"tool": manifest.Name, "invocation_id": inv.ID, "reason": "credential_env_substitution_failed",
		})
		failedInv, updErr := e.markFailed(ctx, inv)
		if updErr != nil {
			err = errors.Join(err, updErr)
		}
		return ExecuteResult{Invocation: failedInv}, err
	}
	if runtimeEnv == nil && len(mobileEnv) > 0 {
		runtimeEnv = make(map[string]string, len(mobileEnv))
	}
	for key, value := range mobileEnv {
		if _, exists := runtimeEnv[key]; !exists {
			runtimeEnv[key] = value
		}
	}
	if len(prepRes.Env) > 0 {
		if runtimeEnv == nil {
			runtimeEnv = make(map[string]string, len(prepRes.Env))
		}
		if envErr := mergePreparedEnv(runtimeEnv, prepRes.Env); envErr != nil {
			return failPrepared(envErr)
		}
	}
	var redactorSecrets []string
	if prep.credential != nil {
		redactorSecrets = append(redactorSecrets, credentialSecretValues(*prep.credential)...)
	}
	if len(credentialFiles) > 0 {
		redactorSecrets = append(redactorSecrets, credentialSecretValues(CredentialMaterial{Files: credentialFiles})...)
	}
	redactorSecrets = append(redactorSecrets, preSecrets...)
	redactorSecrets = append(redactorSecrets, proxySecretValues(network.ProxyURL, secret)...)
	redactor := chainRedactors(newRunRedactor(redactorSecrets...), prep.credentialRedactor)
	if e.Exempt != nil {
		base := e.BaseRedactor
		if base == nil {
			base = func(v string) string { return redactString(redactor, v) }
		}
		inv.ArgsJSON = e.Exempt.RedactExcept(inv.ArgsJSON, base)
		inv.NormalizedArgvJSON = e.Exempt.RedactExcept(inv.NormalizedArgvJSON, base)
		inv.ScopeCheckJSON = e.Exempt.RedactExcept(inv.ScopeCheckJSON, base)
	} else {
		inv.ArgsJSON = redactString(redactor, inv.ArgsJSON)
		inv.NormalizedArgvJSON = redactString(redactor, inv.NormalizedArgvJSON)
		inv.ScopeCheckJSON = redactString(redactor, inv.ScopeCheckJSON)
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
	_ = e.appendGatewayEventRedacted(ctx, req, &inv, "sandbox_limits", map[string]any{
		"tool":                 manifest.Name,
		"invocation_id":        inv.ID,
		"run_id":               inv.RunID,
		"memory_bytes":         limits.MemoryBytes,
		"nano_cpus":            limits.NanoCPUs,
		"pids_limit":           limits.PidsLimit,
		"pids_limit_requested": limits.PidsLimitRequested,
		"clamped":              limits.Clamped,
	}, redactor)

	if len(browserFlags) > 0 {
		if runtimeEnv == nil {
			runtimeEnv = map[string]string{}
		}
		runtimeEnv["PWNIX_BROWSER_FLAGS"] = strings.Join(browserFlags, " ")
	}
	spec := sandbox.ToolRunSpec{
		EngagementID:         req.Engagement.ID,
		RunID:                inv.RunID,
		ContainerName:        "rt-tool-" + shortID(inv.ID),
		Image:                manifest.Image,
		NetworkName:          network.Name,
		ProxyURL:             network.ProxyURL,
		Cmd:                  runtimeArgv,
		Env:                  runtimeEnv,
		MaxOutputBytes:       int64(manifest.MaxOutputBytes),
		Timeout:              prep.timeout,
		Files:                prep.files,
		CollectFiles:         prep.collectFiles,
		OptionalCollectFiles: prep.optionalCollectFiles,
		ReadOnlyFiles:        prep.readOnlyFiles,
		CredentialFiles:      credentialFiles,
		CredentialOutFiles:   credentialOutFiles,
		MemoryBytes:          limits.MemoryBytes,
		NanoCPUs:             limits.NanoCPUs,
		PidsLimit:            limits.PidsLimit,
		Offline:              offline,
		Gateway:              gatewayMode,
		DNS:                  torDNS,
	}
	started := e.now()
	result, runErr := e.Sandbox.RunTool(ctx, spec)
	var credentialRefs []string
	if len(result.CredentialOutFiles) > 0 {
		for _, f := range result.CredentialOutFiles {
			allowed := false
			for _, declared := range credentialOutFiles {
				if declared == f.Path {
					allowed = true
					break
				}
			}
			if !allowed {
				zeroBytes(f.Data)
				runErr = errors.Join(runErr, fmt.Errorf("toolexec: undeclared credential out path %q", f.Path))
			}
		}
		if runErr == nil || len(result.CredentialOutFiles) > 0 {
			sealed, sealErr := sealCredentialOut(ctx, e.CredentialSink, req, inv, manifest.Name, result.CredentialOutFiles)
			credentialRefs = append(credentialRefs, sealed...)
			if sealErr != nil {
				runErr = errors.Join(runErr, sealErr)
			}
		}
		// Drop secret bytes from the result so no later redaction/artifact/
		// parser path can observe them.
		for i := range result.CredentialOutFiles {
			zeroBytes(result.CredentialOutFiles[i].Data)
		}
		result.CredentialOutFiles = nil
	}
	if manifest.Name == "apk_static" && runErr == nil {
		if collectErr := validateMobileStaticCollectedFiles(argsObj, result.CollectedFiles); collectErr != nil {
			result.CollectedFiles = nil
			runErr = collectErr
		}
	}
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
	if manifest.Name == "nmap_scan" {
		// Tokenize/sanitize before generic byte redaction: byte-level
		// redaction on raw XML can partially consume entity references
		// (password=&quot;...&quot;) and leave the rest recoverable. Doing it
		// here covers formatted output parser fallbacks and artifact storage.
		result.Stdout = nmapSanitizeRawXML(result.Stdout, redactor)
		result.Stderr = nmapSanitizeRawText(result.Stderr, redactor)
	}
	redactedResult := result
	if manifest.Name != "netexec_action" {
		// NetExec's parser needs the attempted DOMAIN\\user:secret token intact
		// to extract auth facts; every artifact/output path post-redacts.
		redactedResult = redactToolRunResult(result, redactor)
	}
	actionName, _ := argsObj["action"].(string)
	targetName, _ := argsObj["target"].(string)
	domainName, _ := argsObj["domain"].(string)
	var extractedSecrets impacketExtraction
	extractSecrets := shouldExtractImpacketSecrets(manifest, argsObj)
	if extractSecrets {
		extractedSecrets, err = extractImpacketSecrets(actionName, targetName, domainName, result)
		if err != nil {
			_ = e.appendGatewayEventRedacted(ctx, req, &inv, "secret_extraction_failed", map[string]any{
				"tool": manifest.Name, "action": actionName, "invocation_id": inv.ID,
				"reason": "impacket_secret_parse_failed",
			}, redactor)
			if gatewayMode && result.ContainerID != "" {
				err = errors.Join(err, e.drainGatewayAudit(ctx, req, &inv, manifest.Name, redactor))
			}
			failedInv, updErr := e.markFailed(ctx, inv)
			if updErr != nil {
				err = errors.Join(err, updErr)
			}
			return ExecuteResult{Invocation: failedInv}, redactError(err, redactor)
		}
		if len(extractedSecrets.Redaction) > 0 {
			redactor = chainRedactors(newRunRedactor(extractedSecrets.Redaction...), redactor)
			redactedResult = redactToolRunResult(result, redactor)
		}
		if result.ExitCode != 0 || runErr != nil {
			extractedSecrets.Secrets = nil
		}
	}

	if runErr != nil {
		inv.Status = domain.InvocationFailed
		inv.UpdatedAt = e.now()
		created, artErr := e.attachRunArtifacts(ctx, &inv, manifest.Name, redactedResult, redactor)
		if artErr != nil {
			runErr = errors.Join(runErr, artErr)
		}
		if gatewayMode && result.ContainerID != "" {
			if auditErr := e.drainGatewayAudit(ctx, req, &inv, manifest.Name, redactor); auditErr != nil {
				runErr = errors.Join(runErr, auditErr)
			}
		}
		if updErr := e.Store.UpdateToolInvocation(ctx, inv); updErr != nil {
			runErr = errors.Join(runErr, fmt.Errorf("toolexec: update failed invocation: %w", updErr))
		}
		runErr = redactError(runErr, redactor)
		output := artifacts.SanitizeSnippet([]byte(runErr.Error()), snippetMaxChars)
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, runErr
	}

	if result.ExitCode == 0 {
		inv.Status = domain.InvocationDone
	} else {
		inv.Status = domain.InvocationFailed
	}
	created, artErr := e.attachRunArtifacts(ctx, &inv, manifest.Name, redactedResult, redactor)
	if artErr == nil && len(extractedSecrets.Secrets) > 0 {
		provenanceArtifactID := impacketProvenanceArtifactID(inv.StdoutArtifactID, created)
		if _, err := e.persistImpacketSecrets(ctx, req.Engagement.ID, targetName, inv.ID, provenanceArtifactID, extractedSecrets); err != nil {
			for _, art := range created {
				_, _ = e.Artifacts.DeleteIfUnreferenced(ctx, art.ID)
			}
			inv.StdoutArtifactID = ""
			inv.StderrArtifactID = ""
			_ = e.appendGatewayEventRedacted(ctx, req, &inv, "secret_extraction_failed", map[string]any{
				"tool": manifest.Name, "action": actionName, "invocation_id": inv.ID,
				"reason": "vault_persist_failed",
			}, redactor)
			if gatewayMode && result.ContainerID != "" {
				err = errors.Join(err, e.drainGatewayAudit(ctx, req, &inv, manifest.Name, redactor))
			}
			failedInv, updErr := e.markFailed(ctx, inv)
			if updErr != nil {
				err = errors.Join(err, updErr)
			}
			return ExecuteResult{Invocation: failedInv}, redactError(err, redactor)
		}
	}
	var output string
	var extra []domain.Artifact
	var formatErr error
	formatInput := redactedResult
	if extractSecrets {
		// Secret parsers need the unredacted run result to count/normalize;
		// parser output and the final format pass are still redacted below.
		formatInput = result
	}
	if artErr == nil {
		output, extra, formatErr = e.formatOutputWithRedactor(ctx, inv.RunID, manifest.Name, argsObj, formatInput, &inv, redactor)
		created = append(created, extra...)
		if formatErr == nil && matcher != nil && (manifest.Name == "katana" || manifest.Name == "gau") {
			output = filterScopeURLs(manifest.Name, matcher, output)
		}
	}
	// Gateway audit draining must always happen whenever a tool container
	// executed, even if artifact persistence or output formatting failed.
	var auditErr error
	if gatewayMode && result.ContainerID != "" {
		auditErr = e.drainGatewayAudit(ctx, req, &inv, manifest.Name, redactor)
	}
	postErr := errors.Join(artErr, formatErr, auditErr)
	if postErr != nil {
		if errors.Is(postErr, ErrOutputTooLarge) {
			_ = e.appendGatewayEventRedacted(ctx, req, &inv, "tool_output_too_large", map[string]any{
				"tool": manifest.Name, "reason": "output_too_large",
			}, redactor)
		}
		inv.Status = domain.InvocationFailed
		inv.UpdatedAt = e.now()
		if artErr != nil && output == "" {
			output = artifacts.SanitizeSnippet([]byte(postErr.Error()), snippetMaxChars)
		}
		if updErr := e.Store.UpdateToolInvocation(ctx, inv); updErr != nil {
			postErr = errors.Join(postErr, fmt.Errorf("toolexec: update failed invocation: %w", updErr))
		}
		postErr = redactError(postErr, redactor)
		output = redactString(redactor, output)
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, postErr
	}
	output = redactString(redactor, output)
	if e.AttackStepHook != nil && result.ExitCode == 0 {
		action, _ := argsObj["action"].(string)
		if strings.TrimSpace(action) == "" {
			action, _ = argsObj["module"].(string)
		}
		scriptID, _ := argsObj["script_id"].(string)
		scenario, _ := argsObj["scenario"].(string)
		hookTarget := strings.TrimSpace(targetHost)
		if hookTarget == "" {
			hookTarget = deriveTargetHost(argsObj)
		}
		artifactIDs := make([]string, 0, len(created))
		for _, art := range created {
			artifactIDs = append(artifactIDs, art.ID)
		}
		hookErr := e.AttackStepHook(ctx, AttackStepInput{
			EngagementID:        req.Engagement.ID,
			RunID:               req.RunID,
			NodeID:              req.NodeID,
			InvocationID:        inv.ID,
			Tool:                manifest.Name,
			Action:              action,
			ScriptID:            scriptID,
			Scenario:            scenario,
			Target:              hookTarget,
			Outcome:             "success",
			EvidenceArtifactIDs: artifactIDs,
		})
		if hookErr != nil {
			inv.Status = domain.InvocationFailed
			inv.UpdatedAt = e.now()
			if updErr := e.Store.UpdateToolInvocation(ctx, inv); updErr != nil {
				hookErr = errors.Join(hookErr, updErr)
			}
			return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, redactError(fmt.Errorf("toolexec: attack step hook: %w", hookErr), redactor)
		}
	}
	inv.UpdatedAt = e.now()
	if err := e.Store.UpdateToolInvocation(ctx, inv); err != nil {
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, redactError(fmt.Errorf("toolexec: update invocation: %w", err), redactor)
	}
	return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created), CredentialRefs: credentialRefs}, nil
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
	limits effectiveSandboxLimits,
	gatePlan *argvgate.GateResult,
	prepared *preparedBinding,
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
		CredentialScope:  e.proposalCredentialScope(ctx, req.Engagement.ID, canonicalArgs),
		SandboxLimits:    &limits,
		Prepared:         prepared,
	}
	if gatePlan != nil {
		proposed.ArgvGatePlanSHA256 = gatePlan.SHA256
		proposed.ArgvGatePlan = json.RawMessage(append([]byte(nil), gatePlan.CanonicalJSON...))
	}
	if plan != nil {
		proposed.L3Policy = json.RawMessage(append([]byte(nil), plan.L3PolicyJSON...))
		proposed.EffectiveL3Caps = &plan.EffectiveCaps
		proposed.ResolvedIPs = append([]string(nil), plan.ResolvedIPs...)
		proposed.MatchedScopeRuleIDs = append([]string(nil), plan.MatchedScopeRuleIDs...)
		proposed.GatewayProtocols = append([]string(nil), plan.Protocols...)
	}
	proposedJSON, err := marshalJSONNoEscape(proposed)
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
		EngagementID:       req.Engagement.ID,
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

func (e *Executor) manifestLookup(name string) (toolcatalog.Manifest, bool) {
	if e != nil && e.ManifestLookup != nil {
		return e.ManifestLookup(name)
	}
	return lookupManifest(name)
}

func (e *Executor) argvGateRegistry() *argvgate.Registry {
	if e == nil {
		return nil
	}
	return e.ArgvGateRegistry
}

func (e *Executor) effectiveCredentialResolver() CredentialResolver {
	if e == nil {
		return nil
	}
	if e.CredInjector != nil {
		return e.CredInjector
	}
	return e.CredentialResolver
}

func (e *Executor) effectiveApprovals() (*approval.Service, error) {
	if e == nil {
		return nil, errors.New("toolexec: approval service is not configured")
	}
	if e.Approvals != nil {
		if e.Approvals.Store == nil {
			return nil, errors.New("toolexec: approval service is not configured")
		}
		if e.Approvals.Now == nil {
			cp := *e.Approvals
			cp.Now = e.now
			return &cp, nil
		}
		return e.Approvals, nil
	}
	if e.Store == nil {
		return nil, errors.New("toolexec: approval store is not configured")
	}
	return &approval.Service{Store: e.Store, Now: e.now}, nil
}

func (e *Executor) policyV2Enabled(engagement domain.Engagement, manifest toolcatalog.Manifest) bool {
	if e != nil && e.PolicyV2Enabled != nil {
		return e.PolicyV2Enabled(engagement, manifest)
	}
	return len(manifest.ActionClasses) > 0
}

func approvalInvalidError(cause error, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if cause != nil {
		return fmt.Errorf("%w: %s: %w", ErrApprovalInvalid, msg, cause)
	}
	return fmt.Errorf("%w: %s", ErrApprovalInvalid, msg)
}

func deriveTargetHost(argsObj map[string]any) string {
	if s, ok := argsObj["target"].(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	if arr, ok := argsObj["targets"].([]string); ok {
		for _, item := range arr {
			if strings.TrimSpace(item) != "" {
				return strings.TrimSpace(item)
			}
		}
	}
	if arr, ok := argsObj["targets"].([]any); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	for _, key := range []string{"dc", "domain"} {
		if s, ok := argsObj[key].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func credentialRefFields(argsObj map[string]any) []struct {
	Field string
	Value string
} {
	var out []struct {
		Field string
		Value string
	}
	for _, field := range []string{"credential_ref", "key_credential_ref", "cert_password_credential_ref"} {
		if raw, ok := argsObj[field]; ok {
			s, _ := raw.(string)
			s = strings.TrimSpace(s)
			if s != "" {
				out = append(out, struct {
					Field string
					Value string
				}{Field: field, Value: s})
			}
		}
	}
	return out
}

// proposalCredentialScope exposes only credential refs plus non-secret
// metadata (kind/status/engagement match) in the approval preview.
func (e *Executor) proposalCredentialScope(ctx context.Context, engagementID, canonicalArgs string) []map[string]any {
	if e == nil || e.Store == nil {
		return nil
	}
	var argsObj map[string]any
	if err := json.Unmarshal([]byte(canonicalArgs), &argsObj); err != nil {
		return nil
	}
	scope, err := e.credentialHashScope(ctx, engagementID, argsObj)
	if err != nil {
		return nil
	}
	return scope
}

func (e *Executor) credentialHashScope(ctx context.Context, engagementID string, argsObj map[string]any) ([]map[string]any, error) {
	refs := credentialRefFields(argsObj)
	out := make([]map[string]any, 0, len(refs))
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Field != refs[j].Field {
			return refs[i].Field < refs[j].Field
		}
		return refs[i].Value < refs[j].Value
	})
	for _, ref := range refs {
		entry := map[string]any{
			"field":          ref.Field,
			"credential_ref": ref.Value,
			"status":         "missing",
		}
		if e.Store != nil {
			cred, err := e.Store.GetCredential(ctx, ref.Value)
			if err == nil && cred != nil {
				entry["kind"] = string(cred.Kind)
				entry["status"] = string(cred.Status)
				if cred.Principal != "" {
					entry["principal"] = cred.Principal
				}
				if cred.Domain != "" {
					entry["domain"] = cred.Domain
				}
				if cred.EngagementID != engagementID {
					entry["engagement_match"] = false
				} else {
					entry["engagement_match"] = true
				}
				if !cred.UpdatedAt.IsZero() {
					entry["updated_at"] = cred.UpdatedAt.UTC().Format(time.RFC3339Nano)
				}
			} else if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("toolexec: load credential metadata for %s: %w", ref.Field, err)
			}
		}
		out = append(out, entry)
	}
	return out, nil
}

// computeInvocationHashV2 computes the U2 canonical invocation approval hash
// binding resolved action policy, validated args, image ref/digest, network
// mode, gateway L3 policy (when present), credential refs with non-secret
// metadata, account scope, action/service refs and scope rules. Secrets never
// enter the payload.
func (e *Executor) computeInvocationHashV2(
	ctx context.Context,
	engagementID string,
	manifest toolcatalog.Manifest,
	canonicalArgs string,
	argsObj map[string]any,
	effective toolcatalog.ResolvedActionPolicy,
	sortedScopeRulesJSON, imageID string,
	l3PolicyJSON json.RawMessage,
	preparedHash string,
	gatePlans ...*argvgate.GateResult,
) (string, error) {
	var gatePlan *argvgate.GateResult
	if len(gatePlans) > 0 {
		gatePlan = gatePlans[0]
	}
	validatedAny, err := approval.DecodeInvocationJSON(json.RawMessage(canonicalArgs))
	if err != nil {
		return "", fmt.Errorf("toolexec: decode validated args for hash: %w", err)
	}
	l3Any, err := approval.DecodeInvocationJSON(l3PolicyJSON)
	if err != nil {
		return "", fmt.Errorf("toolexec: decode l3 policy for hash: %w", err)
	}
	var scopeRulesAny any
	if strings.TrimSpace(sortedScopeRulesJSON) != "" {
		scopeRulesAny, err = approval.DecodeInvocationJSON(json.RawMessage(sortedScopeRulesJSON))
		if err != nil {
			return "", fmt.Errorf("toolexec: decode scope rules for hash: %w", err)
		}
	} else {
		scopeRulesAny = []any{}
	}
	credScope, err := e.credentialHashScope(ctx, engagementID, argsObj)
	if err != nil {
		return "", err
	}
	actionRefs := []string{}
	if action, ok := argsObj["action"].(string); ok && strings.TrimSpace(action) != "" {
		actionRefs = append(actionRefs, strings.TrimSpace(action))
	}
	accountScope, _ := argsObj["cloud_account_id"].(string)
	extra := map[string]any{
		"scope_rules": scopeRulesAny,
		"image_ref":   manifest.Image,
	}
	if gatePlan != nil {
		extra["argv_gate_plan_sha256"] = gatePlan.SHA256
		extra["argv_gate_plan"] = json.RawMessage(append([]byte(nil), gatePlan.CanonicalJSON...))
	}
	if preparedHash != "" {
		extra["prepared_sha256"] = preparedHash
	}
	payload := approval.InvocationPayload{
		EngagementID:         engagementID,
		ToolName:             manifest.Name,
		ResolvedActionPolicy: effective,
		ValidatedArgs:        validatedAny,
		ImageRef:             manifest.Image,
		ImageDigest:          imageID,
		NetworkMode:          effective.NetworkMode,
		L3Policy:             l3Any,
		CredentialScope:      credScope,
		AccountScope:         accountScope,
		ServiceActionRefs: map[string]any{
			"action_refs":  actionRefs,
			"service_refs": []string{},
		},
		Extra: extra,
	}
	hash, err := approval.ComputeInvocationHash(string(domain.ApprovalKindToolInvocation), payload)
	if err != nil {
		return "", err
	}
	return hash, nil
}

func requiredStepUpClasses(effective toolcatalog.ResolvedActionPolicy) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, class := range []string{effective.ActionClass, effective.ApprovalClass} {
		class = strings.TrimSpace(class)
		if class == "" || seen[class] {
			continue
		}
		seen[class] = true
		out = append(out, class)
	}
	return out
}

func (e *Executor) requestApprovalV2(
	ctx context.Context,
	req ExecuteRequest,
	manifest toolcatalog.Manifest,
	effective toolcatalog.ResolvedActionPolicy,
	now time.Time,
	canonicalArgs, argvJSON string,
	argv []string,
	scopeCheckJSON, invocationHash, imageID string,
	plan *gatewayPlan,
	limits effectiveSandboxLimits,
	argsObj map[string]any,
	targetHost string,
	gatePlan *argvgate.GateResult,
	prepared *preparedBinding,
) (ExecuteResult, error) {
	svc, err := e.effectiveApprovals()
	if err != nil {
		return ExecuteResult{}, err
	}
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
		ActionClass:      effective.ActionClass,
		ApprovalClass:    effective.ApprovalClass,
		ActionKey:        effective.ActionKey,
		LabProfile:       effective.LabProfile,
		LabOnly:          effective.LabOnly,
		RequiresApproval: effective.RequiresApproval,
		CredentialScope:  e.proposalCredentialScope(ctx, req.Engagement.ID, canonicalArgs),
		SandboxLimits:    &limits,
		Prepared:         prepared,
	}
	if gatePlan != nil {
		proposed.ArgvGatePlanSHA256 = gatePlan.SHA256
		proposed.ArgvGatePlan = json.RawMessage(append([]byte(nil), gatePlan.CanonicalJSON...))
	}
	if plan != nil {
		proposed.L3Policy = json.RawMessage(append([]byte(nil), plan.L3PolicyJSON...))
		proposed.EffectiveL3Caps = &plan.EffectiveCaps
		proposed.ResolvedIPs = append([]string(nil), plan.ResolvedIPs...)
		proposed.MatchedScopeRuleIDs = append([]string(nil), plan.MatchedScopeRuleIDs...)
		proposed.GatewayProtocols = append([]string(nil), plan.Protocols...)
	}
	proposedJSON, err := marshalJSONNoEscape(proposed)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode proposed action: %w", err)
	}
	hosts := []string{}
	if strings.TrimSpace(targetHost) != "" {
		hosts = append(hosts, strings.TrimSpace(targetHost))
	}
	accounts := []string{}
	seenAccounts := map[string]bool{}
	for _, ref := range credentialRefFields(argsObj) {
		if !seenAccounts[ref.Value] {
			seenAccounts[ref.Value] = true
			accounts = append(accounts, ref.Value)
		}
	}
	sort.Strings(accounts)
	blastJSON, err := marshalJSONNoEscape(map[string]any{
		"hosts":    hosts,
		"accounts": accounts,
		"actions":  1,
	})
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode blast radius: %w", err)
	}
	cleanupJSON, err := marshalJSONNoEscape(map[string]any{
		"kind":              "ephemeral_container",
		"remove":            true,
		"revoke_temp_creds": true,
	})
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode cleanup plan: %w", err)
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
	created, err := svc.Request(ctx, approval.RequestInput{
		ID:                 approvalID,
		EngagementID:       req.Engagement.ID,
		ApprovalKind:       domain.ApprovalKindToolInvocation,
		RunID:              req.RunID,
		NodeID:             req.NodeID,
		ToolInvocationID:   invocationID,
		Description:        fmt.Sprintf("%s tool %s: %s", effective.Risk, manifest.Name, manifest.Description),
		Risk:               effective.Risk,
		ProposedActionJSON: string(proposedJSON),
		InvocationHash:     invocationHash,
		BlastRadiusJSON:    string(blastJSON),
		CleanupPlanJSON:    string(cleanupJSON),
		RequestedAt:        now,
		ExpiresAt:          now.Add(approval.DefaultActionApprovalTTL),
	})
	if err != nil {
		failedInv, _ := e.markFailed(ctx, inv)
		return ExecuteResult{Invocation: failedInv}, fmt.Errorf("toolexec: request approval: %w", err)
	}
	return ExecuteResult{}, &ApprovalRequiredError{
		ApprovalID:      created.ID,
		Approval:        *created,
		ApprovalHash:    invocationHash,
		RequiredClasses: requiredStepUpClasses(effective),
	}
}

func (e *Executor) resolveApprovedInvocationV2(
	ctx context.Context,
	req ExecuteRequest,
	manifest toolcatalog.Manifest,
	effective toolcatalog.ResolvedActionPolicy,
	approvalID string,
	now time.Time,
	canonicalArgs, argvJSON, scopeCheckJSON, invocationHash string,
) (domain.ToolInvocation, error) {
	var zero domain.ToolInvocation
	apr, err := e.Store.GetApproval(ctx, approvalID)
	if errors.Is(err, store.ErrNotFound) {
		return zero, approvalInvalidError(approval.ErrApprovalInvalid, "approval %q not found", approvalID)
	}
	if err != nil {
		return zero, fmt.Errorf("toolexec: load approval %q: %w", approvalID, err)
	}
	if apr.EngagementID != "" && apr.EngagementID != req.Engagement.ID {
		return zero, approvalInvalidError(approval.ErrApprovalInvalid, "approval %q belongs to another engagement", approvalID)
	}
	if apr.ApprovalKind != "" && apr.ApprovalKind != domain.ApprovalKindToolInvocation {
		return zero, approvalInvalidError(approval.ErrApprovalInvalid, "approval %q has unsupported kind %q", approvalID, apr.ApprovalKind)
	}
	switch apr.Status {
	case domain.ApprovalApproved:
	case domain.ApprovalExpired:
		return zero, approvalInvalidError(approval.ErrApprovalExpired, "approval %q expired", approvalID)
	default:
		return zero, approvalInvalidError(approval.ErrApprovalInvalid, "approval %q is %s", approvalID, apr.Status)
	}
	if apr.RunID != req.RunID {
		return zero, approvalInvalidError(approval.ErrApprovalInvalid, "approval %q belongs to run %q", approvalID, apr.RunID)
	}
	if apr.NodeID != req.NodeID {
		return zero, approvalInvalidError(approval.ErrApprovalInvalid, "approval %q belongs to node %q", approvalID, apr.NodeID)
	}
	expectedHash := invocationHash
	if provided := strings.TrimSpace(req.ApprovalHash); provided != "" {
		if provided != invocationHash {
			return zero, approvalInvalidError(approval.ErrApprovalHashMismatch, "approval %q hash does not match invocation", approvalID)
		}
		expectedHash = provided
	}
	if apr.InvocationHash != expectedHash {
		return zero, approvalInvalidError(approval.ErrApprovalHashMismatch, "approval %q does not match invocation", approvalID)
	}
	if !apr.ExpiresAt.IsZero() && !now.Before(apr.ExpiresAt) {
		return zero, approvalInvalidError(approval.ErrApprovalExpired, "approval %q expired", approvalID)
	}
	if strings.TrimSpace(apr.ToolInvocationID) == "" {
		return zero, approvalInvalidError(approval.ErrApprovalInvalid, "approval %q has no linked invocation", approvalID)
	}
	invPtr, err := e.Store.GetToolInvocation(ctx, apr.ToolInvocationID)
	if errors.Is(err, store.ErrNotFound) {
		return zero, approvalInvalidError(approval.ErrApprovalInvalid, "approval %q linked invocation not found", approvalID)
	}
	if err != nil {
		return zero, fmt.Errorf("toolexec: load linked invocation: %w", err)
	}
	inv := *invPtr
	if inv.ID != apr.ToolInvocationID || inv.RunID != req.RunID || inv.NodeID != req.NodeID {
		return zero, approvalInvalidError(approval.ErrApprovalInvalid, "approval %q linked invocation mismatch", approvalID)
	}
	if inv.Status != domain.InvocationNeedsApproval {
		if !apr.ConsumedAt.IsZero() {
			return zero, approvalInvalidError(approval.ErrApprovalConsumed, "approval %q was already consumed", approvalID)
		}
		return zero, approvalInvalidError(approval.ErrApprovalInvalid, "invocation %q is already %s", inv.ID, inv.Status)
	}
	if inv.ApprovalID != "" && inv.ApprovalID != apr.ID {
		return zero, approvalInvalidError(approval.ErrApprovalInvalid, "invocation %q is linked to another approval", inv.ID)
	}
	if inv.ToolName != manifest.Name {
		return zero, approvalInvalidError(approval.ErrApprovalInvalid, "invocation %q tool does not match approval", inv.ID)
	}

	if !apr.ConsumedAt.IsZero() {
		// The engine worker may consume the shared approval immediately before
		// invoking the executor on resume. Accept only that exact single-use
		// consumption for this still-unclaimed invocation; any other replay is
		// rejected with the U1 consumed sentinel.
		if apr.ConsumedRef != "invocation:"+inv.ID {
			return zero, approvalInvalidError(approval.ErrApprovalConsumed, "approval %q was already consumed", approvalID)
		}
	} else {
		svc, serr := e.effectiveApprovals()
		if serr != nil {
			return zero, serr
		}
		if _, cerr := svc.Consume(ctx, apr.ID, expectedHash, "toolexec", "invocation:"+inv.ID); cerr != nil {
			switch {
			case errors.Is(cerr, approval.ErrApprovalConsumed):
				return zero, approvalInvalidError(approval.ErrApprovalConsumed, "approval %q was already consumed", approvalID)
			case errors.Is(cerr, approval.ErrApprovalExpired):
				return zero, approvalInvalidError(approval.ErrApprovalExpired, "approval %q expired", approvalID)
			case errors.Is(cerr, approval.ErrApprovalHashMismatch):
				return zero, approvalInvalidError(approval.ErrApprovalHashMismatch, "approval %q does not match invocation", approvalID)
			case errors.Is(cerr, approval.ErrApprovalInvalid):
				return zero, approvalInvalidError(approval.ErrApprovalInvalid, "approval %q is invalid", approvalID)
			default:
				return zero, fmt.Errorf("toolexec: consume approval %q: %w", apr.ID, cerr)
			}
		}
	}

	claimed, err := e.Store.ClaimToolInvocation(ctx, inv.ID, domain.InvocationNeedsApproval, domain.InvocationApproved, now)
	if err != nil {
		return zero, fmt.Errorf("toolexec: claim invocation approved: %w", err)
	}
	if !claimed {
		return zero, approvalInvalidError(approval.ErrApprovalConsumed, "invocation %q was already claimed", inv.ID)
	}
	inv.ToolName = manifest.Name
	inv.ArgsJSON = canonicalArgs
	inv.NormalizedArgvJSON = argvJSON
	inv.ScopeCheckJSON = scopeCheckJSON
	inv.Risk = effective.Risk
	inv.ApprovalID = apr.ID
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

type runPreparation struct {
	timeout              time.Duration
	files                map[string][]byte
	readOnlyFiles        map[string][]byte
	credentialFiles      map[string][]byte
	credentialEnv        map[string]string
	credentialRedactor   *vault.Redactor
	credentialPrepared   bool
	collectFiles         []string
	optionalCollectFiles []string
	stagedDatasetIDs     []string
	credential           *CredentialMaterial
}

func (e *Executor) prepareRun(
	ctx context.Context,
	manifest toolcatalog.Manifest,
	argsObj map[string]any,
	argv []string,
	credentialRef string,
	engagementID string,
	inv domain.ToolInvocation,
	sessionID string,
) (*runPreparation, error) {
	timeout := time.Duration(manifest.TimeoutMaxS) * time.Second
	if timeout <= 0 {
		timeout = defaultToolTimeout
	}
	if raw, ok := argsObj["timeout_s"]; ok {
		secs, err := toolcatalog.JSONIntValue(raw)
		if err != nil {
			return nil, fmt.Errorf("toolexec: invalid timeout_s: %w", err)
		}
		if secs > 0 {
			t := time.Duration(secs) * time.Second
			if t > timeout {
				t = timeout
			}
			timeout = t
		}
	}
	prep := &runPreparation{timeout: timeout}
	switch {
	case manifest.RawInputPath != "":
		readOnly, err := e.prepareRawInput(ctx, argsObj, manifest.RawInputPath)
		if err != nil {
			return nil, err
		}
		prep.readOnlyFiles = readOnly
	case manifest.Name == "poc_runner":
		artifactID, ok := argsObj["script_artifact_id"].(string)
		if !ok || strings.TrimSpace(artifactID) == "" {
			return nil, errors.New("toolexec: script_artifact_id is required")
		}
		data, rec, err := e.Artifacts.Read(ctx, artifactID, maxScriptArtifactSize)
		if err != nil {
			return nil, fmt.Errorf("toolexec: load script artifact %q: %w", artifactID, err)
		}
		if rec.Size > int64(len(data)) || int64(len(data)) != rec.Size {
			return nil, fmt.Errorf("toolexec: script artifact %q exceeds %d bytes", artifactID, maxScriptArtifactSize)
		}
		prep.files = map[string][]byte{"/work/poc": data}
	case isCLIScanTool(manifest.Name):
		files, _, err := e.prepareScanInput(ctx, argsObj, timeout)
		if err != nil {
			return nil, err
		}
		prep.files = files
	case isMobileStaticManifest(manifest.Name):
		readOnly, err := e.prepareMobileStaticInput(ctx, engagementID, manifest, argsObj)
		if err != nil {
			return nil, err
		}
		prep.readOnlyFiles = readOnly
	case manifest.Name == "exfil_send":
		readOnly, err := e.prepareExfilInputs(ctx, argsObj)
		if err != nil {
			return nil, err
		}
		prep.readOnlyFiles = readOnly
	case manifest.Name == "frida_action":
		readOnly, err := e.prepareFridaScriptInput(argsObj)
		if err != nil {
			return nil, err
		}
		prep.readOnlyFiles = readOnly
	case manifest.Name == "adb_action" && mobileActionIsInstall(argsObj):
		readOnly, err := e.prepareMobileTestAPKInput(ctx, argsObj)
		if err != nil {
			return nil, err
		}
		prep.readOnlyFiles = readOnly
	case isSourceArchiveScanTool(manifest.Name) ||
		(manifest.Name != argvgate.ToolName && strings.EqualFold(strings.TrimSpace(manifest.NetworkMode), "offline") && hasNonEmptyStringArg(argsObj, "input_artifact_id")):
		readOnly, err := e.prepareSourceArchiveInput(ctx, argsObj)
		if err != nil {
			return nil, err
		}
		prep.readOnlyFiles = readOnly
	case manifest.Name == "proxify_capture":
		readOnly, err := e.prepareProxifyInput(ctx, argsObj)
		if err != nil {
			return nil, err
		}
		prep.readOnlyFiles = readOnly
	}

	if manifest.Name == "pcap_analyze" && prep.readOnlyFiles != nil {
		if data, ok := prep.readOnlyFiles[toolcatalog.ReconPCAPInputPath]; ok && len(data) > maxPcapAnalyzeArtifactBytes {
			return nil, fmt.Errorf("toolexec: pcap input artifact exceeds %d bytes", maxPcapAnalyzeArtifactBytes)
		}
	}

	reconInputs, err := reconStagedInputs(manifest, argsObj)
	if err != nil {
		return nil, err
	}
	if len(reconInputs) > 0 {
		if prep.readOnlyFiles == nil {
			prep.readOnlyFiles = reconInputs
		} else {
			for p, data := range reconInputs {
				if _, exists := prep.readOnlyFiles[p]; exists {
					return nil, fmt.Errorf("toolexec: duplicate read-only input path %q", p)
				}
				prep.readOnlyFiles[p] = data
			}
		}
	}

	stageReadOnly, datasetIDs, err := e.stageDataInputs(ctx, manifest, argsObj)
	if err != nil {
		return nil, err
	}
	if len(stageReadOnly) > 0 {
		if prep.readOnlyFiles == nil {
			prep.readOnlyFiles = stageReadOnly
		} else {
			for p, data := range stageReadOnly {
				if _, exists := prep.readOnlyFiles[p]; exists {
					return nil, fmt.Errorf("toolexec: duplicate read-only input path %q", p)
				}
				prep.readOnlyFiles[p] = data
			}
		}
		prep.stagedDatasetIDs = datasetIDs
	}

	if fn, ok := lookupCollectFiles(manifest.Name); ok {
		paths, err := fn(manifest, argsObj)
		if err != nil {
			return nil, fmt.Errorf("toolexec: resolve collect files for %s: %w", manifest.Name, err)
		}
		if len(paths) > 0 {
			prep.collectFiles = append([]string(nil), paths...)
		}
	}

	needsCredential := manifest.UsesCredentials &&
		(strings.TrimSpace(credentialRef) != "" || argvUsesCredentialPlaceholder(argv))
	if needsCredential {
		resolver := e.effectiveCredentialResolver()
		if preparer, ok := resolver.(CredentialPreparer); ok {
			prepared, err := preparer.Prepare(ctx, CredentialPrepareInput{
				EngagementID:              engagementID,
				RunID:                     inv.RunID,
				NodeID:                    inv.NodeID,
				SessionID:                 sessionID,
				InvocationID:              inv.ID,
				Purpose:                   manifest.Name,
				CredentialRef:             credentialRef,
				KeyCredentialRef:          credentialRefFieldValue(argsObj, "key_credential_ref"),
				CertPasswordCredentialRef: credentialRefFieldValue(argsObj, "cert_password_credential_ref"),
				BaseRedactor:              e.Redactor,
			})
			if err != nil {
				return nil, err
			}
			if materialIsEmpty(prepared.Material) {
				return nil, credentialUnavailable("credential_material_empty")
			}
			if err := validateCredentialFiles(prepared.Material.Files); err != nil {
				return nil, err
			}
			if err := checkCredentialRequirements(prepared.Material, argv); err != nil {
				return nil, err
			}
			if err := validateCredentialStagingFiles(prepared.Files); err != nil {
				return nil, err
			}
			material := prepared.Material
			prep.credential = &material
			prep.credentialFiles = cloneByteMap(prepared.Files)
			prep.credentialEnv = cloneStringMap(prepared.Env)
			prep.credentialRedactor = prepared.Redactor
			prep.credentialPrepared = true
		} else {
			material, err := resolveCredentialMaterial(ctx, resolver, engagementID, credentialRef, argv)
			if err != nil {
				return nil, err
			}
			var files map[string][]byte
			if manifest.Name == "exfil_send" {
				files, err = stageExfilSMBCredentialFile(material)
			} else {
				files, err = stageCredentialFiles(material)
			}
			if err != nil {
				return nil, err
			}
			prep.credential = &material
			prep.credentialFiles = files
		}
	} else if argvUsesCredentialPlaceholder(argv) {
		return nil, fmt.Errorf("%w: credential placeholders require uses_credentials manifest", ErrCredentialUnavailable)
	}
	if manifest.Name == "impacket_action" && credentialRefFieldValue(argsObj, "auth_kind") == "ccache" {
		if prep.credential == nil || len(prep.credential.Files["ccache"]) == 0 {
			return nil, credentialUnavailable("ccache_credential_required")
		}
	}
	return prep, nil
}

func credentialRefFieldValue(argsObj map[string]any, field string) string {
	value, _ := argsObj[field].(string)
	return strings.TrimSpace(value)
}

func isCLIScanTool(name string) bool {
	switch name {
	case "osv_scanner", "trivy_scan", "vulnx_scan":
		return true
	}
	return false
}

func isSourceArchiveScanTool(name string) bool {
	switch name {
	case "gitleaks_scan", "trufflehog_scan":
		return true
	}
	return false
}

func hasNonEmptyStringArg(argsObj map[string]any, key string) bool {
	value, ok := argsObj[key].(string)
	return ok && strings.TrimSpace(value) != ""
}

// validateRawInputDestination enforces the toolcatalog raw_input_path
// contract defensively before staging bytes: one fixed safe filename directly
// under /work/input with no traversal, drive, backslash or control characters.
func validateRawInputDestination(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || len(raw) > 255 || strings.ContainsAny(raw, "\x00\r\n\\:") {
		return "", errors.New("toolexec: raw input path must be a clean /work/input/<filename> path")
	}
	cleaned := path.Clean(raw)
	if cleaned != raw || !strings.HasPrefix(cleaned, workInputFile+"/") || strings.Contains(cleaned, "..") {
		return "", errors.New("toolexec: raw input path must be a clean /work/input/<filename> path without traversal")
	}
	filename := strings.TrimPrefix(cleaned, workInputFile+"/")
	if filename == "" || strings.Contains(filename, "/") {
		return "", errors.New("toolexec: raw input path must name one fixed file directly under /work/input")
	}
	for _, r := range filename {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return "", fmt.Errorf("toolexec: raw input filename contains unsupported character %q", r)
		}
	}
	return cleaned, nil
}

type gatedBashInput struct {
	ID     string
	Name   string
	SHA256 string
	Size   int64
	Data   []byte
}

// resolveGatedBashInputArtifact validates and reads an optional run-owned input
// artifact for gated_bash staging. It returns nil when no input artifact args
// are present. Ownership is fail-closed: the artifact must belong to the
// current run and that run must belong to the current engagement.
func (e *Executor) resolveGatedBashInputArtifact(ctx context.Context, req ExecuteRequest, argsObj map[string]any) (*gatedBashInput, error) {
	rawID, hasID := argsObj["input_artifact_id"]
	rawName, hasName := argsObj["input_name"]
	if !hasID && !hasName {
		return nil, nil
	}
	if hasID != hasName {
		return nil, errors.New("gated_bash input_artifact_id and input_name must be provided together")
	}
	artifactID, ok := rawID.(string)
	if !ok || argvgate.ValidateInputArtifactID(artifactID) != nil {
		return nil, errors.New("gated_bash input_artifact_id is invalid")
	}
	inputName, ok := rawName.(string)
	if !ok || argvgate.ValidateInputArtifactName(inputName) != nil {
		return nil, errors.New("gated_bash input_name is invalid")
	}
	if strings.TrimSpace(req.RunID) == "" || strings.TrimSpace(req.Engagement.ID) == "" {
		return nil, errors.New("gated_bash input artifact requires run and engagement context")
	}
	data, rec, err := e.Artifacts.Read(ctx, artifactID, maxGatedBashInputArtifactBytes)
	if err != nil {
		return nil, fmt.Errorf("gated_bash load input artifact %q: %w", artifactID, err)
	}
	if rec == nil || rec.RunID == "" {
		return nil, fmt.Errorf("gated_bash input artifact %q metadata is missing", artifactID)
	}
	if rec.RunID != req.RunID {
		return nil, fmt.Errorf("gated_bash input artifact %q does not belong to this run", artifactID)
	}
	run, err := e.Store.GetRun(ctx, rec.RunID)
	if err != nil || run == nil {
		return nil, fmt.Errorf("gated_bash input artifact %q run ownership cannot be verified", artifactID)
	}
	if run.EngagementID != req.Engagement.ID {
		return nil, fmt.Errorf("gated_bash input artifact %q run does not belong to this engagement", artifactID)
	}
	if rec.Size <= 0 || rec.Size > maxGatedBashInputArtifactBytes || int64(len(data)) != rec.Size {
		return nil, fmt.Errorf("gated_bash input artifact %q is empty or exceeds %d bytes", artifactID, maxGatedBashInputArtifactBytes)
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	if rec.SHA256 == "" || rec.SHA256 != sha {
		return nil, fmt.Errorf("gated_bash input artifact %q hash does not match metadata", artifactID)
	}
	return &gatedBashInput{
		ID:     artifactID,
		Name:   inputName,
		SHA256: sha,
		Size:   rec.Size,
		Data:   data,
	}, nil
}

// prepareRawInput stages one bounded raw input_artifact_id byte-for-byte to the
// manifest-declared fixed read-only path without archive extraction.
func (e *Executor) prepareRawInput(ctx context.Context, argsObj map[string]any, rawPath string) (map[string][]byte, error) {
	destination, err := validateRawInputDestination(rawPath)
	if err != nil {
		return nil, err
	}
	artifactID, ok := argsObj["input_artifact_id"].(string)
	if !ok || strings.TrimSpace(artifactID) == "" || artifactID != strings.TrimSpace(artifactID) {
		return nil, errors.New("toolexec: input_artifact_id is required")
	}
	data, rec, err := e.Artifacts.Read(ctx, artifactID, maxRawInputArtifactBytes)
	if err != nil {
		return nil, fmt.Errorf("toolexec: load raw input artifact %q: %w", artifactID, err)
	}
	if rec == nil {
		return nil, fmt.Errorf("toolexec: raw input artifact %q metadata is missing", artifactID)
	}
	if rec.Size <= 0 || len(data) == 0 {
		return nil, fmt.Errorf("toolexec: input artifact %q is empty", artifactID)
	}
	if rec.Size > maxRawInputArtifactBytes || int64(len(data)) != rec.Size {
		return nil, fmt.Errorf("toolexec: input artifact %q exceeds %d bytes", artifactID, maxRawInputArtifactBytes)
	}
	return map[string][]byte{destination: data}, nil
}

func (e *Executor) prepareSourceArchiveInput(ctx context.Context, argsObj map[string]any) (map[string][]byte, error) {
	artifactID, ok := argsObj["input_artifact_id"].(string)
	if !ok || strings.TrimSpace(artifactID) == "" {
		return nil, errors.New("toolexec: input_artifact_id is required")
	}
	data, rec, err := e.Artifacts.Read(ctx, artifactID, maxSourceArchiveBytes)
	if err != nil {
		return nil, fmt.Errorf("toolexec: load input artifact %q: %w", artifactID, err)
	}
	if rec.Size > maxSourceArchiveBytes || int64(len(data)) != rec.Size {
		return nil, fmt.Errorf("toolexec: input artifact %q exceeds %d bytes", artifactID, maxSourceArchiveBytes)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("toolexec: input artifact %q is empty", artifactID)
	}
	files, err := ExtractSourceArchive(data)
	if err != nil {
		return nil, fmt.Errorf("toolexec: extract source archive artifact %q: %w", artifactID, err)
	}
	readOnly := make(map[string][]byte, len(files))
	for rel, content := range files {
		readOnly[workInputFile+"/"+rel] = content
	}
	return readOnly, nil
}

const maxProxifyRequestArtifactSize = 64 << 10

func (e *Executor) prepareProxifyInput(ctx context.Context, argsObj map[string]any) (map[string][]byte, error) {
	artifactID, ok := argsObj["input_artifact_id"].(string)
	if !ok || strings.TrimSpace(artifactID) == "" {
		return nil, errors.New("toolexec: input_artifact_id is required")
	}
	data, rec, err := e.Artifacts.Read(ctx, artifactID, maxProxifyRequestArtifactSize)
	if err != nil {
		return nil, fmt.Errorf("toolexec: load input artifact %q: %w", artifactID, err)
	}
	if rec.Size > maxProxifyRequestArtifactSize || int64(len(data)) != rec.Size {
		return nil, fmt.Errorf("toolexec: input artifact %q exceeds %d bytes", artifactID, maxProxifyRequestArtifactSize)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("toolexec: input artifact %q is empty", artifactID)
	}
	return map[string][]byte{workInputFile + "/request.txt": data}, nil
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
	cloud := make(map[string]rtguard.EngagementGuard, len(e.knownCloud))
	for id, knownGuard := range e.knownCloud {
		cloud[id] = knownGuard
	}
	cloudOSINT := make(map[string]rtguard.EngagementGuard, len(e.knownCloudOSINT))
	for id, knownGuard := range e.knownCloudOSINT {
		cloudOSINT[id] = knownGuard
	}
	snapshot := rtguard.PolicySnapshot{
		Version: nextVersion, Engagements: engagements, Research: research,
		Cloud: cloud, CloudOSINT: cloudOSINT,
	}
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
	cloud := make(map[string]rtguard.EngagementGuard, len(e.knownCloud))
	for id, knownGuard := range e.knownCloud {
		cloud[id] = knownGuard
	}
	cloudOSINT := make(map[string]rtguard.EngagementGuard, len(e.knownCloudOSINT))
	for id, knownGuard := range e.knownCloudOSINT {
		cloudOSINT[id] = knownGuard
	}
	snapshot := rtguard.PolicySnapshot{
		Version: nextVersion, Engagements: engagements, Research: research,
		Cloud: cloud, CloudOSINT: cloudOSINT,
	}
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

func redactToolRunResult(result sandbox.ToolRunResult, redactor intel.Redactor) sandbox.ToolRunResult {
	out := result
	out.Stdout = redactBytes(redactor, result.Stdout)
	out.Stderr = redactBytes(redactor, result.Stderr)
	if result.CollectedFiles != nil {
		out.CollectedFiles = make([]sandbox.CollectedFile, len(result.CollectedFiles))
		for i, f := range result.CollectedFiles {
			out.CollectedFiles[i] = sandbox.CollectedFile{
				Path: f.Path,
				Data: redactBytes(redactor, f.Data),
			}
		}
	}
	return out
}

func collectedArtifactName(collectPath string) string {
	rel := strings.TrimPrefix(collectPath, "/work/out/")
	if rel == collectPath || rel == "" {
		rel = path.Base(collectPath)
	}
	return strings.TrimLeft(rel, "/")
}

func mediaTypeForCollectedFile(collectPath string) string {
	switch strings.ToLower(path.Ext(collectPath)) {
	case ".json", ".jsonl":
		return "application/json"
	case ".png":
		return "image/png"
	case ".zip":
		return "application/zip"
	case ".gz":
		return "application/gzip"
	case ".xml":
		return "application/xml"
	case ".html", ".htm":
		return "text/html"
	default:
		return "text/plain"
	}
}

// collectedFilesForArtifact prevents raw Certipy JSON from being persisted.
// Certipy output can carry certificate/private-key/ccache material that the
// parser strips; store only the normalized sanitized JSON form. BloodHound and
// other tools keep their existing raw bounded/redacted collected artifacts.
func collectedFilesForArtifact(toolName string, files []sandbox.CollectedFile, redactor intel.Redactor) ([]sandbox.CollectedFile, error) {
	if toolName != "certipy_action" || len(files) == 0 {
		return files, nil
	}
	parsed, err := ParseToolOutputFilesWithRedactor(toolName, files, redactor)
	if err != nil {
		if errors.Is(err, ErrOutputTooLarge) {
			return nil, fmt.Errorf("toolexec: certipy_action output_too_large: %w", err)
		}
		return nil, nil
	}
	if parsed == nil {
		return nil, nil
	}
	encoded, err := marshalJSONNoEscape(parsed)
	if err != nil {
		return nil, fmt.Errorf("toolexec: encode sanitized certipy artifact: %w", err)
	}
	return []sandbox.CollectedFile{{
		Path: "/work/out/certipy_sanitized.json",
		Data: encoded,
	}}, nil
}

func (e *Executor) attachRunArtifacts(
	ctx context.Context,
	inv *domain.ToolInvocation,
	toolName string,
	result sandbox.ToolRunResult,
	redactor intel.Redactor,
) ([]domain.Artifact, error) {
	created := make([]domain.Artifact, 0, 2+len(result.CollectedFiles))
	collected, err := collectedFilesForArtifact(toolName, result.CollectedFiles, redactor)
	if err != nil {
		return created, err
	}
	stdout := redactBytes(redactor, result.Stdout)
	if toolName == "netexec_action" {
		// NetExec auth lines must reach the whitelisting parser intact; its
		// normalized output is parsed and post-redacted below.
		stdout = result.Stdout
	}
	// trufflehog's raw JSONL carries Raw/RawV2/SecretParts fields whose secret
	// values generic pattern redaction cannot reliably mask. Store only the
	// parser-normalized (metadata + [REDACTED]) form for its stdout artifact.
	// NetExec prints attempted credential secrets in its status lines; store
	// only the normalized, whitelisted form as well.
	if (toolName == "trufflehog_scan" || toolName == "netexec_action") && len(stdout) > 0 {
		if parserName := outputParserForTool(toolName); parserName != "" {
			if normalized, ok := ParseToolOutputWithRedactor(parserName, stdout, parsedOutputDefaultMaxBytes, redactor); ok {
				stdout = []byte(normalized)
			} else {
				stdout = nil
			}
		}
	}
	if len(stdout) > 0 {
		art, err := e.Artifacts.Put(ctx, inv.RunID, "tool:"+toolName, domain.ArtifactUntrusted, "text/plain", stdout)
		if err != nil {
			return created, fmt.Errorf("toolexec: store stdout artifact: %w", err)
		}
		created = append(created, *art)
		inv.StdoutArtifactID = art.ID
	}
	stderr := redactBytes(redactor, result.Stderr)
	if len(stderr) > 0 {
		art, err := e.Artifacts.Put(ctx, inv.RunID, "tool:"+toolName, domain.ArtifactUntrusted, "text/plain", stderr)
		if err != nil {
			return created, fmt.Errorf("toolexec: store stderr artifact: %w", err)
		}
		created = append(created, *art)
		inv.StderrArtifactID = art.ID
	}
	for _, file := range collected {
		data := redactBytes(redactor, file.Data)
		provenance := "tool:" + toolName + ":out:" + collectedArtifactName(file.Path)
		art, err := e.Artifacts.Put(ctx, inv.RunID, provenance, domain.ArtifactUntrusted, mediaTypeForCollectedFile(file.Path), data)
		if err != nil {
			return created, fmt.Errorf("toolexec: store collected file artifact %q: %w", file.Path, err)
		}
		created = append(created, *art)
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
	return e.formatOutputWithRedactor(ctx, runID, toolName, argsObj, result, inv, nil)
}

func (e *Executor) formatOutputWithRedactor(
	ctx context.Context,
	runID string,
	toolName string,
	argsObj map[string]any,
	result sandbox.ToolRunResult,
	inv *domain.ToolInvocation,
	redactor intel.Redactor,
) (string, []domain.Artifact, error) {
	maxBytes := parsedOutputDefaultMaxBytes
	if m, ok := e.manifestLookup(toolName); ok && m.MaxOutputBytes > 0 && m.MaxOutputBytes < maxBytes {
		maxBytes = m.MaxOutputBytes
	}
	// Fallback snippets are sanitized after redaction so a secret crossing the
	// snippet boundary cannot leak a truncated prefix.
	fallbackResult := redactToolRunResult(result, redactor)
	if _, ok := lookupFileParser(toolName); ok && len(result.CollectedFiles) > 0 && result.ExitCode == 0 {
		prepared := redactCollectedFiles(result.CollectedFiles, redactor)
		parsed, err := ParseToolOutputFilesWithRedactor(toolName, prepared, redactor)
		if err != nil {
			if errors.Is(err, ErrOutputTooLarge) {
				return "", nil, fmt.Errorf("toolexec: %s output_too_large: %w", toolName, err)
			}
		} else if parsed != nil {
			if encoded, merr := marshalJSONNoEscape(parsed); merr == nil {
				out := redactString(redactor, string(encoded))
				if len(out) > maxBytes {
					if json.Valid([]byte(out)) {
						out = boundedPartialJSON(toolName, out, maxBytes)
					} else {
						out = truncateUTF8Bytes(out, maxBytes)
					}
				}
				return out, nil, nil
			}
		}
	}
	if parserName := outputParserForToolWithArgs(toolName, argsObj); parserName != "" {
		if result.ExitCode == 0 {
			if out, ok := ParseToolOutputWithRedactor(parserName, parserInputForTool(parserName, result), maxBytes, redactor); ok {
				if parserName == "dig-axfr" {
					out = enrichDigAXFROutput(out, argsObj)
				}
				return redactString(redactor, out), nil, nil
			}
		}
		out := artifacts.SanitizeSnippet(fallbackResult.Stdout, snippetMaxChars)
		if len(bytes.TrimSpace(fallbackResult.Stderr)) > 0 {
			out += "\n" + artifacts.SanitizeSnippet(fallbackResult.Stderr, snippetMaxChars)
		}
		return redactString(redactor, fmt.Sprintf("exit_code: %d\n%s", result.ExitCode, out)), nil, nil
	}
	switch toolName {
	case "http_fetch":
		if parsed, ok := parseHTTPFetchOutput(result.Stdout); ok {
			rawURL, _ := argsObj["url"].(string)
			bodyBytes := redactBytes(redactor, []byte(parsed.Body))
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
			return redactString(redactor, output), []domain.Artifact{*bodyArt}, nil
		}
		raw := result.Stdout
		if len(bytes.TrimSpace(raw)) == 0 {
			raw = result.Stderr
		}
		return redactString(redactor, artifacts.SanitizeSnippet(raw, snippetMaxChars)), nil, nil
	case "poc_runner":
		output := fmt.Sprintf(
			"exit_code: %d\n\nstdout:\n%s\n\nstderr:\n%s",
			result.ExitCode,
			artifacts.SanitizeSnippet(fallbackResult.Stdout, snippetMaxChars),
			artifacts.SanitizeSnippet(fallbackResult.Stderr, snippetMaxChars),
		)
		return redactString(redactor, output), nil, nil
	default:
		out := artifacts.SanitizeSnippet(fallbackResult.Stdout, snippetMaxChars)
		if len(bytes.TrimSpace(fallbackResult.Stderr)) > 0 {
			out += "\n" + artifacts.SanitizeSnippet(fallbackResult.Stderr, snippetMaxChars)
		}
		return redactString(redactor, fmt.Sprintf("exit_code: %d\n%s", result.ExitCode, out)), nil, nil
	}
}

// parserInputForTool selects parser input bytes. BloodHound.py 1.9.0 writes
// its INFO summary and Found counts to stderr (not stdout), so the
// bloodhound-summary parser consumes combined stdout/stderr; JSON-based
// parsers continue to see stdout only so stderr warnings cannot corrupt strict
// JSON parsing.
func parserInputForTool(parserName string, result sandbox.ToolRunResult) []byte {
	if parserName == "impacket-spns" {
		for _, file := range result.CollectedFiles {
			if file.Path == "/work/out/spns.txt" {
				return file.Data
			}
		}
		return result.Stdout
	}
	if parserName != "bloodhound-summary" {
		return result.Stdout
	}
	stdout := bytes.TrimSpace(result.Stdout)
	stderr := bytes.TrimSpace(result.Stderr)
	switch {
	case len(stdout) == 0:
		return result.Stderr
	case len(stderr) == 0:
		return result.Stdout
	default:
		combined := make([]byte, 0, len(stdout)+1+len(stderr))
		combined = append(combined, stdout...)
		combined = append(combined, '\n')
		combined = append(combined, stderr...)
		return combined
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
		if manifest, ok := lookupManifest(toolName); ok && isReconScopeTool(manifest.Name) {
			rec, err := checkReconScope(manifest, matcher, argsObj)
			if err != nil {
				return "", err
			}
			record = rec
		} else {
			record.Allowed = true
			record.Reason = "scope enforced by rtguard at egress"
			record.DelegatedToGuard = true
		}
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return "", fmt.Errorf("toolexec: encode scope check: %w", err)
	}
	return string(encoded), nil
}

type proposedAction struct {
	Tool                   string                  `json:"tool"`
	Args                   json.RawMessage         `json:"args"`
	NormalizedArgv         []string                `json:"normalized_argv,omitempty"`
	Argv                   []string                `json:"argv,omitempty"`
	Image                  string                  `json:"image"`
	ImageID                string                  `json:"image_id"`
	ScopeRuleCount         int                     `json:"scope_rule_count"`
	NetworkMode            string                  `json:"network_mode,omitempty"`
	Risk                   string                  `json:"risk,omitempty"`
	Class                  string                  `json:"class,omitempty"`
	ActionClass            string                  `json:"action_class,omitempty"`
	ApprovalClass          string                  `json:"approval_class,omitempty"`
	ActionKey              string                  `json:"action_key,omitempty"`
	LabProfile             string                  `json:"lab_profile,omitempty"`
	LabOnly                bool                    `json:"lab_only,omitempty"`
	RequiresApproval       bool                    `json:"requires_approval,omitempty"`
	CredentialScope        []map[string]any        `json:"credential_scope,omitempty"`
	L3Policy               json.RawMessage         `json:"l3_policy,omitempty"`
	EffectiveL3Caps        *l3policy.RateCaps      `json:"effective_l3_caps,omitempty"`
	ResolvedIPs            []string                `json:"resolved_ips,omitempty"`
	MatchedScopeRuleIDs    []string                `json:"matched_scope_rule_ids,omitempty"`
	GatewayProtocols       []string                `json:"gateway_protocols,omitempty"`
	ArgvGatePlanSHA256     string                  `json:"argv_gate_plan_sha256,omitempty"`
	ArgvGatePlan           json.RawMessage         `json:"argv_gate_plan,omitempty"`
	SandboxLimits          *effectiveSandboxLimits `json:"sandbox_limits,omitempty"`
	CloudProvider          string                  `json:"cloud_provider,omitempty"`
	CloudProviderAccountID string                  `json:"cloud_provider_account_id,omitempty"`
	CloudAccountID         string                  `json:"cloud_account_id,omitempty"`
	Region                 string                  `json:"region,omitempty"`
	Regions                []string                `json:"regions,omitempty"`
	Endpoint               string                  `json:"endpoint,omitempty"`
	CredentialRef          string                  `json:"credential_ref,omitempty"`
	CredentialType         string                  `json:"credential_type,omitempty"`
	CredentialVersion      string                  `json:"credential_version,omitempty"`
	CredentialUpdatedAt    string                  `json:"credential_updated_at,omitempty"`
	CredentialMasked       string                  `json:"credential_masked,omitempty"`
	CredentialSecretSet    bool                    `json:"credential_secret_set,omitempty"`
	SecretMasked           string                  `json:"secret_masked,omitempty"`
	SecretSet              bool                    `json:"secret_set,omitempty"`
	CloudRatePolicy        *domain.CloudRatePolicy `json:"cloud_rate_policy,omitempty"`
	ProxyHosts             []string                `json:"proxy_hosts,omitempty"`
	Prepared               *preparedBinding        `json:"prepared,omitempty"`
}

func marshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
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

func computeInvocationHash(engagementID string, manifest toolcatalog.Manifest, canonicalArgs string, argsObj map[string]any, effective toolcatalog.EffectivePolicy, sortedScopeRulesJSON, imageID string, l3PolicyJSON json.RawMessage, gatePlans ...*argvgate.GateResult) (string, error) {
	return computeInvocationHashPrepared(engagementID, manifest, canonicalArgs, argsObj, effective, sortedScopeRulesJSON, imageID, l3PolicyJSON, "", gatePlans...)
}

func computeInvocationHashPrepared(engagementID string, manifest toolcatalog.Manifest, canonicalArgs string, argsObj map[string]any, effective toolcatalog.EffectivePolicy, sortedScopeRulesJSON, imageID string, l3PolicyJSON json.RawMessage, preparedHash string, gatePlans ...*argvgate.GateResult) (string, error) {
	var gatePlan *argvgate.GateResult
	if len(gatePlans) > 0 {
		gatePlan = gatePlans[0]
	}
	extra := map[string]string{}
	if sortedScopeRulesJSON != "" {
		extra["scope_rules"] = sortedScopeRulesJSON
	}
	if gatePlan != nil {
		extra["argv_gate_plan_sha256"] = gatePlan.SHA256
		extra["argv_gate_plan"] = string(gatePlan.CanonicalJSON)
	}
	if preparedHash != "" {
		extra["prepared_sha256"] = preparedHash
	}
	credentialScope := ""
	if ref, ok := argsObj["credential_ref"].(string); ok {
		credentialScope = ref
	}
	accountScope := ""
	if acct, ok := argsObj["cloud_account_id"].(string); ok {
		accountScope = acct
	}
	var actionRefs []string
	if action, ok := argsObj["action"].(string); ok && strings.TrimSpace(action) != "" {
		actionRefs = []string{action}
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
		AccountScope:    accountScope,
		ActionRefs:      actionRefs,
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
	return e.appendGatewayEventRedacted(ctx, req, inv, kind, payload, nil)
}

func sanitizeEventPayload(redactor intel.Redactor, encoded []byte) string {
	if redactor != nil {
		return redactor.RedactString(string(encoded))
	}
	return intel.RedactSecrets(string(encoded), nil)
}

func (e *Executor) appendGatewayEventRedacted(
	ctx context.Context,
	req ExecuteRequest,
	inv *domain.ToolInvocation,
	kind string,
	payload any,
	redactor intel.Redactor,
) error {
	if e.Store == nil {
		return errors.New("toolexec: store is not configured")
	}
	encoded, err := marshalJSONNoEscape(payload)
	if err != nil {
		return err
	}
	payloadJSON := sanitizeEventPayload(redactor, encoded)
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
		PayloadJSON: payloadJSON,
	})
	if err != nil {
		return fmt.Errorf("toolexec: append %s event: %w", kind, err)
	}
	return nil
}

func (e *Executor) appendAuditFailureEvent(ctx context.Context, req ExecuteRequest, inv *domain.ToolInvocation, toolName string, cause error, redactor intel.Redactor) {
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
	_ = e.appendGatewayEventRedacted(eventCtx, req, inv, "l3_audit_read_failed", payload, redactor)
}

func (e *Executor) drainGatewayAudit(ctx context.Context, req ExecuteRequest, inv *domain.ToolInvocation, toolName string, redactor intel.Redactor) error {
	if e.AuditStore == nil || e.NetAudit == nil {
		err := errors.New("rtnet audit interfaces are not configured")
		e.appendAuditFailureEvent(ctx, req, inv, toolName, err, redactor)
		return err
	}
	lockAny, _ := e.auditLocks.LoadOrStore(req.Engagement.ID, &sync.Mutex{})
	lock := lockAny.(*sync.Mutex)
	lock.Lock()
	defer lock.Unlock()

	cursor, err := e.AuditStore.GetRTNetAuditCursor(ctx, req.Engagement.ID)
	if err != nil {
		wrapped := fmt.Errorf("toolexec: load rtnet audit cursor for %s: %w", req.Engagement.ID, err)
		e.appendAuditFailureEvent(ctx, req, inv, toolName, wrapped, redactor)
		return wrapped
	}
	entries, nextSeq, err := e.NetAudit.AuditSince(ctx, cursor)
	if err != nil {
		wrapped := fmt.Errorf("toolexec: read rtnet audit entries for %s: %w", req.Engagement.ID, err)
		e.appendAuditFailureEvent(ctx, req, inv, toolName, wrapped, redactor)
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
			e.appendAuditFailureEvent(ctx, req, inv, toolName, wrapped, redactor)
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
			PayloadJSON: sanitizeEventPayload(redactor, payload),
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
		e.appendAuditFailureEvent(ctx, req, inv, toolName, wrapped, redactor)
		return wrapped
	}
	return nil
}
