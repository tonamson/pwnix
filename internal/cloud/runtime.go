package cloud

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/ratelimit"
	"pwnix/internal/rtguard"
	"pwnix/internal/runtime"
	"pwnix/internal/sandbox"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Broker is the cloud broker surface consumed by the cloud runtime and
// cleanup executor. *cloudbroker.Broker satisfies it.
type Broker interface {
	ValidateMaterialize(ctx context.Context, input cloudbroker.MaterializeInput) (*cloudbroker.MaterializePreview, error)
	Materialize(ctx context.Context, input cloudbroker.MaterializeInput) (*cloudbroker.CloudMaterial, error)
	ResolveScope(ctx context.Context, engagementID, credentialRef, provider string) (cloudbroker.Scope, error)
}

// CleanupBroker adds cleanup-scope materialization without interactive
// step-up approval. *cloudbroker.Broker satisfies it.
type CleanupBroker interface {
	MaterializeForCleanup(ctx context.Context, input cloudbroker.MaterializeInput) (*cloudbroker.CloudMaterial, error)
}

// CloudRunner is the M7 hardened cloud tool runner reused for post-start
// secret injection, output capture and guaranteed container cleanup.
type CloudRunner interface {
	EnsureCloudNetwork(ctx context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error)
	RunCloudTool(ctx context.Context, spec sandbox.CloudToolRunSpec) (sandbox.ToolRunResult, error)
}

// GuardPusher publishes the rtguard cloud policy/allowlist snapshot before a
// cloud tool run. *rtguard.AdminClient satisfies it.
type GuardPusher interface {
	PushPolicy(ctx context.Context, snapshot rtguard.PolicySnapshot) (int64, error)
}

// RunInput is one cloud tool execution through the cloud runtime adapter.
type RunInput struct {
	EngagementID   string
	RunID          string
	NodeID         string
	InvocationID   string
	Tool           string
	CredentialRef  string
	CloudAccountID string
	Provider       domain.CloudProvider
	Region         string
	Account        string
	Write          bool
	ActionKey      string
	ImageRef       string
	ImageDigest    string
	NetworkMode    string
	SegmentID      string
	ArgsJSON       []byte
	ApprovalID     string
	ApprovalHash   string
	Cmd            []string
	CollectFiles   []string
	MaxOutputBytes int64
	Timeout        time.Duration
	Limits         *sandbox.EffectiveLimits
	LabProfile     string
	LabOnly        bool
}

// RunResult is the redacted outcome of a cloud runtime execution. It never
// carries secret material or materialized file contents.
type RunResult struct {
	ContainerID    string
	ExitCode       int
	Stdout         []byte
	Stderr         []byte
	Truncated      bool
	CollectedFiles []sandbox.CollectedFile
	Duration       time.Duration
	CredentialRef  string
	Provider       string
	Account        string
	Region         string
	Endpoint       string
}

// Runtime adapts cloud tool execution to the U1 runtime KindCloud contract /
// M7 hardened cloud runner with vault-backed broker materialization and caps.
type Runtime struct {
	Store       *store.Store
	Broker      Broker
	Runner      CloudRunner
	Guard       GuardPusher
	Provider    runtime.RuntimeProvider
	Redactor    *vault.Redactor
	Caps        *policy.CapTracker
	Now         func() time.Time
	ProxySecret func(engagementID string) string

	mu              sync.Mutex
	known           map[string]rtguard.EngagementGuard
	knownResearch   map[string]rtguard.EngagementGuard
	knownCloud      map[string]rtguard.EngagementGuard
	knownCloudOSINT map[string]rtguard.EngagementGuard
	version         int64
}

func (r *Runtime) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

// Run validates cloud scope, enforces caps/approval, materializes vault
// credentials transiently, executes the fixed wrapper via the M7 cloud runner
// and returns redacted output. Missing broker/scope/caps/runner fail closed.
func (r *Runtime) Run(ctx context.Context, in RunInput) (*RunResult, error) {
	if r == nil || r.Store == nil {
		return nil, errors.New("cloud: store is not configured")
	}
	if r.Broker == nil {
		return nil, errors.New("cloud: cloud broker is not configured")
	}
	if r.Runner == nil {
		return nil, errors.New("cloud: cloud runner is not configured")
	}
	if r.Guard == nil {
		return nil, errors.New("cloud: guard policy pusher is not configured")
	}
	if r.ProxySecret == nil {
		return nil, errors.New("cloud: proxy secret provider is not configured")
	}
	if strings.TrimSpace(in.EngagementID) == "" || strings.TrimSpace(in.CredentialRef) == "" {
		return nil, errors.New("cloud: engagement_id and credential_ref are required")
	}
	if len(in.Cmd) == 0 || strings.TrimSpace(in.Cmd[0]) == "" {
		return nil, errors.New("cloud: fixed wrapper command is required")
	}
	imageRef := strings.TrimSpace(in.ImageRef)
	if imageRef == "" {
		imageRef = "pwnix-cloud-tools:local"
	}
	proxySecret := strings.TrimSpace(r.ProxySecret(in.EngagementID))
	if proxySecret == "" {
		return nil, errors.New("cloud: proxy secret is unavailable")
	}
	matInput := cloudbroker.MaterializeInput{
		EngagementID:   in.EngagementID,
		RunID:          in.RunID,
		NodeID:         in.NodeID,
		InvocationID:   in.InvocationID,
		CredentialRef:  in.CredentialRef,
		CloudAccountID: in.CloudAccountID,
		Provider:       in.Provider,
		Write:          in.Write,
		Region:         in.Region,
		Account:        in.Account,
		Tool:           in.Tool,
		ActionKey:      in.ActionKey,
		ImageRef:       imageRef,
		ImageDigest:    in.ImageDigest,
		NetworkMode:    in.NetworkMode,
		SegmentID:      in.SegmentID,
		LabProfile:     in.LabProfile,
		LabOnly:        in.LabOnly,
		ArgsJSON:       in.ArgsJSON,
		ApprovalID:     in.ApprovalID,
		ApprovalHash:   in.ApprovalHash,
	}
	// Preview/validate scope before any approval/cap/decrypt side effect.
	preview, err := r.Broker.ValidateMaterialize(ctx, matInput)
	if err != nil {
		return nil, err
	}
	if preview == nil {
		return nil, errors.New("cloud: broker returned no scope preview")
	}
	// Validate every approval binding/lifecycle field before touching caps.
	// The broker Materialize call still performs the atomic single-use
	// consume immediately before decryption.
	if strings.TrimSpace(matInput.ApprovalID) != "" {
		appr, aerr := r.Store.GetApproval(ctx, strings.TrimSpace(matInput.ApprovalID))
		if aerr != nil {
			if errors.Is(aerr, store.ErrNotFound) {
				return nil, fmt.Errorf("%w: approval not found", store.ErrApprovalInvalid)
			}
			return nil, fmt.Errorf("%w: load approval", store.ErrApprovalInvalid)
		}
		if appr == nil {
			return nil, fmt.Errorf("%w: approval not found", store.ErrApprovalInvalid)
		}
		if !appr.ConsumedAt.IsZero() || strings.TrimSpace(appr.ConsumedRef) != "" {
			return nil, store.ErrApprovalConsumed
		}
		switch appr.Status {
		case domain.ApprovalApproved:
		case domain.ApprovalExpired:
			return nil, store.ErrApprovalExpired
		default:
			return nil, store.ErrApprovalInvalid
		}
		if !appr.ExpiresAt.IsZero() && !appr.ExpiresAt.After(r.now()) {
			return nil, store.ErrApprovalExpired
		}
		if appr.ApprovalKind != domain.ApprovalKindCloudAction ||
			appr.EngagementID != in.EngagementID || appr.RunID != in.RunID || appr.NodeID != in.NodeID {
			return nil, store.ErrApprovalInvalid
		}
		if preview.ApprovalHash == "" || appr.InvocationHash != preview.ApprovalHash ||
			strings.TrimSpace(matInput.ApprovalHash) != preview.ApprovalHash {
			return nil, store.ErrApprovalHashMismatch
		}
	}
	// Caps before side effect: check all usage caps (time/tokens/counters) and
	// increment actions + cloud_resources for write detonation.
	if err := CheckCloudUsageCaps(ctx, r.Store, r.Caps, in.EngagementID, in.RunID, in.NodeID); err != nil {
		return nil, err
	}
	if err := IncrementCloudActionsCap(ctx, r.Store, r.Caps, in.EngagementID, in.RunID, in.NodeID, 1); err != nil {
		return nil, err
	}
	if in.Write {
		if err := IncrementCloudResourcesCap(ctx, r.Store, r.Caps, in.EngagementID, in.RunID, in.NodeID, 1); err != nil {
			return nil, err
		}
	}
	network, err := r.Runner.EnsureCloudNetwork(ctx, in.EngagementID, proxySecret)
	if err != nil {
		return nil, fmt.Errorf("cloud: cloud network unavailable: %w", err)
	}
	proxyURL := strings.TrimSpace(network.ProxyURL)
	if proxyURL == "" {
		proxyURL = sandbox.GuardProxyURL(rtguard.CloudPrincipal(in.EngagementID), proxySecret)
	}
	scopeRules, proxyHosts, err := cloudRuntimeScopeRules(preview.Scope.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("cloud: cloud scope rules invalid: %w", err)
	}
	ratePolicy := preview.RatePolicy
	if ratePolicy.IsZero() {
		ratePolicy = domain.DefaultCloudRatePolicy()
	}
	guard := rtguard.EngagementGuard{
		ScopeRules:  scopeRules,
		ProxySecret: proxySecret,
		RateSettings: ratelimit.Settings{
			DefaultRequestsPerMinute: ratePolicy.RequestsPerMinute,
			DefaultBurst:             ratePolicy.Burst,
			DefaultMaxConcurrent:     ratePolicy.MaxConcurrent,
		},
	}
	if err := r.pushCloudGuard(ctx, in.EngagementID, guard); err != nil {
		return nil, fmt.Errorf("cloud: push cloud guard policy failed: %w", err)
	}
	mat, err := r.Broker.Materialize(ctx, matInput)
	if err != nil {
		return nil, err
	}
	if mat == nil {
		return nil, errors.New("cloud: broker returned no material")
	}
	defer mat.Zero()
	if err := validateMaterialEnv(mat); err != nil {
		return nil, err
	}
	secretFiles := make([]sandbox.CloudSecretFile, 0, len(mat.Files)+1)
	redactTokens := append([]string(nil), mat.RedactTokens...)
	redactTokens = append(redactTokens, proxyURL, proxySecret)
	for _, file := range mat.Files {
		mode := file.Mode
		if mode == 0 {
			mode = sandbox.CredentialFileMode
		}
		uid, gid := file.UID, file.GID
		if uid == 0 {
			uid = sandbox.SandboxFileUID
		}
		if gid == 0 {
			gid = sandbox.SandboxFileGID
		}
		if file.Path == sandbox.CloudProxyURLFile {
			return nil, errors.New("cloud: broker material collides with proxy-url secret file")
		}
		secretFiles = append(secretFiles, sandbox.CloudSecretFile{
			Path: file.Path,
			Data: append([]byte(nil), file.Data...),
			Mode: mode,
			UID:  uid,
			GID:  gid,
		})
		if len(file.Data) > 0 {
			redactTokens = append(redactTokens, string(file.Data))
		}
	}
	proxyFile := sandbox.CloudSecretFile{
		Path: sandbox.CloudProxyURLFile,
		Data: []byte(proxyURL),
		Mode: sandbox.CredentialFileMode,
		UID:  sandbox.SandboxFileUID,
		GID:  sandbox.SandboxFileGID,
	}
	secretFiles = append(secretFiles, proxyFile)
	redactTokens = append(redactTokens, string(proxyFile.Data))
	for i := range secretFiles {
		defer func(d []byte) {
			for j := range d {
				d[j] = 0
			}
		}(secretFiles[i].Data)
	}
	spec := sandbox.CloudToolRunSpec{
		EngagementID:     in.EngagementID,
		RunID:            in.RunID,
		NodeID:           in.NodeID,
		ToolInvocationID: in.InvocationID,
		ContainerName:    "pwnix-cloud-" + shortCloudID(in.InvocationID),
		Image:            imageRef,
		CloudNetwork:     network.Name,
		ProxyHosts:       append([]string(nil), proxyHosts...),
		Cmd:              append([]string(nil), in.Cmd...),
		SecretFiles:      secretFiles,
		Env:              copyEnv(mat.Env),
		CollectFiles:     append([]string(nil), in.CollectFiles...),
		MaxOutputBytes:   in.MaxOutputBytes,
		Timeout:          in.Timeout,
		Limits:           in.Limits,
	}
	res, runErr := r.Runner.RunCloudTool(ctx, spec)
	if runErr != nil {
		return nil, redactCloudError(runErr, redactTokens, r.Redactor)
	}
	redactor := newCloudRedactor(redactTokens, r.Redactor)
	out := &RunResult{
		ContainerID:   res.ContainerID,
		ExitCode:      res.ExitCode,
		Stdout:        redactor.redactBytes(res.Stdout),
		Stderr:        redactor.redactBytes(res.Stderr),
		Truncated:     res.Truncated,
		Duration:      res.Duration,
		CredentialRef: mat.CredentialRef,
		Provider:      string(mat.Provider),
		Account:       mat.AccountID,
		Region:        mat.Region,
		Endpoint:      mat.Endpoint,
	}
	for _, file := range res.CollectedFiles {
		out.CollectedFiles = append(out.CollectedFiles, sandbox.CollectedFile{
			Path: file.Path, Data: redactor.redactBytes(file.Data),
		})
	}
	return out, nil
}

func cloudRuntimeScopeRules(endpoint string) ([]rtguard.ScopeRule, []string, error) {
	if strings.TrimSpace(endpoint) == "" {
		return nil, nil, errors.New("cloud profile has no resolved endpoint")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" {
		return nil, nil, errors.New("cloud resolved endpoint is invalid")
	}
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if port == "" {
		if strings.EqualFold(parsed.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	if _, err := strconv.Atoi(port); err != nil {
		return nil, nil, errors.New("cloud resolved endpoint port is invalid")
	}
	rule := rtguard.ScopeRule{Type: string(domain.ScopeDomain), Value: host, Ports: port}
	if net.ParseIP(host) != nil {
		rule.Type = string(domain.ScopeIP)
	}
	return []rtguard.ScopeRule{rule}, []string{host}, nil
}

func (r *Runtime) pushCloudGuard(ctx context.Context, engagementID string, guard rtguard.EngagementGuard) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.known == nil {
		r.known = map[string]rtguard.EngagementGuard{}
	}
	if r.knownResearch == nil {
		r.knownResearch = map[string]rtguard.EngagementGuard{}
	}
	if r.knownCloud == nil {
		r.knownCloud = map[string]rtguard.EngagementGuard{}
	}
	if r.knownCloudOSINT == nil {
		r.knownCloudOSINT = map[string]rtguard.EngagementGuard{}
	}
	nextVersion := r.version + 1
	copyMap := func(in map[string]rtguard.EngagementGuard) map[string]rtguard.EngagementGuard {
		out := make(map[string]rtguard.EngagementGuard, len(in))
		for id, g := range in {
			out[id] = g
		}
		return out
	}
	engagements := copyMap(r.known)
	research := copyMap(r.knownResearch)
	cloud := copyMap(r.knownCloud)
	cloudOSINT := copyMap(r.knownCloudOSINT)
	cloud[engagementID] = guard
	snapshot := rtguard.PolicySnapshot{
		Version: nextVersion, Engagements: engagements, Research: research,
		Cloud: cloud, CloudOSINT: cloudOSINT,
	}
	returnedVersion, err := r.Guard.PushPolicy(ctx, snapshot)
	if err != nil {
		return fmt.Errorf("cloud: push guard policy snapshot: %w", err)
	}
	r.knownCloud[engagementID] = guard
	r.version = nextVersion
	if returnedVersion > r.version {
		r.version = returnedVersion
	}
	return nil
}

func shortCloudID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) > 8 {
		id = id[:8]
	}
	if id == "" {
		return "invocation"
	}
	return id
}

func copyEnv(env map[string]string) map[string]string {
	if len(env) == 0 {
		return nil
	}
	out := make(map[string]string, len(env))
	for k, v := range env {
		out[k] = v
	}
	return out
}

// validateMaterialEnv enforces that env values are non-secret paths/meta
// values and never contain secret tokens or raw credential bytes.
func validateMaterialEnv(mat *cloudbroker.CloudMaterial) error {
	if mat == nil {
		return errors.New("cloud: material is required")
	}
	allowed := map[string]func(string) bool{
		"AWS_SHARED_CREDENTIALS_FILE":    func(v string) bool { return v == sandbox.CloudRunDir+"/credentials" },
		"AWS_CONFIG_FILE":                func(v string) bool { return v == sandbox.CloudRunDir+"/config" },
		"AWS_PROFILE":                    func(v string) bool { return v == "pwnix-cloud" || v == "rt" },
		"AWS_DEFAULT_REGION":             func(v string) bool { return len(v) > 0 && len(v) <= 64 && !strings.ContainsAny(v, " \t\r\n\x00") },
		"AWS_EC2_METADATA_DISABLED":      func(v string) bool { return v == "true" },
		"AZURE_CONFIG_DIR":               func(v string) bool { return v == sandbox.CloudRunDir },
		"GOOGLE_APPLICATION_CREDENTIALS": func(v string) bool { return v == sandbox.CloudRunDir+"/gcp.json" },
		"GOOGLE_CLOUD_PROJECT":           sandbox.ValidCloudProjectID,
	}
	for k, v := range mat.Env {
		check, ok := allowed[k]
		if !ok || !check(v) {
			return fmt.Errorf("cloud: material env %q is not an allowlisted non-secret value", k)
		}
		for _, token := range mat.RedactTokens {
			if token != "" && strings.Contains(v, token) {
				return fmt.Errorf("cloud: material env %q contains secret material", k)
			}
		}
	}
	return nil
}

type cloudRedactor struct {
	tokens []string
	base   *vault.Redactor
	broker *cloudbroker.Redactor
}

func newCloudRedactor(tokens []string, base *vault.Redactor) *cloudRedactor {
	r := &cloudRedactor{base: base, broker: cloudbroker.NewRedactor(tokens)}
	for _, token := range tokens {
		if token != "" && r.base != nil {
			r.base = r.base.Clone()
			r.base.AddSecret(token)
		}
	}
	return r
}

func (r *cloudRedactor) redactString(s string) string {
	if r == nil || s == "" {
		return s
	}
	if r.broker != nil {
		s = r.broker.RedactString(s)
	}
	if r.base != nil {
		s = r.base.RedactString(s)
	}
	return s
}

func (r *cloudRedactor) redactBytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	return []byte(r.redactString(string(b)))
}

func redactCloudError(err error, tokens []string, base *vault.Redactor) error {
	if err == nil {
		return nil
	}
	r := newCloudRedactor(tokens, base)
	return errors.New(r.redactString(err.Error()))
}

// Create implements runtime.RuntimeProvider for KindCloud workloads.
func (r *Runtime) Create(ctx context.Context, spec runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	return r.CreateWorkload(ctx, spec)
}

func (r *Runtime) requireProvider() error {
	if r == nil || r.Provider == nil {
		return errors.New("cloud: runtime provider is not configured")
	}
	return nil
}

// Start starts a KindCloud workload created by CreateWorkload.
func (r *Runtime) Start(ctx context.Context, ref runtime.WorkloadRef) error {
	if err := r.requireProvider(); err != nil {
		return err
	}
	return r.Provider.Start(ctx, ref)
}

// Logs returns redacted bounded workload logs.
func (r *Runtime) Logs(ctx context.Context, ref runtime.WorkloadRef, limit int64) ([]byte, error) {
	if err := r.requireProvider(); err != nil {
		return nil, err
	}
	data, err := r.Provider.Logs(ctx, ref, limit)
	if err != nil {
		return nil, redactCloudError(err, nil, r.Redactor)
	}
	redactor := newCloudRedactor(nil, r.Redactor)
	return redactor.redactBytes(data), nil
}

// Snapshot delegates snapshot creation to the configured runtime provider.
func (r *Runtime) Snapshot(ctx context.Context, ref runtime.WorkloadRef, name string) error {
	if err := r.requireProvider(); err != nil {
		return err
	}
	return r.Provider.Snapshot(ctx, ref, name)
}

// Reset delegates snapshot reset to the configured runtime provider.
func (r *Runtime) Reset(ctx context.Context, ref runtime.WorkloadRef, snapshot string) error {
	if err := r.requireProvider(); err != nil {
		return err
	}
	return r.Provider.Reset(ctx, ref, snapshot)
}

// Stop delegates stop to the configured runtime provider.
func (r *Runtime) Stop(ctx context.Context, ref runtime.WorkloadRef, force bool) error {
	if err := r.requireProvider(); err != nil {
		return err
	}
	return r.Provider.Stop(ctx, ref, force)
}

// Stats delegates stats lookup to the configured runtime provider.
func (r *Runtime) Stats(ctx context.Context, ref runtime.WorkloadRef) (runtime.WorkloadStats, error) {
	if err := r.requireProvider(); err != nil {
		return runtime.WorkloadStats{}, err
	}
	return r.Provider.Stats(ctx, ref)
}

// CreateWorkload creates a U1 runtime KindCloud workload spec through the
// configured RuntimeProvider. It is used for adapter/reconcile paths that do
// not need the one-shot cloud runner secret upload sequence.
func (r *Runtime) CreateWorkload(ctx context.Context, spec runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	if r == nil || r.Provider == nil {
		return runtime.WorkloadRef{}, errors.New("cloud: runtime provider is not configured")
	}
	spec.Kind = runtime.KindCloud
	if len(spec.Labels) == 0 {
		spec.Labels = map[string]string{"cloud.mode": "runtime"}
	}
	return r.Provider.Create(ctx, spec)
}

// Exec executes a command in a KindCloud workload and returns redacted
// bounded output.
func (r *Runtime) Exec(ctx context.Context, ref runtime.WorkloadRef, cmd []string, opts runtime.ExecOptions) (runtime.ExecResult, error) {
	if r == nil || r.Provider == nil {
		return runtime.ExecResult{}, errors.New("cloud: runtime provider is not configured")
	}
	res, err := r.Provider.Exec(ctx, ref, cmd, opts)
	if err != nil {
		return runtime.ExecResult{}, redactCloudError(err, nil, r.Redactor)
	}
	redactor := newCloudRedactor(nil, r.Redactor)
	res.Stdout = redactor.redactBytes(res.Stdout)
	res.Stderr = redactor.redactBytes(res.Stderr)
	return res, nil
}

// Cleanup removes a KindCloud workload and verifies it is no longer reported
// by Reconcile for its engagement.
func (r *Runtime) Cleanup(ctx context.Context, ref runtime.WorkloadRef) error {
	if r == nil || r.Provider == nil {
		return errors.New("cloud: runtime provider is not configured")
	}
	if ref.Kind != "" && ref.Kind != runtime.KindCloud {
		return fmt.Errorf("cloud: cleanup requires KindCloud workload, got %q", ref.Kind)
	}
	if err := r.Provider.Cleanup(ctx, ref); err != nil {
		return fmt.Errorf("cloud: cleanup workload %s: %w", ref.ID, err)
	}
	if ref.EngagementID != "" {
		refs, err := r.Reconcile(ctx, ref.EngagementID)
		if err != nil {
			return fmt.Errorf("cloud: verify cleanup workload %s: %w", ref.ID, err)
		}
		for _, remaining := range refs {
			if remaining.ID == ref.ID {
				return fmt.Errorf("cloud: workload %s still present after cleanup", ref.ID)
			}
		}
	}
	return nil
}

// Reconcile lists KindCloud workloads for an engagement via the U1 runtime
// provider.
func (r *Runtime) Reconcile(ctx context.Context, engagementID string) ([]runtime.WorkloadRef, error) {
	if r == nil || r.Provider == nil {
		return nil, errors.New("cloud: runtime provider is not configured")
	}
	refs, err := r.Provider.Reconcile(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]runtime.WorkloadRef, 0, len(refs))
	for _, ref := range refs {
		if ref.Kind == runtime.KindCloud {
			out = append(out, ref)
		}
	}
	return out, nil
}

var _ runtime.RuntimeProvider = (*Runtime)(nil)
