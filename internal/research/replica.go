package research

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	// DefaultReplicaTTL is the default lab replica lifetime (15 minutes).
	DefaultReplicaTTL = 15 * time.Minute
	// MaxReplicaTTL bounds a lab replica lifetime (60 minutes).
	MaxReplicaTTL = 60 * time.Minute
	// MaxReplicaHealthTimeout bounds the healthcheck wait.
	MaxReplicaHealthTimeout = 30 * time.Second
)

var (
	// ErrReplicaUnavailable reports a missing build/image/runtime or an
	// unavailable isolated network; callers never get a live-target fallback.
	ErrReplicaUnavailable = errors.New("research: replica unavailable")
)

// CleanupRegistrar registers cleanup obligations (same shape as the U1/U3
// cleanup orchestrator registrar).
type CleanupRegistrar interface {
	RegisterCleanup(ctx context.Context, a domain.CleanupAction) error
}

// ReplicaSegmentProvider optionally provisions the isolated internal replica
// network (for QEMU or custom runtime wiring). *runtime.DindRuntime also
// satisfies the EnsureLabNetwork interface directly.
type ReplicaSegmentProvider interface {
	EnsureReplicaNetwork(ctx context.Context, engagementID, segmentID string, env domain.Environment) (string, error)
}

// ReplicaProfile is a server-configured target workload recipe. Callers never
// supply arbitrary images, commands, or paths; only the profile name derived
// from the build result selects a fixed pinned image and command.
type ReplicaProfile struct {
	Name           string
	Language       string
	BuildProfile   string
	ImageEnv       string
	Cmd            []string
	Env            map[string]string
	Port           int
	ServiceName    string
	HealthPath     string
	HealthCmd      []string
	HealthTimeout  time.Duration
	HealthInterval time.Duration
	MemoryBytes    int64
	NanoCPUs       int64
	PidsLimit      int
	TTL            time.Duration
	Capabilities   []string
}

// DefaultReplicaProfiles returns fresh server-defined profiles keyed by build
// profile name. Images are resolved from pinned env vars and probed lazily.
func DefaultReplicaProfiles() map[string]ReplicaProfile {
	health := []string{"/bin/sh", "-c", "wget -q -O /dev/null http://127.0.0.1:8080/health"}
	makeProfile := func(name, language, imageEnv, cmd string) ReplicaProfile {
		return ReplicaProfile{
			Name: name, Language: language, BuildProfile: name,
			ImageEnv: imageEnv, Cmd: []string{cmd},
			Port: 8080, ServiceName: "replica", HealthPath: "/health",
			HealthCmd: health, HealthTimeout: 3 * time.Second, HealthInterval: 50 * time.Millisecond,
			MemoryBytes: 256 << 20, NanoCPUs: 500_000_000, PidsLimit: 128, TTL: DefaultReplicaTTL,
		}
	}
	return map[string]ReplicaProfile{
		"go_build":       makeProfile("go_build", "go", "PWNIX_REPLICA_IMAGE_GO", "/work/app"),
		"c_compile":      makeProfile("c_compile", "c", "PWNIX_REPLICA_IMAGE_C", "/work/a.out"),
		"python_compile": makeProfile("python_compile", "python", "PWNIX_REPLICA_IMAGE_PY", "/work/app.py"),
	}
}

// ReplicaRequest requests one isolated lab replica provisioned from a built
// source asset. ApprovalID/ApprovalHash are additive and required only when
// experiment_run policy requires step-up approval.
type ReplicaRequest struct {
	EngagementID    string        `json:"engagement_id"`
	RunID           string        `json:"run_id"`
	NodeID          string        `json:"node_id,omitempty"`
	SourceAssetID   string        `json:"source_asset_id"`
	BuildArtifactID string        `json:"build_artifact_id,omitempty"`
	Version         string        `json:"version,omitempty"`
	TargetBindingID string        `json:"target_binding_id,omitempty"`
	TTL             time.Duration `json:"ttl,omitempty"`
	ApprovalID      string        `json:"approval_id,omitempty"`
	ApprovalHash    string        `json:"approval_hash,omitempty"`
}

// Replica is the API-safe view of a provisioned lab replica. BaseURLInternal
// is server-side only and is never serialized into API responses.
type Replica struct {
	SessionID       string    `json:"session_id"`
	BaseURLInternal string    `json:"-"`
	SegmentID       string    `json:"segment_id"`
	SourceCommit    string    `json:"source_commit"`
	Status          string    `json:"status"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// ReplicaService provisions isolated lab replicas from built source artifacts
// using the U1 runtime and cleanup primitives. It never executes on the host
// and never falls back to live targets.
type ReplicaService struct {
	Store     *store.Store
	Runtime   runtime.RuntimeProvider
	Source    *QueryService
	Build     *BuildService
	Artifacts *artifacts.Store
	Redactor  *vault.Redactor
	Cleanup   CleanupRegistrar
	Approvals *ResearchApprovals
	Caps      *Caps
	Now       func() time.Time
	// Additive server configuration.
	Profiles map[string]ReplicaProfile
	Getenv   func(string) string
	Segments interface{}
}

func (s *ReplicaService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *ReplicaService) getenv(key string) string {
	if s != nil && s.Getenv != nil {
		return s.Getenv(key)
	}
	return os.Getenv(key)
}

func replicaImageFallbackEnvs(language string) []string {
	switch strings.ToLower(strings.TrimSpace(language)) {
	case "go":
		return []string{"PWNIX_BUILD_IMAGE_GO"}
	case "c":
		return []string{"PWNIX_BUILD_IMAGE_C"}
	case "python":
		return []string{"PWNIX_BUILD_IMAGE_PY"}
	default:
		return nil
	}
}

func (s *ReplicaService) profiles() map[string]ReplicaProfile {
	if s != nil && len(s.Profiles) > 0 {
		return s.Profiles
	}
	return DefaultReplicaProfiles()
}

func (s *ReplicaService) artifactsStore() *artifacts.Store {
	if s != nil && s.Artifacts != nil {
		return s.Artifacts
	}
	if s != nil && s.Build != nil {
		return s.Build.Artifacts
	}
	return nil
}

type replicaBuildMeta struct {
	Profile       string `json:"profile"`
	Language      string `json:"language"`
	Status        string `json:"status"`
	ExitCode      int    `json:"exit_code"`
	LogArtifactID string `json:"log_artifact_id"`
}

func parseReplicaBuildMeta(asset *domain.SourceAsset) (*replicaBuildMeta, error) {
	if asset == nil {
		return nil, fmt.Errorf("%w: source asset is missing", ErrReplicaUnavailable)
	}
	if asset.Status != domain.SourceStatusBuildOK {
		return nil, fmt.Errorf("%w: source asset is not built (status %s)", ErrReplicaUnavailable, asset.Status)
	}
	var wrapper struct {
		Build *replicaBuildMeta `json:"build"`
	}
	if strings.TrimSpace(asset.MetadataJSON) == "" {
		return nil, fmt.Errorf("%w: source asset has no build metadata", ErrReplicaUnavailable)
	}
	if err := json.Unmarshal([]byte(asset.MetadataJSON), &wrapper); err != nil || wrapper.Build == nil {
		return nil, fmt.Errorf("%w: source asset build metadata is invalid", ErrReplicaUnavailable)
	}
	meta := wrapper.Build
	if strings.TrimSpace(meta.Status) != string(domain.SourceStatusBuildOK) {
		return nil, fmt.Errorf("%w: build result status is %q", ErrReplicaUnavailable, meta.Status)
	}
	if strings.TrimSpace(meta.Profile) == "" {
		return nil, fmt.Errorf("%w: build profile is missing", ErrReplicaUnavailable)
	}
	if strings.TrimSpace(meta.LogArtifactID) == "" {
		return nil, fmt.Errorf("%w: build result artifact is missing", ErrReplicaUnavailable)
	}
	return meta, nil
}

func validateReplicaSafeToken(field, value string, maxLen int) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > maxLen || !utf8.ValidString(value) ||
		hasControlRune(value) || strings.ContainsAny(value, " \t\r\n/\\") || strings.Contains(value, "..") {
		return fmt.Errorf("%w: invalid %s", ErrReplicaUnavailable, field)
	}
	return nil
}

func validateReplicaProfile(profile ReplicaProfile) error {
	if strings.TrimSpace(profile.ImageEnv) == "" || !validSandboxEnvName(profile.ImageEnv) {
		return fmt.Errorf("%w: invalid replica image env", ErrReplicaUnavailable)
	}
	if len(profile.Cmd) == 0 {
		return fmt.Errorf("%w: replica command is required", ErrReplicaUnavailable)
	}
	for _, arg := range append(append([]string(nil), profile.Cmd...), profile.HealthCmd...) {
		if arg == "" || !utf8.ValidString(arg) || hasControlRune(arg) || strings.ContainsRune(arg, 0) {
			return fmt.Errorf("%w: invalid replica command argument", ErrReplicaUnavailable)
		}
		if strings.Contains(arg, "..") {
			return fmt.Errorf("%w: replica command contains path traversal", ErrReplicaUnavailable)
		}
	}
	if profile.Port < 1 || profile.Port > 65535 {
		return fmt.Errorf("%w: invalid replica port %d", ErrReplicaUnavailable, profile.Port)
	}
	if profile.ServiceName != "" {
		if err := validateReplicaSafeToken("service name", profile.ServiceName, 128); err != nil {
			return err
		}
	}
	return nil
}

func parseReplicaAllowedCapabilities(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, errors.New("allowed capabilities must be a JSON array")
	}
	var caps []string
	if err := json.Unmarshal([]byte(trimmed), &caps); err != nil {
		return nil, err
	}
	for _, c := range caps {
		if c != runtime.CapabilityNetRaw && c != runtime.CapabilityNetAdmin {
			return nil, fmt.Errorf("unknown capability %q", c)
		}
	}
	return caps, nil
}

func replicaRuntimeName(rt runtime.RuntimeProvider) string {
	if rt == nil {
		return ""
	}
	if v, ok := rt.(interface{ ProviderName() string }); ok {
		if name := strings.ToLower(strings.TrimSpace(v.ProviderName())); name != "" {
			return name
		}
	}
	if v, ok := rt.(interface{ Provider() string }); ok {
		if name := strings.ToLower(strings.TrimSpace(v.Provider())); name != "" {
			return name
		}
	}
	if v, ok := rt.(interface{ IsVM() bool }); ok && v.IsVM() {
		return runtime.ProviderQEMU
	}
	switch rt.(type) {
	case *runtime.QEMURuntime:
		return runtime.ProviderQEMU
	case *runtime.DindRuntime:
		return runtime.ProviderDind
	}
	typeName := strings.ToLower(fmt.Sprintf("%T", rt))
	if strings.Contains(typeName, "qemu") || strings.Contains(typeName, "vmruntime") || strings.Contains(typeName, "vmprovider") {
		return runtime.ProviderQEMU
	}
	return runtime.ProviderDind
}

func replicaRuntimeIsVM(rt runtime.RuntimeProvider) bool {
	name := replicaRuntimeName(rt)
	return name == runtime.ProviderQEMU || name == "vm" || strings.Contains(name, "qemu")
}

func replicaSegmentID(engagementID, sourceAssetID, version, bindingID, sessionID string) string {
	sum := sha256.Sum256([]byte(engagementID + "\x00" + sourceAssetID + "\x00" + version + "\x00" + bindingID + "\x00" + sessionID))
	return "replica-" + hex.EncodeToString(sum[:8])
}

func (s *ReplicaService) ensureReplicaNetwork(ctx context.Context, engagementID, segmentID string, env domain.Environment) (string, error) {
	callLab := func(p interface {
		EnsureLabNetwork(context.Context, string, string) (string, error)
	}) (string, bool, error) {
		name, err := p.EnsureLabNetwork(ctx, engagementID, segmentID)
		return name, true, err
	}
	if p, ok := s.Runtime.(interface {
		EnsureLabNetwork(context.Context, string, string) (string, error)
	}); ok {
		if name, called, err := callLab(p); called {
			if err != nil {
				return "", fmt.Errorf("%w: %w", ErrReplicaUnavailable, err)
			}
			if strings.TrimSpace(name) == "" {
				return "", fmt.Errorf("%w: internal replica network name is empty", ErrReplicaUnavailable)
			}
			return name, nil
		}
	}
	providers := []interface{}{s.Segments, s.Runtime}
	for _, raw := range providers {
		if raw == nil {
			continue
		}
		switch p := raw.(type) {
		case ReplicaSegmentProvider:
			name, err := p.EnsureReplicaNetwork(ctx, engagementID, segmentID, env)
			if err != nil {
				return "", fmt.Errorf("%w: %w", ErrReplicaUnavailable, err)
			}
			if strings.TrimSpace(name) == "" {
				return "", fmt.Errorf("%w: internal replica network name is empty", ErrReplicaUnavailable)
			}
			return name, nil
		case interface {
			EnsureL2Segment(context.Context, string, string, domain.Environment) (string, error)
		}:
			name, err := p.EnsureL2Segment(ctx, engagementID, segmentID, env)
			if err != nil {
				return "", fmt.Errorf("%w: %w", ErrReplicaUnavailable, err)
			}
			if strings.TrimSpace(name) == "" {
				return "", fmt.Errorf("%w: internal replica network id is empty", ErrReplicaUnavailable)
			}
			return name, nil
		case interface {
			EnsureLabNetwork(context.Context, string, string) (string, error)
		}:
			name, err := p.EnsureLabNetwork(ctx, engagementID, segmentID)
			if err != nil {
				return "", fmt.Errorf("%w: %w", ErrReplicaUnavailable, err)
			}
			if strings.TrimSpace(name) == "" {
				return "", fmt.Errorf("%w: internal replica network name is empty", ErrReplicaUnavailable)
			}
			return name, nil
		}
	}
	if _, isQEMU := s.Runtime.(*runtime.QEMURuntime); isQEMU {
		return "", fmt.Errorf("%w: replica network provider is not configured for qemu", ErrReplicaUnavailable)
	}
	// Deterministic internal segment identifier for runtimes that manage
	// isolation themselves (fake/test providers); production dind uses
	// EnsureLabNetwork above.
	return segmentID, nil
}

type replicaApprovalPayload struct {
	SourceAssetID   string `json:"source_asset_id"`
	BuildArtifactID string `json:"build_artifact_id"`
	Version         string `json:"version"`
	TargetBindingID string `json:"target_binding_id,omitempty"`
	Profile         string `json:"profile"`
	ImageRef        string `json:"image_ref"`
	TTLSeconds      int    `json:"ttl_seconds"`
	VM              bool   `json:"vm"`
}

type replicaEventPayload struct {
	EngagementID   string `json:"engagement_id"`
	RunID          string `json:"run_id,omitempty"`
	NodeID         string `json:"node_id,omitempty"`
	SessionID      string `json:"session_id,omitempty"`
	SourceAssetID  string `json:"source_asset_id,omitempty"`
	Version        string `json:"version,omitempty"`
	SegmentID      string `json:"segment_id,omitempty"`
	Status         string `json:"status"`
	CleanupID      string `json:"cleanup_action_id,omitempty"`
	TTLSeconds     int    `json:"ttl_seconds,omitempty"`
	Active         int    `json:"active,omitempty"`
	ExpiredStopped int    `json:"expired_stopped,omitempty"`
}

func (s *ReplicaService) appendReplicaEvent(ctx context.Context, kind, engagementID, runID, nodeID string, payload any) error {
	if s == nil || s.Store == nil {
		return errors.New("research: replica store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	actorID := strings.TrimSpace(engagementID)
	if actorID == "" {
		actorID = "research"
	}
	var runPtr *string
	if run := strings.TrimSpace(runID); run != "" {
		runPtr = &run
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		RunID: runPtr, Ts: s.nowUTC(), Kind: kind, ActorType: domain.EventActorSystem,
		ActorID: actorID, NodeID: nodeID, PayloadJSON: string(encoded),
	})
	if err != nil {
		return fmt.Errorf("research: append %s event: %w", kind, err)
	}
	return nil
}

func (s *ReplicaService) registerCleanupAction(ctx context.Context, action domain.CleanupAction) error {
	if s.Cleanup != nil {
		return s.Cleanup.RegisterCleanup(ctx, action)
	}
	return s.Store.CreateCleanupAction(ctx, action)
}

func (s *ReplicaService) finalizeCleanupAction(ctx context.Context, cleanupID, sessionID string, verified bool, now time.Time) error {
	cleanupID = strings.TrimSpace(cleanupID)
	if cleanupID == "" || s == nil || s.Store == nil {
		return nil
	}
	target := domain.CleanupStatusDone
	if !verified {
		target = domain.CleanupStatusFailed
	}
	att, err := json.Marshal(map[string]any{
		"session_id": sessionID, "cleanup_verified": verified,
		"verified_at": now.UTC().Format("2006-01-02T15:04:05.000000000Z"),
	})
	if err != nil {
		return err
	}
	if comp, ok := s.Cleanup.(interface {
		CompleteCleanup(context.Context, string, domain.CleanupStatus, string) error
	}); ok && comp != nil {
		if err := comp.CompleteCleanup(ctx, cleanupID, target, string(att)); err != nil {
			return err
		}
	}
	action, err := s.Store.GetCleanupAction(ctx, cleanupID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	if action.Status == target || action.Status.Terminal() {
		return nil
	}
	if action.Status == domain.CleanupStatusPending {
		if err := s.Store.UpdateCleanupAction(ctx, cleanupID, domain.CleanupStatusRunning, "", "{}"); err != nil {
			return err
		}
	}
	return s.Store.UpdateCleanupAction(ctx, cleanupID, target, "", string(att))
}

func replicaSessionMetadata(sess *domain.Session) map[string]any {
	out := map[string]any{}
	if sess == nil || strings.TrimSpace(sess.MetadataJSON) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(sess.MetadataJSON), &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func metadataString(meta map[string]any, key string) string {
	if v, ok := meta[key].(string); ok {
		return v
	}
	return ""
}

// Provision creates an isolated lab replica from a built source asset: policy
// and approval enforcement, caps, internal network provisioning, hardened
// runtime WorkloadSpec creation/start, bounded healthcheck, target binding and
// cleanup action registration. Unavailable runtime/build/image fails closed.
func (s *ReplicaService) Provision(ctx context.Context, req ReplicaRequest) (*Replica, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return nil, errors.New("research: replica store is not configured")
	}
	if s.Runtime == nil {
		return nil, fmt.Errorf("%w: %w: runtime provider is not configured", ErrReplicaUnavailable, ErrToolUnavailable)
	}
	if s.Approvals == nil {
		return nil, errors.New("research: replica approvals wrapper is not configured")
	}
	if s.Caps == nil {
		return nil, errors.New("research: replica caps tracker is not configured")
	}
	if s.artifactsStore() == nil {
		return nil, fmt.Errorf("%w: artifact store is not configured", ErrReplicaUnavailable)
	}
	engID := strings.TrimSpace(req.EngagementID)
	runID := strings.TrimSpace(req.RunID)
	nodeID := strings.TrimSpace(req.NodeID)
	sourceAssetID := strings.TrimSpace(req.SourceAssetID)
	if err := validateHypothesisID("engagement id", engID, true); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("run id", runID, true); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("node id", nodeID, false); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("source asset id", sourceAssetID, true); err != nil {
		return nil, err
	}
	now := s.nowUTC()
	eng, err := loadHypothesisEngagement(ctx, s.Store, engID, now)
	if err != nil {
		return nil, err
	}
	if _, err := loadHypothesisRun(ctx, s.Store, engID, runID); err != nil {
		return nil, err
	}
	var asset *domain.SourceAsset
	if s.Source != nil {
		asset, err = s.Source.VerifyAssetScope(ctx, engID, sourceAssetID)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrReplicaUnavailable, err)
		}
	} else {
		asset, err = s.Store.GetSourceAsset(ctx, sourceAssetID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("%w: %w: source asset not found", ErrReplicaUnavailable, ErrScopeDenied)
			}
			return nil, err
		}
		if asset == nil || asset.EngagementID != engID {
			return nil, fmt.Errorf("%w: %w: source asset outside engagement", ErrReplicaUnavailable, ErrScopeDenied)
		}
	}
	buildMeta, err := parseReplicaBuildMeta(asset)
	if err != nil {
		return nil, err
	}
	artifactID := strings.TrimSpace(req.BuildArtifactID)
	if artifactID == "" {
		artifactID = buildMeta.LogArtifactID
	}
	if artifactID != buildMeta.LogArtifactID {
		return nil, fmt.Errorf("%w: build artifact does not match source build result", ErrReplicaUnavailable)
	}
	if err := validateReplicaSafeToken("build artifact id", artifactID, 128); err != nil {
		return nil, err
	}
	if _, _, err := s.artifactsStore().Read(ctx, artifactID, MaxBuildLogBytes+1); err != nil {
		return nil, fmt.Errorf("%w: %w: build result artifact unavailable", ErrReplicaUnavailable, ErrToolUnavailable)
	}
	version := strings.TrimSpace(req.Version)
	if version == "" {
		version = strings.TrimSpace(asset.RefCommit)
		if version == "" {
			version = "unknown"
		}
	}
	if err := validateReplicaSafeToken("version", version, 128); err != nil {
		return nil, err
	}
	bindingID := strings.TrimSpace(req.TargetBindingID)
	if bindingID == "" {
		bindingID = "tb_" + uuid.NewString()
	}
	if err := validateReplicaSafeToken("target binding id", bindingID, 128); err != nil {
		return nil, err
	}
	if req.TTL < 0 {
		return nil, fmt.Errorf("%w: ttl must not be negative", ErrReplicaUnavailable)
	}

	profileKey := strings.TrimSpace(buildMeta.Profile)
	profiles := s.profiles()
	profile, ok := profiles[profileKey]
	if !ok {
		profileKey = strings.TrimSpace(buildMeta.Language)
		profile, ok = profiles[profileKey]
	}
	if !ok {
		return nil, fmt.Errorf("%w: no server replica profile for build profile %q", ErrReplicaUnavailable, buildMeta.Profile)
	}
	if profile.Name == "" {
		profile.Name = profileKey
	}
	if profile.BuildProfile != "" && profile.BuildProfile != buildMeta.Profile {
		return nil, fmt.Errorf("%w: replica profile does not match build profile", ErrReplicaUnavailable)
	}
	if profile.TTL <= 0 {
		profile.TTL = DefaultReplicaTTL
	}
	if profile.HealthTimeout <= 0 {
		profile.HealthTimeout = 3 * time.Second
	}
	if profile.HealthTimeout > MaxReplicaHealthTimeout {
		profile.HealthTimeout = MaxReplicaHealthTimeout
	}
	if profile.HealthInterval <= 0 {
		profile.HealthInterval = 50 * time.Millisecond
	}
	if profile.Port == 0 {
		profile.Port = 8080
	}
	if profile.ServiceName == "" {
		profile.ServiceName = "replica"
	}
	if profile.MemoryBytes <= 0 {
		profile.MemoryBytes = runtime.DefaultMemoryBytes
	}
	if profile.PidsLimit <= 0 {
		profile.PidsLimit = runtime.DefaultPidsLimit
	}
	if err := validateReplicaProfile(profile); err != nil {
		return nil, err
	}
	imageRef := strings.TrimSpace(s.getenv(profile.ImageEnv))
	if imageRef == "" {
		for _, fallbackEnv := range replicaImageFallbackEnvs(profile.Language) {
			if v := strings.TrimSpace(s.getenv(fallbackEnv)); v != "" {
				imageRef = v
				break
			}
		}
	}
	if imageRef == "" {
		return nil, fmt.Errorf("%w: %w: %s is not configured", ErrReplicaUnavailable, ErrToolUnavailable, profile.ImageEnv)
	}
	if err := validateSandboxImageRef(imageRef); err != nil {
		return nil, fmt.Errorf("%w: %w: invalid pinned replica image", ErrReplicaUnavailable, ErrToolUnavailable)
	}
	allowedCaps, err := parseReplicaAllowedCapabilities(engPolicyAllowedCaps(ctx, s.Store, engID))
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %v", ErrScopeOrPolicyDenied, ErrReplicaUnavailable, err)
	}
	if err := runtime.ValidateCapabilities(eng.Environment.Effective(), allowedCaps, profile.Capabilities); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrScopeOrPolicyDenied, err)
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = profile.TTL
	}
	if ttl > MaxReplicaTTL {
		ttl = MaxReplicaTTL
	}
	vm := replicaRuntimeIsVM(s.Runtime)
	providerName := replicaRuntimeName(s.Runtime)
	if vm {
		providerName = runtime.ProviderQEMU
	} else if providerName == "" {
		providerName = runtime.ProviderDind
	}
	sessionID := "repl_" + uuid.NewString()
	segmentBase := replicaSegmentID(engID, sourceAssetID, version, bindingID, sessionID)
	cleanupID := "cleanup_" + uuid.NewString()

	decision, err := s.Approvals.Evaluate(ctx, engID, "experiment_run", "medium", "")
	if err != nil {
		return nil, err
	}
	needApproval := false
	switch decision.Decision {
	case policy.DecisionAutoAllow:
	case policy.DecisionStepUp:
		needApproval = true
	default:
		return nil, fmt.Errorf("%w: %s", ErrScopeOrPolicyDenied, decision.Reason)
	}
	blastRadius, err := policy.CanonicalApprovalJSON(map[string]any{
		"actions": 1, "sessions": 1, "vms": map[bool]int{true: 1, false: 0}[vm],
	})
	if err != nil {
		return nil, err
	}
	if needApproval {
		actionReq := ResearchActionRequest{
			EngagementID: engID, RunID: runID, NodeID: nodeID,
			ActionClass: "experiment_run", Risk: "medium",
			Description: "Provision isolated lab replica",
			Payload: replicaApprovalPayload{
				SourceAssetID: sourceAssetID, BuildArtifactID: artifactID,
				Version: version, TargetBindingID: bindingID,
				Profile: profile.Name, ImageRef: imageRef,
				TTLSeconds: int(ttl / time.Second), VM: vm,
			},
			BlastRadiusJSON: string(blastRadius),
			CleanupPlanJSON: `{"cleanup":"session_stop_verified"}`,
		}
		if _, err := s.Approvals.RequireOrConsume(ctx, actionReq, req.ApprovalID, req.ApprovalHash, "operator", "replica:"+sessionID); err != nil {
			return nil, err
		}
	}

	if err := s.Caps.Consume(ctx, engID, runID, nodeID, domain.CapMetricActions, 1); err != nil {
		return nil, err
	}
	if err := s.Caps.Consume(ctx, engID, runID, nodeID, domain.CapMetricSessions, 1); err != nil {
		return nil, err
	}
	consumedVMs := false
	if vm {
		if err := s.Caps.Consume(ctx, engID, runID, nodeID, domain.CapMetricVMs, 1); err != nil {
			return nil, err
		}
		consumedVMs = true
	}

	segmentID, err := s.ensureReplicaNetwork(ctx, engID, segmentBase, eng.Environment.Effective())
	if err != nil {
		return nil, err
	}
	baseURL := fmt.Sprintf("http://%s:%d", profile.ServiceName, profile.Port)
	cleanupPlan, err := policy.CanonicalApprovalJSON(map[string]any{
		"action": "stop_session", "session_id": sessionID, "verify": true,
	})
	if err != nil {
		return nil, err
	}
	labels := map[string]string{
		"research.replica":           "true",
		"research.source_asset_id":   sourceAssetID,
		"research.build_artifact_id": artifactID,
		"research.version":           version,
		"research.target_binding_id": bindingID,
		"research.profile":           profile.Name,
		"research.session_id":        sessionID,
		"research.segment_id":        segmentID,
	}
	for k, v := range labels {
		if !utf8.ValidString(v) || hasControlRune(v) || len(v) > 1024 {
			return nil, fmt.Errorf("%w: invalid replica label", ErrReplicaUnavailable)
		}
		_ = k
	}
	workloadKind := runtime.KindSession
	if vm {
		workloadKind = runtime.KindVM
	}
	envs := map[string]string{}
	for k, v := range profile.Env {
		envs[k] = v
	}
	spec := runtime.WorkloadSpec{
		EngagementID: engID, RunID: runID, NodeID: nodeID, SessionID: sessionID,
		Kind: workloadKind, ImageRef: imageRef, Cmd: append([]string(nil), profile.Cmd...),
		Networks: []runtime.NetworkAttachment{{SegmentID: segmentID}},
		Envs:     envs,
		Limits: runtime.ResourceLimits{
			MemoryBytes: profile.MemoryBytes, NanoCPUs: profile.NanoCPUs,
			PidsLimit: profile.PidsLimit, TTL: ttl, Timeout: ttl,
		},
		Cleanup:             runtime.CleanupSpec{TTL: ttl, Remove: true, ActionsJSON: string(cleanupPlan)},
		Labels:              labels,
		Environment:         eng.Environment.Effective(),
		AllowedCapabilities: append([]string(nil), allowedCaps...),
		Capabilities:        append([]string(nil), profile.Capabilities...),
	}
	ref, err := s.Runtime.Create(ctx, spec)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", ErrReplicaUnavailable, ErrToolUnavailable, err)
	}
	if !vm && (ref.Provider == runtime.ProviderQEMU || strings.Contains(strings.ToLower(ref.Provider), "qemu")) {
		vm = true
		providerName = runtime.ProviderQEMU
		if !consumedVMs {
			if capErr := s.Caps.Consume(ctx, engID, runID, nodeID, domain.CapMetricVMs, 1); capErr != nil {
				cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				_ = s.Runtime.Stop(cleanupCtx, ref, true)
				_ = s.Runtime.Cleanup(cleanupCtx, ref)
				cancel()
				return nil, capErr
			}
			consumedVMs = true
		}
	}
	rollbackRuntime := func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = s.Runtime.Stop(cleanupCtx, ref, true)
		_ = s.Runtime.Cleanup(cleanupCtx, ref)
	}
	sessionProvider := domain.SessionProviderDind
	sessionKind := domain.SessionKindService
	containerID, vmID := ref.ID, ""
	if vm {
		sessionProvider = domain.SessionProviderQemu
		sessionKind = domain.SessionKindVM
		containerID, vmID = "", ref.ID
	}
	metaMap := map[string]any{
		"replica":           true,
		"base_url_internal": baseURL,
		"source_asset_id":   sourceAssetID,
		"source_commit":     strings.TrimSpace(asset.RefCommit),
		"build_artifact_id": artifactID,
		"version":           version,
		"target_binding_id": bindingID,
		"cleanup_action_id": cleanupID,
		"profile":           profile.Name,
		"segment_id":        segmentID,
		"health_path":       profile.HealthPath,
		"runtime_provider":  providerName,
	}
	metaBytes, err := json.Marshal(metaMap)
	if err != nil {
		rollbackRuntime()
		return nil, err
	}
	expiresAt := now.Add(ttl)
	sess := domain.Session{
		ID: sessionID, EngagementID: engID, RunID: runID, NodeID: nodeID,
		Provider: sessionProvider, Kind: sessionKind, Status: domain.SessionStatusCreating,
		NetworkID: segmentID, SegmentID: segmentID, ImageRef: imageRef,
		ContainerID: containerID, VMID: vmID, ExpiresAt: expiresAt,
		CleanupSpecJSON: string(cleanupPlan), MetadataJSON: string(metaBytes),
		CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.CreateSession(ctx, sess); err != nil {
		rollbackRuntime()
		return nil, err
	}
	commandJSON, _ := json.Marshal(map[string]any{
		"session_id": sessionID, "runtime_provider": providerName, "verify": true,
	})
	cleanupAction := domain.CleanupAction{
		ID: cleanupID, EngagementID: engID, RunID: runID, Kind: domain.CleanupKindSession,
		TargetRef: sessionID, CommandJSON: string(commandJSON), Status: domain.CleanupStatusPending,
		AttestationJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	if err := s.registerCleanupAction(ctx, cleanupAction); err != nil {
		rollbackRuntime()
		_, _ = s.Store.DB().ExecContext(context.WithoutCancel(ctx), `DELETE FROM sessions WHERE id=?`, sessionID)
		return nil, fmt.Errorf("research: register replica cleanup: %w", err)
	}
	if err := s.Runtime.Start(ctx, ref); err != nil {
		rollbackRuntime()
		_ = s.finalizeCleanupAction(ctx, cleanupID, sessionID, true, s.nowUTC())
		_ = s.Store.UpdateSessionStatus(ctx, sessionID, domain.SessionStatusFailed, "", "")
		return nil, fmt.Errorf("%w: %w: %w", ErrReplicaUnavailable, ErrToolUnavailable, err)
	}
	if err := s.waitReplicaHealth(ctx, ref, profile, vm); err != nil {
		rollbackRuntime()
		_ = s.finalizeCleanupAction(ctx, cleanupID, sessionID, true, s.nowUTC())
		_ = s.Store.UpdateSessionStatus(ctx, sessionID, domain.SessionStatusFailed, "", "")
		return nil, fmt.Errorf("%w: replica healthcheck failed", ErrReplicaUnavailable)
	}
	if err := s.Store.UpdateSessionStatus(ctx, sessionID, domain.SessionStatusRunning, containerID, ""); err != nil {
		rollbackRuntime()
		_ = s.finalizeCleanupAction(ctx, cleanupID, sessionID, true, s.nowUTC())
		return nil, err
	}
	binding := domain.TargetBinding{
		ID: bindingID, EngagementID: engID, SourceAssetID: sourceAssetID,
		AssetID: sessionID, URL: baseURL, Version: version,
		Ref: strings.TrimSpace(asset.RefCommit), Note: "lab_replica:" + sessionID,
		CreatedAt: now,
	}
	if err := s.Store.CreateTargetBinding(ctx, binding); err != nil {
		rollbackRuntime()
		_ = s.finalizeCleanupAction(ctx, cleanupID, sessionID, true, s.nowUTC())
		_ = s.Store.UpdateSessionStatus(ctx, sessionID, domain.SessionStatusFailed, "", "")
		return nil, err
	}
	event := replicaEventPayload{
		EngagementID: engID, RunID: runID, NodeID: nodeID, SessionID: sessionID,
		SourceAssetID: sourceAssetID, Version: version, SegmentID: segmentID,
		Status: string(domain.SessionStatusRunning), CleanupID: cleanupID,
		TTLSeconds: int(ttl / time.Second),
	}
	if err := s.appendReplicaEvent(ctx, "research_replica_provisioned", engID, runID, nodeID, event); err != nil {
		rollbackRuntime()
		_ = s.finalizeCleanupAction(ctx, cleanupID, sessionID, true, s.nowUTC())
		_ = s.Store.UpdateSessionStatus(ctx, sessionID, domain.SessionStatusFailed, "", "")
		return nil, err
	}
	return &Replica{
		SessionID: sessionID, BaseURLInternal: baseURL, SegmentID: segmentID,
		SourceCommit: strings.TrimSpace(asset.RefCommit), Status: string(domain.SessionStatusRunning),
		ExpiresAt: expiresAt,
	}, nil
}

func engPolicyAllowedCaps(ctx context.Context, st *store.Store, engagementID string) string {
	if st == nil {
		return ""
	}
	pol, err := st.GetEngagementPolicy(ctx, engagementID)
	if err != nil || pol == nil {
		return ""
	}
	return pol.AllowedCapabilitiesJSON
}

func (s *ReplicaService) waitReplicaHealth(ctx context.Context, ref runtime.WorkloadRef, profile ReplicaProfile, vm bool) error {
	timeout := profile.HealthTimeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if timeout > MaxReplicaHealthTimeout {
		timeout = MaxReplicaHealthTimeout
	}
	interval := profile.HealthInterval
	if interval <= 0 {
		interval = 50 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if vm || len(profile.HealthCmd) == 0 {
			stats, err := s.Runtime.Stats(ctx, ref)
			if err == nil && stats.Running {
				return nil
			}
		} else {
			callCtx, cancel := context.WithTimeout(ctx, timeout)
			res, err := s.Runtime.Exec(callCtx, ref, profile.HealthCmd, runtime.ExecOptions{
				Timeout: timeout, MaxBytes: 4096,
			})
			cancel()
			if err == nil && res.ExitCode == 0 {
				return nil
			}
			if err != nil && errors.Is(err, runtime.ErrUnsupported) {
				if stats, serr := s.Runtime.Stats(ctx, ref); serr == nil && stats.Running {
					return nil
				}
			}
		}
		if !time.Now().Before(deadline) {
			return errors.New("healthcheck timed out")
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func replicaRefFromSession(sess *domain.Session) runtime.WorkloadRef {
	if sess == nil {
		return runtime.WorkloadRef{}
	}
	kind := runtime.KindSession
	workloadID := sess.ContainerID
	if sess.Provider == domain.SessionProviderQemu || sess.Kind == domain.SessionKindVM {
		kind = runtime.KindVM
		if sess.VMID != "" {
			workloadID = sess.VMID
		}
	}
	meta := replicaSessionMetadata(sess)
	ttl := time.Until(sess.ExpiresAt)
	if ttl < 0 {
		ttl = 0
	}
	return runtime.WorkloadRef{
		ID: workloadID, Provider: string(sess.Provider), EngagementID: sess.EngagementID,
		RunID: sess.RunID, NodeID: sess.NodeID, SessionID: sess.ID,
		Kind: kind, ImageRef: sess.ImageRef, Labels: map[string]string{
			"research.replica":           "true",
			"research.source_asset_id":   metadataString(meta, "source_asset_id"),
			"research.version":           metadataString(meta, "version"),
			"research.target_binding_id": metadataString(meta, "target_binding_id"),
		},
		Running: true, ExpiresAt: sess.ExpiresAt,
		Cleanup: runtime.CleanupSpec{TTL: ttl, Remove: true, ActionsJSON: sess.CleanupSpecJSON},
	}
}

func (s *ReplicaService) verifyRuntimeRemoved(ctx context.Context, ref runtime.WorkloadRef) error {
	stats, err := s.Runtime.Stats(ctx, ref)
	if err == nil {
		if stats.Running {
			return errors.New("workload still running after cleanup")
		}
		return nil
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "not found") || strings.Contains(lower, "no such") || strings.Contains(lower, "missing") {
		return nil
	}
	refs, rerr := s.Runtime.Reconcile(ctx, ref.EngagementID)
	if rerr != nil {
		return err
	}
	for _, r := range refs {
		if r.ID == ref.ID {
			return errors.New("workload still present after cleanup")
		}
	}
	return nil
}

// Stop stops and cleans up a replica, verifies removal through the runtime,
// finalizes the cleanup action with attestation, marks the session cleaned,
// and is idempotent.
func (s *ReplicaService) Stop(ctx context.Context, sessionID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return errors.New("research: replica store is not configured")
	}
	if s.Runtime == nil {
		return fmt.Errorf("%w: %w: runtime provider is not configured", ErrReplicaUnavailable, ErrToolUnavailable)
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return errors.New("research: session id is required")
	}
	sess, err := s.Store.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if sess.Status == domain.SessionStatusCleaned {
		return nil
	}
	if sess.Status == domain.SessionStatusStopped {
		return nil
	}
	ref := replicaRefFromSession(sess)
	meta := replicaSessionMetadata(sess)
	cleanupID := metadataString(meta, "cleanup_action_id")
	if err := s.Runtime.Stop(ctx, ref, true); err != nil {
		_ = s.finalizeCleanupAction(ctx, cleanupID, sessionID, false, s.nowUTC())
		return fmt.Errorf("%w: %w: %w", ErrReplicaUnavailable, ErrToolUnavailable, err)
	}
	if err := s.Runtime.Cleanup(ctx, ref); err != nil {
		_ = s.finalizeCleanupAction(ctx, cleanupID, sessionID, false, s.nowUTC())
		return fmt.Errorf("%w: %w: %w", ErrReplicaUnavailable, ErrToolUnavailable, err)
	}
	if err := s.verifyRuntimeRemoved(ctx, ref); err != nil {
		_ = s.finalizeCleanupAction(ctx, cleanupID, sessionID, false, s.nowUTC())
		return fmt.Errorf("%w: cleanup verification failed", ErrReplicaUnavailable)
	}
	now := s.nowUTC()
	if err := s.finalizeCleanupAction(ctx, cleanupID, sessionID, true, now); err != nil {
		return err
	}
	if err := s.Store.UpdateSessionStatus(ctx, sessionID, domain.SessionStatusCleaned, "", ""); err != nil {
		if !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
	event := replicaEventPayload{
		EngagementID: sess.EngagementID, RunID: sess.RunID, NodeID: sess.NodeID,
		SessionID: sessionID, Status: string(domain.SessionStatusCleaned), CleanupID: cleanupID,
	}
	if err := s.appendReplicaEvent(ctx, "research_replica_stopped", sess.EngagementID, sess.RunID, sess.NodeID, event); err != nil {
		return err
	}
	return nil
}

// Reconcile reconciles replicas against the runtime, stops TTL-expired
// replicas through Stop (verifying cleanup), and returns active replicas.
func (s *ReplicaService) Reconcile(ctx context.Context, engagementID string) ([]Replica, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return nil, errors.New("research: replica store is not configured")
	}
	if s.Runtime == nil {
		return nil, fmt.Errorf("%w: %w: runtime provider is not configured", ErrReplicaUnavailable, ErrToolUnavailable)
	}
	engID := strings.TrimSpace(engagementID)
	if err := validateHypothesisID("engagement id", engID, true); err != nil {
		return nil, err
	}
	refs, err := s.Runtime.Reconcile(ctx, engID)
	if err != nil {
		return nil, fmt.Errorf("%w: runtime reconcile failed", ErrReplicaUnavailable)
	}
	refBySession := map[string]runtime.WorkloadRef{}
	for _, ref := range refs {
		if ref.SessionID != "" {
			refBySession[ref.SessionID] = ref
		}
	}
	sessions, err := s.Store.ListSessionsByEngagement(ctx, engID)
	if err != nil {
		return nil, err
	}
	now := s.nowUTC()
	active := make([]Replica, 0, len(sessions))
	expiredStopped := 0
	for i := range sessions {
		sess := &sessions[i]
		meta := replicaSessionMetadata(sess)
		if isReplica, _ := meta["replica"].(bool); !isReplica {
			continue
		}
		switch sess.Status {
		case domain.SessionStatusRunning, domain.SessionStatusCreating:
		default:
			continue
		}
		if !sess.ExpiresAt.IsZero() && !sess.ExpiresAt.After(now) {
			if err := s.Stop(ctx, sess.ID); err != nil {
				return nil, err
			}
			expiredStopped++
			continue
		}
		ref, found := refBySession[sess.ID]
		if !found || !ref.Running {
			continue
		}
		active = append(active, Replica{
			SessionID: sess.ID, BaseURLInternal: metadataString(meta, "base_url_internal"),
			SegmentID: sess.SegmentID, SourceCommit: metadataString(meta, "source_commit"),
			Status: string(sess.Status), ExpiresAt: sess.ExpiresAt,
		})
	}
	event := replicaEventPayload{
		EngagementID: engID, Status: "reconciled", Active: len(active), ExpiredStopped: expiredStopped,
	}
	_ = s.appendReplicaEvent(ctx, "research_replica_reconciled", engID, "", "", event)
	return active, nil
}
