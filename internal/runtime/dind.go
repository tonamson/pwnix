package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"

	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// ProviderDind is the WorkloadRef.Provider value reported by DindRuntime.
const ProviderDind = "dind"

// Required runtime labels applied to every dind workload. The "rt." label
// namespace is reserved: callers cannot supply labels in it.
const (
	LabelEngagement = "rt.engagement"
	LabelRun        = "rt.run"
	LabelNode       = "rt.node"
	LabelSession    = "rt.session"
	LabelKind       = "rt.kind"
)

const (
	dindUser              = "65532:65532"
	dindWorkingDir        = "/work"
	dindTmpfsPath         = "/tmp"
	dindTmpfsOptions      = "rw,noexec,nosuid,size=64m"
	dindNoNewPrivileges   = "no-new-privileges:true"
	dindDefaultNetworkMod = "none"
	maxWorkloadIDLen      = 256
	maxLabelKeyLen        = 256
	maxLabelValueLen      = 4096
	maxAliasLen           = 255
	maxResourceDuration   = 365 * 24 * time.Hour
	maxMemoryBytes        = int64(1) << 40 // 1 TiB
	maxNanoCPUs           = int64(1024) * 1_000_000_000
	maxPidsLimit          = int64(1) << 20
)

var defaultSessionCmd = []string{"/bin/sh", "-c", "trap 'exit 0' TERM INT; sleep infinity & wait"}

// DindRuntime implements RuntimeProvider for tool, session and cloud
// workloads backed by dind containers. It never talks to a host Docker socket;
// all engine access goes through dind.Client.
//
// Hardening applied to every container: read-only rootfs, tmpfs /tmp with
// noexec/nosuid, anonymous /work volume, CapDrop ALL, CapAdd only validated
// allowlisted capabilities, no-new-privileges and non-root user 65532:65532.
type DindRuntime struct {
	Engine   *dind.Client
	Vault    *vault.Service
	Redactor *vault.Redactor
	Now      func() time.Time
}

var _ RuntimeProvider = (*DindRuntime)(nil)

func (r *DindRuntime) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *DindRuntime) vaultNow() time.Time {
	if r != nil && r.Vault != nil && r.Vault.Now != nil {
		return r.Vault.Now().UTC()
	}
	return r.now()
}

func (r *DindRuntime) requireEngine() error {
	if r == nil || r.Engine == nil {
		return errors.New("runtime: dind engine is not configured")
	}
	return nil
}

// Create validates the workload spec, bindings and capabilities fail-closed,
// verifies credential metadata without decrypting secrets, then creates and
// labels a hardened container. Additional network attachments are connected
// after creation (the primary network uses ContainerSpec.NetworkMode and
// NetworkStaticIP). No secret value ever appears in the create body.
func (r *DindRuntime) Create(ctx context.Context, spec WorkloadSpec) (WorkloadRef, error) {
	if err := r.requireEngine(); err != nil {
		return WorkloadRef{}, err
	}
	bindings, err := validateDindSpec(spec)
	if err != nil {
		return WorkloadRef{}, err
	}
	if err := r.checkBindingsAvailable(ctx, spec.EngagementID, bindings); err != nil {
		return WorkloadRef{}, err
	}

	memory := spec.Limits.MemoryBytes
	if memory == 0 {
		memory = DefaultMemoryBytes
	}
	pidsLimit := spec.Limits.PidsLimit
	if pidsLimit == 0 {
		pidsLimit = DefaultPidsLimit
	}
	ttl := spec.Limits.TTL
	if ttl == 0 {
		ttl = spec.Cleanup.TTL
	}
	if ttl == 0 {
		ttl = DefaultTTL
	}
	expiresAt := r.now().Add(ttl)

	labels := mergeRuntimeLabels(spec)

	env := make([]string, 0, len(spec.Envs))
	envKeys := make([]string, 0, len(spec.Envs))
	for key := range spec.Envs {
		envKeys = append(envKeys, key)
	}
	sort.Strings(envKeys)
	for _, key := range envKeys {
		env = append(env, key+"="+spec.Envs[key])
	}

	cmd := append([]string(nil), spec.Cmd...)
	if len(cmd) == 0 && spec.Kind == KindSession {
		cmd = append([]string(nil), defaultSessionCmd...)
	}

	networkMode := dindDefaultNetworkMod
	staticIP := ""
	if len(spec.Networks) > 0 {
		networkMode = spec.Networks[0].SegmentID
		staticIP = spec.Networks[0].IP
	}

	pids := int64(pidsLimit)
	dindSpec := dind.ContainerSpec{
		Image:           spec.ImageRef,
		Cmd:             cmd,
		Env:             env,
		User:            dindUser,
		WorkingDir:      dindWorkingDir,
		Labels:          labels,
		ReadOnlyRootfs:  true,
		Tmpfs:           map[string]string{dindTmpfsPath: dindTmpfsOptions},
		Mounts:          []dind.Mount{{Type: "volume", Target: dindWorkingDir}},
		Memory:          memory,
		PidsLimit:       &pids,
		NanoCPUs:        spec.Limits.NanoCPUs,
		CapAdd:          dedupeCapabilities(spec.Capabilities),
		CapDrop:         []string{"ALL"},
		SecurityOpt:     []string{dindNoNewPrivileges},
		NetworkMode:     networkMode,
		NetworkStaticIP: staticIP,
		DNS:             append([]string(nil), spec.DNS...),
	}

	containerID, err := r.Engine.ContainerCreate(ctx, spec.ContainerName, dindSpec)
	if err != nil {
		if hasDindStatus(err, http.StatusNotFound) {
			return WorkloadRef{}, fmt.Errorf("%w: create workload: %w", ErrImageMissing, err)
		}
		return WorkloadRef{}, fmt.Errorf("runtime: create workload: %w", err)
	}

	for i := 1; i < len(spec.Networks); i++ {
		attachment := spec.Networks[i]
		cfg := dind.EndpointConfig{IPv4Address: attachment.IP}
		if attachment.Alias != "" {
			cfg.Aliases = []string{attachment.Alias}
		}
		if err := r.Engine.NetworkConnectWithConfig(ctx, attachment.SegmentID, containerID, cfg); err != nil {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = r.Engine.ContainerRemoveWithVolumes(cleanupCtx, containerID, true, true)
			cancel()
			return WorkloadRef{}, fmt.Errorf("runtime: attach workload network: %w", err)
		}
	}

	ref := WorkloadRef{
		ID:             containerID,
		Provider:       ProviderDind,
		EngagementID:   spec.EngagementID,
		RunID:          spec.RunID,
		NodeID:         spec.NodeID,
		SessionID:      spec.SessionID,
		Kind:           spec.Kind,
		ImageRef:       spec.ImageRef,
		Labels:         copyStringMap(labels),
		Running:        false,
		ExpiresAt:      expiresAt,
		Timeout:        spec.Limits.Timeout,
		Cleanup:        spec.Cleanup,
		SecretBindings: append([]SecretBinding(nil), bindings...),
	}
	return ref, nil
}

// Start starts a created container.
func (r *DindRuntime) Start(ctx context.Context, ref WorkloadRef) error {
	if err := r.requireEngine(); err != nil {
		return err
	}
	if err := validateRequiredID("workload id", ref.ID); err != nil {
		return err
	}
	if err := r.Engine.ContainerStart(ctx, ref.ID); err != nil {
		return fmt.Errorf("runtime: start workload: %w", err)
	}
	return nil
}

type resolvedSecret struct {
	binding SecretBinding
	secret  []byte
}

// Exec resolves SecretBindings from the vault at execution time, uploads
// FilePath bindings post-start into the running container, adds resolved
// secrets to the Redactor (when configured), and runs cmd with secret env
// bindings injected into the exec request. Missing/revoked credentials fail
// closed with ErrSecretUnavailable before any upload or exec request. Secret
// values are never included in errors.
func (r *DindRuntime) Exec(ctx context.Context, ref WorkloadRef, cmd []string, opts ExecOptions) (ExecResult, error) {
	if err := r.requireEngine(); err != nil {
		return ExecResult{}, err
	}
	if err := validateRequiredID("workload id", ref.ID); err != nil {
		return ExecResult{}, err
	}
	if len(cmd) == 0 {
		return ExecResult{}, errors.New("runtime: exec command is required")
	}
	for _, arg := range cmd {
		if strings.ContainsRune(arg, '\x00') {
			return ExecResult{}, errors.New("runtime: exec command contains NUL")
		}
	}
	if opts.Timeout < 0 || opts.Timeout > maxResourceDuration {
		return ExecResult{}, errors.New("runtime: exec timeout out of bounds")
	}
	if opts.MaxBytes < 0 {
		return ExecResult{}, errors.New("runtime: exec max bytes must be non-negative")
	}
	refTimeout := ref.Timeout
	if refTimeout < 0 || refTimeout > maxResourceDuration {
		return ExecResult{}, errors.New("runtime: workload timeout out of bounds")
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = refTimeout
	}

	optEnv, optKeys, err := validateExecEnv(opts.Env)
	if err != nil {
		return ExecResult{}, err
	}
	bindings, err := normalizeRefBindings(ref.SecretBindings)
	if err != nil {
		return ExecResult{}, err
	}
	for _, binding := range bindings {
		if binding.EnvVar != "" {
			if _, conflict := optKeys[binding.EnvVar]; conflict {
				return ExecResult{}, errors.New("runtime: exec env conflicts with secret binding env var")
			}
		}
	}

	resolved := make([]resolvedSecret, 0, len(bindings))
	if len(bindings) > 0 {
		if r.Vault == nil || r.Vault.Store == nil || r.Vault.Sealer == nil {
			return ExecResult{}, fmt.Errorf("%w: vault is not configured", ErrSecretUnavailable)
		}
		if strings.TrimSpace(ref.EngagementID) == "" {
			return ExecResult{}, fmt.Errorf("%w: workload engagement is required to resolve secrets", ErrSecretUnavailable)
		}
		cache := make(map[string][]byte, len(bindings))
		for _, binding := range bindings {
			secret, ok := cache[binding.CredentialID]
			if !ok {
				plaintext, resolveErr := r.Vault.Resolve(ctx, binding.CredentialID, ref.EngagementID)
				if resolveErr != nil {
					if errors.Is(resolveErr, vault.ErrCredentialUnavailable) {
						return ExecResult{}, fmt.Errorf("%w: credential binding unavailable", ErrSecretUnavailable)
					}
					return ExecResult{}, fmt.Errorf("%w: credential resolution failed: %v", ErrSecretUnavailable, resolveErr)
				}
				if len(plaintext) == 0 {
					return ExecResult{}, fmt.Errorf("%w: credential binding empty", ErrSecretUnavailable)
				}
				cache[binding.CredentialID] = plaintext
				secret = plaintext
			}
			if r.Redactor != nil {
				r.Redactor.AddSecretBytes(secret)
			}
			resolved = append(resolved, resolvedSecret{binding: binding, secret: secret})
		}
	}

	// FilePath bindings are uploaded only after the container is running.
	// ContainerPutFile inspects the container, rejects stopped containers and
	// rejects tmpfs/non-volume destinations before any archive PUT.
	for _, rb := range resolved {
		if rb.binding.FilePath == "" {
			continue
		}
		destDir, filename, splitErr := splitSecretFilePath(rb.binding.FilePath)
		if splitErr != nil {
			return ExecResult{}, splitErr
		}
		mode := rb.binding.FileMode
		if mode == 0 {
			mode = 0o400
		}
		if err := r.Engine.ContainerPutFile(ctx, ref.ID, destDir, filename, rb.secret, mode); err != nil {
			return ExecResult{}, fmt.Errorf("runtime: upload secret file binding: %w", err)
		}
	}

	env := make([]string, 0, len(optEnv)+len(resolved))
	env = append(env, optEnv...)
	for _, rb := range resolved {
		if rb.binding.EnvVar != "" {
			env = append(env, rb.binding.EnvVar+"="+string(rb.secret))
		}
	}

	result, err := r.Engine.ContainerExec(ctx, ref.ID, cmd, env, timeout, opts.MaxBytes)
	if err != nil {
		return ExecResult{}, fmt.Errorf("runtime: exec workload: %w", err)
	}
	return ExecResult{
		ExitCode:  result.ExitCode,
		Stdout:    result.Stdout,
		Stderr:    result.Stderr,
		Truncated: result.Truncated,
	}, nil
}

// Logs returns bounded container output (stdout followed by stderr) using
// ContainerLogsLimited. limit <= 0 uses the dind default bound.
func (r *DindRuntime) Logs(ctx context.Context, ref WorkloadRef, limit int64) ([]byte, error) {
	if err := r.requireEngine(); err != nil {
		return nil, err
	}
	if err := validateRequiredID("workload id", ref.ID); err != nil {
		return nil, err
	}
	if limit < 0 {
		return nil, errors.New("runtime: log limit must be non-negative")
	}
	stdout, stderr, _, err := r.Engine.ContainerLogsLimited(ctx, ref.ID, limit)
	if err != nil {
		return nil, fmt.Errorf("runtime: read workload logs: %w", err)
	}
	if len(stderr) == 0 {
		return stdout, nil
	}
	out := make([]byte, 0, len(stdout)+len(stderr))
	out = append(out, stdout...)
	out = append(out, stderr...)
	return out, nil
}

// Snapshot is not supported for dind containers.
func (r *DindRuntime) Snapshot(ctx context.Context, ref WorkloadRef, name string) error {
	return fmt.Errorf("%w: dind containers do not support snapshots", ErrUnsupported)
}

// Reset is not supported for dind containers.
func (r *DindRuntime) Reset(ctx context.Context, ref WorkloadRef, snapshot string) error {
	return fmt.Errorf("%w: dind containers do not support reset", ErrUnsupported)
}

// Stop force-removes the container and its anonymous volumes so ephemeral
// /work credential files cannot persist in an orphan volume. It is idempotent
// (a missing container succeeds).
func (r *DindRuntime) Stop(ctx context.Context, ref WorkloadRef, force bool) error {
	return r.removeWorkload(ctx, ref, "stop")
}

// Cleanup force-removes the container and its anonymous volumes. It is
// idempotent (a missing container succeeds).
func (r *DindRuntime) Cleanup(ctx context.Context, ref WorkloadRef) error {
	return r.removeWorkload(ctx, ref, "cleanup")
}

func (r *DindRuntime) removeWorkload(ctx context.Context, ref WorkloadRef, action string) error {
	if err := r.requireEngine(); err != nil {
		return err
	}
	if err := validateRequiredID("workload id", ref.ID); err != nil {
		return err
	}
	if err := r.Engine.ContainerRemoveWithVolumes(ctx, ref.ID, true, true); err != nil {
		return fmt.Errorf("runtime: %s workload: %w", action, err)
	}
	return nil
}

// Stats reports container state from ContainerInspect.
func (r *DindRuntime) Stats(ctx context.Context, ref WorkloadRef) (WorkloadStats, error) {
	if err := r.requireEngine(); err != nil {
		return WorkloadStats{}, err
	}
	if err := validateRequiredID("workload id", ref.ID); err != nil {
		return WorkloadStats{}, err
	}
	info, err := r.Engine.ContainerInspect(ctx, ref.ID)
	if err != nil {
		return WorkloadStats{}, fmt.Errorf("runtime: inspect workload: %w", err)
	}
	return WorkloadStats{
		ID:       info.ID,
		Name:     info.Name,
		Image:    info.Image,
		Status:   info.Status,
		Running:  info.Running,
		ExitCode: info.ExitCode,
		Health:   info.Health,
		Labels:   copyStringMap(info.Labels),
	}, nil
}

// Reconcile lists dind workloads labeled with the engagement ID and filters
// them to dind-owned kinds (tool, session, cloud; vm workloads belong to the
// QEMU provider). It returns refs for the caller to compare against active
// sessions; it does not remove containers itself.
func (r *DindRuntime) Reconcile(ctx context.Context, engagementID string) ([]WorkloadRef, error) {
	if err := r.requireEngine(); err != nil {
		return nil, err
	}
	if err := validateRequiredID("engagement id", engagementID); err != nil {
		return nil, err
	}
	containers, err := r.Engine.ContainerListByLabels(ctx, map[string]string{LabelEngagement: engagementID})
	if err != nil {
		return nil, fmt.Errorf("runtime: reconcile workloads: %w", err)
	}
	refs := make([]WorkloadRef, 0, len(containers))
	for _, container := range containers {
		kind := WorkloadKind(container.Labels[LabelKind])
		if !isDindWorkloadKind(kind) {
			continue
		}
		refs = append(refs, WorkloadRef{
			ID:           container.ID,
			Provider:     ProviderDind,
			EngagementID: engagementID,
			RunID:        container.Labels[LabelRun],
			NodeID:       container.Labels[LabelNode],
			SessionID:    container.Labels[LabelSession],
			Kind:         kind,
			ImageRef:     container.Image,
			Labels:       copyStringMap(container.Labels),
			Running:      container.Running,
		})
	}
	return refs, nil
}

func isDindWorkloadKind(kind WorkloadKind) bool {
	switch kind {
	case KindTool, KindSession, KindCloud:
		return true
	}
	return false
}

func mergeRuntimeLabels(spec WorkloadSpec) map[string]string {
	labels := make(map[string]string, len(spec.Labels)+5)
	for key, value := range spec.Labels {
		labels[key] = value
	}
	labels[LabelEngagement] = spec.EngagementID
	labels[LabelRun] = spec.RunID
	labels[LabelNode] = spec.NodeID
	labels[LabelSession] = spec.SessionID
	labels[LabelKind] = string(spec.Kind)
	return labels
}

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func hasDindStatus(err error, status int) bool {
	var apiErr *dind.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == status
}

// --- Validation ---

// validateDindSpec validates the whole WorkloadSpec before any Docker request
// and returns normalized secret bindings.
func validateDindSpec(spec WorkloadSpec) ([]SecretBinding, error) {
	if err := validateContainerName(spec.ContainerName); err != nil {
		return nil, err
	}
	switch spec.Kind {
	case KindTool, KindSession, KindCloud:
	case KindVM:
		return nil, fmt.Errorf("%w: dind runtime does not support vm workloads", ErrUnsupported)
	default:
		return nil, fmt.Errorf("runtime: unknown workload kind %q", spec.Kind)
	}
	if err := validateRequiredID("engagement id", spec.EngagementID); err != nil {
		return nil, err
	}
	if err := validateOptionalID("run id", spec.RunID); err != nil {
		return nil, err
	}
	if err := validateOptionalID("node id", spec.NodeID); err != nil {
		return nil, err
	}
	if err := validateOptionalID("session id", spec.SessionID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(spec.ImageRef) == "" {
		return nil, fmt.Errorf("%w: image reference is required", ErrImageMissing)
	}
	if strings.TrimSpace(spec.ImageRef) != spec.ImageRef || hasControlChar(spec.ImageRef) ||
		strings.ContainsAny(spec.ImageRef, " \t\r\n") {
		return nil, errors.New("runtime: image reference must not contain whitespace or control characters")
	}
	if spec.Environment != "" && !spec.Environment.Valid() {
		return nil, fmt.Errorf("runtime: unknown environment %q", spec.Environment)
	}
	if err := validateLimits(spec.Limits, spec.Cleanup); err != nil {
		return nil, err
	}
	if err := validateCustomLabels(spec.Labels); err != nil {
		return nil, err
	}
	if err := validateEnvs(spec.Envs); err != nil {
		return nil, err
	}
	if err := validateCmdArgs(spec.Cmd); err != nil {
		return nil, err
	}
	if err := validateNetworkAttachments(spec.Networks); err != nil {
		return nil, err
	}
	if err := ValidateCapabilities(spec.Environment, spec.AllowedCapabilities, spec.Capabilities); err != nil {
		return nil, err
	}
	bindings, err := validateSpecSecretBindings(spec)
	if err != nil {
		return nil, err
	}
	return bindings, nil
}

func validateContainerName(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > 128 {
		return errors.New("runtime: container name exceeds 128 characters")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if !ok || (i == 0 && (c == '.' || c == '_' || c == '-')) {
			return fmt.Errorf("runtime: invalid container name %q", name)
		}
	}
	return nil
}

func validateLimits(limits ResourceLimits, cleanup CleanupSpec) error {
	if limits.MemoryBytes < 0 || limits.MemoryBytes > maxMemoryBytes {
		return errors.New("runtime: memory limit out of bounds")
	}
	if limits.NanoCPUs < 0 || limits.NanoCPUs > maxNanoCPUs {
		return errors.New("runtime: cpu limit out of bounds")
	}
	if limits.PidsLimit < 0 || int64(limits.PidsLimit) > maxPidsLimit {
		return errors.New("runtime: pids limit out of bounds")
	}
	if limits.TTL < 0 || limits.TTL > maxResourceDuration {
		return errors.New("runtime: ttl out of bounds")
	}
	if limits.Timeout < 0 || limits.Timeout > maxResourceDuration {
		return errors.New("runtime: timeout out of bounds")
	}
	if cleanup.TTL < 0 || cleanup.TTL > maxResourceDuration {
		return errors.New("runtime: cleanup ttl out of bounds")
	}
	return nil
}

func validateCustomLabels(labels map[string]string) error {
	for key, value := range labels {
		if strings.TrimSpace(key) == "" {
			return errors.New("runtime: label key is required")
		}
		if strings.HasPrefix(key, "rt.") {
			return fmt.Errorf("runtime: label key %q uses reserved rt. prefix", key)
		}
		if len(key) > maxLabelKeyLen || hasControlChar(key) {
			return errors.New("runtime: invalid label key")
		}
		if len(value) > maxLabelValueLen || hasControlChar(value) {
			return errors.New("runtime: invalid label value")
		}
	}
	return nil
}

func validateEnvs(envs map[string]string) error {
	for key, value := range envs {
		if !validEnvName(key) {
			return errors.New("runtime: invalid env name")
		}
		if strings.ContainsRune(value, '\x00') {
			return errors.New("runtime: env value contains NUL")
		}
	}
	return nil
}

func validateCmdArgs(cmd []string) error {
	for _, arg := range cmd {
		if strings.ContainsRune(arg, '\x00') {
			return errors.New("runtime: command contains NUL")
		}
	}
	return nil
}

func validateNetworkAttachments(networks []NetworkAttachment) error {
	seen := make(map[string]struct{}, len(networks))
	for i, attachment := range networks {
		segment := attachment.SegmentID
		if err := validateRequiredID("network segment id", segment); err != nil {
			return err
		}
		if strings.ContainsAny(segment, " \t\r\n") || strings.Contains(segment, "/") {
			return errors.New("runtime: network segment id must not contain whitespace or slash")
		}
		if _, ok := seen[segment]; ok {
			return errors.New("runtime: duplicate network attachment")
		}
		seen[segment] = struct{}{}
		if attachment.Alias != "" {
			if len(attachment.Alias) > maxAliasLen || hasControlChar(attachment.Alias) ||
				strings.ContainsAny(attachment.Alias, " \t\r\n/") {
				return errors.New("runtime: invalid network alias")
			}
			if i == 0 {
				return errors.New("runtime: alias on primary network attachment is not supported")
			}
		}
		if attachment.IP != "" {
			if net.ParseIP(attachment.IP) == nil || hasControlChar(attachment.IP) {
				return errors.New("runtime: invalid network attachment IP")
			}
		}
	}
	return nil
}

func validateSpecSecretBindings(spec WorkloadSpec) ([]SecretBinding, error) {
	bindings, err := normalizeRefBindings(spec.SecretBindings)
	if err != nil {
		return nil, err
	}
	nonSecretEnv := make(map[string]struct{}, len(spec.Envs))
	for key := range spec.Envs {
		nonSecretEnv[key] = struct{}{}
	}
	for _, binding := range bindings {
		if binding.EnvVar != "" {
			if _, exists := nonSecretEnv[binding.EnvVar]; exists {
				return nil, errors.New("runtime: secret binding env var conflicts with non-secret env")
			}
		}
	}
	return bindings, nil
}

func normalizeRefBindings(bindings []SecretBinding) ([]SecretBinding, error) {
	if len(bindings) == 0 {
		return nil, nil
	}
	if len(bindings) > 64 {
		return nil, errors.New("runtime: too many secret bindings")
	}
	out := make([]SecretBinding, 0, len(bindings))
	envSeen := make(map[string]struct{}, len(bindings))
	fileSeen := make(map[string]struct{}, len(bindings))
	for _, binding := range bindings {
		normalized, err := normalizeSecretBinding(binding)
		if err != nil {
			return nil, err
		}
		if normalized.EnvVar == "" && normalized.FilePath == "" {
			return nil, errors.New("runtime: secret binding requires an env var or file path")
		}
		if normalized.EnvVar != "" {
			if _, exists := envSeen[normalized.EnvVar]; exists {
				return nil, errors.New("runtime: duplicate secret binding env var")
			}
			envSeen[normalized.EnvVar] = struct{}{}
		}
		if normalized.FilePath != "" {
			if _, exists := fileSeen[normalized.FilePath]; exists {
				return nil, errors.New("runtime: duplicate secret binding file path")
			}
			fileSeen[normalized.FilePath] = struct{}{}
		}
		out = append(out, normalized)
	}
	return out, nil
}

func normalizeSecretBinding(binding SecretBinding) (SecretBinding, error) {
	if err := validateRequiredID("secret binding credential id", binding.CredentialID); err != nil {
		return SecretBinding{}, err
	}
	if binding.EnvVar != "" && !validEnvName(binding.EnvVar) {
		return SecretBinding{}, errors.New("runtime: invalid secret binding env var")
	}
	if binding.FilePath == "" {
		if binding.FileMode != 0 {
			return SecretBinding{}, errors.New("runtime: secret binding file mode requires a file path")
		}
		return binding, nil
	}
	if _, _, err := splitSecretFilePath(binding.FilePath); err != nil {
		return SecretBinding{}, err
	}
	mode := binding.FileMode
	if mode == 0 {
		mode = 0o400
	}
	if mode != 0o400 && mode != 0o444 {
		return SecretBinding{}, errors.New("runtime: secret binding file mode must be 0400 or 0444")
	}
	binding.FileMode = mode
	return binding, nil
}

// splitSecretFilePath validates a SecretBinding FilePath and derives the
// destination directory and file name for ContainerPutFile. Only clean
// absolute paths in a non-root directory outside tmpfs paths (/tmp, /run,
// /dev, /proc, /sys) are accepted.
func splitSecretFilePath(filePath string) (string, string, error) {
	if filePath == "" {
		return "", "", errors.New("runtime: secret binding file path is required")
	}
	if hasControlChar(filePath) || strings.Contains(filePath, "\\") || !strings.HasPrefix(filePath, "/") {
		return "", "", errors.New("runtime: secret binding file path must be an absolute clean path")
	}
	if path.Clean(filePath) != filePath || filePath == "/" || strings.HasSuffix(filePath, "/") {
		return "", "", errors.New("runtime: secret binding file path must be a clean absolute file path")
	}
	for _, segment := range strings.Split(strings.TrimPrefix(filePath, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", "", errors.New("runtime: secret binding file path contains an unsafe segment")
		}
	}
	filename := path.Base(filePath)
	destDir := path.Dir(filePath)
	if filename == "" || filename == "." || filename == "/" || strings.Contains(filename, "..") ||
		destDir == "/" || !strings.HasPrefix(destDir, "/") {
		return "", "", errors.New("runtime: secret binding file path must name a file inside a non-root directory")
	}
	if isTmpfsPath(filePath) || isTmpfsPath(destDir) {
		return "", "", errors.New("runtime: secret binding file path must not target tmpfs (/tmp, /run, /dev, /proc, /sys)")
	}
	return destDir, filename, nil
}

func isTmpfsPath(p string) bool {
	for _, root := range []string{"/tmp", "/run", "/dev", "/proc", "/sys"} {
		if p == root || strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	return false
}

func validateExecEnv(entries []string) ([]string, map[string]struct{}, error) {
	if len(entries) == 0 {
		return nil, map[string]struct{}{}, nil
	}
	out := make([]string, 0, len(entries))
	keys := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry == "" || strings.ContainsRune(entry, '\x00') {
			return nil, nil, errors.New("runtime: invalid exec env entry")
		}
		key, _, ok := strings.Cut(entry, "=")
		if !ok || !validEnvName(key) {
			return nil, nil, errors.New("runtime: invalid exec env entry")
		}
		if _, exists := keys[key]; exists {
			return nil, nil, errors.New("runtime: duplicate exec env entry")
		}
		keys[key] = struct{}{}
		out = append(out, entry)
	}
	return out, keys, nil
}

// checkBindingsAvailable verifies credential metadata (engagement, active
// status, expiry) at Create time without decrypting or leaking the secret. The
// actual plaintext is only resolved from the vault at Exec time.
func (r *DindRuntime) checkBindingsAvailable(ctx context.Context, engagementID string, bindings []SecretBinding) error {
	if len(bindings) == 0 {
		return nil
	}
	if r.Vault == nil || r.Vault.Store == nil || r.Vault.Sealer == nil {
		return fmt.Errorf("%w: vault is not configured", ErrSecretUnavailable)
	}
	checked := make(map[string]struct{}, len(bindings))
	for _, binding := range bindings {
		if _, ok := checked[binding.CredentialID]; ok {
			continue
		}
		checked[binding.CredentialID] = struct{}{}
		cred, err := r.Vault.Store.GetCredential(ctx, binding.CredentialID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("%w: credential binding unavailable", ErrSecretUnavailable)
			}
			return fmt.Errorf("%w: credential metadata lookup failed: %v", ErrSecretUnavailable, err)
		}
		if cred.EngagementID != engagementID || cred.Status != domain.CredentialStatusActive {
			return fmt.Errorf("%w: credential binding unavailable", ErrSecretUnavailable)
		}
		if !cred.ValidUntil.IsZero() && r.vaultNow().After(cred.ValidUntil) {
			return fmt.Errorf("%w: credential binding expired", ErrSecretUnavailable)
		}
	}
	return nil
}

func validateRequiredID(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("runtime: %s is required", field)
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("runtime: %s must not have surrounding whitespace", field)
	}
	if len(value) > maxWorkloadIDLen || hasControlChar(value) {
		return fmt.Errorf("runtime: invalid %s", field)
	}
	return nil
}

func validateOptionalID(field, value string) error {
	if value == "" {
		return nil
	}
	return validateRequiredID(field, value)
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c == '_':
		case c >= '0' && c <= '9':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}
