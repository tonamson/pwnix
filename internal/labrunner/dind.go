package labrunner

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"rtresearch/internal/dind"
	"rtresearch/internal/sandbox"
)

const (
	labelEngagement = "rt.m7.engagement"
	labelProfile    = "rt.m7.profile"
	labelService    = "rt.m7.service"
	labelServiceID  = "rt.m7.service_id"
	labelRun        = "rt.m7.run"
	labelNode       = "rt.m7.node"

	cleanupTimeout = 10 * time.Second
)

// DindRunner implements Runner using the Docker Engine REST API inside dind.
// It never uses the host Docker socket, host network, privileged mode, host
// bind mounts, published ports, or a container runtime socket mount.
type DindRunner struct {
	Engine        *dind.Client
	Now           func() time.Time
	NetworkPrefix string
	Images        *sandbox.Manager
}

// NewDindRunner constructs a DindRunner with defaults.
func NewDindRunner(engine *dind.Client, images *sandbox.Manager) *DindRunner {
	return &DindRunner{
		Engine:        engine,
		Now:           time.Now,
		NetworkPrefix: DefaultNetworkPrefix,
		Images:        images,
	}
}

// Name returns the stable runner name persisted in lab_availability.
func (r *DindRunner) Name() string { return "dind" }

// SupportsCapabilities validates the lab capability allowlist.
func (r *DindRunner) SupportsCapabilities(caps []string) error {
	return ValidateCapabilities(caps)
}

func (r *DindRunner) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *DindRunner) prefix() string {
	if r != nil && strings.TrimSpace(r.NetworkPrefix) != "" {
		return r.NetworkPrefix
	}
	return DefaultNetworkPrefix
}

func (r *DindRunner) requireEngine() (*dind.Client, error) {
	if r == nil || r.Engine == nil {
		return nil, ErrRunnerUnavailable{Reason: "dind engine is not configured"}
	}
	return r.Engine, nil
}

// Available checks that the dind engine answers _ping.
func (r *DindRunner) Available(ctx context.Context) (Availability, error) {
	engine, err := r.requireEngine()
	if err != nil {
		return Availability{Available: false, Reason: err.Error()}, nil
	}
	if err := engine.Ping(ctx); err != nil {
		if ctx != nil && ctx.Err() != nil {
			return Availability{Available: false, Reason: sanitizeReason(err.Error())}, ctx.Err()
		}
		return Availability{Available: false, Reason: "dind unreachable: " + sanitizeReason(err.Error())}, nil
	}
	return Availability{Available: true}, nil
}

// EnsureImage verifies the image exists in dind or lazily builds it through
// the sandbox image manager hook. Missing images without a registered builder
// fail closed; success is only reported after verification.
func (r *DindRunner) EnsureImage(ctx context.Context, imageRef string) (ImageStatus, error) {
	if err := ValidateImageRef(imageRef); err != nil {
		return ImageStatus{}, err
	}
	engine, err := r.requireEngine()
	if err != nil {
		return ImageStatus{}, err
	}
	if r.Images != nil {
		if err := r.Images.EnsureToolImage(ctx, imageRef); err != nil {
			reason := sanitizeReason(err.Error())
			return ImageStatus{Available: false, Building: false, Reason: reason},
				ErrRunnerUnavailable{Reason: fmt.Sprintf("image %q unavailable: %s", imageRef, reason)}
		}
		return ImageStatus{Available: true}, nil
	}
	present, err := engine.ImageInspect(ctx, imageRef)
	if err != nil {
		return ImageStatus{}, err
	}
	if !present {
		reason := fmt.Sprintf("image %q not present and no image manager configured", imageRef)
		return ImageStatus{Available: false, Reason: reason}, ErrRunnerUnavailable{Reason: reason}
	}
	return ImageStatus{Available: true}, nil
}

func validateLabels(labels map[string]string) error {
	if len(labels) > 64 {
		return errors.New("labrunner: too many labels")
	}
	for k, v := range labels {
		if k == "" || len(k) > 128 || len(v) > 256 {
			return fmt.Errorf("labrunner: invalid label %q", k)
		}
		for _, s := range []string{k, v} {
			for _, r := range s {
				if r < 0x20 || r == 0x7f {
					return fmt.Errorf("labrunner: label %q contains control characters", k)
				}
			}
		}
		lower := strings.ToLower(k)
		if strings.Contains(lower, "secret") || strings.Contains(lower, "password") || strings.Contains(lower, "token") {
			return fmt.Errorf("labrunner: label key %q is not allowed", k)
		}
	}
	return nil
}

func cloneLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func mergeLabLabels(in map[string]string, engagementID, profile, service string) (map[string]string, error) {
	if strings.TrimSpace(engagementID) == "" {
		return nil, errors.New("labrunner: engagement_id is required")
	}
	labels := cloneLabels(in)
	if profile != "" {
		labels[labelProfile] = profile
	}
	labels[labelEngagement] = engagementID
	if service == "" {
		service = "lab"
	}
	labels[labelService] = service
	if err := validateLabels(labels); err != nil {
		return nil, err
	}
	return labels, nil
}

// NetworkEnsure creates or reuses an internal lab network with required
// engagement/profile/service labels. isolated_l2 networks explicitly disable
// IP masquerade and never configure a gateway.
func (r *DindRunner) NetworkEnsure(ctx context.Context, spec NetworkSpec) (NetworkInfo, error) {
	engine, err := r.requireEngine()
	if err != nil {
		return NetworkInfo{}, err
	}
	if err := validateResourceName(spec.Name, r.prefix()); err != nil {
		return NetworkInfo{}, err
	}
	if strings.TrimSpace(spec.EngagementID) == "" {
		return NetworkInfo{}, errors.New("labrunner: network engagement_id is required")
	}
	switch spec.Profile {
	case NetworkProfileIsolated, NetworkProfileIsolatedL2:
	default:
		return NetworkInfo{}, fmt.Errorf("labrunner: unknown network profile %q", spec.Profile)
	}
	service := spec.Labels[labelService]
	labels, err := mergeLabLabels(spec.Labels, spec.EngagementID, spec.Profile, service)
	if err != nil {
		return NetworkInfo{}, err
	}
	existing, found, err := engine.NetworkInspectInfo(ctx, spec.Name)
	if err != nil {
		return NetworkInfo{}, fmt.Errorf("inspect lab network %q: %w", spec.Name, err)
	}
	if found {
		if !existing.Internal {
			return NetworkInfo{}, fmt.Errorf("labrunner: existing network %q is not internal", spec.Name)
		}
		if existing.Labels[labelEngagement] != spec.EngagementID || existing.Labels[labelProfile] != spec.Profile {
			return NetworkInfo{}, fmt.Errorf("labrunner: existing network %q has mismatched lab labels", spec.Name)
		}
		return NetworkInfo{
			ID: existing.ID, Name: spec.Name, Profile: spec.Profile,
			Internal: true, Labels: cloneLabels(existing.Labels),
		}, nil
	}
	opts := dind.NetworkCreateOptions{
		Name:     spec.Name,
		Driver:   "bridge",
		Internal: true,
		Labels:   labels,
	}
	if spec.Profile == NetworkProfileIsolatedL2 {
		// L2 isolation: no NAT and no bridge gateway/default route. Internal
		// already blocks external routing; gateway_mode=none additionally
		// removes the bridge gateway address. Docker 28+ honors gateway_mode;
		// older daemons ignore unknown bridge options, with Internal=true
		// remaining the enforced isolation.
		opts.Options = map[string]string{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
			"com.docker.network.bridge.gateway_mode_ipv4":    "none",
			"com.docker.network.bridge.gateway_mode_ipv6":    "none",
		}
	}
	id, err := engine.NetworkCreateWithOptions(ctx, opts)
	if err != nil {
		return NetworkInfo{}, fmt.Errorf("create lab network %q: %w", spec.Name, err)
	}
	return NetworkInfo{ID: id, Name: spec.Name, Profile: spec.Profile, Internal: true, Labels: labels}, nil
}

// NetworkRemove removes a lab-only internal network. Missing networks succeed.
func (r *DindRunner) NetworkRemove(ctx context.Context, name string) error {
	engine, err := r.requireEngine()
	if err != nil {
		return err
	}
	if err := validateResourceName(name, r.prefix()); err != nil {
		return err
	}
	err = engine.NetworkRemove(ctx, name)
	if err == nil {
		return nil
	}
	var apiErr *dind.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == 404 {
		return nil
	}
	return fmt.Errorf("remove lab network %q: %w", name, err)
}

// VolumeEnsure creates or verifies an engagement-scoped named volume with
// required lab labels.
func (r *DindRunner) VolumeEnsure(ctx context.Context, spec VolumeSpec) (string, error) {
	engine, err := r.requireEngine()
	if err != nil {
		return "", err
	}
	if err := validateResourceName(spec.Name, r.prefix()); err != nil {
		return "", err
	}
	if strings.TrimSpace(spec.EngagementID) == "" {
		return "", errors.New("labrunner: volume engagement_id is required")
	}
	service := spec.Labels[labelService]
	labels, err := mergeLabLabels(spec.Labels, spec.EngagementID, "", service)
	if err != nil {
		return "", err
	}
	info, found, err := engine.VolumeInspect(ctx, spec.Name)
	if err != nil {
		return "", fmt.Errorf("inspect lab volume %q: %w", spec.Name, err)
	}
	if found {
		if info.Labels[labelEngagement] != spec.EngagementID {
			return "", fmt.Errorf("labrunner: existing volume %q has mismatched lab labels", spec.Name)
		}
		return spec.Name, nil
	}
	if err := engine.VolumeCreate(ctx, spec.Name, labels); err != nil {
		return "", fmt.Errorf("create lab volume %q: %w", spec.Name, err)
	}
	info, found, err = engine.VolumeInspect(ctx, spec.Name)
	if err != nil {
		return "", fmt.Errorf("verify lab volume %q: %w", spec.Name, err)
	}
	if !found {
		return "", fmt.Errorf("labrunner: lab volume %q missing after create", spec.Name)
	}
	if info.Labels[labelEngagement] != spec.EngagementID {
		return "", fmt.Errorf("labrunner: lab volume %q has mismatched engagement label", spec.Name)
	}
	return spec.Name, nil
}

// VolumeRemove removes a lab volume. Missing volumes succeed.
func (r *DindRunner) VolumeRemove(ctx context.Context, name string) error {
	engine, err := r.requireEngine()
	if err != nil {
		return err
	}
	if err := validateResourceName(name, r.prefix()); err != nil {
		return err
	}
	if err := engine.VolumeRemove(ctx, name, true); err != nil {
		return fmt.Errorf("remove lab volume %q: %w", name, err)
	}
	return nil
}

func randomSuffix() (string, error) {
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("labrunner: generate container suffix: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func sanitizePart(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		out = "lab"
	}
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// CreateContainer creates a hardened, non-root, read-only-rootfs container
// attached only to validated internal lab networks. Additional networks are
// attached with NetworkConnect; failures remove the created container.
func (r *DindRunner) CreateContainer(ctx context.Context, spec ContainerSpec) (string, error) {
	engine, err := r.requireEngine()
	if err != nil {
		return "", err
	}
	limits, err := validateContainerFields(spec)
	if err != nil {
		return "", err
	}
	seenNetworks := map[string]bool{}
	for _, a := range spec.Networks {
		if err := ValidateNetworkAttachment(a); err != nil {
			return "", err
		}
		if err := validateResourceName(a.Name, r.prefix()); err != nil {
			return "", err
		}
		if seenNetworks[a.Name] {
			return "", fmt.Errorf("labrunner: duplicate network attachment %q", a.Name)
		}
		seenNetworks[a.Name] = true
	}
	seenVolumes := map[string]bool{}
	for _, v := range spec.Volumes {
		if err := validateResourceName(v.Name, r.prefix()); err != nil {
			return "", err
		}
		if v.EngagementID != "" && v.EngagementID != spec.EngagementID {
			return "", errors.New("labrunner: volume engagement does not match container engagement")
		}
		if seenVolumes[v.Name] {
			return "", fmt.Errorf("labrunner: duplicate volume %q", v.Name)
		}
		seenVolumes[v.Name] = true
	}
	tmpfs, err := normalizeTmpfs(spec.Tmpfs)
	if err != nil {
		return "", err
	}
	serviceName := spec.ServiceName
	if strings.TrimSpace(serviceName) == "" {
		serviceName = "lab"
	}
	labels, err := mergeLabLabels(spec.Labels, spec.EngagementID, spec.Networks[0].Profile, serviceName)
	if err != nil {
		return "", err
	}
	if spec.ServiceID != "" {
		labels[labelServiceID] = spec.ServiceID
	}
	if spec.RunID != "" {
		labels[labelRun] = spec.RunID
	}
	if spec.NodeID != "" {
		labels[labelNode] = spec.NodeID
	}
	if err := validateLabels(labels); err != nil {
		return "", err
	}
	suffix, err := randomSuffix()
	if err != nil {
		return "", err
	}
	name := r.prefix() + sanitizePart(spec.EngagementID, 24) + "-" + sanitizePart(serviceName, 24) + "-" + suffix

	mounts := make([]dind.Mount, 0, len(spec.Volumes))
	for _, v := range spec.Volumes {
		target := "/work/volumes/" + v.Name
		if strings.Contains(target, "..") {
			return "", fmt.Errorf("labrunner: invalid volume mount target for %q", v.Name)
		}
		mounts = append(mounts, dind.Mount{Type: "volume", Source: v.Name, Target: target})
	}
	pids := int64(limits.PidsLimit)
	nanoCPUs := int64(math.Round(limits.NanoCPUs * 1e9))
	caps := append([]string(nil), spec.Capabilities...)
	cspec := dind.ContainerSpec{
		Image:          spec.Image,
		Cmd:            append([]string(nil), spec.Cmd...),
		Entrypoint:     append([]string(nil), spec.Entrypoint...),
		User:           SandboxUser,
		WorkingDir:     "/work",
		Labels:         labels,
		ReadOnlyRootfs: true,
		Tmpfs:          tmpfs,
		Mounts:         mounts,
		LogConfig: &dind.LogConfig{
			Type:   "json-file",
			Config: map[string]string{"max-size": "10m", "max-file": "1"},
		},
		Memory:      limits.MemoryBytes,
		PidsLimit:   &pids,
		NanoCPUs:    nanoCPUs,
		CapAdd:      caps,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges"},
		NetworkMode: spec.Networks[0].Name,
		AutoRemove:  false,
	}
	id, err := engine.ContainerCreate(ctx, name, cspec)
	if err != nil {
		return "", fmt.Errorf("create lab container %q: %w", name, err)
	}
	for _, a := range spec.Networks[1:] {
		if err := engine.NetworkConnect(ctx, a.Name, id, nil); err != nil {
			cleanupCtx, cancel := cleanupContext(ctx)
			_ = engine.ContainerRemoveWithVolumes(cleanupCtx, id, true, true)
			cancel()
			return "", fmt.Errorf("attach lab container %q to network %q: %w", id, a.Name, err)
		}
	}
	return id, nil
}

func validateID(id string) error {
	if strings.TrimSpace(id) == "" || len(id) > 256 {
		return errors.New("labrunner: container id is required")
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return errors.New("labrunner: container id contains control characters")
		}
	}
	return nil
}

func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// StartContainer starts a previously created container.
func (r *DindRunner) StartContainer(ctx context.Context, containerID string) error {
	engine, err := r.requireEngine()
	if err != nil {
		return err
	}
	if err := validateID(containerID); err != nil {
		return err
	}
	if err := engine.ContainerStart(ctx, containerID); err != nil {
		return fmt.Errorf("start lab container %q: %w", containerID, err)
	}
	return nil
}

// StopContainer stops a container with a bounded timeout. Missing/not-running
// containers are treated as success for idempotent cleanup.
func (r *DindRunner) StopContainer(ctx context.Context, containerID string, timeout time.Duration) error {
	engine, err := r.requireEngine()
	if err != nil {
		return err
	}
	if err := validateID(containerID); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	if err := engine.ContainerStop(ctx, containerID, timeout); err != nil {
		var apiErr *dind.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == 404 {
			return nil
		}
		return fmt.Errorf("stop lab container %q: %w", containerID, err)
	}
	return nil
}

// RemoveContainer force-removes a container and its anonymous volumes.
func (r *DindRunner) RemoveContainer(ctx context.Context, containerID string, force bool) error {
	engine, err := r.requireEngine()
	if err != nil {
		return err
	}
	if err := validateID(containerID); err != nil {
		return err
	}
	if err := engine.ContainerRemoveWithVolumes(ctx, containerID, force, true); err != nil {
		return fmt.Errorf("remove lab container %q: %w", containerID, err)
	}
	return nil
}

// InspectContainer returns bounded runtime state and health.
func (r *DindRunner) InspectContainer(ctx context.Context, containerID string) (ContainerInfo, error) {
	engine, err := r.requireEngine()
	if err != nil {
		return ContainerInfo{}, err
	}
	if err := validateID(containerID); err != nil {
		return ContainerInfo{}, err
	}
	raw, err := engine.ContainerInspect(ctx, containerID)
	if err != nil {
		if errors.Is(err, dind.ErrNotFound) {
			return ContainerInfo{}, fmt.Errorf("%w: %s", ErrContainerNotFound, containerID)
		}
		return ContainerInfo{}, fmt.Errorf("inspect lab container %q: %w", containerID, err)
	}
	info := ContainerInfo{
		ID: raw.ID, Name: raw.Name, Running: raw.Running, Status: raw.Status,
		ExitCode: raw.ExitCode, Image: raw.Image, Labels: cloneLabels(raw.Labels),
	}
	switch raw.Health {
	case "unhealthy":
		info.Healthy = false
		info.Health = "unhealthy"
	case "healthy":
		info.Healthy = raw.Running
		info.Health = "healthy"
	case "":
		if raw.Running {
			info.Healthy = true
			info.Health = "healthy"
		} else {
			info.Health = "unknown"
		}
	default:
		info.Health = raw.Health
		info.Healthy = raw.Running && raw.Health == "healthy"
	}
	return info, nil
}

// ContainerLogs returns bounded container output, optionally trimmed to the
// last tail lines (tail <= 0 keeps the full bounded output).
func (r *DindRunner) ContainerLogs(ctx context.Context, containerID string, tail int) ([]byte, error) {
	engine, err := r.requireEngine()
	if err != nil {
		return nil, err
	}
	if err := validateID(containerID); err != nil {
		return nil, err
	}
	if tail < 0 || tail > 10000 {
		return nil, errors.New("labrunner: log tail must be between 0 and 10000")
	}
	stdout, stderr, _, err := engine.ContainerLogsLimited(ctx, containerID, DefaultLogLimitBytes)
	if err != nil {
		return nil, fmt.Errorf("read lab container %q logs: %w", containerID, err)
	}
	var buf bytes.Buffer
	buf.Write(stdout)
	buf.Write(stderr)
	out := buf.Bytes()
	if len(out) > int(DefaultLogLimitBytes) {
		out = out[:DefaultLogLimitBytes]
	}
	if tail > 0 && len(out) > 0 {
		lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
		if len(lines) > tail {
			out = []byte(strings.Join(lines[len(lines)-tail:], "\n") + "\n")
		}
	}
	return append([]byte(nil), out...), nil
}

// ListOrphans lists all lab-labelled containers, networks and volumes for an
// engagement. The manager compares them against active service rows.
func (r *DindRunner) ListOrphans(ctx context.Context, engagementID string) (OrphanSet, error) {
	engine, err := r.requireEngine()
	if err != nil {
		return OrphanSet{}, err
	}
	if strings.TrimSpace(engagementID) == "" {
		return OrphanSet{}, errors.New("labrunner: engagement_id is required")
	}
	filters := map[string][]string{"label": {labelEngagement + "=" + engagementID}}
	out := OrphanSet{}
	containers, err := engine.ContainerList(ctx, filters)
	if err != nil {
		return OrphanSet{}, fmt.Errorf("list lab containers: %w", err)
	}
	for _, c := range containers {
		if c.Labels[labelEngagement] == engagementID {
			out.Containers = append(out.Containers, c.ID)
		}
	}
	networks, err := engine.NetworkList(ctx)
	if err != nil {
		return OrphanSet{}, fmt.Errorf("list lab networks: %w", err)
	}
	for _, n := range networks {
		if n.Labels[labelEngagement] == engagementID && strings.HasPrefix(n.Name, r.prefix()) {
			out.Networks = append(out.Networks, n.Name)
		}
	}
	volumes, err := engine.VolumeList(ctx, filters)
	if err != nil {
		return OrphanSet{}, fmt.Errorf("list lab volumes: %w", err)
	}
	for _, v := range volumes {
		if v.Labels[labelEngagement] == engagementID {
			out.Volumes = append(out.Volumes, v.Name)
		}
	}
	sort.Strings(out.Containers)
	sort.Strings(out.Networks)
	sort.Strings(out.Volumes)
	return out, nil
}

// RunEphemeral runs a bounded one-shot hardened container on a lab internal
// network and always removes it afterwards.
func (r *DindRunner) RunEphemeral(ctx context.Context, spec EphemeralSpec) (ExecResult, error) {
	engine, err := r.requireEngine()
	if err != nil {
		return ExecResult{}, err
	}
	if strings.TrimSpace(spec.EngagementID) == "" {
		return ExecResult{}, errors.New("labrunner: engagement_id is required")
	}
	if err := ValidateImageRef(spec.Image); err != nil {
		return ExecResult{}, err
	}
	if len(spec.Cmd) == 0 || strings.TrimSpace(spec.Cmd[0]) == "" {
		return ExecResult{}, errors.New("labrunner: ephemeral cmd is required")
	}
	if err := validateResourceName(spec.NetworkName, r.prefix()); err != nil {
		return ExecResult{}, err
	}
	collectPaths, err := sandbox.ValidateCollectOutputPaths(spec.CollectFiles)
	if err != nil {
		return ExecResult{}, err
	}
	if _, err := r.EnsureImage(ctx, spec.Image); err != nil {
		return ExecResult{}, err
	}
	limits, err := NormalizeResourceLimits(spec.Limits)
	if err != nil {
		return ExecResult{}, err
	}
	timeout := spec.Timeout
	if timeout == 0 {
		timeout = limits.Timeout
	}
	if timeout < MinTimeout || timeout > MaxTimeout {
		return ExecResult{}, fmt.Errorf("labrunner: ephemeral timeout must be between %s and %s", MinTimeout, MaxTimeout)
	}
	maxOutput := spec.MaxOutputBytes
	if maxOutput <= 0 {
		maxOutput = DefaultLogLimitBytes
	}
	if maxOutput > 16<<20 {
		maxOutput = 16 << 20
	}
	serviceName := spec.ServiceName
	if serviceName == "" {
		serviceName = "ephemeral"
	}
	containerID, err := r.CreateContainer(ctx, ContainerSpec{
		EngagementID:   spec.EngagementID,
		RunID:          spec.RunID,
		NodeID:         spec.NodeID,
		ServiceName:    serviceName,
		Image:          spec.Image,
		Cmd:            spec.Cmd,
		Networks:       []NetworkAttachment{{Name: spec.NetworkName, Profile: NetworkProfileIsolated, Internal: true}},
		Limits:         limits,
		ReadOnlyRootfs: true,
	})
	if err != nil {
		return ExecResult{}, err
	}
	result := ExecResult{ContainerID: containerID, ExitCode: -1}
	cleanup := func() error {
		cleanupCtx, cancel := cleanupContext(ctx)
		defer cancel()
		return r.RemoveContainer(cleanupCtx, containerID, true)
	}
	fail := func(err error) (ExecResult, error) {
		if cleanupErr := cleanup(); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
		return result, err
	}
	if err := r.StartContainer(ctx, containerID); err != nil {
		return fail(err)
	}
	waitCtx, cancelWait := context.WithCancel(ctx)
	defer cancelWait()
	type waitResult struct {
		code int
		err  error
	}
	waitCh := make(chan waitResult, 1)
	go func() {
		code, err := engine.ContainerWait(waitCtx, containerID)
		waitCh <- waitResult{code: code, err: err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		cancelWait()
		return fail(ctx.Err())
	case <-timer.C:
		cancelWait()
		return fail(fmt.Errorf("labrunner: ephemeral container timed out after %s", timeout))
	case wr := <-waitCh:
		if wr.err != nil {
			return fail(fmt.Errorf("wait for lab container %q: %w", containerID, wr.err))
		}
		result.ExitCode = wr.code
		stdout, stderr, truncated, err := engine.ContainerLogsLimited(ctx, containerID, maxOutput)
		if err != nil {
			return fail(fmt.Errorf("read lab container %q logs: %w", containerID, err))
		}
		result.Stdout = stdout
		result.Stderr = stderr
		result.Truncated = truncated
		if len(collectPaths) > 0 {
			collected, collectErr := sandbox.CollectOutputFiles(ctx, engine, containerID, collectPaths)
			if collectErr != nil {
				return fail(fmt.Errorf("collect lab container %q files: %w", containerID, collectErr))
			}
			result.CollectedFiles = collected
		}
		if err := cleanup(); err != nil {
			return result, err
		}
		return result, nil
	}
}
