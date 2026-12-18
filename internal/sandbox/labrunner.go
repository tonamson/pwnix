package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"rtresearch/internal/dind"
	"rtresearch/internal/phase3"
)

const (
	labEphemeralNetworkPrefix = "rt-lab-ephem-"
	labEphemeralLabel         = "rt.m7.ephemeral"
	labProfileLabel           = "rt.m7.profile"
	labEphemeralTmpTmpfs      = "rw,noexec,nosuid,nodev,size=64m"
)

// LabToolRunSpec describes one ephemeral Phase 3 lab tool execution on an
// internal lab-only network. It is deliberately neutral and accepts only the
// canonical Phase 3 ephemeral tool images.
type LabToolRunSpec struct {
	EngagementID     string
	RunID            string
	ToolInvocationID string
	ContainerName    string
	Image            string
	// Profile is the resolved lab profile: lab-isolated or lab-windows.
	Profile      string
	Cmd          []string
	CollectFiles []string
	// MaxOutputBytes bounds captured stdout+stderr.
	MaxOutputBytes int64
	Timeout        time.Duration
	Limits         *EffectiveLimits
}

// EnsureLabNetwork creates or verifies the per-engagement internal network for
// a Phase 3 lab profile. Lab ephemeral networks have no masquerade and no
// gateway/default route, and are labelled separately from lab service
// resources so service orphan reconcile never races ephemeral tool runs.
func (m *Manager) EnsureLabNetwork(ctx context.Context, engagementID, profile string) (NetworkInfo, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return NetworkInfo{}, err
	}
	if strings.TrimSpace(engagementID) == "" {
		return NetworkInfo{}, errors.New("sandbox: lab network engagement id is required")
	}
	var prefix string
	switch profile {
	case "lab-isolated":
		prefix = labEphemeralNetworkPrefix + "iso-"
	case "lab-windows":
		prefix = labEphemeralNetworkPrefix + "win-"
	default:
		return NetworkInfo{}, fmt.Errorf("sandbox: unknown lab profile %q", profile)
	}
	name, err := prefixedNetworkName(prefix, engagementID)
	if err != nil {
		return NetworkInfo{}, err
	}
	labels := map[string]string{
		labEphemeralLabel: "true",
		labProfileLabel:   profile,
		"rt.engagement":   engagementID,
	}
	existing, found, err := engine.NetworkInspectInfo(ctx, name)
	if err != nil {
		return NetworkInfo{}, fmt.Errorf("inspect lab network %q: %w", name, err)
	}
	if found {
		if !existing.Internal {
			return NetworkInfo{}, fmt.Errorf("sandbox: existing lab network %q is not internal", name)
		}
		if existing.Labels[labEphemeralLabel] != "true" ||
			existing.Labels["rt.engagement"] != engagementID ||
			existing.Labels[labProfileLabel] != profile {
			return NetworkInfo{}, fmt.Errorf("sandbox: existing lab network %q has mismatched labels", name)
		}
		return NetworkInfo{Name: name}, nil
	}
	if _, err := engine.NetworkCreateWithOptions(ctx, dind.NetworkCreateOptions{
		Name:     name,
		Driver:   "bridge",
		Internal: true,
		Labels:   labels,
		Options: map[string]string{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
			"com.docker.network.bridge.gateway_mode_ipv4":    "none",
			"com.docker.network.bridge.gateway_mode_ipv6":    "none",
		},
	}); err != nil {
		return NetworkInfo{}, fmt.Errorf("create lab network %q: %w", name, err)
	}
	return NetworkInfo{Name: name}, nil
}

func generateLabContainerName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate lab container name: %w", err)
	}
	return "rt-lab-" + hex.EncodeToString(b[:]), nil
}

func validateLabToolImage(profile, image string) error {
	switch profile {
	case "lab-isolated":
		if image != phase3.ImageLabTools {
			return fmt.Errorf("sandbox: lab-isolated profile requires image %q, got %q", phase3.ImageLabTools, image)
		}
	case "lab-windows":
		if image != phase3.ImageLabWine {
			return fmt.Errorf("sandbox: lab-windows profile requires image %q, got %q", phase3.ImageLabWine, image)
		}
	default:
		return fmt.Errorf("sandbox: unknown lab profile %q", profile)
	}
	return nil
}

func validateLabToolRunSpec(spec LabToolRunSpec) error {
	if strings.TrimSpace(spec.EngagementID) == "" {
		return errors.New("sandbox: lab run engagement id is required")
	}
	if strings.TrimSpace(spec.Image) == "" {
		return errors.New("sandbox: lab tool image is required")
	}
	if err := validateLabToolImage(spec.Profile, spec.Image); err != nil {
		return err
	}
	if len(spec.Cmd) == 0 || strings.TrimSpace(spec.Cmd[0]) == "" {
		return errors.New("sandbox: lab tool command is required")
	}
	for _, arg := range spec.Cmd {
		if arg == "" || strings.ContainsAny(arg, "\x00\r\n") {
			return errors.New("sandbox: lab tool command contains empty or control arguments")
		}
	}
	if cname := strings.TrimSpace(spec.ContainerName); cname != "" {
		if cname != spec.ContainerName || strings.ContainsAny(cname, " \t\r\n/\\") || len(cname) > 128 {
			return errors.New("sandbox: lab container name is invalid")
		}
	}
	if spec.MaxOutputBytes < 0 {
		return errors.New("sandbox: lab max output bytes must not be negative")
	}
	if spec.Timeout < 0 {
		return errors.New("sandbox: lab timeout must not be negative")
	}
	if l := spec.Limits; l != nil {
		if l.MemoryBytes != 0 && (l.MemoryBytes < minCloudMemoryBytes || l.MemoryBytes > maxCloudMemoryBytes) {
			return fmt.Errorf("sandbox: lab memory_bytes %d out of bounds", l.MemoryBytes)
		}
		if l.NanoCPUs != 0 && (l.NanoCPUs < minCloudNanoCPUs || l.NanoCPUs > maxCloudNanoCPUs) {
			return fmt.Errorf("sandbox: lab nano_cpus %v out of bounds", l.NanoCPUs)
		}
		if l.PidsLimit != 0 && (l.PidsLimit < int(minCloudPids) || l.PidsLimit > 2048) {
			return fmt.Errorf("sandbox: lab pids_limit %d out of bounds (32..2048)", l.PidsLimit)
		}
	}
	if _, _, _, err := validateCloudLimits(spec.Limits); err != nil {
		return err
	}
	if _, err := validateCloudCollectPaths(spec.CollectFiles); err != nil {
		return err
	}
	return nil
}

// RunLabTool creates a hardened ephemeral Phase 3 lab container on an internal
// lab network (no gateway/default route, no host ports/mounts/socket), waits
// for exit or timeout, captures bounded logs and allowlisted /work/out files,
// and always force-removes the container and its anonymous volume.
func (m *Manager) RunLabTool(ctx context.Context, spec LabToolRunSpec) (ToolRunResult, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return ToolRunResult{}, err
	}
	if err := validateLabToolRunSpec(spec); err != nil {
		return ToolRunResult{}, err
	}
	network, err := m.EnsureLabNetwork(ctx, spec.EngagementID, spec.Profile)
	if err != nil {
		return ToolRunResult{}, err
	}
	collectPaths, err := validateCloudCollectPaths(spec.CollectFiles)
	if err != nil {
		return ToolRunResult{}, err
	}
	memoryBytes, nanoCPUs, pidsLimit, err := validateCloudLimits(spec.Limits)
	if err != nil {
		return ToolRunResult{}, err
	}
	maxOutputBytes := spec.MaxOutputBytes
	if maxOutputBytes <= 0 {
		maxOutputBytes = defaultCloudOutputBytes
	}
	if maxOutputBytes > maxCloudOutputBytes {
		maxOutputBytes = maxCloudOutputBytes
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = defaultCloudTimeout
	}
	name := strings.TrimSpace(spec.ContainerName)
	if name == "" {
		name, err = generateLabContainerName()
		if err != nil {
			return ToolRunResult{}, err
		}
	}
	labels := map[string]string{
		labEphemeralLabel: "true",
		labProfileLabel:   spec.Profile,
		"rt.engagement":   spec.EngagementID,
	}
	if strings.TrimSpace(spec.RunID) != "" {
		labels["rt.m7.run"] = spec.RunID
	}
	if strings.TrimSpace(spec.ToolInvocationID) != "" {
		labels["rt.m7.invocation"] = spec.ToolInvocationID
	}
	containerSpec := dind.ContainerSpec{
		Image:          spec.Image,
		Cmd:            append([]string(nil), spec.Cmd...),
		User:           fmt.Sprintf("%d:%d", cloudFileUID, cloudFileGID),
		WorkingDir:     workMountTarget,
		Labels:         labels,
		ReadOnlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": labEphemeralTmpTmpfs},
		// Anonymous writable volume for wrapper output (/work/out); removed
		// with the container (v=1) on every cleanup path. No host bind mounts.
		Mounts:      []dind.Mount{{Type: "volume", Target: workMountTarget}},
		LogConfig:   containerLogConfig(),
		Memory:      memoryBytes,
		PidsLimit:   &pidsLimit,
		NanoCPUs:    nanoCPUs,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges"},
		NetworkMode: network.Name,
		AutoRemove:  false,
	}
	id, err := engine.ContainerCreate(ctx, name, containerSpec)
	if err != nil {
		return ToolRunResult{}, fmt.Errorf("create lab tool container %q: %w", name, err)
	}
	res := ToolRunResult{ContainerID: id, ExitCode: -1}
	cleanup := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if err := engine.ContainerRemoveWithVolumes(cleanupCtx, id, true, true); err != nil {
			return fmt.Errorf("remove lab tool container %q: %w", id, err)
		}
		return nil
	}
	fail := func(err error) (ToolRunResult, error) {
		if cleanupErr := cleanup(); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
		return res, err
	}
	startedAt := m.now()
	if err := engine.ContainerStart(ctx, id); err != nil {
		res.Duration = m.now().Sub(startedAt)
		return fail(fmt.Errorf("start lab tool container %q: %w", id, err))
	}
	waitCtx, cancelWait := context.WithCancel(ctx)
	defer cancelWait()
	type waitOutcome struct {
		code int
		err  error
	}
	waitCh := make(chan waitOutcome, 1)
	go func() {
		code, err := engine.ContainerWait(waitCtx, id)
		waitCh <- waitOutcome{code: code, err: err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case outcome := <-waitCh:
		if outcome.err != nil {
			res.Duration = m.now().Sub(startedAt)
			return fail(fmt.Errorf("wait for lab tool container %q: %w", id, outcome.err))
		}
		res.ExitCode = outcome.code
		stdout, stderr, truncated, err := engine.ContainerLogsLimited(ctx, id, maxOutputBytes)
		if err != nil {
			res.Duration = m.now().Sub(startedAt)
			return fail(fmt.Errorf("read logs for lab tool container %q: %w", id, err))
		}
		res.Stdout = stdout
		res.Stderr = stderr
		res.Truncated = truncated
		res.Duration = m.now().Sub(startedAt)
		if len(collectPaths) > 0 {
			collected, collectErr := collectCloudOutputFiles(ctx, engine, id, collectPaths)
			if collectErr != nil {
				return fail(collectErr)
			}
			res.CollectedFiles = collected
		}
		if cleanupErr := cleanup(); cleanupErr != nil {
			return res, cleanupErr
		}
		return res, nil
	case <-timer.C:
		cancelWait()
		killCtx, cancelKill := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		killErr := engine.ContainerKill(killCtx, id)
		if stdout, stderr, truncated, logErr := engine.ContainerLogsLimited(killCtx, id, maxOutputBytes); logErr == nil {
			res.Stdout = stdout
			res.Stderr = stderr
			res.Truncated = truncated
		}
		cancelKill()
		res.Duration = m.now().Sub(startedAt)
		err := fmt.Errorf("%w: lab tool container %q exceeded timeout %s", ErrToolTimeout, id, timeout)
		if killErr != nil {
			err = errors.Join(err, fmt.Errorf("kill lab tool container %q: %w", id, killErr))
		}
		return fail(err)
	case <-ctx.Done():
		cancelWait()
		killCtx, cancelKill := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		killErr := engine.ContainerKill(killCtx, id)
		if stdout, stderr, truncated, logErr := engine.ContainerLogsLimited(killCtx, id, maxOutputBytes); logErr == nil {
			res.Stdout = stdout
			res.Stderr = stderr
			res.Truncated = truncated
		}
		cancelKill()
		res.Duration = m.now().Sub(startedAt)
		err := fmt.Errorf("lab tool container %q wait: %w", id, ctx.Err())
		if killErr != nil {
			err = errors.Join(err, fmt.Errorf("kill lab tool container %q: %w", id, killErr))
		}
		return fail(err)
	}
}
