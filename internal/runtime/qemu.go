package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/dind"
)

// ProviderQEMU is the WorkloadRef.Provider value reported by QEMURuntime.
const ProviderQEMU = "qemu"

// ProviderQemu is an alias for ProviderQEMU.
const ProviderQemu = ProviderQEMU

const (
	// labelQEMUOverlay records the overlay disk name on runner and helper
	// containers so Reset/Snapshot/Stop/Cleanup/Reconcile can locate the
	// overlay without an in-memory registry. It is written by the runtime and
	// cannot be set by callers (the "rt." label namespace is reserved).
	labelQEMUOverlay = "rt.overlay"

	qemuUser             = dindUser
	qemuDataDir          = "/data"
	qemuSystemBinary     = "qemu-system-x86_64"
	qemuTmpfsPath        = "/tmp"
	qemuTmpfsOptions     = "rw,noexec,nosuid,size=64m"
	qemuHelperLogLimit   = int64(64 << 10)
	qemuMaxImageNameLen  = 255
	qemuMaxSnapshotLen   = 128
	qemuMaxVCPUs         = int64(1024)
	qemuNanoCPUsPerCPU   = int64(1_000_000_000)
	qemuDefaultMemory    = int64(4) << 30 // 4 GiB per VM binding defaults
	qemuDefaultNanoCPUs  = int64(2) * qemuNanoCPUsPerCPU
	qemuMaxHelperErrorLn = 2048
)

// QEMURuntime implements RuntimeProvider for KindVM workloads backed by a
// QEMU runner container inside dind. Base qcow2 images are read from ImageDir
// and made available at /data/<base> through the named DataVolume. Every VM
// gets a deterministic per-spec qcow2 overlay created, snapshotted and reset
// via short-lived helper containers from RunnerImage.
//
// QEMU VMs do not expose Linux container capabilities or command exec, and do
// not inject SecretBindings (there is no exec channel; secrets for guest
// tooling belong to higher-level WinRM/credential helpers): non-empty
// Capabilities return ErrCapabilityNotAllowed, non-empty SecretBindings return
// ErrUnsupported and Exec returns ErrUnsupported.
type QEMURuntime struct {
	Engine      *dind.Client
	ImageDir    string
	RunnerImage string
	DataVolume  string
	Now         func() time.Time
}

var _ RuntimeProvider = (*QEMURuntime)(nil)

func (r *QEMURuntime) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *QEMURuntime) requireEngine() error {
	if r == nil || r.Engine == nil {
		return errors.New("runtime: dind engine is not configured")
	}
	return nil
}

func (r *QEMURuntime) validateRuntimeConfig() error {
	if r == nil {
		return errors.New("runtime: qemu runtime is not configured")
	}
	if strings.TrimSpace(r.RunnerImage) == "" || strings.TrimSpace(r.RunnerImage) != r.RunnerImage ||
		hasControlChar(r.RunnerImage) || strings.ContainsAny(r.RunnerImage, " \t\r\n") {
		return errors.New("runtime: qemu runner image is not configured")
	}
	if !validQEMUVolumeName(r.DataVolume) {
		return errors.New("runtime: qemu data volume is invalid")
	}
	return nil
}

// BuildQEMUArgs returns the deterministic qemu-system-x86_64 arguments for an
// overlay disk and resource limits. The overlay is a basename under /data; an
// unsafe overlay input is replaced by a deterministic safe name so the result
// can never traverse /data or inject shell syntax. The drive explicitly pins
// format=qcow2 so QEMU never probes an untrusted format. Zero limits use the VM
// defaults (4 GiB memory, 2 vCPUs). NanoCPUs values >= 1e9 are interpreted as
// Docker NanoCPUs (1e9 per vCPU, rounded up); smaller positive values are
// accepted as a direct vCPU count for callers using the compact form.
func BuildQEMUArgs(overlay string, limits ResourceLimits) []string {
	overlay = normalizeQEMUOverlay(overlay)
	memoryBytes := limits.MemoryBytes
	if memoryBytes <= 0 {
		memoryBytes = qemuDefaultMemory
	}
	memoryMB := memoryBytes / (1 << 20)
	if memoryMB < 1 {
		memoryMB = 1
	}
	return []string{
		"-m", strconv.FormatInt(memoryMB, 10),
		"-smp", strconv.FormatInt(qemuCPUCount(limits.NanoCPUs), 10),
		"-drive", "file=" + qemuDataDir + "/" + overlay + ",format=qcow2",
		"-nographic",
		"-no-reboot",
	}
}

// BuildQEMUArgs is the method form of the exported BuildQEMUArgs helper.
func (r *QEMURuntime) BuildQEMUArgs(overlay string, limits ResourceLimits) []string {
	return BuildQEMUArgs(overlay, limits)
}

func qemuCPUCount(nano int64) int64 {
	if nano <= 0 {
		return qemuDefaultNanoCPUs / qemuNanoCPUsPerCPU
	}
	if nano < qemuNanoCPUsPerCPU {
		// Compact vCPU-count shorthand used by tests/callers (for example 2
		// instead of 2_000_000_000). Values too large to be a sane vCPU count
		// are treated as a sub-CPU NanoCPUs fraction and round up to 1.
		if nano <= qemuMaxVCPUs {
			return nano
		}
		return 1
	}
	cpus := (nano + qemuNanoCPUsPerCPU - 1) / qemuNanoCPUsPerCPU
	if cpus > qemuMaxVCPUs {
		cpus = qemuMaxVCPUs
	}
	if cpus < 1 {
		cpus = 1
	}
	return cpus
}

func normalizeQEMUOverlay(overlay string) string {
	if validQEMUOverlayFilename(overlay) {
		return overlay
	}
	sum := sha256.Sum256([]byte("rt-qemu-overlay-arg-v1\x00" + overlay))
	return "vm-" + hex.EncodeToString(sum[:12]) + ".qcow2"
}

func validQEMUOverlayFilename(name string) bool {
	if name == "" || len(name) > qemuMaxImageNameLen || name == "." || strings.Contains(name, "..") {
		return false
	}
	return validQEMUBasename(name)
}

// validQEMUBasename accepts only safe qcow2/image basenames: ASCII letters,
// digits, '.', '_' and '-', starting with an alphanumeric. It rejects paths,
// traversal, NUL/control characters, whitespace and shell metacharacters.
func validQEMUBasename(name string) bool {
	if name == "" || len(name) > qemuMaxImageNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func validQEMUImageName(name string) bool {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "..") {
		return false
	}
	return validQEMUBasename(name)
}

func validQEMUSnapshotName(name string) bool {
	if name == "" || len(name) > qemuMaxSnapshotLen || name == "." || name == ".." || strings.Contains(name, "..") {
		return false
	}
	if name[0] == '-' || name[0] == '.' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

func validQEMUVolumeName(name string) bool {
	if name == "" || len(name) > qemuMaxImageNameLen || name == "." || name == ".." || strings.Contains(name, "..") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func qemuOverlayName(seed string) string {
	sum := sha256.Sum256([]byte("rt-qemu-overlay-v1\x00" + seed))
	return "vm-" + hex.EncodeToString(sum[:12]) + ".qcow2"
}

func qemuOverlaySeed(engagementID, runID, nodeID, sessionID, imageRef string) string {
	return strings.Join([]string{engagementID, runID, nodeID, sessionID, imageRef}, "\x00")
}

func qemuOverlayNameForSpec(spec WorkloadSpec) string {
	return qemuOverlayName(qemuOverlaySeed(
		spec.EngagementID, spec.RunID, spec.NodeID, spec.SessionID, spec.ImageRef,
	))
}

// validGeneratedQEMUOverlayName accepts only the exact overlay names generated
// by qemuOverlayName: "vm-" followed by 24 lowercase hex digits and ".qcow2".
// This prevents a crafted/restored ref from resolving an arbitrary safe
// basename (for example a base image) in the shared DataVolume.
func validGeneratedQEMUOverlayName(name string) bool {
	const prefix = "vm-"
	const suffix = ".qcow2"
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
		return false
	}
	hexPart := name[len(prefix) : len(name)-len(suffix)]
	if len(hexPart) != 24 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func qemuOverlayForRef(ref WorkloadRef) (string, error) {
	if ref.Labels != nil {
		if name := ref.Labels[labelQEMUOverlay]; name != "" {
			if !validGeneratedQEMUOverlayName(name) {
				return "", errors.New("runtime: qemu overlay label is invalid")
			}
			return name, nil
		}
	}
	return qemuOverlayName(qemuOverlaySeed(
		ref.EngagementID, ref.RunID, ref.NodeID, ref.SessionID, ref.ImageRef,
	)), nil
}

func qemuHelperLabelsForRef(ref WorkloadRef, overlay string) map[string]string {
	labels := map[string]string{
		LabelEngagement:  ref.EngagementID,
		LabelRun:         ref.RunID,
		LabelNode:        ref.NodeID,
		LabelSession:     ref.SessionID,
		LabelKind:        string(KindVM),
		labelQEMUOverlay: overlay,
	}
	if ref.Labels != nil {
		for _, key := range []string{LabelEngagement, LabelRun, LabelNode, LabelSession} {
			if labels[key] == "" {
				if value, ok := ref.Labels[key]; ok {
					labels[key] = value
				}
			}
		}
		for key, value := range ref.Labels {
			if strings.HasPrefix(key, "rt.") {
				continue
			}
			labels[key] = value
		}
	}
	labels[LabelKind] = string(KindVM)
	labels[labelQEMUOverlay] = overlay
	return labels
}

// Create validates the VM spec, base image and runtime configuration before
// any Docker request, creates a per-VM qcow2 overlay with a short-lived helper
// container, then creates (but does not start) the hardened QEMU runner
// container. The returned ref carries the runner container ID, labels,
// expiry, timeout and cleanup policy.
func (r *QEMURuntime) Create(ctx context.Context, spec WorkloadSpec) (WorkloadRef, error) {
	if err := r.requireEngine(); err != nil {
		return WorkloadRef{}, err
	}
	if err := validateQEMUSpec(spec); err != nil {
		return WorkloadRef{}, err
	}
	if err := r.validateBaseImage(spec.ImageRef); err != nil {
		return WorkloadRef{}, err
	}
	if err := r.validateRuntimeConfig(); err != nil {
		return WorkloadRef{}, err
	}

	overlay := qemuOverlayNameForSpec(spec)
	labels := mergeRuntimeLabels(spec)
	labels[labelQEMUOverlay] = overlay

	memory := spec.Limits.MemoryBytes
	if memory == 0 {
		memory = qemuDefaultMemory
	}
	cpus := qemuCPUCount(spec.Limits.NanoCPUs)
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

	createCommand := fmt.Sprintf(
		"qemu-img create -f qcow2 -b %s/%s -F qcow2 %s/%s",
		qemuDataDir, spec.ImageRef, qemuDataDir, overlay,
	)
	if _, err := r.runHelper(ctx, labels, "overlay create", createCommand); err != nil {
		return WorkloadRef{}, err
	}

	runnerSpec := r.runnerContainerSpec(spec, labels, overlay, memory, cpus, pidsLimit)
	runnerID, err := r.Engine.ContainerCreate(ctx, spec.ContainerName, runnerSpec)
	if err != nil {
		removeErr := r.removeOverlayBestEffort(labels, overlay)
		var createErr error
		if hasDindStatus(err, http.StatusNotFound) {
			createErr = fmt.Errorf("%w: create qemu runner: %w", ErrImageMissing, err)
		} else {
			createErr = fmt.Errorf("runtime: create qemu runner: %w", err)
		}
		if removeErr != nil {
			return WorkloadRef{}, fmt.Errorf("%w (cleanup overlay: %v)", createErr, removeErr)
		}
		return WorkloadRef{}, createErr
	}
	for i := 1; i < len(spec.Networks); i++ {
		attachment := spec.Networks[i]
		cfg := dind.EndpointConfig{IPv4Address: attachment.IP}
		if attachment.Alias != "" {
			cfg.Aliases = []string{attachment.Alias}
		}
		if connectErr := r.Engine.NetworkConnectWithConfig(ctx, attachment.SegmentID, runnerID, cfg); connectErr != nil {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			removeRunnerErr := r.Engine.ContainerRemoveWithVolumes(cleanupCtx, runnerID, true, true)
			cancel()
			removeOverlayErr := r.removeOverlayBestEffort(labels, overlay)
			attachErr := fmt.Errorf("runtime: attach qemu vm network: %w", connectErr)
			if removeRunnerErr != nil {
				attachErr = fmt.Errorf("%w (cleanup runner: %v)", attachErr, removeRunnerErr)
			}
			if removeOverlayErr != nil {
				attachErr = fmt.Errorf("%w (cleanup overlay: %v)", attachErr, removeOverlayErr)
			}
			return WorkloadRef{}, attachErr
		}
	}

	return WorkloadRef{
		ID:           runnerID,
		Provider:     ProviderQEMU,
		EngagementID: spec.EngagementID,
		RunID:        spec.RunID,
		NodeID:       spec.NodeID,
		SessionID:    spec.SessionID,
		Kind:         spec.Kind,
		ImageRef:     spec.ImageRef,
		Labels:       copyStringMap(labels),
		Running:      false,
		ExpiresAt:    expiresAt,
		Timeout:      spec.Limits.Timeout,
		Cleanup:      spec.Cleanup,
	}, nil
}

func validateQEMUSpec(spec WorkloadSpec) error {
	if err := validateContainerName(spec.ContainerName); err != nil {
		return err
	}
	switch spec.Kind {
	case KindVM:
	default:
		return fmt.Errorf("%w: qemu runtime only supports vm workloads", ErrUnsupported)
	}
	if err := validateRequiredID("engagement id", spec.EngagementID); err != nil {
		return err
	}
	if err := validateOptionalID("run id", spec.RunID); err != nil {
		return err
	}
	if err := validateOptionalID("node id", spec.NodeID); err != nil {
		return err
	}
	if err := validateOptionalID("session id", spec.SessionID); err != nil {
		return err
	}
	if spec.Environment != "" && !spec.Environment.Valid() {
		return fmt.Errorf("runtime: unknown environment %q", spec.Environment)
	}
	if len(spec.Capabilities) > 0 {
		return fmt.Errorf("%w: qemu vms do not accept Linux capabilities", ErrCapabilityNotAllowed)
	}
	if len(spec.SecretBindings) > 0 {
		for _, binding := range spec.SecretBindings {
			if binding.FilePath != "" {
				return fmt.Errorf("%w: qemu runtime does not support secret file bindings", ErrUnsupported)
			}
		}
		return fmt.Errorf("%w: qemu runtime does not support secret bindings", ErrUnsupported)
	}
	if err := validateLimits(spec.Limits, spec.Cleanup); err != nil {
		return err
	}
	if err := validateCustomLabels(spec.Labels); err != nil {
		return err
	}
	if err := validateEnvs(spec.Envs); err != nil {
		return err
	}
	if err := validateCmdArgs(spec.Cmd); err != nil {
		return err
	}
	if err := validateNetworkAttachments(spec.Networks); err != nil {
		return err
	}
	if winSpec, isWindows := WindowsNetworkFromSpec(spec); isWindows {
		if len(spec.Networks) != 1 {
			return errors.New("runtime: windows VM requires exactly one isolated rt-labwin network attachment")
		}
		if err := winSpec.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (r *QEMURuntime) validateBaseImage(imageRef string) error {
	if strings.TrimSpace(r.ImageDir) == "" {
		return fmt.Errorf("%w: image directory is not configured", ErrImageMissing)
	}
	if !validQEMUImageName(imageRef) {
		return fmt.Errorf("%w: invalid base image reference", ErrImageMissing)
	}
	info, err := os.Lstat(filepath.Join(r.ImageDir, imageRef))
	if err != nil {
		return fmt.Errorf("%w: base image not found", ErrImageMissing)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: base image must be a regular file", ErrImageMissing)
	}
	return nil
}

func (r *QEMURuntime) runnerContainerSpec(spec WorkloadSpec, labels map[string]string, overlay string, memory, cpus int64, pidsLimit int) dind.ContainerSpec {
	env := make([]string, 0, len(spec.Envs))
	envKeys := make([]string, 0, len(spec.Envs))
	for key := range spec.Envs {
		envKeys = append(envKeys, key)
	}
	sort.Strings(envKeys)
	for _, key := range envKeys {
		env = append(env, key+"="+spec.Envs[key])
	}
	networkMode := "none"
	staticIP := ""
	if len(spec.Networks) > 0 {
		networkMode = spec.Networks[0].SegmentID
		staticIP = spec.Networks[0].IP
	}
	pids := int64(pidsLimit)
	args := BuildQEMUArgs(overlay, spec.Limits)
	if winSpec, isWindows := WindowsNetworkFromSpec(spec); isWindows {
		if built, err := BuildQEMUWindowsArgs(overlay, spec.Limits, winSpec); err == nil {
			args = built
		}
	}
	return dind.ContainerSpec{
		Image:           r.RunnerImage,
		Entrypoint:      []string{qemuSystemBinary},
		Cmd:             args,
		Env:             env,
		User:            qemuUser,
		WorkingDir:      qemuDataDir,
		Labels:          copyStringMap(labels),
		ReadOnlyRootfs:  true,
		Tmpfs:           map[string]string{qemuTmpfsPath: qemuTmpfsOptions},
		Mounts:          []dind.Mount{{Type: "volume", Source: r.DataVolume, Target: qemuDataDir}},
		Memory:          memory,
		PidsLimit:       &pids,
		NanoCPUs:        cpus * qemuNanoCPUsPerCPU,
		CapDrop:         []string{"ALL"},
		SecurityOpt:     []string{dindNoNewPrivileges},
		NetworkMode:     networkMode,
		NetworkStaticIP: staticIP,
	}
}

func (r *QEMURuntime) helperContainerSpec(labels map[string]string, command string) dind.ContainerSpec {
	return dind.ContainerSpec{
		Image:          r.RunnerImage,
		Entrypoint:     []string{"/bin/sh", "-c"},
		Cmd:            []string{command},
		User:           qemuUser,
		WorkingDir:     qemuDataDir,
		Labels:         copyStringMap(labels),
		ReadOnlyRootfs: true,
		Tmpfs:          map[string]string{qemuTmpfsPath: qemuTmpfsOptions},
		Mounts:         []dind.Mount{{Type: "volume", Source: r.DataVolume, Target: qemuDataDir}},
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{dindNoNewPrivileges},
		NetworkMode:    "none",
	}
}

// runHelper runs a bounded one-shot command in a short-lived helper container
// from RunnerImage with the shared /data volume, waits for it, reads its logs
// and always removes the helper container.
func (r *QEMURuntime) runHelper(ctx context.Context, labels map[string]string, action, command string) ([]byte, error) {
	if err := r.requireEngine(); err != nil {
		return nil, err
	}
	if err := r.validateRuntimeConfig(); err != nil {
		return nil, err
	}
	helperID, err := r.Engine.ContainerCreate(ctx, "", r.helperContainerSpec(labels, command))
	if err != nil {
		if hasDindStatus(err, http.StatusNotFound) {
			return nil, fmt.Errorf("%w: qemu helper image unavailable: %w", ErrImageMissing, err)
		}
		return nil, fmt.Errorf("runtime: qemu %s helper create: %w", action, err)
	}
	if err := r.Engine.ContainerStart(ctx, helperID); err != nil {
		if removeErr := r.removeHelperBestEffort(helperID); removeErr != nil {
			return nil, fmt.Errorf("runtime: qemu %s helper start: %w (cleanup: %v)", action, err, removeErr)
		}
		return nil, fmt.Errorf("runtime: qemu %s helper start: %w", action, err)
	}
	exitCode, waitErr := r.Engine.ContainerWait(ctx, helperID)
	logCtx := ctx
	if waitErr != nil {
		var cancel context.CancelFunc
		logCtx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	}
	stdout, stderr, _, logErr := r.Engine.ContainerLogsLimited(logCtx, helperID, qemuHelperLogLimit)
	removeErr := r.removeHelperBestEffort(helperID)
	output := make([]byte, 0, len(stdout)+len(stderr))
	output = append(output, stdout...)
	output = append(output, stderr...)

	if waitErr != nil {
		if removeErr != nil {
			return nil, fmt.Errorf("runtime: qemu %s helper wait: %v (cleanup: %v)", action, waitErr, removeErr)
		}
		return nil, fmt.Errorf("runtime: qemu %s helper wait: %w", action, waitErr)
	}
	if exitCode != 0 {
		detail := formatHelperOutput(output)
		if detail == "" && logErr != nil {
			detail = "helper logs unavailable"
		}
		var failErr error
		if detail != "" {
			failErr = fmt.Errorf("runtime: qemu %s failed (exit %d): %s", action, exitCode, detail)
		} else {
			failErr = fmt.Errorf("runtime: qemu %s failed (exit %d)", action, exitCode)
		}
		if removeErr != nil {
			return nil, fmt.Errorf("%w (cleanup: %v)", failErr, removeErr)
		}
		return nil, failErr
	}
	if removeErr != nil {
		return nil, fmt.Errorf("runtime: qemu %s helper cleanup: %w", action, removeErr)
	}
	return output, nil
}

func formatHelperOutput(output []byte) string {
	if len(output) == 0 {
		return ""
	}
	s := strings.Map(func(r rune) rune {
		switch r {
		case '\x00':
			return -1
		case '\r', '\n', '\t':
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, string(output))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > qemuMaxHelperErrorLn {
		s = s[:qemuMaxHelperErrorLn]
	}
	return s
}

func (r *QEMURuntime) removeHelperBestEffort(helperID string) error {
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return r.Engine.ContainerRemoveWithVolumes(cleanupCtx, helperID, true, true)
}

func (r *QEMURuntime) removeOverlayBestEffort(labels map[string]string, overlay string) error {
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := r.runHelper(cleanupCtx, labels, "overlay remove", "rm -f "+qemuDataDir+"/"+overlay)
	return err
}

// Start starts the long-lived QEMU runner container prepared by Create.
func (r *QEMURuntime) Start(ctx context.Context, ref WorkloadRef) error {
	if err := r.requireEngine(); err != nil {
		return err
	}
	if err := validateRequiredID("workload id", ref.ID); err != nil {
		return err
	}
	if err := r.Engine.ContainerStart(ctx, ref.ID); err != nil {
		return fmt.Errorf("runtime: start qemu vm: %w", err)
	}
	return nil
}

// Exec is not supported for QEMU VMs; guests are driven over their own
// network protocols (for example WinRM) rather than container exec.
func (r *QEMURuntime) Exec(ctx context.Context, ref WorkloadRef, cmd []string, opts ExecOptions) (ExecResult, error) {
	return ExecResult{}, fmt.Errorf("%w: qemu vms do not support exec", ErrUnsupported)
}

// Logs returns bounded runner container output (stdout followed by stderr).
func (r *QEMURuntime) Logs(ctx context.Context, ref WorkloadRef, limit int64) ([]byte, error) {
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
		return nil, fmt.Errorf("runtime: read qemu vm logs: %w", err)
	}
	if len(stderr) == 0 {
		return stdout, nil
	}
	out := make([]byte, 0, len(stdout)+len(stderr))
	out = append(out, stdout...)
	out = append(out, stderr...)
	return out, nil
}

// Snapshot creates a qcow2 snapshot of the VM overlay via a helper container.
func (r *QEMURuntime) Snapshot(ctx context.Context, ref WorkloadRef, name string) error {
	if err := r.requireEngine(); err != nil {
		return err
	}
	if err := validateRequiredID("workload id", ref.ID); err != nil {
		return err
	}
	if !validQEMUSnapshotName(name) {
		return errors.New("runtime: invalid qemu snapshot name")
	}
	overlay, err := qemuOverlayForRef(ref)
	if err != nil {
		return err
	}
	labels := qemuHelperLabelsForRef(ref, overlay)
	command := fmt.Sprintf("qemu-img snapshot -c %s %s/%s", name, qemuDataDir, overlay)
	if _, err := r.runHelper(ctx, labels, "snapshot", command); err != nil {
		return fmt.Errorf("runtime: snapshot qemu vm: %w", err)
	}
	return nil
}

// Reset reverts the VM overlay to a qcow2 snapshot via a helper container. It
// does not check that the snapshot exists before invoking qemu-img and does
// not stop or lock a live runner; callers (including U3 verification) must
// Snapshot before Reset and quiesce/stop the runner first.
func (r *QEMURuntime) Reset(ctx context.Context, ref WorkloadRef, snapshot string) error {
	if err := r.requireEngine(); err != nil {
		return err
	}
	if err := validateRequiredID("workload id", ref.ID); err != nil {
		return err
	}
	if !validQEMUSnapshotName(snapshot) {
		return errors.New("runtime: invalid qemu snapshot name")
	}
	overlay, err := qemuOverlayForRef(ref)
	if err != nil {
		return err
	}
	labels := qemuHelperLabelsForRef(ref, overlay)
	command := fmt.Sprintf("qemu-img snapshot -a %s %s/%s", snapshot, qemuDataDir, overlay)
	if _, err := r.runHelper(ctx, labels, "reset", command); err != nil {
		return fmt.Errorf("runtime: reset qemu vm: %w", err)
	}
	return nil
}

// Stop removes the runner container and, when Cleanup.Remove is set, removes
// the VM overlay disk. It is idempotent.
func (r *QEMURuntime) Stop(ctx context.Context, ref WorkloadRef, force bool) error {
	return r.removeVM(ctx, ref, "stop")
}

// Cleanup removes the runner container and, when Cleanup.Remove is set,
// removes the VM overlay disk. Retained overlays remain in DataVolume when
// Cleanup.Remove is false. It is idempotent.
func (r *QEMURuntime) Cleanup(ctx context.Context, ref WorkloadRef) error {
	return r.removeVM(ctx, ref, "cleanup")
}

func (r *QEMURuntime) removeVM(ctx context.Context, ref WorkloadRef, action string) error {
	if err := r.requireEngine(); err != nil {
		return err
	}
	if err := validateRequiredID("workload id", ref.ID); err != nil {
		return err
	}
	if err := r.Engine.ContainerRemoveWithVolumes(ctx, ref.ID, true, true); err != nil {
		return fmt.Errorf("runtime: %s qemu vm: %w", action, err)
	}
	if !ref.Cleanup.Remove {
		return nil
	}
	overlay, err := qemuOverlayForRef(ref)
	if err != nil {
		return fmt.Errorf("runtime: %s qemu vm overlay: %w", action, err)
	}
	labels := qemuHelperLabelsForRef(ref, overlay)
	command := "rm -f " + qemuDataDir + "/" + overlay
	if _, err := r.runHelper(ctx, labels, action+" overlay", command); err != nil {
		return fmt.Errorf("runtime: %s qemu vm overlay: %w", action, err)
	}
	return nil
}

// Stats reports runner container state from ContainerInspect.
func (r *QEMURuntime) Stats(ctx context.Context, ref WorkloadRef) (WorkloadStats, error) {
	if err := r.requireEngine(); err != nil {
		return WorkloadStats{}, err
	}
	if err := validateRequiredID("workload id", ref.ID); err != nil {
		return WorkloadStats{}, err
	}
	info, err := r.Engine.ContainerInspect(ctx, ref.ID)
	if err != nil {
		return WorkloadStats{}, fmt.Errorf("runtime: inspect qemu vm: %w", err)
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

// Reconcile lists QEMU runner containers labeled with rt.kind=vm and
// rt.engagement=<engagementID>. It returns refs for the caller to compare
// against active sessions; it does not remove containers itself.
func (r *QEMURuntime) Reconcile(ctx context.Context, engagementID string) ([]WorkloadRef, error) {
	if err := r.requireEngine(); err != nil {
		return nil, err
	}
	if err := validateRequiredID("engagement id", engagementID); err != nil {
		return nil, err
	}
	containers, err := r.Engine.ContainerListByLabels(ctx, map[string]string{
		LabelKind:       string(KindVM),
		LabelEngagement: engagementID,
	})
	if err != nil {
		return nil, fmt.Errorf("runtime: reconcile qemu vms: %w", err)
	}
	refs := make([]WorkloadRef, 0, len(containers))
	for _, container := range containers {
		if container.Labels[LabelKind] != string(KindVM) {
			continue
		}
		if container.Labels[LabelEngagement] != engagementID {
			continue
		}
		ref := WorkloadRef{
			ID:           container.ID,
			Provider:     ProviderQEMU,
			EngagementID: engagementID,
			RunID:        container.Labels[LabelRun],
			NodeID:       container.Labels[LabelNode],
			SessionID:    container.Labels[LabelSession],
			Kind:         KindVM,
			ImageRef:     container.Image,
			Labels:       copyStringMap(container.Labels),
			Running:      container.Running,
		}
		// The overlay label is preserved in Labels for later Stop/Cleanup.
		refs = append(refs, ref)
	}
	return refs, nil
}
