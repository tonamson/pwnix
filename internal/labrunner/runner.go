// Package labrunner abstracts the container runtime used for M7 Phase 3 lab
// services and ephemeral lab tooling. Every implementation executes inside
// dind only (never on the host) and fails closed when the runtime or image is
// unavailable.
package labrunner

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"rtresearch/internal/sandbox"
)

// Runtime resource defaults and bounds shared by M7 runners and descriptors.
const (
	DefaultMemoryBytes int64 = 512 * 1024 * 1024
	MinMemoryBytes     int64 = 64 * 1024 * 1024
	MaxMemoryBytes     int64 = 4 * 1024 * 1024 * 1024

	DefaultNanoCPUs float64 = 0.5
	MinNanoCPUs     float64 = 0.05
	MaxNanoCPUs     float64 = 2.0

	DefaultPidsLimit = 256
	MinPidsLimit     = 32
	MaxPidsLimit     = 2048
	CapPidsLimit     = 1024

	MinTTL         = 60 * time.Second
	MaxTTL         = 7200 * time.Second
	DefaultTTL     = 600 * time.Second
	MinTimeout     = 1 * time.Second
	MaxTimeout     = 3600 * time.Second
	DefaultTimeout = 60 * time.Second

	// SandboxUser is the unprivileged uid:gid used for every lab container.
	SandboxUser = "65532:65532"
	SandboxUID  = 65532
	SandboxGID  = 65532

	// CapabilityNetRaw and CapabilityNetAdmin are the only capabilities a
	// lab-only service (Responder L2 poisoning) may add.
	CapabilityNetRaw   = "NET_RAW"
	CapabilityNetAdmin = "NET_ADMIN"

	// NetworkProfileIsolated is an internal bridge network without a gateway
	// or masquerade; NetworkProfileIsolatedL2 is an internal L2 bridge with
	// ip masquerade explicitly disabled.
	NetworkProfileIsolated   = "isolated"
	NetworkProfileIsolatedL2 = "isolated_l2"

	DefaultNetworkPrefix = "rt-lab-"
	DefaultLogLimitBytes = int64(1 << 20)
)

// ErrRunnerUnavailable is returned when a runner or its required image is not
// configured, absent, or failed to build. It never indicates fake success.
type ErrRunnerUnavailable struct {
	Reason string
}

func (e ErrRunnerUnavailable) Error() string {
	reason := strings.TrimSpace(e.Reason)
	if reason == "" {
		reason = "runner unavailable"
	}
	return "lab runner unavailable: " + reason
}

// IsRunnerUnavailable reports whether err wraps or is ErrRunnerUnavailable.
func IsRunnerUnavailable(err error) bool {
	var target ErrRunnerUnavailable
	return errors.As(err, &target)
}

// ErrContainerNotFound is returned by InspectContainer when the container does
// not exist.
var ErrContainerNotFound = errors.New("labrunner: container not found")

// Runner is the full lifecycle runtime abstraction for lab services.
type Runner interface {
	Name() string
	Available(ctx context.Context) (Availability, error)
	EnsureImage(ctx context.Context, imageRef string) (ImageStatus, error)

	NetworkEnsure(ctx context.Context, spec NetworkSpec) (NetworkInfo, error)
	NetworkRemove(ctx context.Context, name string) error
	VolumeEnsure(ctx context.Context, spec VolumeSpec) (string, error)
	VolumeRemove(ctx context.Context, name string) error

	CreateContainer(ctx context.Context, spec ContainerSpec) (string, error)
	StartContainer(ctx context.Context, containerID string) error
	StopContainer(ctx context.Context, containerID string, timeout time.Duration) error
	RemoveContainer(ctx context.Context, containerID string, force bool) error
	InspectContainer(ctx context.Context, containerID string) (ContainerInfo, error)
	ContainerLogs(ctx context.Context, containerID string, tail int) ([]byte, error)

	ListOrphans(ctx context.Context, engagementID string) (OrphanSet, error)
	RunEphemeral(ctx context.Context, spec EphemeralSpec) (ExecResult, error)
}

// CapabilitySupporter is implemented by runners that can safely add the
// allowlisted lab capabilities (NET_RAW/NET_ADMIN).
type CapabilitySupporter interface {
	SupportsCapabilities(caps []string) error
}

// Availability reports whether a runner is usable.
type Availability struct {
	Available bool
	Reason    string
}

// ImageStatus reports whether an image exists or could be lazily built.
type ImageStatus struct {
	Available bool
	Building  bool
	Reason    string
}

// NetworkSpec describes a lab-only internal network.
type NetworkSpec struct {
	Name         string
	EngagementID string
	Profile      string
	Labels       map[string]string
}

// NetworkInfo describes an ensured lab network.
type NetworkInfo struct {
	ID       string
	Name     string
	Profile  string
	Internal bool
	Labels   map[string]string
}

// VolumeSpec describes an engagement-scoped named volume.
type VolumeSpec struct {
	Name         string
	EngagementID string
	Labels       map[string]string
}

// ResourceLimits bounds a lab container. Zero values normalize to defaults in
// NormalizeResourceLimits; PidsLimit above CapPidsLimit is clamped to 1024.
type ResourceLimits struct {
	MemoryBytes int64
	NanoCPUs    float64
	PidsLimit   int
	TTL         time.Duration
	Timeout     time.Duration
}

// NormalizeResourceLimits validates limits and applies unified defaults/bounds.
func NormalizeResourceLimits(l ResourceLimits) (ResourceLimits, error) {
	out := l
	if out.MemoryBytes == 0 {
		out.MemoryBytes = DefaultMemoryBytes
	}
	if out.MemoryBytes < MinMemoryBytes || out.MemoryBytes > MaxMemoryBytes {
		return ResourceLimits{}, fmt.Errorf("labrunner: memory_bytes must be between %d and %d", MinMemoryBytes, MaxMemoryBytes)
	}
	if out.NanoCPUs == 0 {
		out.NanoCPUs = DefaultNanoCPUs
	}
	if math.IsNaN(out.NanoCPUs) || math.IsInf(out.NanoCPUs, 0) || out.NanoCPUs < MinNanoCPUs || out.NanoCPUs > MaxNanoCPUs {
		return ResourceLimits{}, fmt.Errorf("labrunner: nano_cpus must be between %.2f and %.1f", MinNanoCPUs, MaxNanoCPUs)
	}
	if out.PidsLimit == 0 {
		out.PidsLimit = DefaultPidsLimit
	}
	if out.PidsLimit < MinPidsLimit || out.PidsLimit > MaxPidsLimit {
		return ResourceLimits{}, fmt.Errorf("labrunner: pids_limit must be between %d and %d", MinPidsLimit, MaxPidsLimit)
	}
	if out.PidsLimit > CapPidsLimit {
		out.PidsLimit = CapPidsLimit
	}
	if out.TTL == 0 {
		out.TTL = DefaultTTL
	}
	if out.TTL < MinTTL || out.TTL > MaxTTL {
		return ResourceLimits{}, fmt.Errorf("labrunner: ttl must be between %s and %s", MinTTL, MaxTTL)
	}
	if out.Timeout == 0 {
		out.Timeout = DefaultTimeout
	}
	if out.Timeout < MinTimeout || out.Timeout > MaxTimeout {
		return ResourceLimits{}, fmt.Errorf("labrunner: timeout must be between %s and %s", MinTimeout, MaxTimeout)
	}
	return out, nil
}

// ValidateResourceLimits enforces strictly positive bounded descriptor limits
// (before the runner applies the pids execution cap).
func ValidateResourceLimits(l ResourceLimits) error {
	if l.MemoryBytes <= 0 || l.NanoCPUs <= 0 || l.PidsLimit <= 0 || l.TTL <= 0 || l.Timeout <= 0 {
		return errors.New("labrunner: all resource limits must be positive")
	}
	if math.IsNaN(l.NanoCPUs) || math.IsInf(l.NanoCPUs, 0) {
		return errors.New("labrunner: nano_cpus must be finite")
	}
	if _, err := NormalizeResourceLimits(l); err != nil {
		return err
	}
	return nil
}

// NetworkAttachment attaches a lab container to one internal lab network.
type NetworkAttachment struct {
	Name     string
	Profile  string
	Internal bool
}

// TmpfsMount is a bounded in-memory mount for hardened containers.
type TmpfsMount struct {
	Path    string
	Options string
}

// VolumeMount is a named volume created for a service.
type VolumeMount struct {
	Name string
}

// ServiceSpec describes one long-lived lab service container.
type ServiceSpec struct {
	EngagementID   string
	ServiceID      string
	RunID          string
	NodeID         string
	ServiceName    string
	Image          string
	Cmd            []string
	Networks       []NetworkAttachment
	Volumes        []VolumeSpec
	Labels         map[string]string
	Limits         ResourceLimits
	ReadOnlyRootfs bool
	Tmpfs          []TmpfsMount
	Capabilities   []string
	Entrypoint     []string
}

// ContainerSpec is the canonical container creation request accepted by
// CreateContainer. It intentionally has no privileged, host-network, port
// binding or host-bind fields.
type ContainerSpec struct {
	EngagementID   string
	ServiceID      string
	RunID          string
	NodeID         string
	ServiceName    string
	Image          string
	Cmd            []string
	Networks       []NetworkAttachment
	Volumes        []VolumeSpec
	Labels         map[string]string
	Limits         ResourceLimits
	ReadOnlyRootfs bool
	Tmpfs          []TmpfsMount
	Capabilities   []string
	Entrypoint     []string
}

// ContainerInfo is the persisted view of a container's runtime state.
type ContainerInfo struct {
	ID       string
	Name     string
	Running  bool
	Status   string
	Healthy  bool
	Health   string
	ExitCode int
	Image    string
	Labels   map[string]string
}

// OrphanSet lists engagement-labelled resources observed in the runtime.
type OrphanSet struct {
	Containers []string
	Networks   []string
	Volumes    []string
}

// EphemeralSpec describes a bounded one-shot lab container run.
type EphemeralSpec struct {
	EngagementID   string
	RunID          string
	NodeID         string
	ServiceName    string
	Image          string
	Cmd            []string
	NetworkName    string
	Limits         ResourceLimits
	Timeout        time.Duration
	MaxOutputBytes int64
	// CollectFiles lists allowlisted /work/out paths copied out before
	// removal (bounded by the sandbox collection contract).
	CollectFiles []string
}

// ExecResult is the bounded outcome of RunEphemeral.
type ExecResult struct {
	ContainerID    string
	ExitCode       int
	Stdout         []byte
	Stderr         []byte
	Truncated      bool
	CollectedFiles []sandbox.CollectedFile
}

var (
	localImageRefPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*:[A-Za-z0-9._-]+$`)
	imageRefPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/@:-]{0,511}$`)
	resourceNamePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	tmpfsOptionsPattern  = regexp.MustCompile(`^[A-Za-z0-9=,._-]*$`)
)

// ValidateLocalImageRef validates a local-only image reference (name:tag, no
// registry host/scheme/path). Used by WineRunner and config overrides.
func ValidateLocalImageRef(ref string) error {
	if ref == "" || ref != strings.TrimSpace(ref) || len(ref) > 256 {
		return errors.New("labrunner: local image ref is required")
	}
	if strings.ContainsAny(ref, " \t\r\n\x00") || strings.Contains(ref, "..") {
		return fmt.Errorf("labrunner: invalid local image ref %q", ref)
	}
	if !localImageRefPattern.MatchString(ref) {
		return fmt.Errorf("labrunner: %q is not a valid local image ref (expected name:tag)", ref)
	}
	return nil
}

// ValidateImageRef validates a general image reference accepted by EnsureImage.
func ValidateImageRef(ref string) error {
	if ref == "" || ref != strings.TrimSpace(ref) || len(ref) > 512 {
		return errors.New("labrunner: image ref is required")
	}
	if strings.ContainsAny(ref, " \t\r\n\x00") || strings.Contains(ref, "..") || !imageRefPattern.MatchString(ref) {
		return fmt.Errorf("labrunner: invalid image ref %q", ref)
	}
	return nil
}

// ValidateLocalNetworkName rejects names that could join non-lab networks.
func validateResourceName(name string, prefix string) error {
	if !resourceNamePattern.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("labrunner: invalid lab resource name %q", name)
	}
	if !strings.HasPrefix(name, prefix) {
		return fmt.Errorf("labrunner: lab resource %q must use prefix %q", name, prefix)
	}
	lower := strings.ToLower(name)
	for _, forbidden := range []string{"control", "dind-net", "rt-egress", "host", "bridge"} {
		if lower == forbidden {
			return fmt.Errorf("labrunner: forbidden network name %q", name)
		}
	}
	return nil
}

// ValidateCapabilities enforces the lab-only capability allowlist.
func ValidateCapabilities(caps []string) error {
	seen := make(map[string]bool, len(caps))
	for _, c := range caps {
		switch c {
		case CapabilityNetRaw, CapabilityNetAdmin:
		default:
			return fmt.Errorf("labrunner: capability %q is not allowed (allowlist: NET_RAW, NET_ADMIN)", c)
		}
		if seen[c] {
			return fmt.Errorf("labrunner: duplicate capability %q", c)
		}
		seen[c] = true
	}
	return nil
}

// ValidateNetworkAttachment validates a single lab network attachment.
func ValidateNetworkAttachment(a NetworkAttachment) error {
	if !resourceNamePattern.MatchString(a.Name) || strings.Contains(a.Name, "..") {
		return fmt.Errorf("labrunner: invalid network attachment name %q", a.Name)
	}
	switch a.Profile {
	case NetworkProfileIsolated:
		if strings.EqualFold(a.Name, "isolated") {
			// Names are always computed with the lab prefix by callers; still
			// reject reserved names below.
		}
	case NetworkProfileIsolatedL2:
	default:
		return fmt.Errorf("labrunner: unknown network profile %q", a.Profile)
	}
	if !a.Internal {
		return fmt.Errorf("labrunner: network %q must be internal", a.Name)
	}
	lower := strings.ToLower(a.Name)
	for _, forbidden := range []string{"control", "dind-net", "rt-egress", "host", "none", "bridge", "default"} {
		if lower == forbidden {
			return fmt.Errorf("labrunner: network %q is forbidden", a.Name)
		}
	}
	return nil
}

// DefaultTmpfs returns the hardened tmpfs mounts for lab containers. /tmp is
// sized for Sliver's first-run Go/Zig asset extraction (~577MB) under the
// hardened container contract while keeping noexec/nosuid/nodev; memory limits
// still bound actual usage.
func DefaultTmpfs() []TmpfsMount {
	return []TmpfsMount{
		{Path: "/tmp", Options: "rw,noexec,nosuid,nodev,size=768m"},
		{Path: "/work", Options: "rw,noexec,nosuid,nodev,size=256m"},
	}
}

func normalizeTmpfs(spec []TmpfsMount) (map[string]string, error) {
	out := make(map[string]string, len(spec)+2)
	for _, m := range DefaultTmpfs() {
		out[m.Path] = m.Options
	}
	for _, m := range spec {
		if m.Path == "" || !strings.HasPrefix(m.Path, "/") || strings.Contains(m.Path, "..") ||
			strings.ContainsAny(m.Path, " \t\r\n\x00") || m.Path == "/" {
			return nil, fmt.Errorf("labrunner: invalid tmpfs path %q", m.Path)
		}
		opts := m.Options
		if opts == "" {
			opts = "rw,noexec,nosuid,nodev,size=64m"
		}
		if len(opts) > 128 || !tmpfsOptionsPattern.MatchString(opts) {
			return nil, fmt.Errorf("labrunner: invalid tmpfs options for %q", m.Path)
		}
		out[m.Path] = opts
	}
	return out, nil
}

func sanitizeReason(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > 512 {
		s = s[:512]
	}
	if s == "" {
		s = "unknown error"
	}
	return s
}

func validateContainerFields(spec ContainerSpec) (ResourceLimits, error) {
	if strings.TrimSpace(spec.EngagementID) == "" {
		return ResourceLimits{}, errors.New("labrunner: engagement_id is required")
	}
	if err := ValidateImageRef(spec.Image); err != nil {
		return ResourceLimits{}, err
	}
	if len(spec.Networks) == 0 {
		return ResourceLimits{}, errors.New("labrunner: at least one lab network is required")
	}
	if err := ValidateCapabilities(spec.Capabilities); err != nil {
		return ResourceLimits{}, err
	}
	if !spec.ReadOnlyRootfs {
		return ResourceLimits{}, errors.New("labrunner: read_only_rootfs must be true")
	}
	limits, err := NormalizeResourceLimits(spec.Limits)
	if err != nil {
		return ResourceLimits{}, err
	}
	return limits, nil
}
