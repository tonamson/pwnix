// Package runtime defines the provider-neutral workload runtime contract used
// by V2 sessions, tool runs, VMs and cloud workloads.
//
// A RuntimeProvider creates and drives isolated workloads. The concrete
// providers (dind, QEMU, cloud) implement the same interface so the engine and
// session service never talk to a container or VM engine directly.
//
// Secrets are bound through SecretBindings only: callers pass vault credential
// IDs, never plaintext values. The provider resolves credentials from the
// vault at execution time and injects them transiently (env on Exec or
// post-start file upload). There is no second secret binding format; the
// session metadata "secret_refs" list adapts 1:1 to SecretBindings.
package runtime

import (
	"context"
	"errors"
	"fmt"
	"time"

	"pwnix/internal/domain"
)

// WorkloadKind identifies what a workload is used for.
type WorkloadKind string

const (
	KindTool    WorkloadKind = "tool"
	KindSession WorkloadKind = "session"
	KindVM      WorkloadKind = "vm"
	KindCloud   WorkloadKind = "cloud"
)

// Valid reports whether k is one of the documented workload kinds.
func (k WorkloadKind) Valid() bool {
	switch k {
	case KindTool, KindSession, KindVM, KindCloud:
		return true
	}
	return false
}

// NetworkAttachment asks the provider to attach the workload to a segment
// network. SegmentID is the provider network identifier (for dind, the Docker
// network name/ID), Alias is an optional DNS alias and IP an optional static
// address.
type NetworkAttachment struct {
	SegmentID string
	Alias     string
	IP        string
}

// SecretBinding binds one vault credential to a workload.
//
// EnvVar is injected into the environment of each Exec call (never into the
// container create body). FilePath is a clean absolute file path inside the
// container that is uploaded after the container is running (post-start) via
// the provider's single-file archive upload. FileMode must be 0400 (credential
// files, the default when zero) or 0444 (read-only data). Both EnvVar and
// FilePath may be set on one binding.
//
// CredentialID is a vault credential ID scoped to the workload's engagement.
type SecretBinding struct {
	CredentialID string
	EnvVar       string
	FilePath     string
	FileMode     int64
}

// ResourceLimits bounds a workload's resources and lifetime. Zero values are
// replaced by provider defaults where documented (dind: 256 MiB memory,
// 128 PIDs, 60 minute TTL).
type ResourceLimits struct {
	MemoryBytes int64
	NanoCPUs    int64
	PidsLimit   int
	TTL         time.Duration
	Timeout     time.Duration
}

// CleanupSpec describes post-run cleanup policy. Remove requests removal of
// the workload; ActionsJSON carries provider-neutral cleanup metadata.
type CleanupSpec struct {
	TTL         time.Duration
	Remove      bool
	ActionsJSON string
}

// WorkloadSpec is the provider-neutral request to create a workload.
type WorkloadSpec struct {
	EngagementID string
	RunID        string
	NodeID       string
	SessionID    string
	// ContainerName optionally assigns a unique Docker container name (and
	// therefore embedded-DNS hostname on user-defined networks). It must be a
	// safe DNS/container token; empty lets Docker generate a random name.
	ContainerName string
	Kind          WorkloadKind
	ImageRef      string
	Cmd           []string
	Networks      []NetworkAttachment
	// Envs are non-secret environment variables. Secret values must only be
	// supplied through SecretBindings.
	Envs           map[string]string
	SecretBindings []SecretBinding
	Limits         ResourceLimits
	Cleanup        CleanupSpec
	// Labels are optional extra labels. Keys in the reserved "rt." namespace
	// are rejected so callers cannot override required runtime labels.
	Labels map[string]string
	// Environment defaults to production when empty; capabilities require
	// the lab environment.
	Environment domain.Environment
	// AllowedCapabilities is the engagement policy allowlist. Empty means no
	// capabilities are allowed.
	AllowedCapabilities []string
	// Capabilities are the requested Linux capabilities. Only NET_RAW and
	// NET_ADMIN are recognized.
	Capabilities []string
	// DNS optionally sets container resolver addresses (for example loopback
	// 127.0.0.1 when routing through Tor DNS).
	DNS []string
}

// WorkloadRef identifies a workload created by a RuntimeProvider. It is a
// value type so it can be persisted or passed between engine steps; it never
// contains secret plaintext. SecretBindings are carried on the ref so Exec can
// resolve credentials at execution time without an in-memory-only registry.
type WorkloadRef struct {
	ID           string
	Provider     string
	EngagementID string
	RunID        string
	NodeID       string
	SessionID    string
	Kind         WorkloadKind
	ImageRef     string
	Labels       map[string]string
	Running      bool
	ExpiresAt    time.Time
	Timeout      time.Duration
	// Cleanup captures the cleanup policy from WorkloadSpec.Cleanup so
	// Stop/Cleanup can honor Cleanup.Remove (for example removing a QEMU
	// overlay disk) without an in-memory registry. Reconcile may leave it zero
	// when the policy cannot be reconstructed from container metadata.
	Cleanup CleanupSpec
	// SecretBindings are metadata references (credential IDs, env names and
	// file paths), never secret values.
	SecretBindings []SecretBinding
}

// ExecOptions configures one Exec call. Env holds non-secret KEY=VALUE
// entries; Timeout overrides the timeout captured from WorkloadSpec.Limits at
// Create time; MaxBytes bounds captured stdout+stderr.
type ExecOptions struct {
	Env      []string
	Timeout  time.Duration
	MaxBytes int64
}

// ExecResult is the bounded outcome of Exec. A non-zero ExitCode is a valid
// result, not an error.
type ExecResult struct {
	ExitCode  int
	Stdout    []byte
	Stderr    []byte
	Truncated bool
}

// WorkloadStats is the provider-reported state of a workload.
type WorkloadStats struct {
	ID       string
	Name     string
	Image    string
	Status   string
	Running  bool
	ExitCode int
	Health   string
	Labels   map[string]string
}

// RuntimeProvider is the provider-neutral workload lifecycle contract.
type RuntimeProvider interface {
	Create(ctx context.Context, spec WorkloadSpec) (WorkloadRef, error)
	Start(ctx context.Context, ref WorkloadRef) error
	Exec(ctx context.Context, ref WorkloadRef, cmd []string, opts ExecOptions) (ExecResult, error)
	Logs(ctx context.Context, ref WorkloadRef, limit int64) ([]byte, error)
	Snapshot(ctx context.Context, ref WorkloadRef, name string) error
	Reset(ctx context.Context, ref WorkloadRef, snapshot string) error
	Stop(ctx context.Context, ref WorkloadRef, force bool) error
	Cleanup(ctx context.Context, ref WorkloadRef) error
	Stats(ctx context.Context, ref WorkloadRef) (WorkloadStats, error)
	Reconcile(ctx context.Context, engagementID string) ([]WorkloadRef, error)
}

// Sentinel errors returned by RuntimeProvider implementations. Callers use
// errors.Is to classify failures.
var (
	// ErrUnsupported reports an operation the provider does not implement
	// (for example snapshots on a dind container, or Exec on a VM).
	ErrUnsupported = errors.New("runtime: operation unsupported")
	// ErrImageMissing reports that the requested image/reference does not
	// exist or cannot be used by the provider.
	ErrImageMissing = errors.New("runtime: image missing")
	// ErrSecretUnavailable reports that a SecretBinding credential is
	// missing, belongs to another engagement, is revoked/expired or cannot be
	// resolved. Providers fail closed before touching the workload.
	ErrSecretUnavailable = errors.New("runtime: secret unavailable")
	// ErrCapabilityNotAllowed reports an unknown capability or a requested
	// capability that is not in the policy allowlist.
	ErrCapabilityNotAllowed = errors.New("runtime: capability not allowed")
	// ErrCapabilityRequiresLab reports a capability request outside the lab
	// environment.
	ErrCapabilityRequiresLab = errors.New("runtime: capability requires lab environment")
)

// The exact set of Linux capabilities a workload may request.
const (
	CapabilityNetRaw   = "NET_RAW"
	CapabilityNetAdmin = "NET_ADMIN"
)

// Default resource values applied by the dind runtime when unspecified.
const (
	DefaultMemoryBytes int64         = 256 << 20
	DefaultPidsLimit   int           = 128
	DefaultTTL         time.Duration = 60 * time.Minute
)

// ValidateCapabilities validates a capability request fail-closed.
//
// Rules, in order:
//   - every requested capability must be in the allowlist {NET_RAW, NET_ADMIN};
//     otherwise ErrCapabilityNotAllowed;
//   - any non-empty request outside environment=lab (empty environment is
//     production) returns ErrCapabilityRequiresLab;
//   - every requested capability must be present in allowed (the engagement
//     policy allowlist; empty means deny everything), otherwise
//     ErrCapabilityNotAllowed.
//
// An empty request is always valid. Callers must call this before creating or
// mutating any workload. QEMU providers additionally reject any non-empty
// capability request with ErrCapabilityNotAllowed because VMs do not expose
// Linux container capabilities.
func ValidateCapabilities(environment domain.Environment, allowed, requested []string) error {
	for _, capability := range requested {
		if !isKnownCapability(capability) {
			return fmt.Errorf("%w: unknown capability %q", ErrCapabilityNotAllowed, capability)
		}
	}
	if len(requested) > 0 && environment.Effective() != domain.EnvironmentLab {
		return fmt.Errorf("%w: requested capabilities require environment=lab", ErrCapabilityRequiresLab)
	}
	if len(requested) == 0 {
		return nil
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, capability := range allowed {
		allowedSet[capability] = struct{}{}
	}
	for _, capability := range requested {
		if _, ok := allowedSet[capability]; !ok {
			return fmt.Errorf("%w: capability %q is not allowed by policy", ErrCapabilityNotAllowed, capability)
		}
	}
	return nil
}

func isKnownCapability(capability string) bool {
	switch capability {
	case CapabilityNetRaw, CapabilityNetAdmin:
		return true
	}
	return false
}

// dedupeCapabilities preserves request order while removing duplicates.
func dedupeCapabilities(requested []string) []string {
	if len(requested) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(requested))
	out := make([]string, 0, len(requested))
	for _, capability := range requested {
		if _, ok := seen[capability]; ok {
			continue
		}
		seen[capability] = struct{}{}
		out = append(out, capability)
	}
	return out
}
