package labrunner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"pwnix/internal/dind"
	"pwnix/internal/sandbox"
)

const (
	// WineImageRef is the canonical local Wine runner image built lazily in
	// dind by the Task 8 sandbox image registry.
	WineImageRef = "pwnix-lab-wine:local"
	// WineImageEnv optionally overrides the Wine image reference in explicit
	// dev/test configuration. It is validated as a local image ref.
	WineImageEnv = "PWNIX_LAB_WINE_IMAGE"
)

// WineRunner manages the lab-only Windows-native Wine container inside dind.
// It embeds DindRunner for hardening/network/volume lifecycle and never falls
// back to host Wine. The Wine image is registered by the sandbox tool image
// registry (Task 8) via sandbox.RegisterToolImage; availability/builds are
// lazy through sandbox.Manager.EnsureToolImage.
type WineRunner struct {
	DindRunner
	ImageRef string
}

// NewWineRunner creates a WineRunner. imageOverride is an optional validated
// local image ref (from explicit dev/test configuration); empty uses the
// canonical pwnix-lab-wine:local image.
func NewWineRunner(engine *dind.Client, images *sandbox.Manager, imageOverride string) (*WineRunner, error) {
	ref := strings.TrimSpace(imageOverride)
	if ref == "" {
		ref = WineImageRef
	}
	if err := ValidateLocalImageRef(ref); err != nil {
		return nil, fmt.Errorf("wine image override: %w", err)
	}
	return &WineRunner{
		DindRunner: DindRunner{
			Engine:        engine,
			Now:           nil,
			NetworkPrefix: DefaultNetworkPrefix,
			Images:        images,
		},
		ImageRef: ref,
	}, nil
}

// NewWineRunnerFromEnv reads PWNIX_LAB_WINE_IMAGE (validated local image ref) and
// constructs a WineRunner. Empty env uses pwnix-lab-wine:local.
func NewWineRunnerFromEnv(engine *dind.Client, images *sandbox.Manager) (*WineRunner, error) {
	return NewWineRunner(engine, images, os.Getenv(WineImageEnv))
}

// Name returns the stable runner name persisted in lab_availability.
func (r *WineRunner) Name() string { return "wine" }

func (r *WineRunner) imageRef() string {
	if r != nil && strings.TrimSpace(r.ImageRef) != "" {
		return r.ImageRef
	}
	return WineImageRef
}

// Available reports whether the Wine image is present or lazily buildable.
func (r *WineRunner) Available(ctx context.Context) (Availability, error) {
	status, err := r.EnsureImage(ctx, r.imageRef())
	if err != nil {
		if ctx != nil && ctx.Err() != nil && !IsRunnerUnavailable(err) {
			return Availability{Available: false, Reason: sanitizeReason(err.Error())}, ctx.Err()
		}
		return Availability{Available: false, Reason: sanitizeReason(err.Error())}, nil
	}
	if !status.Available {
		reason := status.Reason
		if reason == "" {
			reason = "wine image unavailable"
		}
		return Availability{Available: false, Reason: reason}, nil
	}
	return Availability{Available: true}, nil
}

// EnsureImage verifies the Wine image exists or lazily builds it through the
// sandbox manager hook. It fails closed with ErrRunnerUnavailable when the
// image is absent/unregistered/build fails; there is no host Wine fallback.
func (r *WineRunner) EnsureImage(ctx context.Context, imageRef string) (ImageStatus, error) {
	ref := r.imageRef()
	if strings.TrimSpace(imageRef) != "" && imageRef != ref {
		return ImageStatus{Available: false, Reason: fmt.Sprintf("wine runner only serves image %q", ref)},
			ErrRunnerUnavailable{Reason: fmt.Sprintf("wine runner only serves image %q, got %q", ref, imageRef)}
	}
	if err := ValidateLocalImageRef(ref); err != nil {
		return ImageStatus{}, ErrRunnerUnavailable{Reason: err.Error()}
	}
	engine, err := r.requireEngine()
	if err != nil {
		return ImageStatus{Available: false, Reason: "dind engine is not configured"}, err
	}
	present, err := engine.ImageInspect(ctx, ref)
	if err != nil {
		reason := "inspect wine image failed: " + sanitizeReason(err.Error())
		return ImageStatus{Available: false, Reason: reason}, ErrRunnerUnavailable{Reason: reason}
	}
	if present {
		return ImageStatus{Available: true}, nil
	}
	if r.Images == nil {
		reason := fmt.Sprintf("wine image %q not present and no lazy image manager configured", ref)
		return ImageStatus{Available: false, Reason: reason}, ErrRunnerUnavailable{Reason: reason}
	}
	if _, registered := sandbox.LookupToolImage(ref); !registered {
		reason := fmt.Sprintf("wine image %q not registered in lazy tool image registry (Task 8 sandbox registration required)", ref)
		return ImageStatus{Available: false, Reason: reason}, ErrRunnerUnavailable{Reason: reason}
	}
	if err := r.Images.EnsureToolImage(ctx, ref); err != nil {
		reason := "wine image build failed: " + sanitizeReason(err.Error())
		return ImageStatus{Available: false, Reason: reason}, ErrRunnerUnavailable{Reason: reason}
	}
	present, err = engine.ImageInspect(ctx, ref)
	if err != nil || !present {
		reason := fmt.Sprintf("wine image %q unavailable after ensure", ref)
		if err != nil {
			reason = "verify wine image failed: " + sanitizeReason(err.Error())
		}
		return ImageStatus{Available: false, Reason: reason}, ErrRunnerUnavailable{Reason: reason}
	}
	return ImageStatus{Available: true}, nil
}

// CreateContainer enforces that Wine workloads use the configured Wine image
// and isolated internal lab networks (never isolated_l2/control/host) before
// delegating to the hardened DindRunner implementation.
func (r *WineRunner) CreateContainer(ctx context.Context, spec ContainerSpec) (string, error) {
	ref := r.imageRef()
	if spec.Image != ref {
		return "", ErrRunnerUnavailable{Reason: fmt.Sprintf("wine runner only executes image %q", ref)}
	}
	if len(spec.Networks) == 0 {
		return "", errors.New("labrunner: wine container requires an isolated lab network")
	}
	for _, n := range spec.Networks {
		if n.Profile != NetworkProfileIsolated {
			return "", fmt.Errorf("labrunner: wine container network %q must use isolated profile, got %q", n.Name, n.Profile)
		}
		if !n.Internal {
			return "", fmt.Errorf("labrunner: wine container network %q must be internal", n.Name)
		}
	}
	if _, err := r.EnsureImage(ctx, ref); err != nil {
		return "", err
	}
	return r.DindRunner.CreateContainer(ctx, spec)
}

// RunEphemeral enforces that Wine one-shot workloads execute only the
// configured/overridden Wine image on an existing internal isolated lab
// network before delegating to the hardened DindRunner implementation. This
// overrides the promoted DindRunner.RunEphemeral so image override and network
// semantics match CreateContainer/executePhase3.
func (r *WineRunner) RunEphemeral(ctx context.Context, spec EphemeralSpec) (ExecResult, error) {
	ref := r.imageRef()
	if spec.Image != ref {
		return ExecResult{}, ErrRunnerUnavailable{Reason: fmt.Sprintf("wine runner only executes image %q", ref)}
	}
	if strings.TrimSpace(spec.NetworkName) == "" {
		return ExecResult{}, errors.New("labrunner: wine ephemeral container requires an isolated lab network")
	}
	if err := validateResourceName(spec.NetworkName, r.prefix()); err != nil {
		return ExecResult{}, err
	}
	engine, err := r.requireEngine()
	if err != nil {
		return ExecResult{}, err
	}
	info, found, err := engine.NetworkInspectInfo(ctx, spec.NetworkName)
	if err != nil {
		return ExecResult{}, fmt.Errorf("labrunner: inspect wine ephemeral network %q: %w", spec.NetworkName, err)
	}
	if !found {
		return ExecResult{}, fmt.Errorf("labrunner: wine ephemeral network %q does not exist", spec.NetworkName)
	}
	if !info.Internal {
		return ExecResult{}, fmt.Errorf("labrunner: wine ephemeral network %q must be internal", spec.NetworkName)
	}
	if _, err := sandbox.ValidateCollectOutputPaths(spec.CollectFiles); err != nil {
		return ExecResult{}, err
	}
	if _, err := r.EnsureImage(ctx, ref); err != nil {
		return ExecResult{}, err
	}
	return r.DindRunner.RunEphemeral(ctx, spec)
}
