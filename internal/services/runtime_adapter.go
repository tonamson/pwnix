package services

import (
	"context"
	"fmt"
	"time"

	"pwnix/internal/labrunner"
	"pwnix/internal/runtime"
	"pwnix/internal/vault"
)

// RuntimeAdapter bridges the U1 runtime.RuntimeProvider contract with the
// extended M7 labrunner.Runner lifecycle surface. It never invents success: a
// missing runtime or runner fails closed with ErrRunnerUnavailable.
type RuntimeAdapter struct {
	Runtime runtime.RuntimeProvider
	Runner  labrunner.Runner
	Vault   *vault.Service
}

var _ labrunner.Runner = (*RuntimeAdapter)(nil)

func NewRuntimeAdapter(rt runtime.RuntimeProvider, runner labrunner.Runner, v *vault.Service) *RuntimeAdapter {
	return &RuntimeAdapter{Runtime: rt, Runner: runner, Vault: v}
}

func (a *RuntimeAdapter) requireRunner() (labrunner.Runner, error) {
	if a == nil || a.Runner == nil {
		return nil, labrunner.ErrRunnerUnavailable{Reason: "lab runner is not configured"}
	}
	return a.Runner, nil
}

func (a *RuntimeAdapter) Name() string {
	if a != nil && a.Runner != nil {
		return a.Runner.Name()
	}
	return "runtime-adapter"
}

func (a *RuntimeAdapter) Available(ctx context.Context) (labrunner.Availability, error) {
	r, err := a.requireRunner()
	if err != nil {
		return labrunner.Availability{Available: false, Reason: err.Error()}, nil
	}
	return r.Available(ctx)
}

func (a *RuntimeAdapter) EnsureImage(ctx context.Context, imageRef string) (labrunner.ImageStatus, error) {
	r, err := a.requireRunner()
	if err != nil {
		return labrunner.ImageStatus{Available: false, Reason: err.Error()}, err
	}
	return r.EnsureImage(ctx, imageRef)
}

func (a *RuntimeAdapter) NetworkEnsure(ctx context.Context, spec labrunner.NetworkSpec) (labrunner.NetworkInfo, error) {
	r, err := a.requireRunner()
	if err != nil {
		return labrunner.NetworkInfo{}, err
	}
	return r.NetworkEnsure(ctx, spec)
}

func (a *RuntimeAdapter) NetworkRemove(ctx context.Context, name string) error {
	r, err := a.requireRunner()
	if err != nil {
		return err
	}
	return r.NetworkRemove(ctx, name)
}

func (a *RuntimeAdapter) VolumeEnsure(ctx context.Context, spec labrunner.VolumeSpec) (string, error) {
	r, err := a.requireRunner()
	if err != nil {
		return "", err
	}
	return r.VolumeEnsure(ctx, spec)
}

func (a *RuntimeAdapter) VolumeRemove(ctx context.Context, name string) error {
	r, err := a.requireRunner()
	if err != nil {
		return err
	}
	return r.VolumeRemove(ctx, name)
}

func (a *RuntimeAdapter) CreateContainer(ctx context.Context, spec labrunner.ContainerSpec) (string, error) {
	if a == nil || a.Runtime == nil {
		r, err := a.requireRunner()
		if err != nil {
			return "", err
		}
		return r.CreateContainer(ctx, spec)
	}
	limits := runtime.ResourceLimits{
		MemoryBytes: spec.Limits.MemoryBytes,
		TTL:         spec.Limits.TTL,
		Timeout:     spec.Limits.Timeout,
	}
	if spec.Limits.NanoCPUs > 0 {
		limits.NanoCPUs = int64(spec.Limits.NanoCPUs * 1e9)
	}
	networks := make([]runtime.NetworkAttachment, 0, len(spec.Networks))
	for _, n := range spec.Networks {
		networks = append(networks, runtime.NetworkAttachment{SegmentID: n.Name})
	}
	ref, err := a.Runtime.Create(ctx, runtime.WorkloadSpec{
		EngagementID: spec.EngagementID,
		RunID:        spec.RunID,
		NodeID:       spec.NodeID,
		SessionID:    spec.ServiceID,
		Kind:         runtime.KindSession,
		ImageRef:     spec.Image,
		Cmd:          append([]string(nil), spec.Cmd...),
		Networks:     networks,
		Envs:         cloneStringMap(mapStringFromLabels(spec.Labels)),
		Limits:       limits,
		Cleanup:      runtime.CleanupSpec{TTL: spec.Limits.TTL, Remove: true},
		Capabilities: append([]string(nil), spec.Capabilities...),
	})
	if err != nil {
		return "", err
	}
	return ref.ID, nil
}

func mapStringFromLabels(labels map[string]string) map[string]string {
	if len(labels) == 0 {
		return nil
	}
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		out[k] = v
	}
	return out
}

func (a *RuntimeAdapter) StartContainer(ctx context.Context, containerID string) error {
	if a != nil && a.Runtime != nil {
		return a.Runtime.Start(ctx, runtime.WorkloadRef{ID: containerID, Provider: string(runtime.ProviderDind), Kind: runtime.KindSession})
	}
	r, err := a.requireRunner()
	if err != nil {
		return err
	}
	return r.StartContainer(ctx, containerID)
}

func (a *RuntimeAdapter) StopContainer(ctx context.Context, containerID string, timeout time.Duration) error {
	if a != nil && a.Runtime != nil {
		if err := a.Runtime.Stop(ctx, runtime.WorkloadRef{ID: containerID, Provider: string(runtime.ProviderDind), Kind: runtime.KindSession}, false); err != nil {
			return err
		}
		return nil
	}
	r, err := a.requireRunner()
	if err != nil {
		return err
	}
	return r.StopContainer(ctx, containerID, timeout)
}

func (a *RuntimeAdapter) RemoveContainer(ctx context.Context, containerID string, force bool) error {
	if a != nil && a.Runtime != nil {
		return a.Runtime.Cleanup(ctx, runtime.WorkloadRef{ID: containerID, Provider: string(runtime.ProviderDind), Kind: runtime.KindSession})
	}
	r, err := a.requireRunner()
	if err != nil {
		return err
	}
	return r.RemoveContainer(ctx, containerID, force)
}

func (a *RuntimeAdapter) InspectContainer(ctx context.Context, containerID string) (labrunner.ContainerInfo, error) {
	if a != nil && a.Runtime != nil {
		stats, err := a.Runtime.Stats(ctx, runtime.WorkloadRef{ID: containerID, Provider: string(runtime.ProviderDind), Kind: runtime.KindSession})
		if err != nil {
			return labrunner.ContainerInfo{}, err
		}
		return labrunner.ContainerInfo{ID: stats.ID, Name: stats.Name, Running: stats.Running, Status: stats.Status, Health: stats.Health, Healthy: stats.Running && (stats.Health == "" || stats.Health == "healthy")}, nil
	}
	r, err := a.requireRunner()
	if err != nil {
		return labrunner.ContainerInfo{}, err
	}
	return r.InspectContainer(ctx, containerID)
}

func (a *RuntimeAdapter) ContainerLogs(ctx context.Context, containerID string, tail int) ([]byte, error) {
	if a != nil && a.Runtime != nil {
		return a.Runtime.Logs(ctx, runtime.WorkloadRef{ID: containerID, Provider: string(runtime.ProviderDind), Kind: runtime.KindSession}, int64(tail))
	}
	r, err := a.requireRunner()
	if err != nil {
		return nil, err
	}
	return r.ContainerLogs(ctx, containerID, tail)
}

func (a *RuntimeAdapter) ListOrphans(ctx context.Context, engagementID string) (labrunner.OrphanSet, error) {
	if a != nil && a.Runtime != nil {
		refs, err := a.Runtime.Reconcile(ctx, engagementID)
		if err != nil {
			return labrunner.OrphanSet{}, err
		}
		out := labrunner.OrphanSet{}
		for _, ref := range refs {
			out.Containers = append(out.Containers, ref.ID)
		}
		return out, nil
	}
	r, err := a.requireRunner()
	if err != nil {
		return labrunner.OrphanSet{}, err
	}
	return r.ListOrphans(ctx, engagementID)
}

func (a *RuntimeAdapter) RunEphemeral(ctx context.Context, spec labrunner.EphemeralSpec) (labrunner.ExecResult, error) {
	r, err := a.requireRunner()
	if err != nil {
		return labrunner.ExecResult{}, err
	}
	return r.RunEphemeral(ctx, spec)
}

// EnsureNetwork is the U3 lifecycle alias over NetworkEnsure.
func (a *RuntimeAdapter) EnsureNetwork(ctx context.Context, spec labrunner.NetworkSpec) error {
	_, err := a.NetworkEnsure(ctx, spec)
	return err
}

// RemoveNetwork is the U3 lifecycle alias over NetworkRemove.
func (a *RuntimeAdapter) RemoveNetwork(ctx context.Context, name string) error {
	return a.NetworkRemove(ctx, name)
}

// EnsureVolumes ensures every requested engagement-scoped volume.
func (a *RuntimeAdapter) EnsureVolumes(ctx context.Context, specs []labrunner.VolumeSpec) error {
	for _, spec := range specs {
		if _, err := a.VolumeEnsure(ctx, spec); err != nil {
			return fmt.Errorf("services: ensure volume %q: %w", spec.Name, err)
		}
	}
	return nil
}

// RemoveVolumes removes every named volume.
func (a *RuntimeAdapter) RemoveVolumes(ctx context.Context, names []string) error {
	for _, name := range names {
		if err := a.VolumeRemove(ctx, name); err != nil {
			return fmt.Errorf("services: remove volume %q: %w", name, err)
		}
	}
	return nil
}
