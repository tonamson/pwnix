package labrunner

import (
	"context"
	"time"
)

const QEMUNotConfiguredReason = "qemu runtime not installed (V2 U1 runtime adapter)"

func qemuUnavailable(op string) error {
	return ErrRunnerUnavailable{Reason: QEMUNotConfiguredReason + ": " + op}
}

// Name identifies the notconfigured adapter.
func (q *QEMURunnerAdapter) Name() string { return "qemu" }

// Available returns unavailable with a clear reason; QEMU is never reported
// available in the M7 baseline.
func (q *QEMURunnerAdapter) Available(ctx context.Context) (Availability, error) {
	return Availability{Available: false, Reason: "qemu runtime not installed"}, nil
}

func (q *QEMURunnerAdapter) EnsureImage(ctx context.Context, imageRef string) (ImageStatus, error) {
	return ImageStatus{Available: false, Reason: QEMUNotConfiguredReason}, qemuUnavailable("ensure_image")
}

func (q *QEMURunnerAdapter) NetworkEnsure(ctx context.Context, spec NetworkSpec) (NetworkInfo, error) {
	return NetworkInfo{}, qemuUnavailable("network_ensure")
}

func (q *QEMURunnerAdapter) NetworkRemove(ctx context.Context, name string) error {
	return qemuUnavailable("network_remove")
}

func (q *QEMURunnerAdapter) VolumeEnsure(ctx context.Context, spec VolumeSpec) (string, error) {
	return "", qemuUnavailable("volume_ensure")
}

func (q *QEMURunnerAdapter) VolumeRemove(ctx context.Context, name string) error {
	return qemuUnavailable("volume_remove")
}

func (q *QEMURunnerAdapter) CreateContainer(ctx context.Context, spec ContainerSpec) (string, error) {
	return "", qemuUnavailable("create_container")
}

func (q *QEMURunnerAdapter) StartContainer(ctx context.Context, containerID string) error {
	return qemuUnavailable("start_container")
}

func (q *QEMURunnerAdapter) StopContainer(ctx context.Context, containerID string, timeout time.Duration) error {
	return qemuUnavailable("stop_container")
}

func (q *QEMURunnerAdapter) RemoveContainer(ctx context.Context, containerID string, force bool) error {
	return qemuUnavailable("remove_container")
}

func (q *QEMURunnerAdapter) InspectContainer(ctx context.Context, containerID string) (ContainerInfo, error) {
	return ContainerInfo{}, qemuUnavailable("inspect_container")
}

func (q *QEMURunnerAdapter) ContainerLogs(ctx context.Context, containerID string, tail int) ([]byte, error) {
	return nil, qemuUnavailable("container_logs")
}

func (q *QEMURunnerAdapter) ListOrphans(ctx context.Context, engagementID string) (OrphanSet, error) {
	return OrphanSet{}, qemuUnavailable("list_orphans")
}

func (q *QEMURunnerAdapter) RunEphemeral(ctx context.Context, spec EphemeralSpec) (ExecResult, error) {
	return ExecResult{}, qemuUnavailable("run_ephemeral")
}
