package runtime

import (
	"context"
	"fmt"
)

// PutFile injects one regular file into an already-running workload
// filesystem (post-start) with uid/gid 65532 and mode 0400 (credential) or
// 0444 (read-only data). It is additive to RuntimeProvider so existing
// providers/fakes remain source compatible; DindRuntime implements it using
// the hardened ContainerPutFile archive contract (PUT /containers/{id}/archive).
func (r *DindRuntime) PutFile(ctx context.Context, ref WorkloadRef, destDir, filename string, data []byte, mode int64) error {
	if err := r.requireEngine(); err != nil {
		return err
	}
	if err := validateRequiredID("workload id", ref.ID); err != nil {
		return err
	}
	if err := r.Engine.ContainerPutFile(ctx, ref.ID, destDir, filename, data, mode); err != nil {
		return fmt.Errorf("runtime: upload file: %w", err)
	}
	return nil
}

// PutFileAtPath is a convenience wrapper for callers holding a full absolute
// destination path. It preserves the same post-start/mode/uid/gid rules.
func (r *DindRuntime) PutFileAtPath(ctx context.Context, ref WorkloadRef, fullPath string, data []byte, mode int64) error {
	destDir, filename, err := splitSecretFilePath(fullPath)
	if err != nil {
		return err
	}
	return r.PutFile(ctx, ref, destDir, filename, data, mode)
}
