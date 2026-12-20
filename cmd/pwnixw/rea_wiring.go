package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/reaadapter"
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const maxREASandboxArtifactBytes int64 = 64 << 20

// reaToolManager is the sandbox surface needed by the isolated REA executor.
// *sandbox.Manager implements it in production; tests provide fakes.
type reaToolManager interface {
	EnsureREAToolsImage(ctx context.Context) error
	EnsureOfflineNetwork(ctx context.Context, engagementID string) (sandbox.NetworkInfo, error)
	RunTool(ctx context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error)
}

// reaSandboxExecutor runs the fixed REA CLI argv inside the lazily built
// pwnix-tools-rea:local container on the per-engagement offline network with
// the app artifact uploaded read-only at /work/input/<filename>. No host REA,
// host MCP server or operator environment is ever used.
type reaSandboxExecutor struct {
	manager reaToolManager
}

func buildREASandboxAnalyzer(manager reaToolManager) reaadapter.Adapter {
	return reaadapter.NewCLI(&reaSandboxExecutor{manager: manager})
}

func (x *reaSandboxExecutor) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, []byte, error) {
	if x == nil || x.manager == nil {
		return nil, nil, platform.NewError(platform.CodeREAProviderUnavailable, "REA sandbox manager is not configured")
	}
	if len(stdin) > 0 {
		return nil, nil, platform.NewError(platform.CodeCapabilitySkip, "REA MCP stdio transport is not enabled in the CLI sandbox executor")
	}
	req, ok := reaadapter.RequestFromContext(ctx)
	if !ok || strings.TrimSpace(req.EngagementID) == "" {
		return nil, nil, platform.NewError(platform.CodeREAProviderUnavailable, "REA sandbox request context is unavailable")
	}
	if err := x.manager.EnsureREAToolsImage(ctx); err != nil {
		return nil, nil, err
	}
	network, err := x.manager.EnsureOfflineNetwork(ctx, req.EngagementID)
	if err != nil {
		return nil, nil, err
	}
	spec := sandbox.ToolRunSpec{
		EngagementID:   req.EngagementID,
		Image:          sandbox.REAToolsImageRef,
		NetworkName:    network.Name,
		Cmd:            append([]string(nil), argv...),
		Offline:        true,
		Timeout:        req.Timeout,
		MaxOutputBytes: reaadapter.MaxEvidenceBytes + (1 << 20),
	}
	if needsArtifactMount(argv, req.ArtifactPath) {
		data, readErr := readBoundedREAArtifact(req.ArtifactSourcePath)
		if readErr != nil {
			return nil, nil, readErr
		}
		spec.ReadOnlyFiles = map[string][]byte{req.ArtifactPath: data}
	}
	result, err := x.manager.RunTool(ctx, spec)
	if err != nil {
		return result.Stdout, result.Stderr, err
	}
	if result.ExitCode != 0 {
		return result.Stdout, result.Stderr, fmt.Errorf("REA sandbox container exited with code %d", result.ExitCode)
	}
	return result.Stdout, result.Stderr, nil
}

func needsArtifactMount(argv []string, artifactPath string) bool {
	if !strings.HasPrefix(artifactPath, reaadapter.ArtifactMountPath+"/") {
		return false
	}
	for _, arg := range argv {
		if arg == artifactPath {
			return true
		}
	}
	return false
}

func readBoundedREAArtifact(sourcePath string) ([]byte, error) {
	sourcePath = strings.TrimSpace(sourcePath)
	if sourcePath == "" {
		return nil, platform.NewError(platform.CodeAppArtifactInvalid, "REA artifact source path is missing")
	}
	info, err := os.Stat(sourcePath)
	if err != nil {
		return nil, platform.Wrap(platform.CodeAppArtifactInvalid, err, "read REA artifact source metadata")
	}
	if !info.Mode().IsRegular() {
		return nil, platform.NewError(platform.CodeAppArtifactInvalid, "REA artifact source is not a regular file")
	}
	if info.Size() > maxREASandboxArtifactBytes {
		return nil, platform.Errorf(platform.CodeAppArtifactTooLarge, "REA artifact exceeds %d byte sandbox upload limit", maxREASandboxArtifactBytes)
	}
	f, err := os.Open(sourcePath)
	if err != nil {
		return nil, platform.Wrap(platform.CodeAppArtifactInvalid, err, "open REA artifact source")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxREASandboxArtifactBytes+1))
	if err != nil {
		return nil, platform.Wrap(platform.CodeAppArtifactInvalid, err, "read REA artifact source")
	}
	if int64(len(data)) > maxREASandboxArtifactBytes {
		return nil, platform.Errorf(platform.CodeAppArtifactTooLarge, "REA artifact exceeds %d byte sandbox upload limit", maxREASandboxArtifactBytes)
	}
	return data, nil
}

func buildEvidenceStore(dataDir string, st *store.Store, sealer *secrets.Sealer, redactor *vault.Redactor) *evidence.Store {
	return &evidence.Store{
		Records:         st,
		Sealer:          sealer,
		Dir:             filepath.Join(dataDir, "evidence"),
		OperatorSecrets: redactor,
		Base:            redactor,
		Binder:          evidence.NewScopeCaptureBinder(st),
		Exempt:          evidence.NewExemptor(redactor),
	}
}
