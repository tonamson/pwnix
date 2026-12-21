package poc

import (
	"context"
	"errors"
	"path"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/sandbox"
)

type Executor interface {
	RunPOC(ctx context.Context, req SandboxRequest) (SandboxResult, error)
}

type SandboxRequest struct {
	EngagementID      string
	RunID             string
	NodeID            string
	FindingID         string
	POCID             string
	PackageArtifactID string
	ManifestSHA256    string
	Entrypoint        string
	Interpreter       string
	Args              []string
	NetworkMode       string // "offline" (lab_replica) | "in_scope_target"
	Env               map[string]string
	Timeout           time.Duration
	TargetRef         string
	Files             map[string][]byte
}

type SandboxResult struct {
	ContainerID        string
	ExitCode           int
	Stdout             []byte
	Stderr             []byte
	ResponseStatus     int
	DurationMS         int64
	Truncated          bool
	ContainerCleaned   bool
	CleanStateVerified bool
	SnapshotReset      bool
}

type SandboxRunner interface {
	ImageID(ctx context.Context, imageRef string) (string, error)
	EnsureOfflineNetwork(ctx context.Context, engagementID string) (sandbox.NetworkInfo, error)
	EnsureEngagementNetwork(ctx context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error)
	POCInterpreterAvailable(ctx context.Context, image, interpreter string) (bool, error)
	RunPOC(ctx context.Context, spec sandbox.POCRunSpec) (sandbox.POCRunResult, error)
}

type SandboxExecutor struct {
	Sandbox     SandboxRunner
	Image       string
	ProxySecret func(engagementID string) string
}

func (e *SandboxExecutor) RunPOC(ctx context.Context, req SandboxRequest) (SandboxResult, error) {
	if e == nil || e.Sandbox == nil {
		return SandboxResult{}, ErrExecutorUnavailable
	}
	if strings.TrimSpace(e.Image) == "" {
		return SandboxResult{}, errors.New("poc: sandbox image is required")
	}
	if ctx == nil {
		return SandboxResult{}, errors.New("poc: context is required")
	}
	if err := ctx.Err(); err != nil {
		return SandboxResult{}, err
	}
	switch req.NetworkMode {
	case "offline", "in_scope_target":
	default:
		return SandboxResult{}, ErrInvalidMode
	}
	switch req.Interpreter {
	case "python3", "bash", "curl":
	default:
		return SandboxResult{}, ErrInvalidInterpreter
	}
	if req.NetworkMode == "in_scope_target" && req.Interpreter != "curl" {
		return SandboxResult{}, ErrUnsupportedTargetMode
	}
	if req.NetworkMode == "in_scope_target" {
		if strings.TrimSpace(req.TargetRef) == "" {
			return SandboxResult{}, ErrTargetRequired
		}
	} else if strings.TrimSpace(req.TargetRef) != "" {
		return SandboxResult{}, ErrTargetRequired
	}
	if err := validatePOCRelPath(req.Entrypoint); err != nil {
		return SandboxResult{}, ErrInvalidPackage
	}
	if _, ok := req.Files[req.Entrypoint]; !ok {
		return SandboxResult{}, ErrInvalidPackage
	}
	for p := range req.Files {
		if err := validatePOCRelPath(p); err != nil {
			return SandboxResult{}, ErrInvalidPackage
		}
	}
	// Interpreter probe BEFORE any execution container is created.
	ok, err := e.Sandbox.POCInterpreterAvailable(ctx, e.Image, req.Interpreter)
	if err != nil {
		return SandboxResult{}, sanitizeExecutorErr(err)
	}
	if !ok {
		return SandboxResult{}, ErrInterpreterUnavailable
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	if timeout < time.Second {
		timeout = time.Second
	}
	if timeout > 120*time.Second {
		timeout = 120 * time.Second
	}
	files := map[string][]byte{}
	for p, data := range req.Files {
		files[p] = append([]byte(nil), data...)
	}
	var networkName, proxyURL string
	offline := req.NetworkMode == "offline"
	if offline {
		netInfo, err := e.Sandbox.EnsureOfflineNetwork(ctx, req.EngagementID)
		if err != nil {
			return SandboxResult{}, sanitizeExecutorErr(err)
		}
		networkName = netInfo.Name
	} else {
		secret := ""
		if e.ProxySecret != nil {
			secret = strings.TrimSpace(e.ProxySecret(req.EngagementID))
		}
		if secret == "" {
			return SandboxResult{}, ErrProxySecretUnavailable
		}
		netInfo, err := e.Sandbox.EnsureEngagementNetwork(ctx, req.EngagementID, secret)
		if err != nil {
			return SandboxResult{}, sanitizeExecutorErr(err)
		}
		networkName = netInfo.Name
		proxyURL = netInfo.ProxyURL
	}
	if req.Interpreter == "curl" {
		// Substitute the exact target placeholder in poc.http.
		if data, ok := files[req.Entrypoint]; ok {
			if req.NetworkMode == "in_scope_target" && strings.TrimSpace(req.TargetRef) == "" {
				return SandboxResult{}, ErrTargetRequired
			}
			files[req.Entrypoint] = []byte(strings.ReplaceAll(string(data), "{{PWNIX_POC_TARGET}}", req.TargetRef))
		}
	}
	var cmd []string
	entryPath := "/work/poc/" + req.Entrypoint
	switch req.Interpreter {
	case "python3":
		cmd = append([]string{"python3", entryPath}, req.Args...)
	case "bash":
		cmd = append([]string{"bash", entryPath}, req.Args...)
	case "curl":
		seconds := int(timeout.Seconds())
		if seconds < 1 {
			seconds = 1
		}
		cmd = []string{"curl", "-sS", "-o", "-", "-w", "%{http_code}", "--max-time", strconv.Itoa(seconds), "--config", entryPath}
	}
	env := map[string]string{
		"PWNIX_POC_MODE":   req.NetworkMode,
		"PWNIX_POC_TARGET": req.TargetRef,
	}
	if req.NetworkMode == "offline" {
		env["PWNIX_POC_MODE"] = "lab_replica"
	}
	spec := sandbox.POCRunSpec{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		Image: e.Image, NetworkName: networkName, ProxyURL: proxyURL, Offline: offline,
		Cmd: cmd, Env: env, Files: files, Timeout: timeout, MaxOutputBytes: 256 * 1024,
	}
	res, err := e.Sandbox.RunPOC(ctx, spec)
	if err != nil {
		return SandboxResult{}, err
	}
	out := SandboxResult{
		ContainerID: res.ContainerID, ExitCode: res.ExitCode,
		Stdout: append([]byte(nil), res.Stdout...), Stderr: append([]byte(nil), res.Stderr...),
		DurationMS: res.Duration.Milliseconds(), Truncated: res.Truncated,
		ContainerCleaned: res.ContainerCleaned, CleanStateVerified: res.CleanStateVerified,
		SnapshotReset: res.SnapshotReset,
	}
	if req.Interpreter == "curl" {
		status, stripped := parseCurlStatus(out.Stdout)
		out.ResponseStatus = status
		out.Stdout = stripped
	}
	return out, nil
}

func sanitizeExecutorErr(err error) error {
	if err == nil {
		return nil
	}
	return errors.New("poc: sandbox executor operation failed")
}

func parseCurlStatus(stdout []byte) (int, []byte) {
	trimmed := []byte(strings.TrimRight(string(stdout), " \t\r\n"))
	if len(trimmed) >= 3 {
		tail := trimmed[len(trimmed)-3:]
		allDigits := true
		for _, b := range tail {
			if b < '0' || b > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			code, err := strconv.Atoi(string(tail))
			if err == nil && code >= 100 && code <= 599 {
				rest := trimmed[:len(trimmed)-3]
				rest = []byte(strings.TrimRight(string(rest), " \t\r\n"))
				return code, rest
			}
		}
	}
	return 0, stdout
}

func validatePOCRelPath(p string) error {
	if p == "" || strings.ContainsRune(p, 0) || strings.Contains(p, "\\") || strings.HasPrefix(p, "/") ||
		strings.Contains(p, "..") || path.Clean(p) != p || p == "." {
		return errors.New("poc: unsafe relative path")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("poc: unsafe relative path")
		}
	}
	return nil
}
