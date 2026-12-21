package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"pwnix/internal/dind"
)

var (
	ErrPOCRunTimeout      = errors.New("sandbox: poc execution timed out")
	ErrUnsupportedRuntime = errors.New("sandbox: unsupported runtime")
)

const (
	pocDirMode        int64 = 0o555
	pocFileMode       int64 = 0o444
	pocDefaultTimeout       = 120 * time.Second
	pocProbeTimeout         = 10 * time.Second
	pocProbeMaxOutput int64 = 64 * 1024
)

type POCRunSpec struct {
	EngagementID   string
	RunID          string
	NodeID         string
	ContainerName  string
	Image          string
	NetworkName    string
	ProxyURL       string
	Offline        bool
	Cmd            []string
	Env            map[string]string
	Files          map[string][]byte
	Timeout        time.Duration
	MaxOutputBytes int64
}

type POCRunResult struct {
	ContainerID        string
	ExitCode           int
	Stdout             []byte
	Stderr             []byte
	Truncated          bool
	Duration           time.Duration
	ContainerCleaned   bool
	CleanStateVerified bool
	SnapshotReset      bool
}

func validatePOCRelPath(p string) error {
	if p == "" || strings.ContainsRune(p, 0) || strings.Contains(p, "\\") || strings.HasPrefix(p, "/") ||
		strings.Contains(p, "..") || path.Clean(p) != p || p == "." {
		return fmt.Errorf("sandbox: unsafe poc file path %q", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("sandbox: unsafe poc file path %q", p)
		}
	}
	return nil
}

// buildPOCTar builds the hardened /work/poc tar: directory entries mode 0555
// and regular files mode 0444 owned by uid/gid 65532 with deterministic
// timestamps. Traversal/absolute/NUL paths are rejected.
func buildPOCTar(files map[string][]byte) ([]byte, error) {
	if len(files) == 0 {
		return nil, errors.New("sandbox: poc files are required")
	}
	dirs := map[string]bool{"poc/": true}
	cleanFiles := make([]string, 0, len(files))
	for rel := range files {
		if err := validatePOCRelPath(rel); err != nil {
			return nil, err
		}
		cleanFiles = append(cleanFiles, rel)
		parent := path.Dir(rel)
		for parent != "." && parent != "/" && parent != "" {
			dirs["poc/"+parent+"/"] = true
			parent = path.Dir(parent)
		}
	}
	// Deterministic ordering: dirs sorted by depth/name, files sorted by name.
	dirNames := make([]string, 0, len(dirs))
	for d := range dirs {
		dirNames = append(dirNames, d)
	}
	sortStrings(dirNames)
	fileNames := cleanFiles
	sortStrings(fileNames)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	epoch := time.Unix(0, 0).UTC()
	for _, d := range dirNames {
		hdr := &tar.Header{
			Name: d, Mode: pocDirMode, Typeflag: tar.TypeDir,
			Uid: SandboxFileUID, Gid: SandboxFileGID, ModTime: epoch,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("sandbox: write poc dir header: %w", err)
		}
	}
	for _, rel := range fileNames {
		data := files[rel]
		hdr := &tar.Header{
			Name: "poc/" + rel, Mode: pocFileMode, Size: int64(len(data)),
			Typeflag: tar.TypeReg, Uid: SandboxFileUID, Gid: SandboxFileGID, ModTime: epoch,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("sandbox: write poc file header: %w", err)
		}
		if _, err := tw.Write(data); err != nil {
			return nil, fmt.Errorf("sandbox: write poc file content: %w", err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("sandbox: close poc tar: %w", err)
	}
	return buf.Bytes(), nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func generatePOCContainerName() (string, error) {
	b, err := randomBytes(8)
	if err != nil {
		return "", err
	}
	return "rt-poc-" + hex.EncodeToString(b), nil
}

func randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := cryptorand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// RunPOC creates an ephemeral hardened container, uploads the read-only
// /work/poc tar, runs the direct argv command, bounds logs, and always
// force-removes the container with a removal verification. CleanStateVerified
// is true only for a fresh ephemeral container+volume whose removal succeeded.
func (m *Manager) RunPOC(ctx context.Context, spec POCRunSpec) (POCRunResult, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return POCRunResult{}, err
	}
	if ctx == nil {
		return POCRunResult{}, errors.New("sandbox: context is required")
	}
	if err := ctx.Err(); err != nil {
		return POCRunResult{}, err
	}
	if strings.TrimSpace(spec.Image) == "" {
		return POCRunResult{}, errors.New("sandbox: poc image is required")
	}
	if strings.TrimSpace(spec.NetworkName) == "" {
		return POCRunResult{}, errors.New("sandbox: poc network is required")
	}
	if spec.Offline {
		if strings.TrimSpace(spec.ProxyURL) != "" {
			return POCRunResult{}, errors.New("sandbox: offline poc must not have a proxy URL")
		}
	} else if strings.TrimSpace(spec.ProxyURL) == "" {
		return POCRunResult{}, errors.New("sandbox: poc proxy URL is required")
	}
	if len(spec.Cmd) == 0 || strings.TrimSpace(spec.Cmd[0]) == "" {
		return POCRunResult{}, errors.New("sandbox: poc command is required")
	}
	for _, arg := range spec.Cmd {
		if strings.ContainsRune(arg, 0) {
			return POCRunResult{}, errors.New("sandbox: poc command contains NUL")
		}
	}
	tarBytes, err := buildPOCTar(spec.Files)
	if err != nil {
		return POCRunResult{}, err
	}
	maxOutput := spec.MaxOutputBytes
	if maxOutput <= 0 {
		maxOutput = defaultMaxOutputBytes
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = pocDefaultTimeout
	}
	name := strings.TrimSpace(spec.ContainerName)
	if name == "" {
		name, err = generatePOCContainerName()
		if err != nil {
			return POCRunResult{}, fmt.Errorf("sandbox: generate poc container name: %w", err)
		}
	}
	pids := toolPidsLimit
	containerSpec := dind.ContainerSpec{
		Image:          spec.Image,
		Cmd:            append([]string(nil), spec.Cmd...),
		Env:            buildToolEnv(spec.Env, spec.ProxyURL),
		User:           "65532:65532",
		ReadOnlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=64m"},
		Mounts:         []dind.Mount{{Type: "volume", Target: workMountTarget}},
		LogConfig:      containerLogConfig(),
		Memory:         toolMemoryBytes,
		PidsLimit:      &pids,
		NanoCPUs:       toolNanoCPUs,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges"},
		NetworkMode:    spec.NetworkName,
		AutoRemove:     false,
		Labels: map[string]string{
			"rt.poc":        "1",
			"rt.engagement": spec.EngagementID,
			"rt.run":        spec.RunID,
			"rt.node":       spec.NodeID,
		},
	}
	id, err := engine.ContainerCreate(ctx, name, containerSpec)
	if err != nil {
		return POCRunResult{}, fmt.Errorf("sandbox: create poc container: %w", err)
	}
	res := POCRunResult{ContainerID: id, ExitCode: -1, SnapshotReset: true}
	var cleaned bool
	cleanup := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if err := engine.ContainerRemoveWithVolumes(cleanupCtx, id, true, true); err != nil {
			return fmt.Errorf("sandbox: remove poc container: %w", err)
		}
		// Verify removal: expect not found. Some engines may return an error
		// string like "not found"; treat ErrNotFound as verified removed.
		_, inspectErr := engine.ContainerInspect(cleanupCtx, id)
		if inspectErr == nil {
			return errors.New("sandbox: poc container still exists after removal")
		}
		if !errors.Is(inspectErr, dind.ErrNotFound) && !strings.Contains(strings.ToLower(inspectErr.Error()), "not found") {
			return fmt.Errorf("sandbox: verify poc container removal: %w", inspectErr)
		}
		return nil
	}
	fail := func(err error) (POCRunResult, error) {
		if cleanupErr := cleanup(); cleanupErr != nil {
			res.ContainerCleaned = false
			res.CleanStateVerified = false
			return res, errors.Join(err, cleanupErr)
		}
		res.ContainerCleaned = true
		res.CleanStateVerified = true
		return res, err
	}
	if err := engine.ContainerPutArchive(ctx, id, workMountTarget, tarBytes); err != nil {
		return fail(fmt.Errorf("sandbox: upload poc files: %w", err))
	}
	startedAt := m.now()
	if err := engine.ContainerStart(ctx, id); err != nil {
		res.Duration = m.now().Sub(startedAt)
		return fail(fmt.Errorf("sandbox: start poc container: %w", err))
	}
	waitCtx, cancelWait := context.WithCancel(ctx)
	defer cancelWait()
	waitCh := make(chan struct {
		code int
		err  error
	}, 1)
	go func() {
		code, err := engine.ContainerWait(waitCtx, id)
		waitCh <- struct {
			code int
			err  error
		}{code, err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case outcome := <-waitCh:
		if outcome.err != nil {
			res.Duration = m.now().Sub(startedAt)
			return fail(fmt.Errorf("sandbox: wait for poc container: %w", outcome.err))
		}
		res.ExitCode = outcome.code
		stdout, stderr, truncated, logErr := engine.ContainerLogsLimited(ctx, id, maxOutput)
		if logErr != nil {
			res.Duration = m.now().Sub(startedAt)
			return fail(fmt.Errorf("sandbox: read poc logs: %w", logErr))
		}
		res.Stdout, res.Stderr, res.Truncated = stdout, stderr, truncated
		res.Duration = m.now().Sub(startedAt)
		if cleanupErr := cleanup(); cleanupErr != nil {
			res.ContainerCleaned = false
			res.CleanStateVerified = false
			return res, cleanupErr
		}
		cleaned = true
		res.ContainerCleaned = cleaned
		res.CleanStateVerified = cleaned && res.SnapshotReset
		return res, nil
	case <-timer.C:
		cancelWait()
		killCtx, cancelKill := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		_ = engine.ContainerKill(killCtx, id)
		if stdout, stderr, truncated, logErr := engine.ContainerLogsLimited(killCtx, id, maxOutput); logErr == nil {
			res.Stdout, res.Stderr, res.Truncated = stdout, stderr, truncated
		}
		cancelKill()
		res.Duration = m.now().Sub(startedAt)
		return fail(fmt.Errorf("%w: poc container exceeded timeout", ErrPOCRunTimeout))
	case <-ctx.Done():
		cancelWait()
		killCtx, cancelKill := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		_ = engine.ContainerKill(killCtx, id)
		if stdout, stderr, truncated, logErr := engine.ContainerLogsLimited(killCtx, id, maxOutput); logErr == nil {
			res.Stdout, res.Stderr, res.Truncated = stdout, stderr, truncated
		}
		cancelKill()
		res.Duration = m.now().Sub(startedAt)
		return fail(ctx.Err())
	}
}

// POCInterpreterAvailable probes the pinned image with a direct
// interpreter --version command in a minimal hardened offline container. It
// never falls back to host execution. A missing executable returns false,nil;
// transport errors are returned; the probe container is always force-removed.
func (m *Manager) POCInterpreterAvailable(ctx context.Context, image, interpreter string) (bool, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return false, err
	}
	if ctx == nil {
		return false, errors.New("sandbox: context is required")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	switch interpreter {
	case "python3", "bash", "curl":
	default:
		return false, nil
	}
	if strings.TrimSpace(image) == "" {
		return false, errors.New("sandbox: poc image is required")
	}
	netInfo, err := m.EnsureOfflineNetwork(ctx, "poc-probe")
	if err != nil {
		return false, fmt.Errorf("sandbox: offline probe network: %w", err)
	}
	name, err := generatePOCContainerName()
	if err != nil {
		return false, fmt.Errorf("sandbox: generate probe container name: %w", err)
	}
	name = "rt-probe-" + strings.TrimPrefix(name, "rt-poc-")
	pids := int64(64)
	spec := dind.ContainerSpec{
		Image:          image,
		Cmd:            []string{interpreter, "--version"},
		User:           "65532:65532",
		ReadOnlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=16m"},
		LogConfig:      containerLogConfig(),
		Memory:         128 * 1024 * 1024,
		PidsLimit:      &pids,
		NanoCPUs:       250_000_000,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges"},
		NetworkMode:    netInfo.Name,
		AutoRemove:     false,
		Labels:         map[string]string{"rt.poc_probe": "1"},
	}
	id, err := engine.ContainerCreate(ctx, name, spec)
	if err != nil {
		if isMissingExecutableErr(err) {
			return false, nil
		}
		return false, fmt.Errorf("sandbox: create poc probe container: %w", err)
	}
	cleanup := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if err := engine.ContainerRemoveWithVolumes(cleanupCtx, id, true, true); err != nil {
			return fmt.Errorf("sandbox: remove poc probe container: %w", err)
		}
		return nil
	}
	probeFail := func(err error) (bool, error) {
		if cleanupErr := cleanup(); cleanupErr != nil {
			return false, errors.Join(err, cleanupErr)
		}
		return false, err
	}
	if err := engine.ContainerStart(ctx, id); err != nil {
		if isMissingExecutableErr(err) {
			if cleanupErr := cleanup(); cleanupErr != nil {
				return false, cleanupErr
			}
			return false, nil
		}
		return probeFail(fmt.Errorf("sandbox: start poc probe container: %w", err))
	}
	waitCtx, cancelWait := context.WithTimeout(ctx, pocProbeTimeout)
	defer cancelWait()
	code, waitErr := engine.ContainerWait(waitCtx, id)
	if waitErr != nil {
		if waitCtx.Err() != nil || ctx.Err() != nil {
			killCtx, cancelKill := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
			_ = engine.ContainerKill(killCtx, id)
			cancelKill()
		}
		waitErr = fmt.Errorf("sandbox: wait for poc probe container: %w", waitErr)
		if cleanupErr := cleanup(); cleanupErr != nil {
			return false, errors.Join(waitErr, cleanupErr)
		}
		return false, waitErr
	}
	_, _, _, _ = engine.ContainerLogsLimited(context.Background(), id, pocProbeMaxOutput)
	if cleanupErr := cleanup(); cleanupErr != nil {
		return false, cleanupErr
	}
	if code == 0 {
		return true, nil
	}
	if code == 126 || code == 127 {
		return false, nil
	}
	return false, fmt.Errorf("sandbox: poc probe interpreter exited with code %d", code)
}

func isMissingExecutableErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "executable file not found") || strings.Contains(msg, "no such file or directory") ||
		strings.Contains(msg, "not found in $path")
}

var _ = io.EOF
