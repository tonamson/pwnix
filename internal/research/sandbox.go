package research

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/config"
	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/runtime"
	"pwnix/internal/vault"
)

// Bounded limits for files copied read-only into a sandbox /src tmpfs.
const (
	// MaxSandboxSourceFiles bounds the number of indexed source files staged in
	// one sandbox run.
	MaxSandboxSourceFiles = 256
	// MaxSandboxSourceFileBytes bounds one staged source file.
	MaxSandboxSourceFileBytes int64 = domain.MaxSourceContentBytes
	// MaxSandboxSourceTotalBytes bounds all staged source bytes.
	MaxSandboxSourceTotalBytes int64 = 16 << 20
)

const (
	sandboxUser           = "65532:65532"
	sandboxWorkDir        = "/src"
	sandboxSourceUID      = 0
	sandboxSourceGID      = 0
	sandboxFileUID        = 65532
	sandboxFileGID        = 65532
	sandboxReadOnlyMode   = 0o444
	sandboxCredentialMode = 0o400
	sandboxTmpfsTmp       = "/tmp"
	sandboxTmpfsWork      = "/work"
	sandboxSrcDir         = "/src"
	sandboxTmpfsTmpOpts   = "rw,noexec,nosuid,nodev,size=64m,mode=1777"
	sandboxTmpfsWorkOpts  = "rw,exec,nosuid,nodev,size=256m,mode=1777"
	sandboxOutDir         = "/out"
	sandboxCrashesDir     = "/crashes"
	sandboxTmpfsOutOpts   = "rw,noexec,nosuid,nodev,size=256m,mode=1777"
	sandboxTmpfsCrashOpts = "rw,noexec,nosuid,nodev,size=64m,mode=1777"
	sandboxCleanupTimeout = 10 * time.Second
	// MaxSandboxOutputFileBytes bounds one collected file from /out or /crashes.
	MaxSandboxOutputFileBytes int64 = 1 << 20
	// MaxSandboxOutputTotalBytes bounds all collected output files per run.
	MaxSandboxOutputTotalBytes int64 = 8 << 20
)

var sandboxNetworkNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// SandboxFile is one input file copied read-only into the sandbox /src tree.
type SandboxFile struct {
	Path     string
	Content  []byte
	ReadOnly bool
}

// SandboxOutputFile is one bounded regular file collected from /out or
// /crashes after a sandbox run. Path is the clean absolute container path.
type SandboxOutputFile struct {
	Path    string
	Content []byte
}

// SandboxLimits bounds a sandbox tool container. Zero values use hardened
// research defaults (1 CPU, 512 MiB memory, 256 PIDs).
type SandboxLimits struct {
	CPUS        int
	MemoryBytes int64
	PidsLimit   int
}

// SandboxRunRequest describes one ephemeral isolated sandbox invocation.
// SecretBindings are the only supported way to pass secrets; they are resolved
// transiently from the vault at execution time and never echoed in events,
// errors, or logs. Env/Args are non-secret values and are rejected if they
// contain secret-shaped material.
type SandboxRunRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	Kind         string
	ImageRef     string
	NetworkMode  string
	Args         []string
	Env          map[string]string
	SourceFiles  []SandboxFile
	Timeout      time.Duration
	// MaxTimeout optionally raises the sandbox timeout clamp up to the hard
	// fuzz budget ceiling (3600s); zero keeps the 600s build clamp.
	MaxTimeout time.Duration
	Limits     SandboxLimits
	Labels     map[string]string
	// CollectOutputDirs requests bounded post-run collection from /out and/or
	// /crashes. Any other path is rejected.
	CollectOutputDirs []string
	// SecretBindings are optional vault credential references resolved at
	// execution time. Raw secret values are never accepted in Env/Args.
	SecretBindings []runtime.SecretBinding
}

// SandboxRunResult is the bounded, redacted outcome of one sandbox run.
type SandboxRunResult struct {
	ExitCode    int
	Stdout      []byte
	Stderr      []byte
	Duration    time.Duration
	ContainerID string
	OutputFiles []SandboxOutputFile
}

// SandboxRunner runs isolated tool invocations. Production uses
// DindSandboxRunner; tests use deterministic fakes.
type SandboxRunner interface {
	Run(ctx context.Context, req SandboxRunRequest) (SandboxRunResult, error)
	ProbeImage(ctx context.Context, image string) error
}

// DindSandboxRunner is the production SandboxRunner adapter over the U1
// runtime/dind plumbing. It creates an ephemeral hardened container directly
// through the dind Engine (resolved from Engine or a *runtime.DindRuntime
// Provider): read-only rootfs, non-root uid/gid 65532, CapDrop ALL,
// no-new-privileges, no host mounts, noexec/nosuid/nodev /tmp tmpfs, writable
// exec /work tmpfs for compiled artifacts, anonymous /src volume for the
// read-only source tree, labels rt.engagement/run/node/kind=tool, network none
// by default or a configured verified internal mirror network. Source files
// are staged root-owned read-only (mode 0444) into /src via the dind archive
// helpers so the non-root sandbox user can read but not modify/chmod them. The
// container is always force-removed with its volumes and removal is verified
// through ContainerInspect; cleanup failures are returned as errors (never
// fake success). No host command execution is ever performed.
type DindSandboxRunner struct {
	Engine   *dind.Client
	Provider runtime.RuntimeProvider
	Vault    *vault.Service
	Redactor *vault.Redactor

	// AllowInternalMirror and MirrorNetwork gate NetworkMode
	// "internal-mirror". Both must be explicitly configured and the network
	// must exist as a Docker Internal network.
	AllowInternalMirror bool
	MirrorNetwork       string
}

var _ SandboxRunner = (*DindSandboxRunner)(nil)

func (r *DindSandboxRunner) engine() (*dind.Client, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: sandbox runner is not configured", ErrToolUnavailable)
	}
	if r.Engine != nil {
		return r.Engine, nil
	}
	if dr, ok := r.Provider.(*runtime.DindRuntime); ok && dr != nil && dr.Engine != nil {
		return dr.Engine, nil
	}
	return nil, fmt.Errorf("%w: dind runtime provider is unavailable", ErrToolUnavailable)
}

func (r *DindSandboxRunner) redactor() *vault.Redactor {
	if r != nil && r.Redactor != nil {
		return r.Redactor
	}
	if r != nil {
		if dr, ok := r.Provider.(*runtime.DindRuntime); ok && dr != nil && dr.Redactor != nil {
			return dr.Redactor
		}
	}
	return vault.NewRedactor()
}

func (r *DindSandboxRunner) vaultService() *vault.Service {
	if r != nil && r.Vault != nil {
		return r.Vault
	}
	if r != nil {
		if dr, ok := r.Provider.(*runtime.DindRuntime); ok && dr != nil && dr.Vault != nil {
			return dr.Vault
		}
	}
	return nil
}

// ProbeImage reports whether image is available locally. Missing/unreachable
// images fail closed with ErrToolUnavailable and never leak raw engine errors.
func (r *DindSandboxRunner) ProbeImage(ctx context.Context, image string) error {
	if err := validateSandboxImageRef(image); err != nil {
		return err
	}
	engine, err := r.engine()
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	present, err := engine.ImageInspect(ctx, image)
	if err != nil {
		return fmt.Errorf("%w: image %q probe failed", ErrToolUnavailable, image)
	}
	if !present {
		return fmt.Errorf("%w: image %q not found", ErrToolUnavailable, image)
	}
	return nil
}

func validateSandboxImageRef(ref string) error {
	if err := config.ValidatePinnedImageRef(ref); err != nil {
		return fmt.Errorf("%w: invalid pinned image reference", ErrToolUnavailable)
	}
	return nil
}

func sandboxRunTimeout(d time.Duration) time.Duration {
	return sandboxRunTimeoutWithLimit(d, 0)
}

func sandboxRunTimeoutWithLimit(d, maxTimeout time.Duration) time.Duration {
	max := MaxBuildTimeout
	if maxTimeout > 0 {
		max = maxTimeout
		ceiling := time.Duration(MaxFuzzBudgetSeconds) * time.Second
		if max > ceiling {
			max = ceiling
		}
		if max < time.Second {
			max = time.Second
		}
	}
	if d == 0 {
		if max < DefaultBuildTimeout {
			return max
		}
		return DefaultBuildTimeout
	}
	if d < time.Second {
		return time.Second
	}
	if d > max {
		return max
	}
	return d
}

func normalizeSandboxCollectDirs(dirs []string) ([]string, error) {
	if len(dirs) == 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(dirs))
	for _, raw := range dirs {
		switch raw {
		case sandboxOutDir, sandboxCrashesDir:
		default:
			return nil, fmt.Errorf("research: unsupported sandbox output collection dir %q", raw)
		}
		if seen[raw] {
			continue
		}
		seen[raw] = true
		out = append(out, raw)
	}
	sort.Strings(out)
	return out, nil
}

func extractSandboxOutputTar(dir string, tarBytes []byte, redactor *vault.Redactor) ([]SandboxOutputFile, error) {
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	base := path.Base(dir)
	seen := map[string]bool{}
	out := []SandboxOutputFile{}
	var total int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("research: read sandbox output archive: %w", err)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, errors.New("research: sandbox output archive contains non-regular entry")
		}
		name := hdr.Name
		if name == base || name == base+"/" {
			continue
		}
		if strings.HasPrefix(name, base+"/") {
			name = strings.TrimPrefix(name, base+"/")
		}
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") ||
			strings.Contains(name, "..") || path.Clean(name) != name {
			return nil, errors.New("research: sandbox output archive contains unsafe path")
		}
		fullPath := dir + "/" + name
		if seen[fullPath] {
			return nil, errors.New("research: duplicate sandbox output path")
		}
		seen[fullPath] = true
		if int64(hdr.Size) > MaxSandboxOutputFileBytes {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, MaxSandboxOutputFileBytes+1))
		if err != nil {
			return nil, fmt.Errorf("research: read sandbox output file: %w", err)
		}
		if int64(len(data)) > MaxSandboxOutputFileBytes {
			continue
		}
		if total+int64(len(data)) > MaxSandboxOutputTotalBytes {
			continue
		}
		total += int64(len(data))
		if redactor != nil {
			data = redactor.RedactBytes(data)
		}
		out = append(out, SandboxOutputFile{Path: fullPath, Content: append([]byte(nil), data...)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func collectSandboxOutputs(ctx context.Context, engine *dind.Client, containerID string, dirs []string, redactor *vault.Redactor) ([]SandboxOutputFile, error) {
	if len(dirs) == 0 {
		return nil, nil
	}
	out := []SandboxOutputFile{}
	for _, dir := range dirs {
		tarBytes, err := engine.CopyFromContainer(ctx, containerID, dir)
		if err != nil {
			var apiErr *dind.APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == 404 {
				continue
			}
			return nil, err
		}
		files, err := extractSandboxOutputTar(dir, tarBytes, redactor)
		if err != nil {
			return nil, err
		}
		out = append(out, files...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func validateSandboxID(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("research: sandbox %s is required", field)
		}
		return nil
	}
	if value != strings.TrimSpace(value) || len(value) > 256 || !utf8.ValidString(value) {
		return fmt.Errorf("research: invalid sandbox %s", field)
	}
	for _, r := range value {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			return fmt.Errorf("research: invalid sandbox %s", field)
		}
	}
	return nil
}

func validSandboxEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c == '_':
		case c >= '0' && c <= '9':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func isShellBinary(argv0 string) bool {
	base := strings.ToLower(path.Base(strings.TrimSpace(argv0)))
	switch base {
	case "sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "fish", "cmd", "cmd.exe", "powershell", "pwsh":
		return true
	}
	return false
}

func hasShellMetacharacters(s string) bool {
	return strings.ContainsAny(s, ";|&$()<>`")
}

func looksLikeSecret(s string) bool {
	if s == "" {
		return false
	}
	if vault.NewRedactor().RedactString(s) != s {
		return true
	}
	return len(ScanSecrets(s, "")) > 0
}

func validateSandboxSourcePath(p string) error {
	if err := domain.ValidateSourcePath(p); err != nil {
		return err
	}
	if len(p) > DefaultMaxPathLen || strings.Contains(p, "..") || hasShellMetacharacters(p) ||
		strings.HasPrefix(p, "-") || strings.HasPrefix(p, "@") {
		return fmt.Errorf("research: unsafe sandbox source path %q", p)
	}
	return nil
}

func validateSandboxSourceFiles(files []SandboxFile) ([]dind.TarFile, error) {
	if len(files) > MaxSandboxSourceFiles {
		return nil, fmt.Errorf("research: too many sandbox source files: %d exceeds %d", len(files), MaxSandboxSourceFiles)
	}
	seen := map[string]bool{}
	sorted := append([]SandboxFile(nil), files...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	tarFiles := make([]dind.TarFile, 0, len(sorted))
	var total int64
	for _, f := range sorted {
		if err := validateSandboxSourcePath(f.Path); err != nil {
			return nil, err
		}
		if seen[f.Path] {
			return nil, fmt.Errorf("research: duplicate sandbox source path %q", f.Path)
		}
		seen[f.Path] = true
		if int64(len(f.Content)) > MaxSandboxSourceFileBytes {
			return nil, fmt.Errorf("research: sandbox source file %q exceeds %d bytes", f.Path, MaxSandboxSourceFileBytes)
		}
		total += int64(len(f.Content))
		if total > MaxSandboxSourceTotalBytes {
			return nil, fmt.Errorf("research: sandbox source files exceed %d bytes", MaxSandboxSourceTotalBytes)
		}
		tarFiles = append(tarFiles, dind.TarFile{
			Name: f.Path,
			Data: append([]byte(nil), f.Content...),
			Mode: sandboxReadOnlyMode,
			// Root-owned 0444 inside the anonymous /src volume: the non-root
			// sandbox user (65532) can read sources but cannot modify or chmod
			// them (unlike owner-writable 0444 files owned by 65532).
			UID: sandboxSourceUID,
			GID: sandboxSourceGID,
		})
	}
	return tarFiles, nil
}

func validateSandboxRequest(req *SandboxRunRequest) error {
	if err := validateSandboxID("engagement id", req.EngagementID, true); err != nil {
		return err
	}
	if err := validateSandboxID("run id", req.RunID, false); err != nil {
		return err
	}
	if err := validateSandboxID("node id", req.NodeID, false); err != nil {
		return err
	}
	if len(req.Kind) > 64 || req.Kind != strings.TrimSpace(req.Kind) || hasControlRune(req.Kind) {
		return errors.New("research: invalid sandbox kind")
	}
	if err := validateSandboxImageRef(req.ImageRef); err != nil {
		return err
	}
	if len(req.Args) == 0 {
		return errors.New("research: sandbox args are required")
	}
	for _, arg := range req.Args {
		if !utf8.ValidString(arg) || hasControlRune(arg) || hasShellMetacharacters(arg) {
			return errors.New("research: sandbox args contain unsafe characters")
		}
		if looksLikeSecret(arg) {
			return errors.New("research: secrets must use SecretBindings via vault, not args")
		}
	}
	if isShellBinary(req.Args[0]) {
		return errors.New("research: shell interpreters are not allowed in the sandbox")
	}
	if looksLikeSecret(strings.Join(req.Args, " ")) {
		return errors.New("research: secrets must use SecretBindings via vault, not args")
	}
	for key, value := range req.Env {
		if !validSandboxEnvName(key) {
			return errors.New("research: invalid sandbox env name")
		}
		if !utf8.ValidString(value) || hasControlRune(value) {
			return errors.New("research: invalid sandbox env value")
		}
		if looksLikeSecret(key + "=" + value) {
			return errors.New("research: secrets must use SecretBindings via vault, not env")
		}
	}
	for key, value := range req.Labels {
		if strings.TrimSpace(key) == "" || key != strings.TrimSpace(key) || len(key) > 256 || hasControlRune(key) {
			return errors.New("research: invalid sandbox label key")
		}
		if strings.HasPrefix(key, "rt.") {
			return fmt.Errorf("research: label key %q uses reserved rt. prefix", key)
		}
		if len(value) > 4096 || !utf8.ValidString(value) || hasControlRune(value) {
			return errors.New("research: invalid sandbox label value")
		}
	}
	switch strings.TrimSpace(req.NetworkMode) {
	case "", "none", "internal-mirror":
	default:
		return fmt.Errorf("research: unsupported sandbox network mode %q", req.NetworkMode)
	}
	if req.Limits.CPUS < 0 || req.Limits.MemoryBytes < 0 || req.Limits.PidsLimit < 0 {
		return errors.New("research: sandbox limits must not be negative")
	}
	if req.MaxTimeout < 0 {
		return errors.New("research: sandbox max timeout must not be negative")
	}
	if _, err := normalizeSandboxCollectDirs(req.CollectOutputDirs); err != nil {
		return err
	}
	if _, err := validateSandboxSourceFiles(req.SourceFiles); err != nil {
		return err
	}
	return nil
}

func normalizeSandboxLimits(limits SandboxLimits) (int, int64, int) {
	cpus := limits.CPUS
	if cpus == 0 {
		cpus = 1
	}
	if cpus > 8 {
		cpus = 8
	}
	memory := limits.MemoryBytes
	if memory == 0 {
		memory = DefaultBuildMemoryBytes
	}
	const maxSandboxMemory int64 = 4 << 30
	if memory > maxSandboxMemory {
		memory = maxSandboxMemory
	}
	pids := limits.PidsLimit
	if pids == 0 {
		pids = DefaultBuildPids
	}
	if pids > 4096 {
		pids = 4096
	}
	return cpus, memory, pids
}

func (r *DindSandboxRunner) resolveNetworkMode(ctx context.Context, engine *dind.Client, raw string) (string, error) {
	mode := strings.TrimSpace(raw)
	if mode == "" {
		mode = "none"
	}
	switch mode {
	case "none":
		return "none", nil
	case "internal-mirror":
		if r == nil || !r.AllowInternalMirror || strings.TrimSpace(r.MirrorNetwork) == "" {
			return "", errors.New("research: internal-mirror sandbox network is not configured or allowed")
		}
		name := strings.TrimSpace(r.MirrorNetwork)
		if !sandboxNetworkNamePattern.MatchString(name) || strings.Contains(name, "..") {
			return "", errors.New("research: invalid internal mirror network name")
		}
		switch strings.ToLower(name) {
		case "host", "bridge", "none", "default":
			return "", errors.New("research: invalid internal mirror network name")
		}
		info, found, err := engine.NetworkInspectInfo(ctx, name)
		if err != nil {
			return "", fmt.Errorf("research: inspect internal mirror network: %w", err)
		}
		if !found || !info.Internal {
			return "", errors.New("research: internal mirror network is missing or not internal")
		}
		return name, nil
	default:
		return "", fmt.Errorf("research: unsupported sandbox network mode %q", mode)
	}
}

func validateSandboxSecretFilePath(p string) (string, string, error) {
	if p == "" || !utf8.ValidString(p) || strings.ContainsAny(p, "\\\x00") || hasControlRune(p) {
		return "", "", errors.New("research: invalid secret binding file path")
	}
	if !strings.HasPrefix(p, sandboxSrcDir+"/") || path.Clean(p) != p || strings.HasSuffix(p, "/") {
		return "", "", errors.New("research: secret binding file path must be a clean file under /src")
	}
	rel := strings.TrimPrefix(p, sandboxSrcDir+"/")
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", errors.New("research: secret binding file path contains an unsafe segment")
		}
	}
	filename := path.Base(p)
	if filename == "" || filename == "." || filename == ".." {
		return "", "", errors.New("research: secret binding file path is invalid")
	}
	return path.Dir(p), filename, nil
}

func (r *DindSandboxRunner) resolveSecretBindings(ctx context.Context, req SandboxRunRequest, redactor *vault.Redactor) ([]string, map[string][]dind.TarFile, error) {
	if len(req.SecretBindings) == 0 {
		return nil, nil, nil
	}
	vaultSvc := r.vaultService()
	if vaultSvc == nil || vaultSvc.Store == nil || vaultSvc.Sealer == nil {
		return nil, nil, fmt.Errorf("%w: vault is not configured for secret bindings", runtime.ErrSecretUnavailable)
	}
	if len(req.SecretBindings) > 64 {
		return nil, nil, errors.New("research: too many sandbox secret bindings")
	}
	envSeen := map[string]bool{}
	fileSeen := map[string]bool{}
	resolved := map[string][]byte{}
	var extraEnv []string
	fileTars := map[string][]dind.TarFile{}
	for _, binding := range req.SecretBindings {
		credID := strings.TrimSpace(binding.CredentialID)
		if credID == "" {
			return nil, nil, fmt.Errorf("%w: credential binding is missing credential id", runtime.ErrSecretUnavailable)
		}
		if binding.EnvVar == "" && binding.FilePath == "" {
			return nil, nil, errors.New("research: secret binding requires an env var or file path")
		}
		secret, ok := resolved[credID]
		if !ok {
			plaintext, err := vaultSvc.Resolve(ctx, credID, req.EngagementID)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: credential binding unavailable", runtime.ErrSecretUnavailable)
			}
			if len(plaintext) == 0 {
				return nil, nil, fmt.Errorf("%w: credential binding empty", runtime.ErrSecretUnavailable)
			}
			secret = append([]byte(nil), plaintext...)
			resolved[credID] = secret
			redactor.AddSecretBytes(secret)
		}
		if binding.EnvVar != "" {
			if !validSandboxEnvName(binding.EnvVar) {
				return nil, nil, errors.New("research: invalid secret binding env var")
			}
			if _, conflict := req.Env[binding.EnvVar]; conflict || envSeen[binding.EnvVar] {
				return nil, nil, errors.New("research: secret binding env var conflicts with another env")
			}
			envSeen[binding.EnvVar] = true
			extraEnv = append(extraEnv, binding.EnvVar+"="+string(secret))
		}
		if binding.FilePath != "" {
			dir, filename, err := validateSandboxSecretFilePath(binding.FilePath)
			if err != nil {
				return nil, nil, err
			}
			key := dir + "/" + filename
			if fileSeen[key] {
				return nil, nil, errors.New("research: duplicate secret binding file path")
			}
			fileSeen[key] = true
			mode := binding.FileMode
			if mode == 0 {
				mode = sandboxCredentialMode
			}
			if mode != sandboxCredentialMode && mode != sandboxReadOnlyMode {
				return nil, nil, errors.New("research: secret binding file mode must be 0400 or 0444")
			}
			fileTars[dir] = append(fileTars[dir], dind.TarFile{
				Name: filename,
				Data: append([]byte(nil), secret...),
				Mode: mode,
				UID:  sandboxFileUID,
				GID:  sandboxFileGID,
			})
		}
	}
	sort.Strings(extraEnv)
	return extraEnv, fileTars, nil
}

func (r *DindSandboxRunner) cleanupContainer(ctx context.Context, engine *dind.Client, id string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sandboxCleanupTimeout)
	defer cancel()
	if err := engine.ContainerRemoveWithVolumes(cleanupCtx, id, true, true); err != nil {
		return fmt.Errorf("research: remove sandbox container %q: %w", id, err)
	}
	if _, err := engine.ContainerInspect(cleanupCtx, id); err == nil {
		return fmt.Errorf("research: remove sandbox container %q failed: container still present", id)
	} else if !errors.Is(err, dind.ErrNotFound) {
		return fmt.Errorf("research: verify sandbox container %q removed: %w", id, err)
	}
	return nil
}

func boundSandboxOutput(stdout, stderr []byte, max int) ([]byte, []byte) {
	if max <= 0 {
		max = MaxBuildLogBytes
	}
	if len(stdout) > max {
		stdout = stdout[:max]
	}
	remaining := max - len(stdout)
	if remaining <= 0 {
		return stdout, nil
	}
	if len(stderr) > remaining {
		stderr = stderr[:remaining]
	}
	return stdout, stderr
}

func mergeSandboxLabels(caller map[string]string, req SandboxRunRequest) map[string]string {
	labels := make(map[string]string, len(caller)+4)
	for k, v := range caller {
		labels[k] = v
	}
	labels["rt.engagement"] = req.EngagementID
	labels["rt.run"] = req.RunID
	labels["rt.node"] = req.NodeID
	labels["rt.kind"] = string(runtime.KindTool)
	if req.Kind != "" {
		labels["research.kind"] = req.Kind
	}
	return labels
}

// Run creates, stages, starts, waits for, logs, and always removes one
// hardened ephemeral sandbox container. Timed-out/cancelled runs are killed
// and return an error; cleanup failure is always returned as an error.
func (r *DindSandboxRunner) Run(ctx context.Context, req SandboxRunRequest) (SandboxRunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return SandboxRunResult{}, fmt.Errorf("research: sandbox context: %w", err)
	}
	engine, err := r.engine()
	if err != nil {
		return SandboxRunResult{}, err
	}
	if err := validateSandboxRequest(&req); err != nil {
		return SandboxRunResult{}, err
	}
	collectDirs, err := normalizeSandboxCollectDirs(req.CollectOutputDirs)
	if err != nil {
		return SandboxRunResult{}, err
	}
	timeout := sandboxRunTimeoutWithLimit(req.Timeout, req.MaxTimeout)
	networkMode, err := r.resolveNetworkMode(ctx, engine, req.NetworkMode)
	if err != nil {
		return SandboxRunResult{}, err
	}
	runRedactor := r.redactor().Clone()
	extraEnv, secretFileTars, err := r.resolveSecretBindings(ctx, req, runRedactor)
	if err != nil {
		return SandboxRunResult{}, err
	}
	sourceTarFiles, err := validateSandboxSourceFiles(req.SourceFiles)
	if err != nil {
		return SandboxRunResult{}, err
	}
	var sourceTar []byte
	if len(sourceTarFiles) > 0 {
		sourceTar, err = dind.BuildTarArchive(sourceTarFiles)
		if err != nil {
			return SandboxRunResult{}, fmt.Errorf("research: stage sandbox source archive: %w", err)
		}
	}

	envKeys := make([]string, 0, len(req.Env))
	for key := range req.Env {
		envKeys = append(envKeys, key)
	}
	sort.Strings(envKeys)
	env := make([]string, 0, len(envKeys)+len(extraEnv))
	for _, key := range envKeys {
		env = append(env, key+"="+req.Env[key])
	}
	env = append(env, extraEnv...)

	cpus, memory, pidsLimit := normalizeSandboxLimits(req.Limits)
	pids := int64(pidsLimit)
	tmpfs := map[string]string{
		sandboxTmpfsTmp:  sandboxTmpfsTmpOpts,
		sandboxTmpfsWork: sandboxTmpfsWorkOpts,
	}
	for _, dir := range collectDirs {
		switch dir {
		case sandboxOutDir:
			tmpfs[sandboxOutDir] = sandboxTmpfsOutOpts
		case sandboxCrashesDir:
			tmpfs[sandboxCrashesDir] = sandboxTmpfsCrashOpts
		}
	}
	spec := dind.ContainerSpec{
		Image:          req.ImageRef,
		Cmd:            append([]string(nil), req.Args...),
		Env:            env,
		User:           sandboxUser,
		WorkingDir:     sandboxWorkDir,
		Labels:         mergeSandboxLabels(req.Labels, req),
		ReadOnlyRootfs: true,
		Tmpfs:          tmpfs,
		// Anonymous volume (never a host bind mount) for the read-only source
		// tree. Archive uploads happen before start so temporary Docker archive
		// extraction cannot be shadowed by a tmpfs mount, and the volume is
		// removed with the container (v=1) on cleanup.
		Mounts: []dind.Mount{{Type: "volume", Target: sandboxSrcDir}},
		LogConfig: &dind.LogConfig{
			Type:   "json-file",
			Config: map[string]string{"max-size": "1m", "max-file": "1"},
		},
		Memory:      memory,
		PidsLimit:   &pids,
		NanoCPUs:    int64(cpus) * 1_000_000_000,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges"},
		NetworkMode: networkMode,
		AutoRemove:  false,
	}

	id, err := engine.ContainerCreate(ctx, "", spec)
	if err != nil {
		return SandboxRunResult{}, fmt.Errorf("research: create sandbox container: %w", err)
	}
	started := time.Now()
	fail := func(res SandboxRunResult, runErr error) (SandboxRunResult, error) {
		res.ContainerID = id
		res.Duration = time.Since(started)
		if cleanupErr := r.cleanupContainer(ctx, engine, id); cleanupErr != nil {
			return res, errors.Join(runErr, cleanupErr)
		}
		return res, runErr
	}

	if len(sourceTar) > 0 {
		if err := engine.ContainerPutArchive(ctx, id, sandboxSrcDir, sourceTar); err != nil {
			return fail(SandboxRunResult{}, fmt.Errorf("research: upload sandbox source archive: %w", err))
		}
	}
	if len(secretFileTars) > 0 {
		dirs := make([]string, 0, len(secretFileTars))
		for dir := range secretFileTars {
			dirs = append(dirs, dir)
		}
		sort.Strings(dirs)
		for _, dir := range dirs {
			files := secretFileTars[dir]
			sort.SliceStable(files, func(i, j int) bool { return files[i].Name < files[j].Name })
			tarBytes, err := dind.BuildTarArchive(files)
			if err != nil {
				return fail(SandboxRunResult{}, fmt.Errorf("research: build secret binding archive: %w", err))
			}
			if err := engine.ContainerPutArchive(ctx, id, dir, tarBytes); err != nil {
				return fail(SandboxRunResult{}, fmt.Errorf("research: upload secret binding file: %w", err))
			}
		}
	}
	if err := engine.ContainerStart(ctx, id); err != nil {
		return fail(SandboxRunResult{}, fmt.Errorf("research: start sandbox container: %w", err))
	}

	waitCtx, cancelWait := context.WithCancel(ctx)
	defer cancelWait()
	type waitOutcome struct {
		code int
		err  error
	}
	waitCh := make(chan waitOutcome, 1)
	go func() {
		code, waitErr := engine.ContainerWait(waitCtx, id)
		waitCh <- waitOutcome{code: code, err: waitErr}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var res SandboxRunResult
	res.ContainerID = id
	select {
	case out := <-waitCh:
		if out.err != nil {
			return fail(res, fmt.Errorf("research: wait sandbox container: %w", out.err))
		}
		res.ExitCode = out.code
	case <-timer.C:
		cancelWait()
		killCtx, cancelKill := context.WithTimeout(context.WithoutCancel(ctx), sandboxCleanupTimeout)
		_ = engine.ContainerKill(killCtx, id)
		cancelKill()
		return fail(res, fmt.Errorf("research: sandbox timed out after %s: %w", timeout, context.DeadlineExceeded))
	case <-ctx.Done():
		cancelWait()
		killCtx, cancelKill := context.WithTimeout(context.WithoutCancel(ctx), sandboxCleanupTimeout)
		_ = engine.ContainerKill(killCtx, id)
		cancelKill()
		return fail(res, fmt.Errorf("research: sandbox wait: %w", ctx.Err()))
	}

	stdout, stderr, _, err := engine.ContainerLogsLimited(ctx, id, MaxBuildLogBytes)
	if err != nil {
		return fail(res, fmt.Errorf("research: read sandbox logs: %w", err))
	}
	stdout = runRedactor.RedactBytes(stdout)
	stderr = runRedactor.RedactBytes(stderr)
	stdout, stderr = boundSandboxOutput(stdout, stderr, MaxBuildLogBytes)
	res.Stdout = stdout
	res.Stderr = stderr
	if len(collectDirs) > 0 {
		outputs, collectErr := collectSandboxOutputs(ctx, engine, id, collectDirs, runRedactor)
		if collectErr != nil {
			return fail(res, fmt.Errorf("research: collect sandbox outputs: %w", collectErr))
		}
		res.OutputFiles = outputs
	}
	res.Duration = time.Since(started)
	if cleanupErr := r.cleanupContainer(ctx, engine, id); cleanupErr != nil {
		return res, cleanupErr
	}
	return res, nil
}
