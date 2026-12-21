package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"pwnix/internal/dind"
	"pwnix/internal/rtguard"
)

const (
	// CloudRunDir is the ephemeral tmpfs mount where post-start credential and
	// proxy files are injected into cloud tool containers.
	CloudRunDir = "/run/pwnix-cloud"
	// CloudReadyFile is the post-start readiness marker consumed by the
	// pwnix-cloud-wait entrypoint before it execs the fixed wrapper argv.
	CloudReadyFile = CloudRunDir + "/.ready"
	// CloudProxyURLFile is the post-start tmpfs file holding the rtguard proxy
	// URL so the proxy credential never appears in container create env/argv.
	CloudProxyURLFile = CloudRunDir + "/proxy-url"

	cloudWaitEntrypoint = "/usr/local/bin/pwnix-cloud-wait"
	cloudNetworkPrefix  = "pwnix-cloud-"
	cloudRunTmpfs       = "rw,noexec,nosuid,size=1m,mode=0700,uid=65532"
	cloudTmpTmpfs       = "rw,noexec,nosuid,size=64m"
	cloudFileUID        = 65532
	cloudFileGID        = 65532

	defaultCloudMemoryBytes int64         = 512 << 20
	minCloudMemoryBytes     int64         = 64 << 20
	maxCloudMemoryBytes     int64         = 4 << 30
	defaultCloudNanoCPUs    float64       = 0.5
	minCloudNanoCPUs        float64       = 0.05
	maxCloudNanoCPUs        float64       = 2.0
	defaultCloudPids        int64         = 256
	minCloudPids            int64         = 32
	maxCloudPids            int64         = 1024
	maxSchemaCloudPids      int64         = 2048
	maxCloudSecretFiles                   = 16
	maxCloudSecretFileBytes               = 256 << 10
	maxCloudSecretTotal                   = 512 << 10
	defaultCloudOutputBytes int64         = 1 << 20
	maxCloudOutputBytes     int64         = 8 << 20
	defaultCloudTimeout     time.Duration = 120 * time.Second
)

var cloudWrapperBinaries = map[string]bool{
	"/usr/local/bin/pwnix-prowler":          true,
	"/usr/local/bin/pwnix-pacu":             true,
	"/usr/local/bin/pwnix-stratus":          true,
	"/usr/local/bin/pwnix-cloud-enum":       true,
	"/usr/local/bin/pwnix-cloud-scoutsuite": true,
}

var cloudEnvRegionRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

var cloudEnvAllowed = map[string]func(string) bool{
	"AWS_SHARED_CREDENTIALS_FILE": func(v string) bool { return v == CloudRunDir+"/credentials" },
	"AWS_CONFIG_FILE":             func(v string) bool { return v == CloudRunDir+"/config" },
	"AWS_PROFILE":                 func(v string) bool { return v == "pwnix-cloud" || v == "rt" },
	"AWS_DEFAULT_REGION":          func(v string) bool { return cloudEnvRegionRe.MatchString(v) },
	"AWS_EC2_METADATA_DISABLED":   func(v string) bool { return v == "true" },
	"AZURE_CONFIG_DIR":            func(v string) bool { return v == CloudRunDir },
	"GOOGLE_APPLICATION_CREDENTIALS": func(v string) bool {
		return v == CloudRunDir+"/gcp.json"
	},
	"GOOGLE_CLOUD_PROJECT": func(v string) bool {
		return ValidCloudProjectID(v)
	},
}

var cloudProjectIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
var cloudHostPattern = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

// ValidCloudProjectID reports whether v is an allowed GCP project/account
// metadata value. It is the single strict pattern shared by the cloud
// container env allowlist and toolexec lease-env validation.
func ValidCloudProjectID(v string) bool {
	return len(v) <= 128 && cloudProjectIDPattern.MatchString(v)
}

// GuardProxyURL returns the rtguard HTTP proxy URL for a cloud principal and
// proxy secret. It is the single source of the proxy DNS name/port for both
// provider and OSINT principals.
func GuardProxyURL(principal, proxySecret string) string {
	userinfo := url.UserPassword(principal, proxySecret).String()
	return "http://" + userinfo + "@" + proxyDNSName + ":" + strconv.Itoa(proxyListenPort)
}

// EffectiveLimits are the resolved resource bounds for a cloud tool run.
type EffectiveLimits struct {
	MemoryBytes        int64   `json:"memory_bytes"`
	NanoCPUs           float64 `json:"nano_cpus"`
	PidsLimit          int     `json:"pids_limit"`
	PidsLimitRequested int     `json:"pids_limit_requested,omitempty"`
	Clamped            bool    `json:"clamped,omitempty"`
}

// CloudSecretFile is a runtime-only file injected into a running cloud tool
// container under /run/pwnix-cloud after the container has started.
type CloudSecretFile struct {
	Path string
	Data []byte
	Mode int64
	UID  int
	GID  int
}

// CloudToolRunSpec describes one ephemeral cloud tool execution. It is
// deliberately neutral: no cloud credential broker types are imported here.
type CloudToolRunSpec struct {
	EngagementID     string
	RunID            string
	NodeID           string
	ToolInvocationID string
	ContainerName    string
	Image            string
	CloudNetwork     string
	// ProxyHosts is validated non-secret metadata. It is bound into the
	// approval preview/hash by toolexec; egress enforcement happens in rtguard
	// scope rules, not through this field.
	ProxyHosts  []string
	Cmd         []string
	SecretFiles []CloudSecretFile
	Env         map[string]string
	// CollectFiles lists allowlisted paths under /work/out copied out of the
	// container after exit and before removal. Entries are exact files or
	// directories (e.g. /work/out); at most MaxCollectFiles regular files,
	// MaxCollectFileBytes each and MaxCollectTotalBytes total are returned.
	CollectFiles   []string
	MaxOutputBytes int64
	Timeout        time.Duration
	Limits         *EffectiveLimits
}

// RunCloudTool creates a hardened cloud tool container, starts it with the
// pwnix-cloud-wait entrypoint, uploads secret files into the /run/pwnix-cloud tmpfs
// only AFTER the container is running, uploads the .ready marker, waits for
// exit with a bounded timeout, captures bounded logs, and always force-removes
// the container and its volumes. Secret file bytes and outputs are redacted
// before returning.
func (m *Manager) RunCloudTool(ctx context.Context, spec CloudToolRunSpec) (ToolRunResult, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return ToolRunResult{}, err
	}
	if err := validateCloudToolRunSpec(spec); err != nil {
		return ToolRunResult{}, err
	}
	env, err := validateCloudEnv(spec.Env)
	if err != nil {
		return ToolRunResult{}, err
	}
	collectPaths, err := validateCloudCollectPaths(spec.CollectFiles)
	if err != nil {
		return ToolRunResult{}, err
	}
	secrets := cloudSecretTokens(spec.SecretFiles)
	memoryBytes, nanoCPUs, pidsLimit := normalizeCloudLimits(spec.Limits)
	maxOutputBytes := spec.MaxOutputBytes
	if maxOutputBytes <= 0 {
		maxOutputBytes = defaultCloudOutputBytes
	}
	if maxOutputBytes > maxCloudOutputBytes {
		maxOutputBytes = maxCloudOutputBytes
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = defaultCloudTimeout
	}
	name := strings.TrimSpace(spec.ContainerName)
	if name == "" {
		generated, err := generateCloudContainerName()
		if err != nil {
			return ToolRunResult{}, err
		}
		name = generated
	}

	labels := map[string]string{
		"rt.engagement":      spec.EngagementID,
		"rt.kind":            "cloud",
		"rt.run":             spec.RunID,
		"rt.tool_invocation": spec.ToolInvocationID,
	}
	if strings.TrimSpace(spec.NodeID) != "" {
		labels["rt.node"] = spec.NodeID
	}
	containerSpec := dind.ContainerSpec{
		Image:          spec.Image,
		Entrypoint:     []string{cloudWaitEntrypoint},
		Cmd:            append([]string(nil), spec.Cmd...),
		Env:            env,
		Labels:         labels,
		User:           fmt.Sprintf("%d:%d", cloudFileUID, cloudFileGID),
		WorkingDir:     workMountTarget,
		ReadOnlyRootfs: true,
		Tmpfs: map[string]string{
			CloudRunDir: cloudRunTmpfs,
			"/tmp":      cloudTmpTmpfs,
		},
		// Anonymous writable volume for tool output/state: the rootfs is
		// read-only and wrappers/builders write under /work (e.g. Prowler
		// -o /work/out, ScoutSuite --output-dir /work/out). Removed with the
		// container (v=1) on every cleanup path.
		Mounts:      []dind.Mount{{Type: "volume", Target: workMountTarget}},
		LogConfig:   containerLogConfig(),
		Memory:      memoryBytes,
		PidsLimit:   &pidsLimit,
		NanoCPUs:    nanoCPUs,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges"},
		NetworkMode: spec.CloudNetwork,
		AutoRemove:  false,
	}

	id, err := engine.ContainerCreate(ctx, name, containerSpec)
	if err != nil {
		return ToolRunResult{}, fmt.Errorf("create cloud tool container %q: %w", name, err)
	}
	res := ToolRunResult{ContainerID: id, ExitCode: -1}

	cleanup := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if err := engine.ContainerRemoveWithVolumes(cleanupCtx, id, true, true); err != nil {
			return fmt.Errorf("remove cloud tool container %q: %w", id, err)
		}
		return nil
	}
	fail := func(err error) (ToolRunResult, error) {
		if cleanupErr := cleanup(); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
		return res, redactCloudError(err, secrets)
	}

	startedAt := m.now()
	if err := engine.ContainerStart(ctx, id); err != nil {
		res.Duration = m.now().Sub(startedAt)
		return fail(fmt.Errorf("start cloud tool container %q: %w", id, err))
	}

	// Post-start only: upload credential/data files into the running container.
	if len(spec.SecretFiles) > 0 {
		archiveFiles := make([]dind.ArchiveFile, 0, len(spec.SecretFiles))
		for _, f := range spec.SecretFiles {
			archiveFiles = append(archiveFiles, dind.ArchiveFile{
				Path: path.Base(f.Path),
				Data: f.Data,
				Mode: f.Mode,
				UID:  f.UID,
				GID:  f.GID,
			})
		}
		if err := engine.PutArchiveFiles(ctx, id, CloudRunDir, archiveFiles); err != nil {
			res.Duration = m.now().Sub(startedAt)
			return fail(fmt.Errorf("upload cloud secret files: %w", err))
		}
	}
	if err := engine.PutArchiveFiles(ctx, id, CloudRunDir, []dind.ArchiveFile{{
		Path: ".ready",
		Data: []byte{},
		Mode: CredentialFileMode,
		UID:  cloudFileUID,
		GID:  cloudFileGID,
	}}); err != nil {
		res.Duration = m.now().Sub(startedAt)
		return fail(fmt.Errorf("upload cloud readiness marker: %w", err))
	}

	waitCtx, cancelWait := context.WithCancel(ctx)
	defer cancelWait()
	type waitOutcome struct {
		code int
		err  error
	}
	waitCh := make(chan waitOutcome, 1)
	go func() {
		code, err := engine.ContainerWait(waitCtx, id)
		waitCh <- waitOutcome{code: code, err: err}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case outcome := <-waitCh:
		if outcome.err != nil {
			res.Duration = m.now().Sub(startedAt)
			return fail(fmt.Errorf("wait for cloud tool container %q: %w", id, outcome.err))
		}
		res.ExitCode = outcome.code
		stdout, stderr, truncated, err := engine.ContainerLogsLimited(ctx, id, maxOutputBytes)
		if err != nil {
			res.Duration = m.now().Sub(startedAt)
			return fail(fmt.Errorf("read logs for cloud tool container %q: %w", id, err))
		}
		res.Stdout = redactCloudBytes(stdout, secrets)
		res.Stderr = redactCloudBytes(stderr, secrets)
		res.Truncated = truncated
		res.Duration = m.now().Sub(startedAt)
		if len(collectPaths) > 0 {
			collected, collectErr := collectCloudOutputFiles(ctx, engine, id, collectPaths)
			if collectErr != nil {
				return fail(collectErr)
			}
			for i := range collected {
				collected[i].Data = redactCloudBytes(collected[i].Data, secrets)
			}
			res.CollectedFiles = collected
		}
		if cleanupErr := cleanup(); cleanupErr != nil {
			return res, redactCloudError(cleanupErr, secrets)
		}
		return res, nil

	case <-timer.C:
		cancelWait()
		killCtx, cancelKill := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		killErr := engine.ContainerKill(killCtx, id)
		if stdout, stderr, truncated, logErr := engine.ContainerLogsLimited(killCtx, id, maxOutputBytes); logErr == nil {
			res.Stdout = redactCloudBytes(stdout, secrets)
			res.Stderr = redactCloudBytes(stderr, secrets)
			res.Truncated = truncated
		}
		cancelKill()
		res.Duration = m.now().Sub(startedAt)
		err := fmt.Errorf("%w: cloud tool container %q exceeded timeout %s", ErrToolTimeout, id, timeout)
		if killErr != nil {
			err = errors.Join(err, fmt.Errorf("kill cloud tool container %q: %w", id, killErr))
		}
		return fail(err)

	case <-ctx.Done():
		cancelWait()
		killCtx, cancelKill := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		killErr := engine.ContainerKill(killCtx, id)
		if stdout, stderr, truncated, logErr := engine.ContainerLogsLimited(killCtx, id, maxOutputBytes); logErr == nil {
			res.Stdout = redactCloudBytes(stdout, secrets)
			res.Stderr = redactCloudBytes(stderr, secrets)
			res.Truncated = truncated
		}
		cancelKill()
		res.Duration = m.now().Sub(startedAt)
		err := fmt.Errorf("cloud tool container %q wait: %w", id, ctx.Err())
		if killErr != nil {
			err = errors.Join(err, fmt.Errorf("kill cloud tool container %q: %w", id, killErr))
		}
		return fail(err)
	}
}

// EnsureCloudNetwork creates or reuses an internal per-engagement cloud
// network attached only to rtguard. It fails closed when the guard container
// has not started or the proxy secret is empty. The returned ProxyURL always
// embeds the provider CloudPrincipal: OSINT callers must rebuild it with
// GuardProxyURL(rtguard.CloudOSINTPrincipal(engagementID), proxySecret).
func (m *Manager) EnsureCloudNetwork(ctx context.Context, engagementID, proxySecret string) (NetworkInfo, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return NetworkInfo{}, err
	}
	if strings.TrimSpace(proxySecret) == "" {
		return NetworkInfo{}, errors.New("sandbox: cloud proxy secret is required")
	}
	if strings.TrimSpace(m.GuardContainerID) == "" {
		return NetworkInfo{}, fmt.Errorf("%w: call EnsureGuard before EnsureCloudNetwork", ErrNoGuardContainer)
	}
	name, err := prefixedNetworkName(cloudNetworkPrefix, engagementID)
	if err != nil {
		return NetworkInfo{}, err
	}
	exists, err := engine.NetworkInspect(ctx, name)
	if err != nil {
		return NetworkInfo{}, fmt.Errorf("inspect cloud network %q: %w", name, err)
	}
	if !exists {
		if _, err := engine.NetworkCreate(ctx, name, true, "", map[string]string{
			"rt.m7.cloud":   "true",
			"rt.engagement": engagementID,
		}); err != nil {
			return NetworkInfo{}, fmt.Errorf("create cloud network %q: %w", name, err)
		}
	}
	if err := engine.NetworkConnect(ctx, name, m.GuardContainerID, []string{guardNetworkAlias}); err != nil {
		if !isAlreadyConnectedError(err) {
			return NetworkInfo{}, fmt.Errorf("connect guard to cloud network %q: %w", name, err)
		}
	}
	return NetworkInfo{Name: name, ProxyURL: GuardProxyURL(rtguard.CloudPrincipal(engagementID), proxySecret)}, nil
}

func validateCloudToolRunSpec(spec CloudToolRunSpec) error {
	if strings.TrimSpace(spec.EngagementID) == "" {
		return errors.New("sandbox: cloud run engagement id is required")
	}
	if strings.TrimSpace(spec.Image) == "" {
		return errors.New("sandbox: cloud tool image is required")
	}
	if strings.TrimSpace(spec.CloudNetwork) == "" || !strings.HasPrefix(spec.CloudNetwork, cloudNetworkPrefix) {
		return fmt.Errorf("sandbox: cloud tool network %q must be a %s network", spec.CloudNetwork, cloudNetworkPrefix)
	}
	if len(spec.Cmd) == 0 || strings.TrimSpace(spec.Cmd[0]) == "" {
		return errors.New("sandbox: cloud tool command is required")
	}
	if !cloudWrapperBinaries[spec.Cmd[0]] {
		return fmt.Errorf("sandbox: cloud tool command %q is not a fixed cloud wrapper", spec.Cmd[0])
	}
	for _, arg := range spec.Cmd {
		if arg == "" || strings.ContainsAny(arg, "\x00\r\n") {
			return errors.New("sandbox: cloud tool command contains empty or control arguments")
		}
	}
	if cname := strings.TrimSpace(spec.ContainerName); cname != "" {
		if cname != spec.ContainerName || strings.ContainsAny(cname, " \t\r\n/\\") || len(cname) > 128 {
			return errors.New("sandbox: cloud container name is invalid")
		}
	}
	for _, host := range spec.ProxyHosts {
		if host == "" || host != strings.TrimSpace(host) || !cloudHostPattern.MatchString(host) || strings.Contains(host, "..") {
			return fmt.Errorf("sandbox: cloud proxy host %q is invalid", host)
		}
	}
	if _, err := validateCloudEnv(spec.Env); err != nil {
		return err
	}
	if _, _, _, err := validateCloudLimits(spec.Limits); err != nil {
		return err
	}
	if err := validateCloudSecretFiles(spec.SecretFiles); err != nil {
		return err
	}
	return nil
}

func validateCloudSecretFiles(files []CloudSecretFile) error {
	if len(files) > maxCloudSecretFiles {
		return fmt.Errorf("sandbox: too many cloud secret files: %d exceeds %d", len(files), maxCloudSecretFiles)
	}
	seen := make(map[string]bool, len(files))
	total := int64(0)
	for _, f := range files {
		if f.Path == "" || f.Path != strings.TrimSpace(f.Path) || strings.ContainsRune(f.Path, '\x00') ||
			strings.Contains(f.Path, "\\") || !strings.HasPrefix(f.Path, CloudRunDir+"/") ||
			path.Clean(f.Path) != f.Path || path.Dir(f.Path) != CloudRunDir {
			return fmt.Errorf("sandbox: cloud secret path %q must be a clean file under %s/", f.Path, CloudRunDir)
		}
		if path.Base(f.Path) == ".ready" {
			return errors.New("sandbox: cloud secret path must not use the readiness marker name")
		}
		if seen[f.Path] {
			return fmt.Errorf("sandbox: duplicate cloud secret path %q", f.Path)
		}
		seen[f.Path] = true
		if f.UID != cloudFileUID || f.GID != cloudFileGID {
			return fmt.Errorf("sandbox: cloud secret file %q must be owned by %d:%d", f.Path, cloudFileUID, cloudFileGID)
		}
		if f.Mode != CredentialFileMode && f.Mode != ReadOnlyFileMode {
			return fmt.Errorf("sandbox: cloud secret file %q mode %o must be %04o or %04o", f.Path, f.Mode, CredentialFileMode, ReadOnlyFileMode)
		}
		if len(f.Data) > maxCloudSecretFileBytes {
			return fmt.Errorf("sandbox: cloud secret file %q exceeds %d bytes", f.Path, maxCloudSecretFileBytes)
		}
		total += int64(len(f.Data))
		if total > maxCloudSecretTotal {
			return fmt.Errorf("sandbox: cloud secret files exceed total %d bytes", maxCloudSecretTotal)
		}
	}
	return nil
}

func validateCloudEnv(env map[string]string) ([]string, error) {
	if len(env) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		allowed, ok := cloudEnvAllowed[k]
		if !ok {
			return nil, fmt.Errorf("sandbox: cloud env key %q is not allowlisted", k)
		}
		v := env[k]
		if v == "" || len(v) > 512 || strings.ContainsAny(v, "\x00\r\n") || strings.ContainsAny(v, " \t") {
			return nil, fmt.Errorf("sandbox: cloud env %q has an invalid value", k)
		}
		if !allowed(v) {
			return nil, fmt.Errorf("sandbox: cloud env %q value is not an allowed path/meta value", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out, nil
}

func validateCloudLimits(limits *EffectiveLimits) (int64, int64, int64, error) {
	if limits == nil {
		return defaultCloudMemoryBytes, int64(math.Round(defaultCloudNanoCPUs * 1e9)), defaultCloudPids, nil
	}
	memory := limits.MemoryBytes
	switch {
	case memory == 0:
		memory = defaultCloudMemoryBytes
	case memory < 0 || memory < minCloudMemoryBytes:
		return 0, 0, 0, fmt.Errorf("sandbox: cloud memory_bytes %d is below minimum %d", memory, minCloudMemoryBytes)
	case memory > maxCloudMemoryBytes:
		memory = maxCloudMemoryBytes
	}
	nano := limits.NanoCPUs
	switch {
	case nano == 0:
		nano = defaultCloudNanoCPUs
	case math.IsNaN(nano) || math.IsInf(nano, 0) || nano < 0 || nano < minCloudNanoCPUs:
		return 0, 0, 0, fmt.Errorf("sandbox: cloud nano_cpus %v is invalid", nano)
	case nano > maxCloudNanoCPUs:
		nano = maxCloudNanoCPUs
	}
	pids := int64(limits.PidsLimit)
	switch {
	case pids == 0:
		pids = defaultCloudPids
	case pids < 0 || pids < minCloudPids:
		return 0, 0, 0, fmt.Errorf("sandbox: cloud pids_limit %d is below minimum %d", pids, minCloudPids)
	case pids > maxSchemaCloudPids:
		return 0, 0, 0, fmt.Errorf("sandbox: cloud pids_limit %d exceeds schema maximum %d", pids, maxSchemaCloudPids)
	case pids > maxCloudPids:
		pids = maxCloudPids
	}
	return memory, int64(math.Round(nano * 1e9)), pids, nil
}

func normalizeCloudLimits(limits *EffectiveLimits) (int64, int64, int64) {
	memory, nano, pids, err := validateCloudLimits(limits)
	if err != nil {
		return defaultCloudMemoryBytes, int64(math.Round(defaultCloudNanoCPUs * 1e9)), defaultCloudPids
	}
	return memory, nano, pids
}

func generateCloudContainerName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate cloud container name: %w", err)
	}
	return "pwnix-cloud-" + hex.EncodeToString(b[:]), nil
}

func cloudSecretTokens(files []CloudSecretFile) []string {
	set := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) < 4 || set[s] {
			return
		}
		set[s] = true
		out = append(out, s)
	}
	secretKeyMarkers := []string{
		"access_key", "secret_key", "secret_access_key", "session_token",
		"private_key", "client_secret", "federated_token", "password", "token",
	}
	for _, f := range files {
		raw := string(f.Data)
		add(raw)
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "{") {
				continue
			}
			idx := strings.IndexAny(line, "=:")
			if idx <= 0 {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(line[:idx]))
			matched := false
			for _, marker := range secretKeyMarkers {
				if strings.Contains(key, marker) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			value := strings.Trim(strings.TrimSpace(line[idx+1:]), `"',`)
			if len(value) >= 6 && !strings.ContainsAny(value, "{}[]") {
				add(value)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func redactCloudString(s string, secrets []string) string {
	if s == "" || len(secrets) == 0 {
		return s
	}
	out := s
	for _, token := range secrets {
		if token != "" && strings.Contains(out, token) {
			out = strings.ReplaceAll(out, token, "[REDACTED]")
		}
	}
	return out
}

func redactCloudBytes(b []byte, secrets []string) []byte {
	if len(b) == 0 || len(secrets) == 0 {
		return b
	}
	return []byte(redactCloudString(string(b), secrets))
}

func redactCloudError(err error, secrets []string) error {
	if err == nil || len(secrets) == 0 {
		return err
	}
	msg := redactCloudString(err.Error(), secrets)
	if msg == err.Error() {
		return err
	}
	// Preserve sentinel matching without exposing unredacted text.
	cause := errors.New(msg)
	for _, sentinel := range []error{ErrToolTimeout, ErrNoGuardContainer} {
		if errors.Is(err, sentinel) {
			cause = errors.Join(cause, sentinel)
		}
	}
	return cause
}

// maxCloudCollectTarEntries bounds entries inspected in one Docker archive
// stream before failing closed.
const maxCloudCollectTarEntries = 256

// validateCloudCollectPaths validates and normalizes collect entries: clean
// absolute paths at or under /work/out, no duplicates, at most MaxCollectFiles.
func validateCloudCollectPaths(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	if len(paths) > MaxCollectFiles {
		return nil, fmt.Errorf("sandbox: too many cloud collect files: %d exceeds %d", len(paths), MaxCollectFiles)
	}
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if err := validateCloudCollectPath(p); err != nil {
			return nil, err
		}
		if seen[p] {
			return nil, fmt.Errorf("sandbox: duplicate cloud collect path %q", p)
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

func validateCloudCollectPath(p string) error {
	if p == "" || p != strings.TrimSpace(p) {
		return errors.New("sandbox: cloud collect path is required without surrounding whitespace")
	}
	if strings.ContainsRune(p, '\x00') || strings.Contains(p, "\\") {
		return fmt.Errorf("sandbox: cloud collect path %q contains NUL or backslash", p)
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("sandbox: cloud collect path %q must be absolute", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("sandbox: cloud collect path %q must be clean", p)
	}
	if p != "/work/out" && !strings.HasPrefix(p, "/work/out/") {
		return fmt.Errorf("sandbox: cloud collect path %q must be /work/out or under it", p)
	}
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("sandbox: cloud collect path %q contains an unsafe segment", p)
		}
	}
	return nil
}

// collectCloudOutputFiles copies allowlisted paths out of the stopped
// container. Copy failures (missing output or an archive larger than
// dind.MaxCopyArchiveBytes) are best-effort skipped: optional tool output must
// never fail an otherwise successful run. Unsafe archive contents still fail
// closed inside extractCloudCollectedTar.
func collectCloudOutputFiles(ctx context.Context, engine *dind.Client, id string, paths []string) ([]CollectedFile, error) {
	var out []CollectedFile
	seen := map[string]bool{}
	var total int64
	for _, p := range paths {
		archiveBytes, err := engine.CopyFromContainer(ctx, id, p)
		if err != nil {
			continue
		}
		files, err := extractCloudCollectedTar(archiveBytes, p)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if seen[f.Path] {
				return nil, fmt.Errorf("sandbox: duplicate cloud collected file %q", f.Path)
			}
			seen[f.Path] = true
			if len(out) >= MaxCollectFiles {
				return nil, fmt.Errorf("sandbox: too many cloud collected files (max %d)", MaxCollectFiles)
			}
			total += int64(len(f.Data))
			if total > MaxCollectTotalBytes {
				return nil, fmt.Errorf("sandbox: cloud collected files exceed total %d bytes", MaxCollectTotalBytes)
			}
			out = append(out, f)
		}
	}
	return out, nil
}

// ValidateCollectOutputPaths validates allowlisted /work/out collection paths
// using the bounded cloud collection contract.
func ValidateCollectOutputPaths(paths []string) ([]string, error) {
	return validateCloudCollectPaths(paths)
}

// CollectOutputFiles copies allowlisted /work/out paths out of a stopped
// container with bounded size and safe archive extraction.
func CollectOutputFiles(ctx context.Context, engine *dind.Client, containerID string, paths []string) ([]CollectedFile, error) {
	return collectCloudOutputFiles(ctx, engine, containerID, paths)
}

// extractCloudCollectedTar safely extracts regular files from the Docker
// archive stream of an allowlisted collect path. When requested names a
// directory, entries are mapped to logical /work/out-relative paths.
// Symlinks, hardlinks, devices, fifos, traversal/absolute/duplicate/control-
// character names, size mismatches, and oversized entries are rejected
// fail-closed.
func extractCloudCollectedTar(tarBytes []byte, requested string) ([]CollectedFile, error) {
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	base := path.Base(requested)
	seenEntries := map[string]bool{}
	var out []CollectedFile
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("sandbox: read cloud archive for %q: %w", requested, err)
		}
		entries++
		if entries > maxCloudCollectTarEntries {
			return nil, fmt.Errorf("sandbox: cloud archive for %q has too many entries", requested)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("sandbox: cloud archive for %q contains non-regular entry %q", requested, hdr.Name)
		}
		if hdr.Linkname != "" {
			return nil, fmt.Errorf("sandbox: cloud archive for %q contains link entry %q", requested, hdr.Name)
		}
		if err := validateSingleTarName(hdr.Name); err != nil {
			return nil, fmt.Errorf("sandbox: cloud archive for %q: %w", requested, err)
		}
		for _, r := range hdr.Name {
			if unicode.IsControl(r) {
				return nil, fmt.Errorf("sandbox: cloud archive for %q contains control characters in entry name", requested)
			}
		}
		if seenEntries[hdr.Name] {
			return nil, fmt.Errorf("sandbox: cloud archive for %q contains duplicate entry %q", requested, hdr.Name)
		}
		seenEntries[hdr.Name] = true
		if hdr.Size < 0 || hdr.Size > MaxCollectFileBytes {
			return nil, fmt.Errorf("sandbox: cloud collected file %q exceeds %d bytes", hdr.Name, MaxCollectFileBytes)
		}
		data, err := io.ReadAll(io.LimitReader(tr, MaxCollectFileBytes+1))
		if err != nil {
			return nil, fmt.Errorf("sandbox: read cloud collected file %q: %w", hdr.Name, err)
		}
		if int64(len(data)) > MaxCollectFileBytes {
			return nil, fmt.Errorf("sandbox: cloud collected file %q exceeds %d bytes", hdr.Name, MaxCollectFileBytes)
		}
		if int64(len(data)) != hdr.Size {
			return nil, fmt.Errorf("sandbox: cloud collected file %q size mismatch", hdr.Name)
		}
		logical := requested
		if hdr.Name != base {
			rest := strings.TrimPrefix(hdr.Name, base+"/")
			if rest == hdr.Name {
				rest = hdr.Name
			}
			logical = requested + "/" + rest
		}
		out = append(out, CollectedFile{Path: logical, Data: data})
	}
	return out, nil
}
