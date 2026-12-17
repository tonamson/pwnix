// Package sandbox orchestrates the long-lived rtguard egress proxy and
// ephemeral tool containers inside dind via the Docker Engine REST client.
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
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"rtresearch/internal/dind"
	"rtresearch/internal/rtguard"
)

const (
	defaultGuardImage      = "rtguard:local"
	defaultSandboxImage    = "rt-sandbox-web:local"
	defaultIntelToolsImage = "rt-intel-tools:local"
	defaultGuardName       = "rtguard"
	defaultGuardAdminPort  = 18080

	baseImageRef        = "alpine:3.22"
	egressNetworkName   = "rt-egress"
	guardNetworkAlias   = "rtguard"
	guardHealthPath     = "/admin/health"
	proxyListenPort     = 8080
	guardAdminPortInBox = 18080
	proxyDNSName        = "rtguard"

	defaultEgressSubnet   = "172.29.0.0/24"
	defaultGuardStaticIP  = "172.29.0.2"
	defaultDindHostname   = "dind"
	defaultMaxOutputBytes = 262144
	logConfigMaxSize      = "10m"
	logConfigMaxFiles     = "1"
	logConfigDriver       = "json-file"
	workMountTarget       = "/work"
	workArchivePrefix     = "/work/"
	researchNetPrefix     = "rt-research-"
	offlineNetPrefix      = "rt-offline-"

	defaultGuardReadyTimeout  = 15 * time.Second
	defaultHealthPollInterval = 250 * time.Millisecond
	defaultToolTimeout        = 120 * time.Second
	cleanupTimeout            = 10 * time.Second

	guardMemoryBytes int64 = 256 * 1024 * 1024
	toolMemoryBytes  int64 = 512 * 1024 * 1024
	guardPidsLimit   int64 = 128
	toolPidsLimit    int64 = 256
	guardNanoCPUs    int64 = 250_000_000
	toolNanoCPUs     int64 = 500_000_000
)

const guardDockerfile = `FROM alpine:3.22
RUN apk add --no-cache ca-certificates
RUN mkdir -p /tmp && chmod 1777 /tmp
COPY rtguard /usr/local/bin/rtguard
RUN chmod 0755 /usr/local/bin/rtguard
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/rtguard"]
`

const sandboxDockerfile = `FROM alpine:3.22
RUN apk add --no-cache ca-certificates curl python3 bash && adduser -D -u 65532 rt && mkdir -p /work && chown 65532:65532 /work
COPY rt-fetch /usr/local/bin/rt-fetch
RUN chmod 0755 /usr/local/bin/rt-fetch
WORKDIR /work
USER 65532:65532
`

var (
	// ErrNoGuardContainer is returned when EnsureGuard has not successfully
	// started the rtguard container yet.
	ErrNoGuardContainer = errors.New("sandbox: guard container is not running")
	// ErrToolTimeout is wrapped when a tool container exceeds its timeout.
	ErrToolTimeout = errors.New("sandbox: tool execution timed out")

	defaultHealthHTTPClient = &http.Client{Timeout: 5 * time.Second}

	proxyEnvKeys = []string{
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
		"http_proxy", "https_proxy", "all_proxy",
	}
	noProxyEnvKeys = []string{"NO_PROXY", "no_proxy"}
)

// GuardEndpoint describes the running rtguard container reachable from rtw.
type GuardEndpoint struct {
	AdminURL    string
	ContainerID string
}

// NetworkInfo describes a per-engagement internal sandbox network.
type NetworkInfo struct {
	Name     string
	ProxyURL string
}

// ToolRunSpec describes one ephemeral sandboxed tool execution.
type ToolRunSpec struct {
	EngagementID   string
	RunID          string
	ContainerName  string
	Image          string
	NetworkName    string
	ProxyURL       string
	Cmd            []string
	Env            map[string]string
	Timeout        time.Duration
	Files          map[string][]byte
	MaxOutputBytes int64
	// Offline marks a tool run on an internal network with no egress proxy.
	// ProxyURL must be empty when Offline is true.
	Offline bool
}

// ToolRunResult reports the outcome of an ephemeral tool container.
type ToolRunResult struct {
	ContainerID string
	ExitCode    int
	Stdout      []byte
	Stderr      []byte
	Truncated   bool
	Duration    time.Duration
}

// Manager creates and manages rtguard, per-engagement networks, and tool
// containers inside dind.
type Manager struct {
	Engine           *dind.Client
	AssetsDir        string
	GuardImage       string
	SandboxImage     string
	IntelToolsImage  string
	GuardName        string
	GuardAdminURL    string
	GuardAdminPort   int
	GuardContainerID string
	GuardBindHostIP  string
	GuardStaticIP    string
	EgressSubnet     string
	HealthCheck      func(ctx context.Context, adminURL, adminToken string) error
	Now              func() time.Time

	healthPollInterval time.Duration
	guardReadyTimeout  time.Duration
	healthClient       *http.Client
	lookupHost         func(ctx context.Context, host string) ([]string, error)
	toolImageMu        sync.Mutex
}

// NewManager returns a Manager with default image names, guard naming, and
// admin endpoint settings.
func NewManager(engine *dind.Client, assetsDir string) *Manager {
	return &Manager{
		Engine:             engine,
		AssetsDir:          assetsDir,
		GuardImage:         defaultGuardImage,
		SandboxImage:       defaultSandboxImage,
		IntelToolsImage:    defaultIntelToolsImage,
		GuardName:          defaultGuardName,
		GuardAdminPort:     defaultGuardAdminPort,
		GuardStaticIP:      defaultGuardStaticIP,
		EgressSubnet:       defaultEgressSubnet,
		Now:                time.Now,
		healthPollInterval: defaultHealthPollInterval,
		guardReadyTimeout:  defaultGuardReadyTimeout,
		healthClient:       defaultHealthHTTPClient,
	}
}

func (m *Manager) requireEngine() (*dind.Client, error) {
	if m.Engine == nil {
		return nil, errors.New("sandbox: docker engine client is not configured")
	}
	return m.Engine, nil
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) guardImage() string {
	if m.GuardImage != "" {
		return m.GuardImage
	}
	return defaultGuardImage
}

func (m *Manager) sandboxImage() string {
	if m.SandboxImage != "" {
		return m.SandboxImage
	}
	return defaultSandboxImage
}

func (m *Manager) intelToolsImage() string {
	if m.IntelToolsImage != "" {
		return m.IntelToolsImage
	}
	return defaultIntelToolsImage
}

func (m *Manager) guardName() string {
	if m.GuardName != "" {
		return m.GuardName
	}
	return defaultGuardName
}

func (m *Manager) guardAdminPort() int {
	if m.GuardAdminPort > 0 {
		return m.GuardAdminPort
	}
	return defaultGuardAdminPort
}

func (m *Manager) guardAdminURL() string {
	if m.GuardAdminURL != "" {
		return strings.TrimRight(m.GuardAdminURL, "/")
	}
	return fmt.Sprintf("http://%s:%d", defaultDindHostname, m.guardAdminPort())
}

func (m *Manager) egressSubnet() string {
	if strings.TrimSpace(m.EgressSubnet) != "" {
		return strings.TrimSpace(m.EgressSubnet)
	}
	return defaultEgressSubnet
}

func (m *Manager) guardStaticIP() string {
	if strings.TrimSpace(m.GuardStaticIP) != "" {
		return strings.TrimSpace(m.GuardStaticIP)
	}
	return defaultGuardStaticIP
}

func (m *Manager) resolveGuardBindHostIP(ctx context.Context) (string, error) {
	if ip := strings.TrimSpace(m.GuardBindHostIP); ip != "" {
		if net.ParseIP(ip) == nil {
			return "", fmt.Errorf("sandbox: GuardBindHostIP %q is not a valid IP address", ip)
		}
		return ip, nil
	}
	lookup := m.lookupHost
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	hosts, err := lookup(ctx, defaultDindHostname)
	if err != nil {
		return "", fmt.Errorf("sandbox: resolve %q host for guard admin bind: %w", defaultDindHostname, err)
	}
	for _, host := range hosts {
		if parsed := net.ParseIP(host); parsed != nil && parsed.To4() != nil {
			return parsed.To4().String(), nil
		}
	}
	return "", fmt.Errorf("sandbox: resolve %q host for guard admin bind: no IPv4 address found", defaultDindHostname)
}

func containerLogConfig() *dind.LogConfig {
	return &dind.LogConfig{
		Type: logConfigDriver,
		Config: map[string]string{
			"max-size": logConfigMaxSize,
			"max-file": logConfigMaxFiles,
		},
	}
}

type tarFile struct {
	name string
	data []byte
	mode int64
}

func buildContextTar(files []tarFile) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		hdr := &tar.Header{
			Name:     f.name,
			Mode:     f.mode,
			Size:     int64(len(f.data)),
			Typeflag: tar.TypeReg,
			ModTime:  time.Unix(0, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("tar header %q: %w", f.name, err)
		}
		if _, err := tw.Write(f.data); err != nil {
			return nil, fmt.Errorf("tar content %q: %w", f.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close tar: %w", err)
	}
	return buf.Bytes(), nil
}

func singleFileTar(name string, data []byte) ([]byte, error) {
	return buildContextTar([]tarFile{{name: name, data: data, mode: 0o755}})
}

// ImageID resolves the runtime Docker image ID (e.g. "sha256:...") for
// imageRef from the engine. It binds approvals to the exact sandbox image
// content.
func (m *Manager) ImageID(ctx context.Context, imageRef string) (string, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return "", err
	}
	return engine.ImageID(ctx, imageRef)
}

// EnsureImages verifies that the guard and sandbox images exist inside dind,
// pulling the pinned base image and building missing images from in-memory
// tar contexts. The optional pinned CLI intel-tools image is NOT built here:
// it is built lazily by EnsureToolImage when a CLI intel tool is first used,
// so worker startup and offline deployments do not depend on it.
func (m *Manager) EnsureImages(ctx context.Context) error {
	engine, err := m.requireEngine()
	if err != nil {
		return err
	}
	guardImage := m.guardImage()
	sandboxImage := m.sandboxImage()

	guardPresent, err := engine.ImageInspect(ctx, guardImage)
	if err != nil {
		return fmt.Errorf("inspect guard image %q: %w", guardImage, err)
	}
	sandboxPresent, err := engine.ImageInspect(ctx, sandboxImage)
	if err != nil {
		return fmt.Errorf("inspect sandbox image %q: %w", sandboxImage, err)
	}
	if guardPresent && sandboxPresent {
		return nil
	}

	var guardBinary, fetchBinary []byte
	if !guardPresent {
		assetPath := filepath.Join(m.AssetsDir, "rtguard")
		data, err := os.ReadFile(assetPath)
		if err != nil {
			return fmt.Errorf("load guard asset %q: %w", assetPath, err)
		}
		guardBinary = data
	}
	if !sandboxPresent {
		assetPath := filepath.Join(m.AssetsDir, "rt-fetch")
		data, err := os.ReadFile(assetPath)
		if err != nil {
			return fmt.Errorf("load sandbox asset %q: %w", assetPath, err)
		}
		fetchBinary = data
	}

	basePresent, err := engine.ImageInspect(ctx, baseImageRef)
	if err != nil {
		return fmt.Errorf("inspect base image %q: %w", baseImageRef, err)
	}
	if !basePresent {
		if err := engine.PullImage(ctx, baseImageRef); err != nil {
			return fmt.Errorf("pull base image %q: %w", baseImageRef, err)
		}
	}

	if !guardPresent {
		contextTar, err := buildContextTar([]tarFile{
			{name: "Dockerfile", data: []byte(guardDockerfile), mode: 0o644},
			{name: "rtguard", data: guardBinary, mode: 0o755},
		})
		if err != nil {
			return fmt.Errorf("build guard image context: %w", err)
		}
		if err := engine.BuildImage(ctx, bytes.NewReader(contextTar), guardImage); err != nil {
			return fmt.Errorf("build guard image %q: %w", guardImage, err)
		}
	}
	if !sandboxPresent {
		contextTar, err := buildContextTar([]tarFile{
			{name: "Dockerfile", data: []byte(sandboxDockerfile), mode: 0o644},
			{name: "rt-fetch", data: fetchBinary, mode: 0o755},
		})
		if err != nil {
			return fmt.Errorf("build sandbox image context: %w", err)
		}
		if err := engine.BuildImage(ctx, bytes.NewReader(contextTar), sandboxImage); err != nil {
			return fmt.Errorf("build sandbox image %q: %w", sandboxImage, err)
		}
	}
	return nil
}

// EnsureIntelToolsImage lazily builds/ensures the optional pinned CLI intel
// tools image.
func (m *Manager) EnsureIntelToolsImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, m.intelToolsImage())
}

// EnsureToolImage ensures imageRef exists in dind before a tool run. The
// pinned CLI intel-tools image is built on demand from the embedded
// Dockerfile (digest-pinned base + sha256-verified tool releases). Other
// images must already exist; failures return a clear per-image error and do
// not affect worker startup.
func (m *Manager) EnsureToolImage(ctx context.Context, imageRef string) error {
	engine, err := m.requireEngine()
	if err != nil {
		return err
	}
	ref := strings.TrimSpace(imageRef)
	if ref == "" {
		return errors.New("sandbox: tool image is required")
	}
	present, err := engine.ImageInspect(ctx, ref)
	if err != nil {
		return fmt.Errorf("inspect tool image %q: %w", ref, err)
	}
	if present {
		return nil
	}
	if ref != m.intelToolsImage() {
		return fmt.Errorf("tool image %q is not available; no lazy builder is configured for it", ref)
	}
	return m.ensureIntelToolsImage(ctx, engine, ref)
}

func (m *Manager) ensureIntelToolsImage(ctx context.Context, engine *dind.Client, ref string) error {
	m.toolImageMu.Lock()
	defer m.toolImageMu.Unlock()
	// Re-check under the build lock so concurrent first uses share one build.
	present, err := engine.ImageInspect(ctx, ref)
	if err != nil {
		return fmt.Errorf("inspect tool image %q: %w", ref, err)
	}
	if present {
		return nil
	}
	basePresent, err := engine.ImageInspect(ctx, intelToolsBaseImageRef)
	if err != nil {
		return fmt.Errorf("ensure tool image %q: inspect base image %q: %w", ref, intelToolsBaseImageRef, err)
	}
	if !basePresent {
		if err := engine.PullImage(ctx, intelToolsBaseImageRef); err != nil {
			return fmt.Errorf("ensure tool image %q: pull base image %q: %w", ref, intelToolsBaseImageRef, err)
		}
	}
	contextTar, err := buildContextTar([]tarFile{
		{name: "Dockerfile", data: []byte(intelToolsDockerfile), mode: 0o644},
	})
	if err != nil {
		return fmt.Errorf("ensure tool image %q: build context: %w", ref, err)
	}
	if err := engine.BuildImage(ctx, bytes.NewReader(contextTar), ref); err != nil {
		return fmt.Errorf("ensure tool image %q: build failed: %w", ref, err)
	}
	built, err := engine.ImageInspect(ctx, ref)
	if err != nil {
		return fmt.Errorf("ensure tool image %q: verify after build: %w", ref, err)
	}
	if !built {
		return fmt.Errorf("ensure tool image %q: image missing after build", ref)
	}
	return nil
}

func (m *Manager) ensureEgressNetwork(ctx context.Context, engine *dind.Client) error {
	exists, err := engine.NetworkInspect(ctx, egressNetworkName)
	if err != nil {
		return fmt.Errorf("inspect network %q: %w", egressNetworkName, err)
	}
	if exists {
		return nil
	}
	if _, err := engine.NetworkCreate(ctx, egressNetworkName, false, m.egressSubnet(), nil); err != nil {
		return fmt.Errorf("create network %q: %w", egressNetworkName, err)
	}
	return nil
}

func (m *Manager) removeContainerForce(ctx context.Context, engine *dind.Client, id string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	return engine.ContainerRemove(cleanupCtx, id, true)
}

// EnsureGuard ensures the rtguard container is running on the egress network
// with its admin port bound on the dind-net interface only, then waits until
// its admin health endpoint is ready. GuardContainerID is stored on the
// Manager only after the container started and became healthy.
func (m *Manager) EnsureGuard(ctx context.Context, adminToken string) (GuardEndpoint, error) {
	if strings.TrimSpace(adminToken) == "" {
		return GuardEndpoint{}, errors.New("sandbox: guard admin token is required")
	}
	engine, err := m.requireEngine()
	if err != nil {
		return GuardEndpoint{}, err
	}
	bindIP, err := m.resolveGuardBindHostIP(ctx)
	if err != nil {
		return GuardEndpoint{}, err
	}
	if err := m.ensureEgressNetwork(ctx, engine); err != nil {
		return GuardEndpoint{}, err
	}
	guardName := m.guardName()
	// Best-effort removal of a stale guard container; ignore errors.
	_ = engine.ContainerRemove(ctx, guardName, true)
	m.GuardContainerID = ""

	pids := guardPidsLimit
	adminPort := m.guardAdminPort()
	staticIP := m.guardStaticIP()
	spec := dind.ContainerSpec{
		Image: m.guardImage(),
		Env: []string{
			"RT_GUARD_ADMIN_TOKEN=" + adminToken,
			"RT_GUARD_PROXY_ADDR=:" + strconv.Itoa(proxyListenPort),
			"RT_GUARD_ADMIN_ADDR=" + net.JoinHostPort(staticIP, strconv.Itoa(guardAdminPortInBox)),
		},
		User: "65532:65532",
		ExposedPorts: map[string]struct{}{
			strconv.Itoa(proxyListenPort) + "/tcp":     {},
			strconv.Itoa(guardAdminPortInBox) + "/tcp": {},
		},
		ReadOnlyRootfs:  true,
		Tmpfs:           map[string]string{"/tmp": "rw,noexec,nosuid,size=16m"},
		LogConfig:       containerLogConfig(),
		NetworkStaticIP: staticIP,
		Memory:          guardMemoryBytes,
		PidsLimit:       &pids,
		NanoCPUs:        guardNanoCPUs,
		CapDrop:         []string{"ALL"},
		SecurityOpt:     []string{"no-new-privileges"},
		NetworkMode:     egressNetworkName,
		PortBindings: map[string][]dind.PortBinding{
			strconv.Itoa(guardAdminPortInBox) + "/tcp": {
				{HostIP: bindIP, HostPort: strconv.Itoa(adminPort)},
			},
		},
		AutoRemove: false,
	}
	id, err := engine.ContainerCreate(ctx, guardName, spec)
	if err != nil {
		return GuardEndpoint{}, fmt.Errorf("create guard container %q: %w", guardName, err)
	}
	if err := engine.ContainerStart(ctx, id); err != nil {
		startErr := fmt.Errorf("start guard container %q: %w", id, err)
		if removeErr := m.removeContainerForce(ctx, engine, id); removeErr != nil {
			startErr = errors.Join(startErr, fmt.Errorf("remove failed guard container %q: %w", id, removeErr))
		}
		return GuardEndpoint{}, startErr
	}
	adminURL := m.guardAdminURL()
	if err := m.waitGuardReady(ctx, adminURL, adminToken); err != nil {
		if removeErr := m.removeContainerForce(ctx, engine, id); removeErr != nil {
			err = errors.Join(err, fmt.Errorf("remove failed guard container %q: %w", id, removeErr))
		}
		return GuardEndpoint{}, err
	}
	m.GuardContainerID = id
	return GuardEndpoint{AdminURL: adminURL, ContainerID: id}, nil
}

func (m *Manager) waitGuardReady(ctx context.Context, adminURL, adminToken string) error {
	timeout := m.guardReadyTimeout
	if timeout <= 0 {
		timeout = defaultGuardReadyTimeout
	}
	interval := m.healthPollInterval
	if interval <= 0 {
		interval = defaultHealthPollInterval
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var lastErr error
	for {
		var err error
		if m.HealthCheck != nil {
			err = m.HealthCheck(waitCtx, adminURL, adminToken)
		} else {
			err = m.checkGuardHTTP(waitCtx, adminURL, adminToken)
		}
		if err == nil {
			return nil
		}
		lastErr = err
		if waitCtx.Err() != nil {
			break
		}
		timer := time.NewTimer(interval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
		case <-timer.C:
		}
		if waitCtx.Err() != nil {
			break
		}
	}
	if ctx.Err() != nil {
		return fmt.Errorf("waiting for guard admin %s: %w", adminURL, ctx.Err())
	}
	if lastErr != nil {
		return fmt.Errorf("guard admin %s not ready within %s: %w", adminURL, timeout, lastErr)
	}
	return fmt.Errorf("guard admin %s not ready within %s", adminURL, timeout)
}

func (m *Manager) checkGuardHTTP(ctx context.Context, adminURL, adminToken string) error {
	client := m.healthClient
	if client == nil {
		client = defaultHealthHTTPClient
	}
	endpoint := strings.TrimRight(adminURL, "/") + guardHealthPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build guard health request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("guard health request: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("guard health status %d", resp.StatusCode)
	}
	return nil
}

func sanitizeEngagementID(engagementID string) string {
	var b strings.Builder
	for _, r := range engagementID {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return b.String()
}

func hasASCIIDigitOrLetter(s string) bool {
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return true
		}
	}
	return false
}

func prefixedNetworkName(prefix, engagementID string) (string, error) {
	sanitized := sanitizeEngagementID(engagementID)
	if !hasASCIIDigitOrLetter(sanitized) {
		return "", fmt.Errorf("sandbox: engagement id %q has no usable characters", engagementID)
	}
	if len(sanitized) > 12 {
		sanitized = sanitized[:12]
	}
	return prefix + sanitized, nil
}

func engagementNetworkName(engagementID string) (string, error) {
	return prefixedNetworkName("rt-eng-", engagementID)
}

func researchNetworkName(engagementID string) (string, error) {
	return prefixedNetworkName(researchNetPrefix, engagementID)
}

func offlineNetworkName(engagementID string) (string, error) {
	return prefixedNetworkName(offlineNetPrefix, engagementID)
}

func isAlreadyConnectedError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already exists in network") || strings.Contains(msg, "already connected")
}

// EnsureEngagementNetwork ensures an internal per-engagement network exists
// and attaches the guard container to it with alias "rtguard".
func (m *Manager) EnsureEngagementNetwork(ctx context.Context, engagementID, proxySecret string) (NetworkInfo, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return NetworkInfo{}, err
	}
	if strings.TrimSpace(proxySecret) == "" {
		return NetworkInfo{}, errors.New("sandbox: proxy secret is required")
	}
	if strings.TrimSpace(m.GuardContainerID) == "" {
		return NetworkInfo{}, fmt.Errorf("%w: call EnsureGuard before EnsureEngagementNetwork", ErrNoGuardContainer)
	}
	name, err := engagementNetworkName(engagementID)
	if err != nil {
		return NetworkInfo{}, err
	}

	exists, err := engine.NetworkInspect(ctx, name)
	if err != nil {
		return NetworkInfo{}, fmt.Errorf("inspect engagement network %q: %w", name, err)
	}
	if !exists {
		if _, err := engine.NetworkCreate(ctx, name, true, "", map[string]string{"rt.engagement": engagementID}); err != nil {
			return NetworkInfo{}, fmt.Errorf("create engagement network %q: %w", name, err)
		}
	}
	if err := engine.NetworkConnect(ctx, name, m.GuardContainerID, []string{guardNetworkAlias}); err != nil {
		if !isAlreadyConnectedError(err) {
			return NetworkInfo{}, fmt.Errorf("connect guard to engagement network %q: %w", name, err)
		}
	}
	userinfo := url.UserPassword(engagementID, proxySecret).String()
	proxyURL := "http://" + userinfo + "@" + proxyDNSName + ":" + strconv.Itoa(proxyListenPort)
	return NetworkInfo{Name: name, ProxyURL: proxyURL}, nil
}

// EnsureResearchNetwork ensures a separate internal per-engagement research
// network exists, attaches rtguard, and returns proxy credentials for the
// distinct research guard principal ("research_<engagementID>"). Research
// containers never join the target engagement network.
func (m *Manager) EnsureResearchNetwork(ctx context.Context, engagementID, proxySecret string) (NetworkInfo, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return NetworkInfo{}, err
	}
	if strings.TrimSpace(proxySecret) == "" {
		return NetworkInfo{}, errors.New("sandbox: research proxy secret is required")
	}
	if strings.TrimSpace(m.GuardContainerID) == "" {
		return NetworkInfo{}, fmt.Errorf("%w: call EnsureGuard before EnsureResearchNetwork", ErrNoGuardContainer)
	}
	name, err := researchNetworkName(engagementID)
	if err != nil {
		return NetworkInfo{}, err
	}
	exists, err := engine.NetworkInspect(ctx, name)
	if err != nil {
		return NetworkInfo{}, fmt.Errorf("inspect research network %q: %w", name, err)
	}
	if !exists {
		if _, err := engine.NetworkCreate(ctx, name, true, "", map[string]string{"rt.research": engagementID}); err != nil {
			return NetworkInfo{}, fmt.Errorf("create research network %q: %w", name, err)
		}
	}
	if err := engine.NetworkConnect(ctx, name, m.GuardContainerID, []string{guardNetworkAlias}); err != nil {
		if !isAlreadyConnectedError(err) {
			return NetworkInfo{}, fmt.Errorf("connect guard to research network %q: %w", name, err)
		}
	}
	userinfo := url.UserPassword(rtguard.ResearchPrincipal(engagementID), proxySecret).String()
	proxyURL := "http://" + userinfo + "@" + proxyDNSName + ":" + strconv.Itoa(proxyListenPort)
	return NetworkInfo{Name: name, ProxyURL: proxyURL}, nil
}

// EnsureOfflineNetwork ensures an internal per-engagement network with no
// guard attachment and no gateway/proxy for offline tool runs.
func (m *Manager) EnsureOfflineNetwork(ctx context.Context, engagementID string) (NetworkInfo, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return NetworkInfo{}, err
	}
	name, err := offlineNetworkName(engagementID)
	if err != nil {
		return NetworkInfo{}, err
	}
	exists, err := engine.NetworkInspect(ctx, name)
	if err != nil {
		return NetworkInfo{}, fmt.Errorf("inspect offline network %q: %w", name, err)
	}
	if !exists {
		if _, err := engine.NetworkCreate(ctx, name, true, "", map[string]string{"rt.offline": engagementID}); err != nil {
			return NetworkInfo{}, fmt.Errorf("create offline network %q: %w", name, err)
		}
	}
	return NetworkInfo{Name: name}, nil
}

func validateArchivePath(p string) error {
	if p == "" {
		return errors.New("sandbox: archive path is required")
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("sandbox: archive path %q must be absolute", p)
	}
	if strings.ContainsRune(p, '\x00') {
		return fmt.Errorf("sandbox: archive path %q must not contain NUL bytes", p)
	}
	clean := path.Clean(p)
	if clean != p {
		return fmt.Errorf("sandbox: archive path %q must be clean (got %q)", p, clean)
	}
	if clean == "/" {
		return fmt.Errorf("sandbox: archive path %q must name a file", p)
	}
	if !strings.HasPrefix(clean, workArchivePrefix) {
		return fmt.Errorf("sandbox: archive path %q must be under %s", p, workMountTarget)
	}
	base := path.Base(clean)
	if base == "." || base == "/" || base == "" {
		return fmt.Errorf("sandbox: archive path %q must name a file", p)
	}
	return nil
}

// isSensitiveEnvKey reports whether an environment variable name looks like
// secret/credential material. Sandbox tool containers must never receive API
// keys, tokens or passwords from the control plane, so these keys are dropped
// defensively even if a caller populates ToolRunSpec.Env.
func isSensitiveEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return true
	}
	if strings.HasPrefix(upper, "RT_GUARD_") {
		return true
	}
	for _, marker := range []string{
		"API_KEY", "APIKEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD",
		"CREDENTIAL", "PRIVATE_KEY", "ACCESS_KEY", "AUTHORIZATION",
		"AUTH_HEADER", "AUTH_TOKEN", "BEARER",
	} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

func buildToolEnv(base map[string]string, proxyURL string) []string {
	merged := make(map[string]string, len(base)+len(proxyEnvKeys)+len(noProxyEnvKeys))
	for k, v := range base {
		if k == "" || isSensitiveEnvKey(k) {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(k), "RT_GUARD_") {
			continue
		}
		merged[k] = v
	}
	if strings.TrimSpace(proxyURL) == "" {
		for _, key := range proxyEnvKeys {
			delete(merged, key)
		}
		for _, key := range noProxyEnvKeys {
			delete(merged, key)
		}
	} else {
		for _, key := range proxyEnvKeys {
			merged[key] = proxyURL
		}
		for _, key := range noProxyEnvKeys {
			delete(merged, key)
		}
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, k := range keys {
		env = append(env, k+"="+merged[k])
	}
	return env
}

func generateContainerName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate container name: %w", err)
	}
	return "rt-tool-" + hex.EncodeToString(b[:]), nil
}

// RunTool creates an ephemeral hardened container on the engagement network,
// uploads files via PutArchive, starts it, waits with the spec timeout (killing
// on timeout), reads logs, and always force-removes the container.
func (m *Manager) RunTool(ctx context.Context, spec ToolRunSpec) (ToolRunResult, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return ToolRunResult{}, err
	}
	if strings.TrimSpace(spec.Image) == "" {
		return ToolRunResult{}, errors.New("sandbox: tool image is required")
	}
	if strings.TrimSpace(spec.NetworkName) == "" {
		return ToolRunResult{}, errors.New("sandbox: tool network is required")
	}
	if spec.Offline {
		if strings.TrimSpace(spec.ProxyURL) != "" {
			return ToolRunResult{}, errors.New("sandbox: offline tool must not have a proxy URL")
		}
	} else if strings.TrimSpace(spec.ProxyURL) == "" {
		return ToolRunResult{}, errors.New("sandbox: tool proxy URL is required")
	}
	if len(spec.Cmd) == 0 || strings.TrimSpace(spec.Cmd[0]) == "" {
		return ToolRunResult{}, errors.New("sandbox: tool command is required")
	}

	filePaths := make([]string, 0, len(spec.Files))
	for p := range spec.Files {
		if err := validateArchivePath(p); err != nil {
			return ToolRunResult{}, err
		}
		filePaths = append(filePaths, p)
	}
	sort.Strings(filePaths)

	maxOutputBytes := spec.MaxOutputBytes
	if maxOutputBytes <= 0 {
		maxOutputBytes = defaultMaxOutputBytes
	}

	name := spec.ContainerName
	if strings.TrimSpace(name) == "" {
		generated, err := generateContainerName()
		if err != nil {
			return ToolRunResult{}, err
		}
		name = generated
	}

	pids := toolPidsLimit
	containerSpec := dind.ContainerSpec{
		Image:          spec.Image,
		Cmd:            append([]string(nil), spec.Cmd...),
		Env:            buildToolEnv(spec.Env, spec.ProxyURL),
		User:           "65532:65532",
		ReadOnlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=64m"},
		Mounts: []dind.Mount{
			{Type: "volume", Target: workMountTarget},
		},
		LogConfig:   containerLogConfig(),
		Memory:      toolMemoryBytes,
		PidsLimit:   &pids,
		NanoCPUs:    toolNanoCPUs,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges"},
		NetworkMode: spec.NetworkName,
		AutoRemove:  false,
	}

	id, err := engine.ContainerCreate(ctx, name, containerSpec)
	if err != nil {
		return ToolRunResult{}, fmt.Errorf("create tool container %q: %w", name, err)
	}
	res := ToolRunResult{ContainerID: id, ExitCode: -1}

	cleanup := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if err := engine.ContainerRemove(cleanupCtx, id, true); err != nil {
			return fmt.Errorf("remove tool container %q: %w", id, err)
		}
		return nil
	}
	fail := func(err error) (ToolRunResult, error) {
		if cleanupErr := cleanup(); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
		return res, err
	}

	for _, filePath := range filePaths {
		archiveData, err := singleFileTar(path.Base(filePath), spec.Files[filePath])
		if err != nil {
			return fail(fmt.Errorf("build archive for %q: %w", filePath, err))
		}
		dir := path.Dir(filePath)
		if err := engine.ContainerPutArchive(ctx, id, dir, archiveData); err != nil {
			return fail(fmt.Errorf("upload file %q: %w", filePath, err))
		}
	}

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = defaultToolTimeout
	}
	startedAt := m.now()
	if err := engine.ContainerStart(ctx, id); err != nil {
		res.Duration = m.now().Sub(startedAt)
		return fail(fmt.Errorf("start tool container %q: %w", id, err))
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
			return fail(fmt.Errorf("wait for tool container %q: %w", id, outcome.err))
		}
		res.ExitCode = outcome.code
		stdout, stderr, truncated, err := engine.ContainerLogsLimited(ctx, id, maxOutputBytes)
		if err != nil {
			res.Duration = m.now().Sub(startedAt)
			return fail(fmt.Errorf("read logs for tool container %q: %w", id, err))
		}
		res.Stdout = stdout
		res.Stderr = stderr
		res.Truncated = truncated
		res.Duration = m.now().Sub(startedAt)
		if cleanupErr := cleanup(); cleanupErr != nil {
			return res, cleanupErr
		}
		return res, nil

	case <-timer.C:
		cancelWait()
		killCtx, cancelKill := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		killErr := engine.ContainerKill(killCtx, id)
		if stdout, stderr, truncated, logErr := engine.ContainerLogsLimited(killCtx, id, maxOutputBytes); logErr == nil {
			res.Stdout = stdout
			res.Stderr = stderr
			res.Truncated = truncated
		}
		cancelKill()
		res.Duration = m.now().Sub(startedAt)
		err := fmt.Errorf("%w: tool container %q exceeded timeout %s", ErrToolTimeout, id, timeout)
		if killErr != nil {
			err = errors.Join(err, fmt.Errorf("kill tool container %q: %w", id, killErr))
		}
		return fail(err)

	case <-ctx.Done():
		cancelWait()
		killCtx, cancelKill := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		killErr := engine.ContainerKill(killCtx, id)
		if stdout, stderr, truncated, logErr := engine.ContainerLogsLimited(killCtx, id, maxOutputBytes); logErr == nil {
			res.Stdout = stdout
			res.Stderr = stderr
			res.Truncated = truncated
		}
		cancelKill()
		res.Duration = m.now().Sub(startedAt)
		err := fmt.Errorf("tool container %q wait: %w", id, ctx.Err())
		if killErr != nil {
			err = errors.Join(err, fmt.Errorf("kill tool container %q: %w", id, killErr))
		}
		return fail(err)
	}
}
