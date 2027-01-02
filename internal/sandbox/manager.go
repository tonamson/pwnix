// Package sandbox orchestrates the long-lived rtguard egress proxy and
// ephemeral tool containers inside dind via the Docker Engine REST client.
package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"pwnix/internal/dind"
	"pwnix/internal/rtguard"
	"pwnix/internal/store"
)

const (
	defaultGuardImage      = "rtguard:local"
	defaultSandboxImage    = "pwnix-sandbox-web:local"
	defaultIntelToolsImage = "pwnix-intel-tools:local"
	defaultGuardName       = "rtguard"
	defaultGuardAdminPort  = 18080

	baseImageRef        = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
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
	researchNetPrefix     = "pwnix-"
	offlineNetPrefix      = "rt-offline-"

	defaultGuardReadyTimeout  = 15 * time.Second
	defaultHealthPollInterval = 250 * time.Millisecond
	defaultToolTimeout        = 120 * time.Second
	cleanupTimeout            = 10 * time.Second

	guardMemoryBytes int64 = 256 * 1024 * 1024
	toolMemoryBytes  int64 = 512 * 1024 * 1024
	guardPidsLimit   int64 = 128
	toolPidsLimit    int64 = 256
	maxToolPidsLimit int64 = 1024
	guardNanoCPUs    int64 = 250_000_000
	toolNanoCPUs     int64 = 500_000_000
)

// sandboxAssetsLabel is the image label carrying a digest over the wrapper
// binaries baked into the sandbox image. EnsureImages compares an existing
// image's label against the digest of the current assets so an image built
// before a wrapper was added (or after a wrapper changed) is rebuilt instead
// of silently handing workers a container that cannot exec the tool.
const sandboxAssetsLabel = "pwnix.sandbox.assets"

// sandboxAssetNames are exactly the wrapper binaries sandboxDockerfile copies
// into /usr/local/bin. Their bytes feed the digest label.
var sandboxAssetNames = []string{
	"pwnix-fetch", "pwnix-argv-runner", "pwnix-request", "pwnix-jwt", "pwnix-race",
}

// sandboxAssetsDigest hashes the wrapper binaries from AssetsDir in a stable
// order. Any read error means the assets are not on disk (image-only worker),
// so callers treat the digest as unknown rather than failing startup.
func (m *Manager) sandboxAssetsDigest() (string, error) {
	h := sha256.New()
	for _, name := range sandboxAssetNames {
		data, err := os.ReadFile(filepath.Join(m.AssetsDir, name))
		if err != nil {
			return "", fmt.Errorf("load sandbox asset %q: %w", filepath.Join(m.AssetsDir, name), err)
		}
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write(data)
		h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

const guardDockerfile = `FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates=20261020-r0
RUN mkdir -p /tmp && chmod 1777 /tmp
COPY pwnixguard /usr/local/bin/pwnixguard
RUN chmod 0755 /usr/local/bin/pwnixguard
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/pwnixguard"]
`

const sandboxDockerfile = `FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates=20261020-r0 curl=8.14.1-r4 openssl=3.5.10-r0 python3=3.12.16-r0 bash=5.2.37-r0 && adduser -D -u 65532 rt && mkdir -p /work /work/out && chown 65532:65532 /work /work/out
COPY pwnix-fetch /usr/local/bin/pwnix-fetch
COPY pwnix-fetch /usr/local/bin/rt-fetch
COPY pwnix-argv-runner /usr/local/bin/pwnix-argv-runner
COPY pwnix-request /usr/local/bin/pwnix-request
COPY pwnix-jwt /usr/local/bin/pwnix-jwt
COPY pwnix-race /usr/local/bin/pwnix-race
RUN chmod 0755 /usr/local/bin/pwnix-fetch /usr/local/bin/pwnix-argv-runner /usr/local/bin/pwnix-request /usr/local/bin/pwnix-jwt /usr/local/bin/pwnix-race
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

// L3Segment describes a provisioned per-segment internal L3 network and the
// shared rtnet admin endpoint. AdminURL is the existing GuardEndpoint.AdminURL.
type L3Segment struct {
	EngagementID string
	SegmentID    string
	SegmentName  string
	SegmentCIDR  string
	NetworkID    string
	AdminURL     string
}

var (
	l3ProvisionEngagementPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	l3ProvisionSegmentNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,24}$`)
)

func l3NetworkNameFragment(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(raw) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	fragment := strings.Trim(b.String(), "-")
	sum := sha256.Sum256([]byte(raw))
	hash := hex.EncodeToString(sum[:2])
	if fragment == "" {
		return hash + hash
	}
	if len(fragment) > 4 {
		fragment = strings.TrimRight(fragment[:4], "-")
	}
	if fragment == "" {
		return hash + hash
	}
	return fragment + hash
}

func l3SegmentNetworkName(engagementID, segmentID string) string {
	return "rt-l3-" + l3NetworkNameFragment(engagementID) + "-" + l3NetworkNameFragment(segmentID)
}

func parseProvisionSegmentPrefix(raw string) (netip.Prefix, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Prefix{}, errors.New("segment CIDR is required")
	}
	prefix, err := netip.ParsePrefix(trimmed)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid segment CIDR %q", raw)
	}
	if prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("unsupported segment CIDR %q", raw)
	}
	if prefix.Bits() <= 0 {
		return netip.Prefix{}, fmt.Errorf("segment CIDR %q must be more specific than /0", raw)
	}
	prefix = prefix.Masked()
	if prefix.Addr().IsMulticast() {
		return netip.Prefix{}, fmt.Errorf("multicast segment CIDR %s is not allowed", prefix)
	}
	if prefix.Addr().IsLoopback() {
		return netip.Prefix{}, fmt.Errorf("loopback segment CIDR %s is not allowed", prefix)
	}
	if prefix.Addr().IsUnspecified() {
		return netip.Prefix{}, fmt.Errorf("unspecified segment CIDR %s is not allowed", prefix)
	}
	return prefix, nil
}

// EnsureL3Segment validates the engagement/segment rows in st, validates the
// segment CIDR against existing segment rows and all dind network pools,
// requires the shared rtnet endpoint to be available, and creates or
// idempotently reuses the deterministic internal L3 network for the
// (engagement, segment). The rtnet container is attached at static .2 with
// alias "rtnet". It returns the network ID and GuardEndpoint.AdminURL.
//
// Precondition: callers must run EnsureNet(ctx, adminToken) first and retain
// the admin token on the manager (Task 15/U2/U3 callers), or set the
// RtNetContainerID fixture field directly (RTNetAdminURL optionally overrides
// the default admin URL). The signature has no admin token, so a fresh manager
// without a prior EnsureNet or fixture ID fails closed with
// ErrNoRTNetContainer before making any Docker network call.
func (m *Manager) EnsureL3Segment(
	ctx context.Context,
	st *store.Store,
	engagementID, segmentID, segmentName, segmentCIDR string,
) (L3Segment, error) {
	if st == nil {
		return L3Segment{}, errors.New("sandbox: store is required for L3 segment provisioning")
	}
	if strings.TrimSpace(engagementID) == "" || !l3ProvisionEngagementPattern.MatchString(engagementID) {
		return L3Segment{}, fmt.Errorf("sandbox: invalid engagement id %q for L3 segment", engagementID)
	}
	if !segmentIDPattern.MatchString(segmentID) {
		return L3Segment{}, fmt.Errorf("sandbox: invalid segment id %q for L3 segment", segmentID)
	}
	if !l3ProvisionSegmentNamePattern.MatchString(segmentName) {
		return L3Segment{}, fmt.Errorf("sandbox: invalid segment name %q for L3 segment", segmentName)
	}
	if _, err := st.GetEngagement(ctx, engagementID); err != nil {
		return L3Segment{}, fmt.Errorf("sandbox: load engagement %q for L3 segment: %w", engagementID, err)
	}
	segmentRow, err := st.GetSegment(ctx, segmentID)
	if err != nil {
		return L3Segment{}, fmt.Errorf("sandbox: load segment %q for L3 segment: %w", segmentID, err)
	}
	if segmentRow.EngagementID != engagementID {
		return L3Segment{}, fmt.Errorf("sandbox: segment %q belongs to engagement %q, not %q", segmentID, segmentRow.EngagementID, engagementID)
	}
	if segmentRow.Name != segmentName {
		return L3Segment{}, fmt.Errorf("sandbox: segment %q name mismatch: store has %q, request has %q", segmentID, segmentRow.Name, segmentName)
	}
	prefix, err := parseProvisionSegmentPrefix(segmentCIDR)
	if err != nil {
		return L3Segment{}, fmt.Errorf("sandbox: L3 segment %q: %w", segmentID, err)
	}
	rowPrefix, err := parseProvisionSegmentPrefix(segmentRow.CIDR)
	if err != nil {
		return L3Segment{}, fmt.Errorf("sandbox: stored segment %q: %w", segmentID, err)
	}
	if rowPrefix != prefix {
		return L3Segment{}, fmt.Errorf("sandbox: segment %q CIDR mismatch: store has %s, request has %s", segmentID, rowPrefix, prefix)
	}
	dot1, dot2, err := gatewayIPsForCIDR(prefix.String())
	if err != nil {
		return L3Segment{}, err
	}

	// Reject overlaps with any other segment row across all engagements. The
	// current segment is skipped because its stored CIDR is the requested one.
	segRows, err := st.DB().QueryContext(ctx, `SELECT id, cidr FROM segments`)
	if err != nil {
		return L3Segment{}, fmt.Errorf("sandbox: list existing segment CIDRs: %w", err)
	}
	for segRows.Next() {
		var id, rawCIDR string
		if err := segRows.Scan(&id, &rawCIDR); err != nil {
			_ = segRows.Close()
			return L3Segment{}, fmt.Errorf("sandbox: scan existing segment CIDRs: %w", err)
		}
		if id == segmentID {
			continue
		}
		other, parseErr := netip.ParsePrefix(strings.TrimSpace(rawCIDR))
		if parseErr != nil || other.Addr().Is4In6() || other.Addr().Zone() != "" {
			// Malformed stored rows cannot represent a usable network pool;
			// each row's own provisioning request is still validated strictly.
			continue
		}
		other = other.Masked()
		if prefix.Overlaps(other) {
			_ = segRows.Close()
			return L3Segment{}, fmt.Errorf("sandbox: L3 segment CIDR %s overlaps existing segment %q CIDR %s", prefix, id, other)
		}
	}
	if err := segRows.Err(); err != nil {
		_ = segRows.Close()
		return L3Segment{}, fmt.Errorf("sandbox: list existing segment CIDRs: %w", err)
	}
	if err := segRows.Close(); err != nil {
		return L3Segment{}, fmt.Errorf("sandbox: close existing segment cursor: %w", err)
	}

	// Snapshot the shared rtnet endpoint state under rtnetMu so concurrent
	// first-time EnsureNet cannot race these reads: EnsureNet writes
	// RtNetContainerID, RTNetContainerID and rtnetToken under the same mutex.
	// When a token was established by EnsureNet, call EnsureNet again: for the
	// same token the baseline EnsureNet short-circuits to its cached container
	// ID and admin endpoint (it does not inspect or health-check the live
	// container). When only a container ID was pre-provisioned (for example by
	// an existing fixture), reuse that endpoint snapshot without a token rather
	// than inventing credentials.
	m.rtnetMu.Lock()
	adminToken := m.rtnetToken
	hasToken := strings.TrimSpace(adminToken) != ""
	provisionedID := strings.TrimSpace(m.rtnetContainerID())
	provisionedAdminURL := m.rtnetAdminURL()
	m.rtnetMu.Unlock()
	var endpoint GuardEndpoint
	if hasToken {
		endpoint, err = m.EnsureNet(ctx, adminToken)
		if err != nil {
			return L3Segment{}, fmt.Errorf("sandbox: ensure rtnet for L3 segment %q: %w", segmentID, err)
		}
	} else if provisionedID != "" {
		endpoint = GuardEndpoint{AdminURL: provisionedAdminURL, ContainerID: provisionedID}
	} else {
		return L3Segment{}, fmt.Errorf("%w: call EnsureNet before EnsureL3Segment", ErrNoRTNetContainer)
	}
	if strings.TrimSpace(endpoint.ContainerID) == "" {
		return L3Segment{}, fmt.Errorf("%w: rtnet container id missing", ErrNoRTNetContainer)
	}
	engine, err := m.requireEngine()
	if err != nil {
		return L3Segment{}, err
	}
	name := l3SegmentNetworkName(engagementID, segmentID)

	m.l3Mu.Lock()
	defer m.l3Mu.Unlock()

	existing, exists, err := engine.NetworkInspectInfo(ctx, name)
	if err != nil {
		return L3Segment{}, fmt.Errorf("inspect L3 segment network %q: %w", name, err)
	}
	if exists {
		if existing.Labels["rt.profile"] != "l3" ||
			existing.Labels["rt.engagement"] != engagementID ||
			existing.Labels["rt.segment"] != segmentID {
			return L3Segment{}, fmt.Errorf("sandbox: network %q exists but is not the L3 network for engagement %q segment %q", name, engagementID, segmentID)
		}
		if existing.Driver != "bridge" {
			return L3Segment{}, fmt.Errorf("sandbox: existing L3 segment network %q has driver %q, want bridge", name, existing.Driver)
		}
		if !existing.Internal {
			return L3Segment{}, fmt.Errorf("sandbox: existing L3 segment network %q is not internal", name)
		}
		if !networkHasSegmentPrefix(existing, prefix) {
			return L3Segment{}, fmt.Errorf("sandbox: existing L3 segment network %q subnet does not match %s", name, prefix)
		}
		if !networkMatchesL3Gateway(existing, dot1) {
			return L3Segment{}, fmt.Errorf("sandbox: existing L3 segment network %q gateway does not match %s", name, dot1)
		}
		if strings.TrimSpace(existing.ID) == "" {
			return L3Segment{}, fmt.Errorf("sandbox: existing L3 segment network %q has no id", name)
		}
		if err := engine.NetworkConnectWithConfig(ctx, name, endpoint.ContainerID, dind.EndpointConfig{
			Aliases:     []string{"rtnet"},
			IPv4Address: dot2,
		}); err != nil && !isAlreadyConnectedError(err) {
			return L3Segment{}, fmt.Errorf("connect rtnet to L3 segment network %q: %w", name, err)
		}
		return L3Segment{
			EngagementID: engagementID,
			SegmentID:    segmentID,
			SegmentName:  segmentName,
			SegmentCIDR:  prefix.String(),
			NetworkID:    existing.ID,
			AdminURL:     endpoint.AdminURL,
		}, nil
	}

	allNetworks, err := engine.NetworkList(ctx)
	if err != nil {
		return L3Segment{}, fmt.Errorf("list dind networks before L3 segment allocation: %w", err)
	}
	for _, network := range allNetworks {
		subnets := network.Subnets
		labels := network.Labels
		if len(subnets) == 0 || len(labels) == 0 {
			inspected, found, inspectErr := engine.NetworkInspectInfo(ctx, network.Name)
			if inspectErr != nil {
				return L3Segment{}, fmt.Errorf("inspect network %q during L3 segment collision scan: %w", network.Name, inspectErr)
			}
			if !found {
				return L3Segment{}, fmt.Errorf("network %q disappeared during L3 segment collision scan", network.Name)
			}
			if len(subnets) == 0 {
				subnets = inspected.Subnets
			}
			if len(labels) == 0 {
				labels = inspected.Labels
			}
		}
		candidates := append([]string(nil), subnets...)
		if labelCIDR := strings.TrimSpace(labels["rt.segment_cidr"]); labelCIDR != "" {
			candidates = append(candidates, labelCIDR)
		}
		for _, subnet := range candidates {
			if strings.TrimSpace(subnet) == "" {
				continue
			}
			other, parseErr := netip.ParsePrefix(subnet)
			if parseErr != nil {
				continue
			}
			if prefix.Overlaps(other.Masked()) {
				return L3Segment{}, fmt.Errorf("sandbox: L3 segment CIDR %s overlaps dind network %q pool %s", prefix, network.Name, other.Masked())
			}
		}
	}

	labels := map[string]string{
		"rt.profile":      "l3",
		"rt.engagement":   engagementID,
		"rt.segment":      segmentID,
		"rt.segment_id":   segmentID,
		"rt.segment_name": segmentName,
		"rt.segment_cidr": prefix.String(),
	}
	networkID, err := engine.NetworkCreateWithOptions(ctx, dind.NetworkCreateOptions{
		Name:     name,
		Driver:   "bridge",
		Internal: true,
		Subnet:   prefix.String(),
		Gateway:  dot1,
		Options: map[string]string{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
		},
		Labels: labels,
	})
	if err != nil {
		return L3Segment{}, fmt.Errorf("create L3 segment network %q: %w", name, err)
	}
	if strings.TrimSpace(networkID) == "" {
		return L3Segment{}, fmt.Errorf("create L3 segment network %q: missing network id", name)
	}
	if err := engine.NetworkConnectWithConfig(ctx, name, endpoint.ContainerID, dind.EndpointConfig{
		Aliases:     []string{"rtnet"},
		IPv4Address: dot2,
	}); err != nil && !isAlreadyConnectedError(err) {
		connectErr := fmt.Errorf("connect rtnet to L3 segment network %q: %w", name, err)
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if removeErr := engine.NetworkRemove(cleanupCtx, name); removeErr != nil {
			connectErr = errors.Join(connectErr, fmt.Errorf("remove failed L3 segment network %q: %w", name, removeErr))
		}
		return L3Segment{}, connectErr
	}
	return L3Segment{
		EngagementID: engagementID,
		SegmentID:    segmentID,
		SegmentName:  segmentName,
		SegmentCIDR:  prefix.String(),
		NetworkID:    networkID,
		AdminURL:     endpoint.AdminURL,
	}, nil
}

func networkHasSegmentPrefix(info dind.NetworkInfo, prefix netip.Prefix) bool {
	check := func(raw string) bool {
		parsed, err := netip.ParsePrefix(strings.TrimSpace(raw))
		return err == nil && parsed.Masked() == prefix
	}
	seen := false
	for _, subnet := range info.Subnets {
		if strings.TrimSpace(subnet) == "" {
			continue
		}
		seen = true
		if !check(subnet) {
			return false
		}
	}
	if labelCIDR := strings.TrimSpace(info.Labels["rt.segment_cidr"]); labelCIDR != "" {
		seen = true
		if !check(labelCIDR) {
			return false
		}
	}
	return seen
}

func networkMatchesL3Gateway(info dind.NetworkInfo, want string) bool {
	want = strings.TrimSpace(want)
	if want == "" || len(info.Gateways) == 0 {
		return false
	}
	for _, gateway := range info.Gateways {
		if strings.TrimSpace(gateway) != want {
			return false
		}
	}
	return true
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
	// CollectFiles lists allowlisted absolute /work/out/... paths to copy out
	// of the container after exit and before removal (max 8 files, 4 MiB each,
	// 12 MiB total). A missing mandatory collect file fails the run closed.
	CollectFiles []string
	// OptionalCollectFiles lists allowlisted absolute /work/out/... paths that
	// are collected only when present (for example gated_bash redirect targets
	// that a short-circuited sequence may never create). A missing optional
	// path is skipped; every other collect error still fails closed. Mandatory
	// and optional paths share the MaxCollectFiles limit and must not overlap.
	OptionalCollectFiles []string
	// ReadOnlyFiles maps absolute /work/... paths to content uploaded with
	// mode 0444 and uid/gid 65532.
	ReadOnlyFiles map[string][]byte
	// CredentialFiles maps absolute /work/... paths to ephemeral secret
	// content uploaded with mode 0400 and uid/gid 65532. Content is never
	// logged; the container is removed after the run.
	CredentialFiles map[string][]byte
	// CredentialOutFiles lists absolute /work/secret-out/... paths read after
	// exit (max 4 files, 64 KiB each, 128 KiB total) into a separate transport
	// that is never merged into CollectedFiles. The container and its volume
	// are always force-removed immediately after collection.
	CredentialOutFiles []string
	// MemoryBytes, NanoCPUs and PidsLimit bound the tool container resources.
	// Zero values use hardened defaults (512 MiB, 0.5 CPUs, 256 pids).
	MemoryBytes int64
	NanoCPUs    float64
	PidsLimit   int
	// Offline marks a tool run on an internal network with no egress proxy.
	// ProxyURL must be empty when Offline is true.
	Offline bool
	// Gateway marks a connect-mode tool run on the per-engagement internal L3
	// network whose gateway/DNS is the rtnet container at .2. ProxyURL and
	// Offline must be empty/false when Gateway is true.
	Gateway bool
	// DNS optionally sets container resolver addresses (for example loopback
	// 127.0.0.1 when routing through the Tor DNS proxy).
	DNS []string
}

// ToolRunResult reports the outcome of an ephemeral tool container.
type ToolRunResult struct {
	ContainerID        string
	ExitCode           int
	Stdout             []byte
	Stderr             []byte
	Truncated          bool
	Duration           time.Duration
	CollectedFiles     []CollectedFile
	CredentialOutFiles []SecretOutFile
}

// SecretOutFile is one bounded credential/secret output file read from
// /work/secret-out/... and kept separate from CollectedFiles.
type SecretOutFile struct {
	Path string
	Data []byte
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
	RTNetImage       string
	RTNetName        string
	RTNetAdminPort   int
	RTNetAdminURL    string
	RtNetContainerID string
	// RTNetContainerID is an alias populated alongside RtNetContainerID.
	RTNetContainerID string
	// M11 Tor egress lifecycle state (never logged).
	TorControlPassword string
	TorSocksAddr       string
	TorDNSAddr         string
	TorControlAddr     string
	torMu              sync.Mutex
	torEndpoint        TorEndpoint
	torEndpointValid   bool
	torConfigHash      string
	HealthCheck        func(ctx context.Context, adminURL, adminToken string) error
	Now                func() time.Time

	healthPollInterval time.Duration
	guardReadyTimeout  time.Duration
	healthClient       *http.Client
	lookupHost         func(ctx context.Context, host string) ([]string, error)
	toolImageMu        sync.Mutex
	toolImageLocks     map[string]*sync.Mutex
	rtnetMu            sync.Mutex
	rtnetToken         string
	l3Mu               sync.Mutex
	dataCacheMu        sync.Mutex
	dataCache          map[string][]byte
	dataCacheBytes     int64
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
		RTNetImage:         defaultRTNetImage,
		RTNetName:          defaultRTNetName,
		RTNetAdminPort:     DefaultRTNetAdminPort,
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
	return BuildSingleFileTar(name, data, 0o755, 0, 0)
}

// ImageID resolves the runtime Docker image ID (e.g. "sha256:...") for
// imageRef from the engine. It binds approvals to the exact sandbox image
// content.
// SandboxImageRef returns the configured sandbox image reference used by
// report/PoC package preview and replay wiring.
func (m *Manager) SandboxImageRef() string {
	if m == nil {
		return defaultSandboxImage
	}
	return m.sandboxImage()
}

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
	// An existing sandbox image is only usable when it was built from the
	// wrappers currently on disk. Without this check a stale image (present
	// but missing pwnix-request/pwnix-jwt/pwnix-race) makes every wrapper-backed
	// tool fail at container start with "no such file or directory".
	sandboxStale := false
	if sandboxPresent {
		digest, derr := m.sandboxAssetsDigest()
		if derr == nil {
			meta, merr := engine.ImageMetadata(ctx, sandboxImage)
			if merr != nil {
				return fmt.Errorf("inspect sandbox image %q metadata: %w", sandboxImage, merr)
			}
			sandboxStale = meta.Labels[sandboxAssetsLabel] != digest
		}
	}
	if guardPresent && sandboxPresent && !sandboxStale {
		return nil
	}
	buildSandbox := !sandboxPresent || sandboxStale

	var guardBinary, fetchBinary, argvRunnerBinary []byte
	webToolBinaries := map[string][]byte{}
	sandboxDigest := ""
	if !guardPresent {
		assetPath := filepath.Join(m.AssetsDir, "pwnixguard")
		data, err := os.ReadFile(assetPath)
		if err != nil {
			return fmt.Errorf("load guard asset %q: %w", assetPath, err)
		}
		guardBinary = data
	}
	if buildSandbox {
		assetPath := filepath.Join(m.AssetsDir, "pwnix-fetch")
		data, err := os.ReadFile(assetPath)
		if err != nil {
			return fmt.Errorf("load sandbox asset %q: %w", assetPath, err)
		}
		fetchBinary = data
		runnerPath := filepath.Join(m.AssetsDir, "pwnix-argv-runner")
		runnerData, err := os.ReadFile(runnerPath)
		if err != nil {
			return fmt.Errorf("load sandbox asset %q: %w", runnerPath, err)
		}
		argvRunnerBinary = runnerData
		// Web-coverage tools baked into the sandbox image alongside pwnix-fetch.
		for _, name := range []string{"pwnix-request", "pwnix-jwt", "pwnix-race"} {
			toolPath := filepath.Join(m.AssetsDir, name)
			toolData, err := os.ReadFile(toolPath)
			if err != nil {
				return fmt.Errorf("load sandbox asset %q: %w", toolPath, err)
			}
			webToolBinaries[name] = toolData
		}
		digest, derr := m.sandboxAssetsDigest()
		if derr != nil {
			return derr
		}
		sandboxDigest = digest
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
			{name: "pwnixguard", data: guardBinary, mode: 0o755},
		})
		if err != nil {
			return fmt.Errorf("build guard image context: %w", err)
		}
		if err := engine.BuildImage(ctx, bytes.NewReader(contextTar), guardImage); err != nil {
			return fmt.Errorf("build guard image %q: %w", guardImage, err)
		}
	}
	if buildSandbox {
		dockerfile := sandboxDockerfile + "\nLABEL " + sandboxAssetsLabel + "=\"" + sandboxDigest + "\"\n"
		files := []tarFile{
			{name: "Dockerfile", data: []byte(dockerfile), mode: 0o644},
			{name: "pwnix-fetch", data: fetchBinary, mode: 0o755},
			{name: "pwnix-argv-runner", data: argvRunnerBinary, mode: 0o755},
		}
		for _, name := range []string{"pwnix-request", "pwnix-jwt", "pwnix-race"} {
			files = append(files, tarFile{name: name, data: webToolBinaries[name], mode: 0o755})
		}
		contextTar, err := buildContextTar(files)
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
// tools image through the generic lazy tool image registry.
func (m *Manager) EnsureIntelToolsImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, m.intelToolsImage())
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
func (m *Manager) torSocksAddr() string {
	if strings.TrimSpace(m.TorSocksAddr) != "" {
		return strings.TrimSpace(m.TorSocksAddr)
	}
	return defaultGuardTorSocksAddr
}

func (m *Manager) torDNSAddr() string {
	if strings.TrimSpace(m.TorDNSAddr) != "" {
		return strings.TrimSpace(m.TorDNSAddr)
	}
	return defaultGuardTorDNSAddr
}

func (m *Manager) torControlAddr() string {
	if strings.TrimSpace(m.TorControlAddr) != "" {
		return strings.TrimSpace(m.TorControlAddr)
	}
	return defaultGuardTorControlAddr
}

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
		Env: func() []string {
			env := []string{
				"PWNIX_GUARD_ADMIN_TOKEN=" + adminToken,
				"PWNIX_GUARD_PROXY_ADDR=:" + strconv.Itoa(proxyListenPort),
				"PWNIX_GUARD_ADMIN_ADDR=" + net.JoinHostPort(staticIP, strconv.Itoa(guardAdminPortInBox)),
				"PWNIX_TOR_SOCKS_ADDR=" + m.torSocksAddr(),
				"PWNIX_TOR_DNS_ADDR=" + m.torDNSAddr(),
				"PWNIX_TOR_CONTROL_ADDR=" + m.torControlAddr(),
			}
			if strings.TrimSpace(m.TorControlPassword) != "" {
				env = append(env, "PWNIX_TOR_CONTROL_PASSWORD="+m.TorControlPassword)
			}
			return env
		}(),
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

var credentialArchiveBasenames = map[string]bool{
	"cred.json": true,
	"ccache":    true,
	"keytab":    true,
	"cert.pfx":  true,
}

// validateCredentialArchivePath enforces the U2 vault credential staging
// contract. New credential files live directly under /work/.rt/ with an
// allowlisted basename; the legacy /work/creds/ opaque-name layout remains
// accepted for the M6 fake resolver path.
func validateCredentialArchivePath(p string) error {
	// M9 exfil_send injects the SMB credential auth file at the fixed
	// wrapper path /run/rt-cred/cred (0400, ephemeral container only).
	if p == "/run/rt-cred/cred" {
		return nil
	}
	if err := validateArchivePath(p); err != nil {
		return err
	}
	if strings.HasPrefix(p, "/work/.rt/") {
		base := strings.TrimPrefix(p, "/work/.rt/")
		if !credentialArchiveBasenames[base] {
			return fmt.Errorf("sandbox: credential archive path %q has a non-allowlisted basename", p)
		}
		return nil
	}
	if strings.HasPrefix(p, "/work/creds/") {
		base := strings.TrimPrefix(p, "/work/creds/")
		if base == "" || strings.Contains(base, "/") {
			return fmt.Errorf("sandbox: credential archive path %q must name a file directly under /work/creds", p)
		}
		return nil
	}
	return fmt.Errorf("sandbox: credential archive path %q must be under /work/.rt", p)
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
	if strings.Contains(p, "\\") {
		return fmt.Errorf("sandbox: archive path %q must not contain backslashes", p)
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return fmt.Errorf("sandbox: archive path %q must not contain control characters", p)
		}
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
	// PWNIX_GUARD_/PWNIX_RTNET_ carry control-plane admin tokens; the legacy
	// RT_GUARD_/RT_RTNET_ names are still honored so old operator env never
	// leaks into tool containers.
	if strings.HasPrefix(upper, "PWNIX_GUARD_") || strings.HasPrefix(upper, "PWNIX_RTNET_") ||
		strings.HasPrefix(upper, "RT_GUARD_") || strings.HasPrefix(upper, "RT_RTNET_") {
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
		if strings.HasPrefix(strings.ToUpper(k), "PWNIX_GUARD_") ||
			strings.HasPrefix(strings.ToUpper(k), "RT_GUARD_") {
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

func isContainerPathNotFound(err error) bool {
	var apiErr *dind.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// Credential-out transport limits (M10).
const (
	MaxCredentialOutFiles      = 4
	MaxCredentialOutFileBytes  = 64 * 1024
	MaxCredentialOutTotalBytes = 128 * 1024
)

func validateCredentialOutPath(p string) error {
	if p == "" || strings.TrimSpace(p) != p || !strings.HasPrefix(p, "/work/secret-out/") {
		return fmt.Errorf("sandbox: credential out path %q must be under /work/secret-out/", p)
	}
	if strings.Contains(p, "..") || strings.Contains(p, "\\") || strings.ContainsAny(p, "\x00\r\n") || path.Clean(p) != p {
		return fmt.Errorf("sandbox: invalid credential out path %q", p)
	}
	base := strings.TrimPrefix(p, "/work/secret-out/")
	if base == "" || strings.Contains(base, "/") {
		return fmt.Errorf("sandbox: credential out path %q must name a file directly under /work/secret-out", p)
	}
	return nil
}

func collectCredentialOutFiles(ctx context.Context, engine *dind.Client, containerID string, paths []string) ([]SecretOutFile, error) {
	out := make([]SecretOutFile, 0, len(paths))
	var total int64
	for _, p := range paths {
		archiveBytes, copyErr := engine.CopyFromContainer(ctx, containerID, p)
		if copyErr != nil {
			return nil, fmt.Errorf("collect credential out file %q: %w", p, copyErr)
		}
		data, extractErr := extractCollectedTar(archiveBytes, p)
		if extractErr != nil {
			return nil, extractErr
		}
		if len(data) > MaxCredentialOutFileBytes {
			return nil, fmt.Errorf("sandbox: credential out file %q exceeds %d bytes", p, MaxCredentialOutFileBytes)
		}
		total += int64(len(data))
		if total > MaxCredentialOutTotalBytes {
			return nil, fmt.Errorf("sandbox: credential out files exceed total %d bytes", MaxCredentialOutTotalBytes)
		}
		out = append(out, SecretOutFile{Path: p, Data: data})
	}
	return out, nil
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
// on timeout), reads logs, and always force-removes the container and its
// anonymous /work volume.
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
	if spec.Gateway {
		if strings.TrimSpace(spec.ProxyURL) != "" {
			return ToolRunResult{}, errors.New("sandbox: gateway tool must not have a proxy URL")
		}
		if spec.Offline {
			return ToolRunResult{}, errors.New("sandbox: gateway tool must not be offline")
		}
	} else if spec.Offline {
		if strings.TrimSpace(spec.ProxyURL) != "" {
			return ToolRunResult{}, errors.New("sandbox: offline tool must not have a proxy URL")
		}
	} else if strings.TrimSpace(spec.ProxyURL) == "" {
		return ToolRunResult{}, errors.New("sandbox: tool proxy URL is required")
	}
	if len(spec.Cmd) == 0 || strings.TrimSpace(spec.Cmd[0]) == "" {
		return ToolRunResult{}, errors.New("sandbox: tool command is required")
	}
	type uploadEntry struct {
		path string
		data []byte
		mode int64
		uid  int
		gid  int
	}
	uploads := make([]uploadEntry, 0, len(spec.Files)+len(spec.ReadOnlyFiles)+len(spec.CredentialFiles))
	seenUploads := make(map[string]string, cap(uploads))
	addUploads := func(kind string, files map[string][]byte, mode int64, uid, gid int) error {
		for p, data := range files {
			validatePath := validateArchivePath
			if kind == "credential files" {
				validatePath = validateCredentialArchivePath
			}
			if err := validatePath(p); err != nil {
				return fmt.Errorf("%s: %w", kind, err)
			}
			if prev, dup := seenUploads[p]; dup {
				return fmt.Errorf("sandbox: upload path %q is present in both %s and %s", p, prev, kind)
			}
			seenUploads[p] = kind
			uploads = append(uploads, uploadEntry{path: p, data: data, mode: mode, uid: uid, gid: gid})
		}
		return nil
	}
	if err := addUploads("writable files", spec.Files, 0o755, 0, 0); err != nil {
		return ToolRunResult{}, err
	}
	if err := addUploads("read-only files", spec.ReadOnlyFiles, ReadOnlyFileMode, SandboxFileUID, SandboxFileGID); err != nil {
		return ToolRunResult{}, err
	}
	if err := addUploads("credential files", spec.CredentialFiles, CredentialFileMode, SandboxFileUID, SandboxFileGID); err != nil {
		return ToolRunResult{}, err
	}
	sort.Slice(uploads, func(i, j int) bool { return uploads[i].path < uploads[j].path })

	type collectSpec struct {
		path     string
		optional bool
	}
	var collectSpecs []collectSpec
	seenCollect := make(map[string]bool, len(spec.CollectFiles)+len(spec.OptionalCollectFiles))
	if len(spec.CollectFiles)+len(spec.OptionalCollectFiles) > MaxCollectFiles {
		return ToolRunResult{}, fmt.Errorf("sandbox: too many collect files: %d exceeds limit %d", len(spec.CollectFiles)+len(spec.OptionalCollectFiles), MaxCollectFiles)
	}
	for _, p := range spec.CollectFiles {
		if err := validateCollectPath(p); err != nil {
			return ToolRunResult{}, err
		}
		if seenCollect[p] {
			return ToolRunResult{}, fmt.Errorf("sandbox: duplicate collect path %q", p)
		}
		seenCollect[p] = true
		collectSpecs = append(collectSpecs, collectSpec{path: p})
	}
	for _, p := range spec.OptionalCollectFiles {
		if err := validateCollectPath(p); err != nil {
			return ToolRunResult{}, err
		}
		if seenCollect[p] {
			return ToolRunResult{}, fmt.Errorf("sandbox: duplicate collect path %q", p)
		}
		seenCollect[p] = true
		collectSpecs = append(collectSpecs, collectSpec{path: p, optional: true})
	}
	sort.Slice(collectSpecs, func(i, j int) bool { return collectSpecs[i].path < collectSpecs[j].path })
	credentialOutPaths := append([]string(nil), spec.CredentialOutFiles...)
	if len(credentialOutPaths) > MaxCredentialOutFiles {
		return ToolRunResult{}, fmt.Errorf("sandbox: too many credential out files: %d exceeds limit %d", len(credentialOutPaths), MaxCredentialOutFiles)
	}
	seenCredentialOut := make(map[string]bool, len(credentialOutPaths))
	for _, p := range credentialOutPaths {
		if err := validateCredentialOutPath(p); err != nil {
			return ToolRunResult{}, err
		}
		if seenCredentialOut[p] {
			return ToolRunResult{}, fmt.Errorf("sandbox: duplicate credential out path %q", p)
		}
		seenCredentialOut[p] = true
	}
	sort.Strings(credentialOutPaths)

	var gatewayDNS, gatewayIP string
	if spec.Gateway {
		netInfo, found, err := engine.NetworkInspectInfo(ctx, spec.NetworkName)
		if err != nil {
			return ToolRunResult{}, fmt.Errorf("inspect L3 network %q: %w", spec.NetworkName, err)
		}
		if !found {
			return ToolRunResult{}, fmt.Errorf("sandbox: L3 network %q not found", spec.NetworkName)
		}
		cidr := strings.TrimSpace(netInfo.Labels["rt.segment_cidr"])
		if cidr == "" && len(netInfo.Subnets) > 0 {
			cidr = netInfo.Subnets[0]
		}
		if cidr == "" {
			return ToolRunResult{}, fmt.Errorf("sandbox: L3 network %q has no segment CIDR", spec.NetworkName)
		}
		_, dot2, err := gatewayIPsForCIDR(cidr)
		if err != nil {
			return ToolRunResult{}, err
		}
		gatewayDNS = dot2
		gatewayIP = dot2
	}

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

	memoryBytes := spec.MemoryBytes
	if memoryBytes <= 0 {
		memoryBytes = toolMemoryBytes
	}
	var nanoCPUs int64
	if spec.NanoCPUs > 0 {
		nanoCPUs = int64(math.Round(spec.NanoCPUs * 1e9))
	} else {
		nanoCPUs = toolNanoCPUs
	}
	pids := toolPidsLimit
	if spec.PidsLimit > 0 {
		pids = int64(spec.PidsLimit)
		if pids > maxToolPidsLimit {
			pids = maxToolPidsLimit
		}
	}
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
		Memory:      memoryBytes,
		PidsLimit:   &pids,
		NanoCPUs:    nanoCPUs,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges"},
		NetworkMode: spec.NetworkName,
		AutoRemove:  false,
	}
	if len(spec.DNS) > 0 {
		containerSpec.DNS = append([]string(nil), spec.DNS...)
	}
	if spec.Gateway {
		containerSpec.DNS = []string{gatewayDNS}
		containerSpec.NetworkGateway = gatewayIP
	}

	id, err := engine.ContainerCreate(ctx, name, containerSpec)
	if err != nil {
		return ToolRunResult{}, fmt.Errorf("create tool container %q: %w", name, err)
	}
	res := ToolRunResult{ContainerID: id, ExitCode: -1}

	cleanup := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		// Remove anonymous volumes with the container (v=1) so ephemeral
		// /work/creds credential files never persist after cleanup, on success
		// or any failure path.
		if err := engine.ContainerRemoveWithVolumes(cleanupCtx, id, true, true); err != nil {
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

	for _, upload := range uploads {
		dir := workMountTarget
		name := path.Base(upload.path)
		if strings.HasPrefix(upload.path, workMountTarget+"/") {
			// Upload relative to the existing /work volume root so Docker's
			// tar extraction creates missing intermediate directories such as
			// /work/input and /work/creds before the file is written. The
			// previous per-parent-dir PUT returned 404 when the parent did not
			// already exist in the image.
			name = strings.TrimPrefix(upload.path, workMountTarget+"/")
		} else {
			dir = path.Dir(upload.path)
		}
		archiveData, err := BuildSingleFileTar(name, upload.data, upload.mode, upload.uid, upload.gid)
		if err != nil {
			return fail(fmt.Errorf("build archive for %q: %w", upload.path, err))
		}
		if err := engine.ContainerPutArchive(ctx, id, dir, archiveData); err != nil {
			return fail(fmt.Errorf("upload file %q: %w", upload.path, err))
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
		if len(collectSpecs) > 0 {
			collected := make([]CollectedFile, 0, len(collectSpecs))
			var total int64
			for _, cs := range collectSpecs {
				archiveBytes, copyErr := engine.CopyFromContainer(ctx, id, cs.path)
				if copyErr != nil {
					if cs.optional && isContainerPathNotFound(copyErr) {
						continue
					}
					return fail(fmt.Errorf("collect file %q: %w", cs.path, copyErr))
				}
				data, extractErr := extractCollectedTar(archiveBytes, cs.path)
				if extractErr != nil {
					return fail(extractErr)
				}
				total += int64(len(data))
				if total > MaxCollectTotalBytes {
					return fail(fmt.Errorf("sandbox: collected files exceed total %d bytes", MaxCollectTotalBytes))
				}
				collected = append(collected, CollectedFile{Path: cs.path, Data: data})
			}
			res.CollectedFiles = collected
		}
		if len(credentialOutPaths) > 0 {
			secretOut, err := collectCredentialOutFiles(ctx, engine, id, credentialOutPaths)
			if err != nil {
				return fail(err)
			}
			res.CredentialOutFiles = secretOut
		}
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
