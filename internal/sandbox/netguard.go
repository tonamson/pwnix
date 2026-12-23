package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/dind"
)

const (
	defaultRTNetImage = "rtnet:local"
	defaultRTNetName  = "rtnet"
	// DefaultRTNetAdminPort is the default rtnet admin API port.
	DefaultRTNetAdminPort = 18081

	l3SubnetBase      = "172.30.0.0/16"
	l3SubnetPrefix    = "172.30."
	l3SubnetCount     = 256
	l3SubnetBits      = 24
	l3SegmentIDMaxLen = 64
)

const rtnetDockerfile = `# pwnixnet L3 scope gateway runtime image (built inside dind by sandbox.Manager.EnsureNet).
# The pwnixnet binary is built by docker/pwnixw.Dockerfile into /opt/pwnix-assets/pwnixnet and
# copied into the dind build context as "pwnixnet" (mode 0755).
# Base pinned by digest; nftables and ca-certificates pinned to verified Alpine 3.22 package versions.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache nftables=1.1.3-r0 ca-certificates=20261020-r0
COPY pwnixnet /usr/local/bin/pwnixnet
ENTRYPOINT ["/usr/local/bin/pwnixnet"]
`

var (
	// ErrNoRTNetContainer is returned when an L3 network provisioner is called before
	// EnsureNet has started the rtnet container.
	ErrNoRTNetContainer = errors.New("sandbox: rtnet container is not running")
	segmentIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// L3NetworkInfo describes one per-engagement internal L3 segment network.
type L3NetworkInfo struct {
	EngagementID string
	Name         string
	SegmentName  string
	SegmentID    string
	SegmentCIDR  string
	GatewayIP    string
	DNSIP        string
}

func (m *Manager) rtnetImage() string {
	if strings.TrimSpace(m.RTNetImage) != "" {
		return m.RTNetImage
	}
	return defaultRTNetImage
}

func (m *Manager) rtnetContainerID() string {
	if strings.TrimSpace(m.RtNetContainerID) != "" {
		return m.RtNetContainerID
	}
	return m.RTNetContainerID
}

func (m *Manager) rtnetName() string {
	if strings.TrimSpace(m.RTNetName) != "" {
		return m.RTNetName
	}
	return defaultRTNetName
}

func (m *Manager) rtnetAdminPort() int {
	if m.RTNetAdminPort > 0 {
		return m.RTNetAdminPort
	}
	return DefaultRTNetAdminPort
}

func (m *Manager) rtnetAdminURL() string {
	if strings.TrimSpace(m.RTNetAdminURL) != "" {
		return strings.TrimRight(strings.TrimSpace(m.RTNetAdminURL), "/")
	}
	return fmt.Sprintf("http://%s:%d", defaultDindHostname, m.rtnetAdminPort())
}

// RTNetAdminBaseURL returns the configured/default rtnet admin URL without
// provisioning the rtnet container.
func (m *Manager) RTNetAdminBaseURL() string {
	return m.rtnetAdminURL()
}

func (m *Manager) ensureRTNetImage(ctx context.Context, engine *dind.Client) error {
	ref := m.rtnetImage()
	present, err := engine.ImageInspect(ctx, ref)
	if err != nil {
		return fmt.Errorf("inspect rtnet image %q: %w", ref, err)
	}
	if present {
		return nil
	}
	assetPath := filepath.Join(m.AssetsDir, "pwnixnet")
	binary, err := os.ReadFile(assetPath)
	if err != nil {
		return fmt.Errorf("load rtnet asset %q: %w", assetPath, err)
	}
	if len(binary) == 0 {
		return fmt.Errorf("load rtnet asset %q: empty binary", assetPath)
	}
	contextTar, err := buildContextTar([]tarFile{
		{name: "Dockerfile", data: []byte(rtnetDockerfile), mode: 0o644},
		{name: "pwnixnet", data: binary, mode: 0o755},
	})
	if err != nil {
		return fmt.Errorf("build rtnet image context: %w", err)
	}
	if err := engine.BuildImage(ctx, bytes.NewReader(contextTar), ref); err != nil {
		return fmt.Errorf("build rtnet image %q: %w", ref, err)
	}
	return nil
}

// EnsureNet lazily builds the rtnet image (from the embedded runtime-only
// Dockerfile and the /opt/pwnix-assets/rtnet binary) and starts the long-lived
// rtnet container on the egress network with only NET_ADMIN, ip_forward, a
// read-only rootfs, a tmpfs /tmp and no host mounts. Its admin port is bound
// only on the resolved dind host IP and must answer bearer-authenticated
// GET /admin/health before EnsureNet succeeds.
func (m *Manager) EnsureNet(ctx context.Context, adminToken string) (GuardEndpoint, error) {
	if strings.TrimSpace(adminToken) == "" {
		return GuardEndpoint{}, errors.New("sandbox: rtnet admin token is required")
	}
	engine, err := m.requireEngine()
	if err != nil {
		return GuardEndpoint{}, err
	}
	m.rtnetMu.Lock()
	defer m.rtnetMu.Unlock()

	if strings.TrimSpace(m.rtnetContainerID()) != "" && m.rtnetToken == adminToken {
		return GuardEndpoint{AdminURL: m.rtnetAdminURL(), ContainerID: m.rtnetContainerID()}, nil
	}
	bindIP, err := m.resolveGuardBindHostIP(ctx)
	if err != nil {
		return GuardEndpoint{}, err
	}
	if err := m.ensureEgressNetwork(ctx, engine); err != nil {
		return GuardEndpoint{}, err
	}
	if err := m.ensureRTNetImage(ctx, engine); err != nil {
		return GuardEndpoint{}, err
	}

	name := m.rtnetName()
	// Best-effort removal of a stale rtnet container; ignore errors.
	_ = engine.ContainerRemove(ctx, name, true)
	m.RtNetContainerID = ""
	m.RTNetContainerID = ""
	m.rtnetToken = ""

	port := m.rtnetAdminPort()
	portStr := strconv.Itoa(port)
	pids := guardPidsLimit
	spec := dind.ContainerSpec{
		Image: m.rtnetImage(),
		Env: []string{
			"PWNIX_RTNET_ADMIN_TOKEN=" + adminToken,
			"PWNIX_RTNET_ADMIN_ADDR=0.0.0.0:" + portStr,
			"PWNIX_RTNET_ADMIN_PORT=" + portStr,
			"PWNIX_RTNET_DNS_ADDR=0.0.0.0:53",
		},
		ExposedPorts: map[string]struct{}{
			portStr + "/tcp": {},
			"53/udp":         {},
			"53/tcp":         {},
		},
		ReadOnlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=16m"},
		LogConfig:      containerLogConfig(),
		Memory:         guardMemoryBytes,
		PidsLimit:      &pids,
		NanoCPUs:       guardNanoCPUs,
		CapAdd:         []string{"NET_ADMIN"},
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges"},
		Sysctls:        map[string]string{"net.ipv4.ip_forward": "1"},
		NetworkMode:    egressNetworkName,
		PortBindings: map[string][]dind.PortBinding{
			portStr + "/tcp": {
				{HostIP: bindIP, HostPort: portStr},
			},
		},
		AutoRemove: false,
	}
	id, err := engine.ContainerCreate(ctx, name, spec)
	if err != nil {
		return GuardEndpoint{}, fmt.Errorf("create rtnet container %q: %w", name, err)
	}
	if err := engine.ContainerStart(ctx, id); err != nil {
		startErr := fmt.Errorf("start rtnet container %q: %w", id, err)
		if removeErr := m.removeContainerForce(ctx, engine, id); removeErr != nil {
			startErr = errors.Join(startErr, fmt.Errorf("remove failed rtnet container %q: %w", id, removeErr))
		}
		return GuardEndpoint{}, startErr
	}
	adminURL := m.rtnetAdminURL()
	if err := m.waitRTNetReady(ctx, adminURL, adminToken); err != nil {
		if removeErr := m.removeContainerForce(ctx, engine, id); removeErr != nil {
			err = errors.Join(err, fmt.Errorf("remove failed rtnet container %q: %w", id, removeErr))
		}
		return GuardEndpoint{}, err
	}
	if err := m.reconnectExistingL3Networks(ctx, engine, id); err != nil {
		if removeErr := m.removeContainerForce(ctx, engine, id); removeErr != nil {
			err = errors.Join(err, fmt.Errorf("remove failed rtnet container %q: %w", id, removeErr))
		}
		return GuardEndpoint{}, err
	}
	m.RtNetContainerID = id
	m.RTNetContainerID = id
	m.rtnetToken = adminToken
	return GuardEndpoint{AdminURL: adminURL, ContainerID: id}, nil
}

// reconnectExistingL3Networks attaches a freshly started rtnet container to
// every existing L3-labeled network at its static .2 gateway/DNS address. This
// restores gateway availability for already provisioned segments after rtw or
// rtnet restarts; failures fail EnsureNet closed.
func (m *Manager) reconnectExistingL3Networks(ctx context.Context, engine *dind.Client, containerID string) error {
	networks, err := engine.NetworkList(ctx)
	if err != nil {
		return fmt.Errorf("list existing L3 networks to reconnect rtnet: %w", err)
	}
	for _, network := range networks {
		if network.Labels["rt.profile"] != "l3" {
			continue
		}
		info, err := l3InfoFromNetwork(network)
		if err != nil {
			return fmt.Errorf("reconnect rtnet: %w", err)
		}
		if err := engine.NetworkConnectWithConfig(ctx, info.Name, containerID, dind.EndpointConfig{
			Aliases:     []string{"rtnet"},
			IPv4Address: info.DNSIP,
		}); err != nil && !isAlreadyConnectedError(err) {
			return fmt.Errorf("reconnect rtnet container to existing L3 network %q: %w", info.Name, err)
		}
	}
	return nil
}

func (m *Manager) waitRTNetReady(ctx context.Context, adminURL, adminToken string) error {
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
		return fmt.Errorf("waiting for rtnet admin %s: %w", adminURL, ctx.Err())
	}
	if lastErr != nil {
		return fmt.Errorf("rtnet admin %s not ready within %s: %w", adminURL, timeout, lastErr)
	}
	return fmt.Errorf("rtnet admin %s not ready within %s", adminURL, timeout)
}

// l3NetworkName derives a deterministic Docker network / rtnet segment name
// from an engagement ID. The result is limited to [a-z0-9-], starts with an
// alphanumeric character, stays within rtnet's 25-character segment-name
// limit, and appends a bounded hash suffix so truncation cannot collide.
func l3NetworkName(engagementID string) (string, error) {
	if strings.TrimSpace(engagementID) == "" {
		return "", errors.New("sandbox: engagement id is required")
	}
	var b strings.Builder
	for _, r := range strings.ToLower(engagementID) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	sanitized := strings.Trim(b.String(), "-")
	if !hasASCIIDigitOrLetter(sanitized) {
		return "", fmt.Errorf("sandbox: engagement id %q has no usable characters", engagementID)
	}
	// rtnet accepts ^[a-z0-9][a-z0-9-]{1,24}$ (max 25 chars). "rt-l3-" is 6,
	// the hash suffix is 8 plus one separator, leaving 10 for the prefix.
	if len(sanitized) > 10 {
		sanitized = strings.TrimRight(sanitized[:10], "-")
	}
	if sanitized == "" {
		return "", fmt.Errorf("sandbox: engagement id %q has no usable characters", engagementID)
	}
	sum := sha256.Sum256([]byte(engagementID))
	name := "rt-l3-" + sanitized + "-" + hex.EncodeToString(sum[:4])
	if len(name) > 25 {
		return "", fmt.Errorf("sandbox: derived L3 network name %q exceeds segment name limit", name)
	}
	return name, nil
}

func l3SubnetStart(engagementID string) int {
	sum := sha256.Sum256([]byte(engagementID))
	return int(binary.BigEndian.Uint16(sum[:2])) % l3SubnetCount
}

func l3SegmentID(engagementID string) string {
	if len(engagementID) <= l3SegmentIDMaxLen && segmentIDPattern.MatchString(engagementID) {
		return engagementID
	}
	sum := sha256.Sum256([]byte(engagementID))
	return "seg-" + hex.EncodeToString(sum[:8])
}

func gatewayIPsForCIDR(raw string) (gateway, rtnetIP string, err error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return "", "", fmt.Errorf("invalid segment CIDR %q", raw)
	}
	prefix = prefix.Masked()
	if !prefix.Addr().Is4() || prefix.Bits() > 30 {
		return "", "", fmt.Errorf("segment CIDR %q must be an IPv4 /30 or larger", raw)
	}
	first := prefix.Addr().Next()
	second := first.Next()
	if !prefix.Contains(first) || !prefix.Contains(second) {
		return "", "", fmt.Errorf("segment CIDR %q is too small for gateway addresses", raw)
	}
	return first.String(), second.String(), nil
}

func l3InfoFromNetwork(netInfo dind.NetworkInfo) (L3NetworkInfo, error) {
	segCIDR := strings.TrimSpace(netInfo.Labels["rt.segment_cidr"])
	if segCIDR == "" && len(netInfo.Subnets) > 0 {
		segCIDR = netInfo.Subnets[0]
	}
	if segCIDR == "" {
		return L3NetworkInfo{}, fmt.Errorf("l3 network %q is missing segment CIDR", netInfo.Name)
	}
	_, dot2, err := gatewayIPsForCIDR(segCIDR)
	if err != nil {
		return L3NetworkInfo{}, fmt.Errorf("l3 network %q: %w", netInfo.Name, err)
	}
	engagementID := netInfo.Labels["rt.engagement"]
	segmentName := netInfo.Labels["rt.segment_name"]
	if segmentName == "" {
		segmentName = netInfo.Name
	}
	segmentID := netInfo.Labels["rt.segment_id"]
	if segmentID == "" {
		segmentID = l3SegmentID(engagementID)
	}
	return L3NetworkInfo{
		EngagementID: engagementID,
		Name:         netInfo.Name,
		SegmentName:  segmentName,
		SegmentID:    segmentID,
		SegmentCIDR:  segCIDR,
		GatewayIP:    dot2,
		DNSIP:        dot2,
	}, nil
}

// EnsureEngagementL3Network creates or reuses a deterministic internal per-engagement
// L3 segment network (rt-l3-<sanitized>) with a non-overlapping /24 allocated
// inside 172.30.0.0/16, and attaches the rtnet container at static .2 with
// alias "rtnet". Existing dind networks (egress/lab/default/L3) are inspected
// before allocation; collisions bump within the bounded range and exhaustion
// fails closed.
func (m *Manager) EnsureEngagementL3Network(ctx context.Context, engagementID string) (L3NetworkInfo, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return L3NetworkInfo{}, err
	}
	name, err := l3NetworkName(engagementID)
	if err != nil {
		return L3NetworkInfo{}, err
	}
	containerID := m.rtnetContainerID()
	if strings.TrimSpace(containerID) == "" {
		return L3NetworkInfo{}, fmt.Errorf("%w: call EnsureNet before EnsureEngagementL3Network", ErrNoRTNetContainer)
	}

	m.l3Mu.Lock()
	defer m.l3Mu.Unlock()

	existing, exists, err := engine.NetworkInspectInfo(ctx, name)
	if err != nil {
		return L3NetworkInfo{}, fmt.Errorf("inspect L3 network %q: %w", name, err)
	}
	if exists {
		if existing.Labels["rt.profile"] != "l3" || existing.Labels["rt.engagement"] != engagementID {
			return L3NetworkInfo{}, fmt.Errorf("sandbox: network %q exists but is not the L3 network for engagement %q", name, engagementID)
		}
		info, err := l3InfoFromNetwork(existing)
		if err != nil {
			return L3NetworkInfo{}, err
		}
		if err := engine.NetworkConnectWithConfig(ctx, name, containerID, dind.EndpointConfig{
			Aliases:     []string{"rtnet"},
			IPv4Address: info.DNSIP,
		}); err != nil && !isAlreadyConnectedError(err) {
			return L3NetworkInfo{}, fmt.Errorf("connect rtnet to L3 network %q: %w", name, err)
		}
		return info, nil
	}

	allNetworks, err := engine.NetworkList(ctx)
	if err != nil {
		return L3NetworkInfo{}, fmt.Errorf("list dind networks before L3 allocation: %w", err)
	}
	var existingPrefixes []netip.Prefix
	for _, network := range allNetworks {
		subnets := network.Subnets
		labels := network.Labels
		if len(subnets) == 0 || len(labels) == 0 {
			inspected, found, inspectErr := engine.NetworkInspectInfo(ctx, network.Name)
			if inspectErr != nil {
				return L3NetworkInfo{}, fmt.Errorf("inspect network %q during L3 subnet collision scan: %w", network.Name, inspectErr)
			}
			if !found {
				return L3NetworkInfo{}, fmt.Errorf("network %q disappeared during L3 subnet collision scan", network.Name)
			}
			if len(subnets) == 0 {
				subnets = inspected.Subnets
			}
			if len(labels) == 0 {
				labels = inspected.Labels
			}
		}
		for _, subnet := range subnets {
			if strings.TrimSpace(subnet) == "" {
				continue
			}
			prefix, parseErr := netip.ParsePrefix(subnet)
			if parseErr != nil {
				continue
			}
			existingPrefixes = append(existingPrefixes, prefix.Masked())
		}
		if labelCIDR := strings.TrimSpace(labels["rt.segment_cidr"]); labelCIDR != "" {
			if prefix, parseErr := netip.ParsePrefix(labelCIDR); parseErr == nil {
				existingPrefixes = append(existingPrefixes, prefix.Masked())
			}
		}
	}

	start := l3SubnetStart(engagementID)
	chosen := ""
	for offset := 0; offset < l3SubnetCount; offset++ {
		idx := (start + offset) % l3SubnetCount
		candidate := fmt.Sprintf("%s%d.0/%d", l3SubnetPrefix, idx, l3SubnetBits)
		prefix, parseErr := netip.ParsePrefix(candidate)
		if parseErr != nil {
			continue
		}
		overlap := false
		for _, existing := range existingPrefixes {
			if prefix.Overlaps(existing) {
				overlap = true
				break
			}
		}
		if !overlap {
			chosen = candidate
			break
		}
	}
	if chosen == "" {
		return L3NetworkInfo{}, fmt.Errorf("sandbox: L3 subnet range %s exhausted: all %d /24 candidates overlap existing networks", l3SubnetBase, l3SubnetCount)
	}
	dot1, dot2, err := gatewayIPsForCIDR(chosen)
	if err != nil {
		return L3NetworkInfo{}, err
	}
	segmentID := l3SegmentID(engagementID)
	labels := map[string]string{
		"rt.profile":      "l3",
		"rt.engagement":   engagementID,
		"rt.segment_name": name,
		"rt.segment_id":   segmentID,
		"rt.segment_cidr": chosen,
	}
	if _, err := engine.NetworkCreateWithOptions(ctx, dind.NetworkCreateOptions{
		Name:     name,
		Driver:   "bridge",
		Internal: true,
		Subnet:   chosen,
		Gateway:  dot1,
		Options: map[string]string{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
		},
		Labels: labels,
	}); err != nil {
		return L3NetworkInfo{}, fmt.Errorf("create L3 network %q: %w", name, err)
	}
	if err := engine.NetworkConnectWithConfig(ctx, name, containerID, dind.EndpointConfig{
		Aliases:     []string{"rtnet"},
		IPv4Address: dot2,
	}); err != nil && !isAlreadyConnectedError(err) {
		return L3NetworkInfo{}, fmt.Errorf("connect rtnet to L3 network %q: %w", name, err)
	}
	return L3NetworkInfo{
		EngagementID: engagementID,
		Name:         name,
		SegmentName:  name,
		SegmentID:    segmentID,
		SegmentCIDR:  chosen,
		GatewayIP:    dot2,
		DNSIP:        dot2,
	}, nil
}

// ListL3Networks returns all dind networks labeled rt.profile=l3 with their
// segment labels and gateway/DNS addresses.
func (m *Manager) ListL3Networks(ctx context.Context) ([]L3NetworkInfo, error) {
	engine, err := m.requireEngine()
	if err != nil {
		return nil, err
	}
	networks, err := engine.NetworkList(ctx)
	if err != nil {
		return nil, fmt.Errorf("list dind networks: %w", err)
	}
	out := make([]L3NetworkInfo, 0)
	for _, network := range networks {
		if network.Labels["rt.profile"] != "l3" {
			continue
		}
		info, err := l3InfoFromNetwork(network)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(info.EngagementID) == "" {
			return nil, fmt.Errorf("l3 network %q is missing rt.engagement label", network.Name)
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].EngagementID < out[j].EngagementID
	})
	return out, nil
}
