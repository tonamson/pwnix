package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"path"
	"strings"
	"sync"
	"time"

	"pwnix/internal/dind"
	"pwnix/internal/mitm"
	"pwnix/internal/scope"
)

const (
	mitmContainerCADir      = "/work/pwnix-mitm/ca"
	mitmContainerConfDir    = "/work/pwnix-mitm/conf"
	mitmContainerWorkRoot   = "/work/pwnix-mitm"
	mitmContainerConfigDir  = "/etc/pwnix-mitm"
	mitmContainerConfigFile = mitmContainerConfigDir + "/config.json"
	mitmContainerCACertFile = mitmContainerConfigDir + "/ca-cert.pem"
	mitmContainerCaptureDir = "/work/out/mitm"
	mitmReadinessPath       = mitmContainerCaptureDir + "/ready.json"
	mitmMaxBodyBytes        = 32 << 10
	mitmMaxWSFrames         = 256
	mitmMaxWSFrameBytes     = 16 << 10
	mitmDefaultReadyTimeout = 2 * time.Second
	mitmReadyPollInterval   = 20 * time.Millisecond
)

type mitmSessionState struct {
	containerID   string
	caFingerprint string
	caRef         string
	engagementID  string
	network       string
	networkOwned  bool
}

type mitmArchiveEntry struct {
	Name string
	Dir  bool
	Data []byte
	Mode int64
	UID  int
	GID  int
}

func buildMITMArchive(entries []mitmArchiveEntry) ([]byte, error) {
	if len(entries) == 0 {
		return nil, errors.New("sandbox: mitm archive requires entries")
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, entry := range entries {
		name := strings.TrimSpace(entry.Name)
		if name == "" || name != entry.Name || strings.HasPrefix(name, "/") ||
			strings.Contains(name, "\\") || strings.ContainsRune(name, '\x00') ||
			path.Clean(name) != name || name == "." || name == ".." ||
			strings.HasPrefix(name, "../") || strings.Contains(name, "/../") {
			return nil, errors.New("sandbox: mitm archive entry name is invalid")
		}
		if entry.Mode <= 0 || entry.Mode&^int64(0o7777) != 0 {
			return nil, errors.New("sandbox: mitm archive entry mode is invalid")
		}
		if entry.UID < 0 || entry.GID < 0 {
			return nil, errors.New("sandbox: mitm archive entry uid/gid is invalid")
		}
		hdr := &tar.Header{
			Name: name,
			Mode: entry.Mode,
			Uid:  entry.UID,
			Gid:  entry.GID,
		}
		if entry.Dir {
			hdr.Typeflag = tar.TypeDir
			hdr.Name = name + "/"
			hdr.Size = 0
		} else {
			if len(entry.Data) > 1<<20 {
				return nil, errors.New("sandbox: mitm archive file exceeds size limit")
			}
			hdr.Typeflag = tar.TypeReg
			hdr.Size = int64(len(entry.Data))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("sandbox: write mitm archive header: %w", err)
		}
		if !entry.Dir {
			if _, err := tw.Write(entry.Data); err != nil {
				return nil, fmt.Errorf("sandbox: write mitm archive file: %w", err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("sandbox: close mitm archive: %w", err)
	}
	return buf.Bytes(), nil
}

// MITMRuntime is the concrete lab runtime adapter for pinned pwnix-mitm:local
// containers. It verifies and installs the per-engagement CA certificate/key
// into the mitmdump cadir, writes the fixed addon config plus CA cert, launches
// the container only on an internal lab network, verifies addon readiness and
// tears the container, its anonymous /work volume and runtime-owned internal
// network down on Stop.
type MITMRuntime struct {
	Manager          *Manager
	Now              func() time.Time
	ReadinessTimeout time.Duration

	mu       sync.Mutex
	sessions map[string]mitmSessionState
}

var _ mitm.Runtime = (*MITMRuntime)(nil)

func NewMITMRuntime(manager *Manager) *MITMRuntime {
	return &MITMRuntime{Manager: manager, sessions: map[string]mitmSessionState{}}
}

func (r *MITMRuntime) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *MITMRuntime) readinessTimeout() time.Duration {
	if r != nil && r.ReadinessTimeout > 0 {
		return r.ReadinessTimeout
	}
	return mitmDefaultReadyTimeout
}

// SessionCAFingerprint returns the verified active CA fingerprint for a
// running MITM session.
func (r *MITMRuntime) SessionCAFingerprint(sessionID string) (string, bool) {
	if r == nil {
		return "", false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	state, ok := r.sessions[sessionID]
	if !ok {
		return "", false
	}
	return state.caFingerprint, true
}

func verifyMITMCertificatePair(certPEM, keyPEM []byte, ref, fingerprint string, now time.Time) error {
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return errors.New("sandbox: mitm per-engagement CA certificate and key are required")
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("sandbox: mitm CA certificate PEM is invalid")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return errors.New("sandbox: mitm CA certificate is invalid")
	}
	if !cert.IsCA {
		return errors.New("sandbox: mitm CA certificate is not a CA")
	}
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return errors.New("sandbox: mitm CA certificate is not currently valid")
	}
	sum := sha256.Sum256(cert.Raw)
	actual := "sha256:" + hex.EncodeToString(sum[:])
	if strings.TrimSpace(fingerprint) == "" || actual != fingerprint {
		return errors.New("sandbox: mitm CA certificate fingerprint does not match the active session CA")
	}
	if ref == "" || ref != "ca_"+hex.EncodeToString(sum[:8]) {
		return errors.New("sandbox: mitm CA reference does not match the active CA fingerprint")
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return errors.New("sandbox: mitm CA certificate and private key do not match")
	}
	return nil
}

func ensureMITMInternalNetwork(ctx context.Context, engine *dind.Client, name, engagementID string) (bool, error) {
	if name == "" || strings.TrimSpace(name) != name || len(name) > 128 ||
		!strings.HasPrefix(strings.ToLower(name), "lab-") {
		return false, errors.New("sandbox: mitm requires an isolated lab-* network")
	}
	info, found, err := engine.NetworkInspectInfo(ctx, name)
	if err != nil {
		return false, fmt.Errorf("sandbox: inspect mitm lab network: %w", err)
	}
	if found {
		if !info.Internal {
			return false, errors.New("sandbox: mitm lab network is not internal")
		}
		owned := info.Labels["rt.mitm.lab"] == "true" && info.Labels["rt.engagement"] == engagementID
		return owned, nil
	}
	_, err = engine.NetworkCreateWithOptions(ctx, dind.NetworkCreateOptions{
		Name:     name,
		Driver:   "bridge",
		Internal: true,
		Labels: map[string]string{
			"rt.mitm.lab":   "true",
			"rt.engagement": engagementID,
		},
		Options: map[string]string{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
			"com.docker.network.bridge.gateway_mode_ipv4":    "none",
			"com.docker.network.bridge.gateway_mode_ipv6":    "none",
		},
	})
	if err != nil {
		return false, fmt.Errorf("sandbox: create mitm lab network: %w", err)
	}
	return true, nil
}

func (r *MITMRuntime) networkInUse(excludeSessionID, network string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, state := range r.sessions {
		if id != excludeSessionID && state.network == network {
			return true
		}
	}
	return false
}

func (r *MITMRuntime) cleanupOwnedNetwork(ctx context.Context, network string, excludeSessionID string) error {
	if r.networkInUse(excludeSessionID, network) {
		return nil
	}
	engine, err := r.Manager.requireEngine()
	if err != nil {
		return err
	}
	_, found, err := engine.NetworkInspectInfo(ctx, network)
	if err != nil {
		return fmt.Errorf("sandbox: inspect mitm lab network for cleanup: %w", err)
	}
	if !found {
		return nil
	}
	if err := engine.NetworkRemove(ctx, network); err != nil {
		return fmt.Errorf("sandbox: remove mitm lab network: %w", err)
	}
	return nil
}

func mitmListenArgs(listen string) (string, string, error) {
	if listen == "" {
		return "0.0.0.0", "8080", nil
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", "", errors.New("sandbox: invalid mitm listen address")
	}
	if host == "" {
		host = "0.0.0.0"
	}
	if host != "0.0.0.0" && host != "::" {
		return "", "", errors.New("sandbox: mitm must listen inside the lab container only")
	}
	if port == "" || len(port) > 5 {
		return "", "", errors.New("sandbox: invalid mitm listen port")
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return "", "", errors.New("sandbox: invalid mitm listen port")
		}
	}
	return host, port, nil
}

func buildMITMContainerConfig(spec mitm.RuntimeSpec) ([]byte, error) {
	config := map[string]any{
		"engagement_id":         spec.EngagementID,
		"ca_ref":                spec.CARef,
		"ca_fingerprint_sha256": spec.CAFingerprint,
		"ca_cert_path":          mitmContainerCACertFile,
		"capture_dir":           mitmContainerCaptureDir,
		"max_bytes":             spec.MaxBytes,
		"max_body_bytes":        mitmMaxBodyBytes,
		"max_ws_frames":         mitmMaxWSFrames,
		"max_ws_frame_bytes":    mitmMaxWSFrameBytes,
		"scope_rules":           spec.ScopeRules,
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		return nil, errors.New("sandbox: encode mitm addon config")
	}
	return encoded, nil
}

func (r *MITMRuntime) waitMITMReady(ctx context.Context, engine *dind.Client, containerID string, spec mitm.RuntimeSpec) error {
	deadline := time.Now().Add(r.readinessTimeout())
	for {
		running, err := engine.ContainerRunning(ctx, containerID)
		if err != nil {
			return errors.New("sandbox: inspect mitm container readiness")
		}
		if !running {
			return errors.New("sandbox: mitm addon/container exited before readiness")
		}
		if archive, err := engine.CopyFromContainer(ctx, containerID, mitmReadinessPath); err == nil {
			data, extractErr := extractCollectedTar(archive, mitmReadinessPath)
			if extractErr != nil {
				return errors.New("sandbox: mitm addon readiness file is invalid")
			}
			var ready struct {
				Ready         bool   `json:"ready"`
				EngagementID  string `json:"engagement_id"`
				CARef         string `json:"ca_ref"`
				CAFingerprint string `json:"ca_fingerprint_sha256"`
			}
			if err := json.Unmarshal(data, &ready); err != nil {
				return errors.New("sandbox: mitm addon readiness file is malformed")
			}
			if !ready.Ready || ready.EngagementID != spec.EngagementID ||
				ready.CARef != spec.CARef || ready.CAFingerprint != spec.CAFingerprint {
				return errors.New("sandbox: mitm addon readiness did not verify the per-engagement CA/session")
			}
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("sandbox: mitm addon readiness timed out")
		}
		select {
		case <-ctx.Done():
			return errors.New("sandbox: mitm addon readiness canceled")
		case <-time.After(mitmReadyPollInterval):
		}
	}
}

func (r *MITMRuntime) Start(ctx context.Context, spec mitm.RuntimeSpec) error {
	if r == nil || r.Manager == nil {
		return errors.New("sandbox: mitm runtime manager is not configured")
	}
	engine, err := r.Manager.requireEngine()
	if err != nil {
		return err
	}
	if spec.ImageRef != MITMToolsImageRef {
		return fmt.Errorf("sandbox: mitm runtime requires pinned image %q", MITMToolsImageRef)
	}
	if spec.EngagementID == "" || spec.SessionID == "" || spec.SessionID != strings.TrimSpace(spec.SessionID) ||
		len(spec.SessionID) > 128 || strings.ContainsAny(spec.SessionID, "/\\ \t\r\n\x00") {
		return errors.New("sandbox: mitm session/engagement identity is invalid")
	}
	if spec.AddonPath != mitm.AddonPath || spec.ConfigPath != mitm.ConfigPath {
		return errors.New("sandbox: mitm addon/config paths must use the fixed baked paths")
	}
	if len(spec.ScopeRules) == 0 {
		return errors.New("sandbox: mitm requires at least one scope allow rule")
	}
	if _, err := scope.Compile(spec.ScopeRules); err != nil {
		return errors.New("sandbox: mitm scope rules are invalid")
	}
	if spec.MaxBytes <= 0 {
		spec.MaxBytes = mitm.DefaultMaxBytes
	}
	if spec.MaxBytes > 64<<20 {
		return errors.New("sandbox: mitm capture byte bound is too large")
	}
	if err := verifyMITMCertificatePair(spec.CACertificatePEM, spec.CAPrivateKeyPEM, spec.CARef, spec.CAFingerprint, r.now()); err != nil {
		return err
	}
	listenHost, listenPort, err := mitmListenArgs(spec.Listen)
	if err != nil {
		return err
	}
	networkOwned, err := ensureMITMInternalNetwork(ctx, engine, spec.Network, spec.EngagementID)
	if err != nil {
		return err
	}
	// Lazily build/pull the pinned image and verify its provenance labels.
	if err := r.Manager.EnsureMITMToolsImage(ctx); err != nil {
		if networkOwned && !r.networkInUse("", spec.Network) {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
			_ = r.cleanupOwnedNetwork(cleanupCtx, spec.Network, "")
			cancel()
		}
		return err
	}
	configBytes, err := buildMITMContainerConfig(spec)
	if err != nil {
		return err
	}
	sessionHash := sha256.Sum256([]byte(spec.SessionID))
	containerName := "pwnix-mitm-" + hex.EncodeToString(sessionHash[:8])
	caBundle := append(append([]byte(nil), spec.CAPrivateKeyPEM...), spec.CACertificatePEM...)
	pids := int64(256)
	containerSpec := dind.ContainerSpec{
		Image:          MITMToolsImageRef,
		Cmd:            []string{"--quiet", "--listen-host", listenHost, "--listen-port", listenPort, "--set", "confdir=" + mitmContainerConfDir, "--set", "cadir=" + mitmContainerCADir, "--set", "body_size_limit=32768", "--set", "stream_large_bodies=32768", "--scripts", mitm.AddonPath},
		Env:            []string{"HOME=/tmp", "PYTHONDONTWRITEBYTECODE=1"},
		User:           "65532:65532",
		WorkingDir:     "/work/out",
		ReadOnlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=64m"},
		Mounts:         []dind.Mount{{Type: "volume", Target: "/work"}},
		LogConfig:      containerLogConfig(),
		Labels: map[string]string{
			"rt.mitm.session":        spec.SessionID,
			"rt.mitm.engagement":     spec.EngagementID,
			"rt.mitm.ca_ref":         spec.CARef,
			"rt.mitm.ca_fingerprint": spec.CAFingerprint,
		},
		Memory:      512 << 20,
		PidsLimit:   &pids,
		NanoCPUs:    500_000_000,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges"},
		NetworkMode: spec.Network,
		AutoRemove:  false,
	}
	id, err := engine.ContainerCreate(ctx, containerName, containerSpec)
	if err != nil {
		if networkOwned && !r.networkInUse("", spec.Network) {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
			_ = r.cleanupOwnedNetwork(cleanupCtx, spec.Network, "")
			cancel()
		}
		return fmt.Errorf("sandbox: create mitm container: %w", err)
	}
	cleanup := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		removeErr := engine.ContainerRemoveWithVolumes(cleanupCtx, id, true, true)
		var netErr error
		if networkOwned && !r.networkInUse("", spec.Network) {
			netErr = r.cleanupOwnedNetwork(cleanupCtx, spec.Network, "")
		}
		return errors.Join(removeErr, netErr)
	}
	fail := func(startErr error) error {
		if cleanupErr := cleanup(); cleanupErr != nil {
			return errors.Join(startErr, cleanupErr)
		}
		return startErr
	}
	// Explicitly create directories with fixed ownership/permissions in the
	// archive rather than relying on Docker/volume creation of parents.
	etcArchive, err := buildMITMArchive([]mitmArchiveEntry{
		{Name: "pwnix-mitm", Dir: true, Mode: 0o555, UID: 0, GID: 0},
		{Name: "pwnix-mitm/config.json", Data: configBytes, Mode: 0o444, UID: 0, GID: 0},
		{Name: "pwnix-mitm/ca-cert.pem", Data: spec.CACertificatePEM, Mode: 0o444, UID: 0, GID: 0},
	})
	if err != nil {
		return fail(err)
	}
	if err := engine.ContainerPutArchive(ctx, id, "/etc", etcArchive); err != nil {
		return fail(fmt.Errorf("sandbox: upload mitm config dir: %w", err))
	}
	workArchive, err := buildMITMArchive([]mitmArchiveEntry{
		{Name: "pwnix-mitm", Dir: true, Mode: 0o755, UID: SandboxFileUID, GID: SandboxFileGID},
		{Name: "pwnix-mitm/conf", Dir: true, Mode: 0o750, UID: SandboxFileUID, GID: SandboxFileGID},
		{Name: "pwnix-mitm/ca", Dir: true, Mode: 0o700, UID: SandboxFileUID, GID: SandboxFileGID},
		{Name: "pwnix-mitm/ca/mitmproxy-ca.pem", Data: caBundle, Mode: 0o400, UID: SandboxFileUID, GID: SandboxFileGID},
		{Name: "pwnix-mitm/ca/mitmproxy-ca-cert.pem", Data: spec.CACertificatePEM, Mode: 0o444, UID: SandboxFileUID, GID: SandboxFileGID},
		{Name: "out", Dir: true, Mode: 0o755, UID: SandboxFileUID, GID: SandboxFileGID},
		{Name: "out/mitm", Dir: true, Mode: 0o750, UID: SandboxFileUID, GID: SandboxFileGID},
	})
	if err != nil {
		return fail(err)
	}
	if err := engine.ContainerPutArchive(ctx, id, "/work", workArchive); err != nil {
		return fail(fmt.Errorf("sandbox: upload mitm work dirs/CA: %w", err))
	}
	if err := engine.ContainerStart(ctx, id); err != nil {
		return fail(fmt.Errorf("sandbox: start mitm container: %w", err))
	}
	if err := r.waitMITMReady(ctx, engine, id, spec); err != nil {
		return fail(err)
	}
	r.mu.Lock()
	if r.sessions == nil {
		r.sessions = map[string]mitmSessionState{}
	}
	r.sessions[spec.SessionID] = mitmSessionState{
		containerID:   id,
		caFingerprint: spec.CAFingerprint,
		caRef:         spec.CARef,
		engagementID:  spec.EngagementID,
		network:       spec.Network,
		networkOwned:  networkOwned,
	}
	r.mu.Unlock()
	return nil
}

func (r *MITMRuntime) Stop(ctx context.Context, sessionID string) error {
	if r == nil || r.Manager == nil {
		return nil
	}
	r.mu.Lock()
	state, ok := r.sessions[sessionID]
	if !ok {
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	engine, err := r.Manager.requireEngine()
	if err != nil {
		return err
	}
	killCtx, cancelKill := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	err = engine.ContainerKill(killCtx, state.containerID)
	cancelKill()
	if err != nil && !errors.Is(err, dind.ErrNotFound) {
		return fmt.Errorf("sandbox: kill mitm container: %w", err)
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if err := engine.ContainerRemoveWithVolumes(cleanupCtx, state.containerID, true, true); err != nil {
		return fmt.Errorf("sandbox: remove mitm container: %w", err)
	}
	if state.networkOwned && !r.networkInUse(sessionID, state.network) {
		if err := r.cleanupOwnedNetwork(cleanupCtx, state.network, sessionID); err != nil {
			return err
		}
	}
	r.mu.Lock()
	delete(r.sessions, sessionID)
	r.mu.Unlock()
	return nil
}
