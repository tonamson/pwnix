package sandbox

import (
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
	"strings"
	"sync"
	"time"

	"pwnix/internal/dind"
	"pwnix/internal/mitm"
)

const (
	mitmContainerCADir      = "/work/pwnix-mitm/ca"
	mitmContainerConfDir    = "/work/pwnix-mitm/conf"
	mitmContainerConfigDir  = "/etc/pwnix-mitm"
	mitmContainerConfigFile = mitmContainerConfigDir + "/config.json"
	mitmContainerCACertFile = mitmContainerConfigDir + "/ca-cert.pem"
	mitmContainerCaptureDir = "/work/out/mitm"
	mitmMaxBodyBytes        = 32 << 10
	mitmMaxWSFrames         = 256
	mitmMaxWSFrameBytes     = 16 << 10
)

type mitmSessionState struct {
	containerID   string
	caFingerprint string
	caRef         string
	engagementID  string
}

// MITMRuntime is the concrete lab runtime adapter for pinned pwnix-mitm:local
// containers. It verifies and installs the per-engagement CA certificate/key
// into the mitmdump cadir, writes the fixed addon config plus CA cert, launches
// the container only on an internal lab network and tears the container and
// its anonymous /work volume down on Stop.
type MITMRuntime struct {
	Manager *Manager
	Now     func() time.Time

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

func ensureMITMInternalNetwork(ctx context.Context, engine *dind.Client, name, engagementID string) error {
	if name == "" || strings.TrimSpace(name) != name || len(name) > 128 ||
		!strings.HasPrefix(strings.ToLower(name), "lab-") {
		return errors.New("sandbox: mitm requires an isolated lab-* network")
	}
	info, found, err := engine.NetworkInspectInfo(ctx, name)
	if err != nil {
		return fmt.Errorf("sandbox: inspect mitm lab network: %w", err)
	}
	if found {
		if !info.Internal {
			return errors.New("sandbox: mitm lab network is not internal")
		}
		return nil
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
		return fmt.Errorf("sandbox: create mitm lab network: %w", err)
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
	if err := ensureMITMInternalNetwork(ctx, engine, spec.Network, spec.EngagementID); err != nil {
		return err
	}
	// Lazily build/pull the pinned image and verify its provenance labels.
	if err := r.Manager.EnsureMITMToolsImage(ctx); err != nil {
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
		return fmt.Errorf("sandbox: create mitm container: %w", err)
	}
	cleanup := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		return engine.ContainerRemoveWithVolumes(cleanupCtx, id, true, true)
	}
	fail := func(startErr error) error {
		if cleanupErr := cleanup(); cleanupErr != nil {
			return errors.Join(startErr, cleanupErr)
		}
		return startErr
	}
	upload := func(dir, name string, data []byte, mode int64, uid, gid int) error {
		tarBytes, err := BuildSingleFileTar(name, data, mode, uid, gid)
		if err != nil {
			return err
		}
		return engine.ContainerPutArchive(ctx, id, dir, tarBytes)
	}
	// Fixed addon config and CA cert (public) in the baked read-only config
	// directory; per-engagement CA cert+key in the mitmdump cadir on the work
	// volume with 0400 owner 65532.
	if err := upload(mitmContainerConfigDir, "config.json", configBytes, 0o444, 0, 0); err != nil {
		return fail(fmt.Errorf("sandbox: upload mitm config: %w", err))
	}
	if err := upload(mitmContainerConfigDir, "ca-cert.pem", spec.CACertificatePEM, 0o444, 0, 0); err != nil {
		return fail(fmt.Errorf("sandbox: upload mitm CA certificate: %w", err))
	}
	if err := upload(mitmContainerCADir, "mitmproxy-ca.pem", caBundle, 0o400, SandboxFileUID, SandboxFileGID); err != nil {
		return fail(fmt.Errorf("sandbox: upload mitm CA key bundle: %w", err))
	}
	if err := upload(mitmContainerCADir, "mitmproxy-ca-cert.pem", spec.CACertificatePEM, 0o444, SandboxFileUID, SandboxFileGID); err != nil {
		return fail(fmt.Errorf("sandbox: upload mitm CA cert: %w", err))
	}
	if err := engine.ContainerStart(ctx, id); err != nil {
		return fail(fmt.Errorf("sandbox: start mitm container: %w", err))
	}
	running, err := engine.ContainerRunning(ctx, id)
	if err != nil || !running {
		return fail(errors.New("sandbox: mitm container did not stay running"))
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
	r.mu.Lock()
	delete(r.sessions, sessionID)
	r.mu.Unlock()
	return nil
}
