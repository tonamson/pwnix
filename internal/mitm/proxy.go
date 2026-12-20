package mitm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/scope"
)

const (
	// Pinned proxy image name. The Dockerfile pins the base digest and
	// mitmproxy wheel; the tag itself is never "latest".
	MITMImageRef = "pwnix-mitm:local"

	DefaultNetwork = "lab-v4-mitm"
	DefaultListen  = "0.0.0.0:8080"

	// AddonPath is the fixed read-only addon path baked into the image. There
	// is deliberately no caller-controlled addon/script path.
	AddonPath  = "/opt/pwnix/mitm/addon.py"
	ConfigPath = "/etc/pwnix-mitm/config.json"

	MITMApprovalClass = "mitm_capture"

	SessionStatusStarting = "starting"
	SessionStatusRunning  = "running"
	SessionStatusStopping = "stopping"
	SessionStatusStopped  = "stopped"
	SessionStatusFailed   = "failed"
)

// Session is one lab MITM capture session. CA fields identify the
// per-engagement CA generated for the campaign and destroyed at cleanup;
// CAFingerprint is the SHA-256 fingerprint of the CA certificate DER bytes
// (the addon verifies it before capturing).
type Session struct {
	ID            string `json:"id"`
	EngagementID  string `json:"engagement_id"`
	TargetID      string `json:"target_id,omitempty"`
	AppArtifactID string `json:"app_artifact_id,omitempty"`
	TargetURL     string `json:"target_url,omitempty"`
	Profile       string `json:"profile,omitempty"`
	ApprovalID    string `json:"approval_id,omitempty"`
	CARef         string `json:"ca_ref,omitempty"`
	CAFingerprint string `json:"ca_fingerprint_sha256,omitempty"`
	Status        string `json:"status"`
}

// CA is the per-engagement certificate authority material. CertificatePEM
// and the fingerprint are public; PrivateKeyPEM is passed only in memory to
// the lab runtime and never logged or placed in reports.
type CA struct {
	Ref               string
	EngagementID      string
	FingerprintSHA256 string
	CertificatePEM    []byte
	PrivateKeyPEM     []byte
	CreatedAt         time.Time
}

// CAStore generates/scopes and destroys per-engagement CAs.
type CAStore interface {
	Ensure(ctx context.Context, engagementID string) (CA, error)
	Destroy(ctx context.Context, engagementID string) error
}

// MemoryCAStore is the default in-memory per-engagement CA store. Each
// engagement gets one ECDSA P-256 CA until Destroy removes it; keys are never
// persisted to disk by this implementation.
type MemoryCAStore struct {
	mu      sync.Mutex
	entries map[string]*CA
	Now     func() time.Time
}

func NewMemoryCAStore() *MemoryCAStore {
	return &MemoryCAStore{entries: map[string]*CA{}}
}

func (s *MemoryCAStore) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func validateCAEngagementID(engagementID string) error {
	if strings.TrimSpace(engagementID) == "" || engagementID != strings.TrimSpace(engagementID) ||
		len(engagementID) > 256 || !utf8.ValidString(engagementID) {
		return fmt.Errorf("invalid engagement id for CA")
	}
	for _, r := range engagementID {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid engagement id for CA")
		}
	}
	return nil
}

// Ensure returns the existing per-engagement CA or generates a new ECDSA
// P-256 CA certificate. A zero-value MemoryCAStore is safe to use.
func (s *MemoryCAStore) Ensure(ctx context.Context, engagementID string) (CA, error) {
	if s == nil {
		return CA{}, errors.New("CA store is nil")
	}
	if err := validateCAEngagementID(engagementID); err != nil {
		return CA{}, err
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return CA{}, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = map[string]*CA{}
	}
	if existing, ok := s.entries[engagementID]; ok {
		return cloneCA(*existing), nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CA{}, fmt.Errorf("generate CA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return CA{}, fmt.Errorf("generate CA serial: %w", err)
	}
	now := s.now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Pwnix MITM CA " + engagementID,
			Organization: []string{"Pwnix Lab"},
		},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return CA{}, fmt.Errorf("create CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return CA{}, fmt.Errorf("marshal CA key: %w", err)
	}
	sum := sha256.Sum256(der)
	fingerprint := "sha256:" + hex.EncodeToString(sum[:])
	ref := "ca_" + hex.EncodeToString(sum[:8])
	entry := &CA{
		Ref:               ref,
		EngagementID:      engagementID,
		FingerprintSHA256: fingerprint,
		CertificatePEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		PrivateKeyPEM:     pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		CreatedAt:         now,
	}
	s.entries[engagementID] = entry
	return cloneCA(*entry), nil
}

// Destroy removes and zeroes the per-engagement CA material.
func (s *MemoryCAStore) Destroy(ctx context.Context, engagementID string) error {
	if s == nil {
		return nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry, ok := s.entries[engagementID]; ok {
		zeroBytes(entry.PrivateKeyPEM)
		delete(s.entries, engagementID)
	}
	return nil
}

// Active reports whether a CA currently exists for engagementID.
func (s *MemoryCAStore) Active(engagementID string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.entries[engagementID]
	return ok
}

func cloneCA(in CA) CA {
	out := in
	out.CertificatePEM = append([]byte(nil), in.CertificatePEM...)
	out.PrivateKeyPEM = append([]byte(nil), in.PrivateKeyPEM...)
	return out
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ApprovalLookup is satisfied by *store.Store and resolves one U1 approval.
type ApprovalLookup interface {
	GetApproval(ctx context.Context, id string) (*domain.Approval, error)
}

// ApprovalConsumer is optionally implemented by a persistent approval store
// (for example *store.Store) to atomically consume a single-use approval.
type ApprovalConsumer interface {
	ConsumeApproval(ctx context.Context, id, approvalHash, actorKind, ref string, now time.Time) (*domain.Approval, error)
}

func approvalClassFromProposed(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("missing proposed action")
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(trimmed), &value); err != nil {
		return "", err
	}
	if class, ok := value["approval_class"].(string); ok && strings.TrimSpace(class) != "" {
		return class, nil
	}
	if policy, ok := value["effective_policy"].(map[string]any); ok {
		if class, ok := policy["approval_class"].(string); ok && strings.TrimSpace(class) != "" {
			return class, nil
		}
	}
	return "", fmt.Errorf("missing approval class")
}

func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

func loadValidApproval(ctx context.Context, source ApprovalLookup, approvalID, engagementID string, now time.Time) (*domain.Approval, error) {
	if approvalID == "" || strings.TrimSpace(approvalID) != approvalID {
		return nil, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture requires an approved approval id")
	}
	if engagementID == "" || strings.TrimSpace(engagementID) != engagementID {
		return nil, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture requires an engagement binding")
	}
	if isNilValue(source) {
		return nil, platform.Errorf(platform.CodeApprovalRequired, "approval lookup is not configured for mitm_capture")
	}
	approval, err := source.GetApproval(ctx, approvalID)
	if err != nil || approval == nil {
		return nil, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval is missing or unavailable")
	}
	if approval.EngagementID != engagementID {
		return nil, platform.Errorf(platform.CodeApprovalRequired, "approval does not belong to the engagement")
	}
	if approval.Status != domain.ApprovalApproved {
		return nil, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval is not approved")
	}
	if !approval.ConsumedAt.IsZero() {
		return nil, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval was already consumed")
	}
	if approval.ExpiresAt.IsZero() || !now.Before(approval.ExpiresAt) {
		return nil, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval is expired")
	}
	class, err := approvalClassFromProposed(approval.ProposedActionJSON)
	if err != nil || class != MITMApprovalClass {
		return nil, platform.Errorf(platform.CodeApprovalRequired, "approval class is not mitm_capture")
	}
	return approval, nil
}

// RequireApproval validates that approvalID refers to an approved, unexpired,
// unconsumed U1 approval for engagementID whose approval class is
// mitm_capture. Any missing/foreign/expired/wrong-class approval fails closed
// with approval_required.
func RequireApproval(ctx context.Context, source ApprovalLookup, approvalID, engagementID string, now time.Time) error {
	_, err := loadValidApproval(ctx, source, approvalID, engagementID, now)
	return err
}

// ValidateApproval is an alias for RequireApproval.
func ValidateApproval(ctx context.Context, source ApprovalLookup, approvalID, engagementID string, now time.Time) error {
	return RequireApproval(ctx, source, approvalID, engagementID, now)
}

// RuntimeSpec is the fixed, non-arbitrary specification passed to the lab
// runtime to launch the pinned mitmproxy container on an isolated lab network.
// The addon path is fixed (AddonPath); no caller-provided script or command is
// accepted.
type RuntimeSpec struct {
	SessionID        string
	EngagementID     string
	TargetID         string
	AppArtifactID    string
	ImageRef         string
	Network          string
	Listen           string
	CARef            string
	CAFingerprint    string
	CACertificatePEM []byte
	CAPrivateKeyPEM  []byte
	AddonPath        string
	ConfigPath       string
	ScopeRules       []domain.ScopeRule
	MaxBytes         int64
}

// Runtime abstracts launching/stopping the lab proxy container. Implementations
// must run only on the isolated lab network (no host networking/egress).
type Runtime interface {
	Start(ctx context.Context, spec RuntimeSpec) error
	Stop(ctx context.Context, sessionID string) error
}

// Proxy owns scoped MITM sessions, per-engagement CAs and capture filtering.
type Proxy struct {
	ImageRef string
	Network  string
	Listen   string
	Scope    *scope.Matcher
	MaxBytes int64

	// Optional V4 wiring (all fail closed when absent).
	ScopeRules   []domain.ScopeRule
	Capabilities platform.CapabilitySource
	Approvals    ApprovalLookup
	Runtime      Runtime
	CAs          CAStore
	Now          func() time.Time

	mu            sync.Mutex
	sessions      map[string]Session
	usedApprovals map[string]struct{}
}

func (p *Proxy) now() time.Time {
	if p != nil && p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *Proxy) maxBytes() int64 {
	if p == nil {
		return DefaultMaxBytes
	}
	return effectiveMaxBytes(p.MaxBytes)
}

func scopeDenied(detail string) error {
	return platform.Errorf(platform.CodeScopeDenied, "%s", detail)
}

func normalizeScopeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	switch strings.ToLower(u.Scheme) {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	}
	return u.String()
}

// CheckURL verifies a URL host/port against the compiled scope allowlist before
// any request or capture. A nil/empty scope fails closed. Error details are
// deliberately generic and never echo raw URLs/userinfo/query credentials.
func (p *Proxy) CheckURL(raw string) error {
	if p == nil || p.Scope == nil {
		return scopeDenied("scope is not configured; proxy traffic is denied")
	}
	if raw == "" || strings.TrimSpace(raw) != raw {
		return scopeDenied("target URL is empty or malformed")
	}
	res := p.Scope.CheckURL(normalizeScopeURL(raw))
	if !res.Allowed {
		return scopeDenied("target URL is outside the approved scope")
	}
	return nil
}

// CheckHost verifies a host/port against the scope allowlist. Error details
// never echo raw host values or credentials.
func (p *Proxy) CheckHost(host string, port int) error {
	if p == nil || p.Scope == nil {
		return scopeDenied("scope is not configured; proxy traffic is denied")
	}
	res := p.Scope.CheckHost(host, port)
	if !res.Allowed {
		return scopeDenied("host is outside the approved scope")
	}
	return nil
}

// CheckSNI verifies TLS SNI host/port against the same allowlist as the HTTP
// Host/URL check, denying mismatched out-of-scope SNI before capture.
func (p *Proxy) CheckSNI(serverName string, port int) error {
	if strings.TrimSpace(serverName) == "" || strings.TrimSpace(serverName) != serverName {
		return scopeDenied("SNI server name is missing or malformed")
	}
	return p.CheckHost(serverName, port)
}

func validateImageRef(ref string) error {
	if ref == "" || strings.TrimSpace(ref) != ref || len(ref) > 512 {
		return fmt.Errorf("image ref is invalid")
	}
	lower := strings.ToLower(ref)
	if lower == "latest" || strings.HasSuffix(lower, ":latest") {
		return fmt.Errorf("latest image tag is not allowed")
	}
	for _, r := range ref {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("image ref is invalid")
		}
	}
	return nil
}

func validateLabNetwork(network string) error {
	if network == "" || strings.TrimSpace(network) != network || len(network) > 128 {
		return fmt.Errorf("lab network is required")
	}
	lower := strings.ToLower(network)
	switch lower {
	case "host", "bridge", "default", "none":
		return fmt.Errorf("network is not an isolated lab network")
	}
	if !strings.HasPrefix(lower, "lab-") {
		return fmt.Errorf("network must be an isolated lab-* network")
	}
	for _, r := range network {
		if r <= 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return fmt.Errorf("network name is invalid")
		}
	}
	if strings.Contains(lower, "host.docker.internal") {
		return fmt.Errorf("network name is invalid")
	}
	return nil
}

func validateListen(listen string) (string, error) {
	if listen == "" {
		return DefaultListen, nil
	}
	if strings.TrimSpace(listen) != listen || len(listen) > 128 {
		return "", fmt.Errorf("listen address is invalid")
	}
	lower := strings.ToLower(listen)
	if strings.Contains(lower, "host.docker.internal") {
		return "", fmt.Errorf("listen address must stay inside the lab container")
	}
	for _, r := range listen {
		if r <= 0x20 || r == 0x7f {
			return "", fmt.Errorf("listen address is invalid")
		}
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return "", fmt.Errorf("listen address must be host:port")
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return "", fmt.Errorf("listen port is invalid")
		}
	}
	if host != "" && host != "0.0.0.0" && host != "::" && net.ParseIP(host) == nil {
		return "", fmt.Errorf("listen host must be a container bind address")
	}
	return listen, nil
}

func validateSessionID(id string) error {
	if id == "" || strings.TrimSpace(id) != id || len(id) > 128 {
		return fmt.Errorf("invalid session id")
	}
	for _, r := range id {
		if r <= 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return fmt.Errorf("invalid session id")
		}
	}
	return nil
}

func (p *Proxy) validateConfig() (string, error) {
	if err := validateImageRef(p.ImageRef); err != nil {
		return "", platform.Wrap(platform.CodeMITMProxyUnavailable, err, "MITM proxy image is not pinned/verified")
	}
	if err := validateLabNetwork(p.Network); err != nil {
		return "", platform.Wrap(platform.CodeMITMProxyUnavailable, err, "MITM proxy requires an isolated lab network")
	}
	listen, err := validateListen(p.Listen)
	if err != nil {
		return "", platform.Wrap(platform.CodeMITMProxyUnavailable, err, "MITM proxy listen address is invalid")
	}
	return listen, nil
}

func (p *Proxy) requireCapability(ctx context.Context) error {
	if isNilValue(p.Capabilities) {
		return platform.Errorf(platform.CodeMITMProxyUnavailable,
			"mitm_proxy capability unavailable: no capability source configured")
	}
	capability, err := platform.RequireCapability(ctx, p.Capabilities, platform.CapMITMProxy)
	if err != nil {
		return err
	}
	if err := capability.Validate(); err != nil {
		return platform.Errorf(platform.CodeMITMProxyUnavailable,
			"mitm_proxy capability is not verified: %v", err)
	}
	return nil
}

func cloneScopeRules(rules []domain.ScopeRule) []domain.ScopeRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]domain.ScopeRule, len(rules))
	copy(out, rules)
	return out
}

// Start validates scope, proxy config, capability, approval and per-engagement
// CA before launching the pinned lab runtime. Out-of-scope URLs fail with
// scope_denied before capability/approval/runtime checks; capabilities that
// are not explicitly available fail closed with a canonical skip/unavailable
// error and never start a session.
func (p *Proxy) Start(ctx context.Context, s Session) (Session, error) {
	if p == nil {
		return Session{}, platform.Errorf(platform.CodeMITMProxyUnavailable, "MITM proxy is not configured")
	}
	if strings.TrimSpace(s.EngagementID) == "" || strings.TrimSpace(s.EngagementID) != s.EngagementID {
		return Session{}, scopeDenied("engagement id is required for MITM scope validation")
	}
	if err := p.CheckURL(s.TargetURL); err != nil {
		return Session{}, err
	}
	listen, err := p.validateConfig()
	if err != nil {
		return Session{}, err
	}
	if err := p.requireCapability(ctx); err != nil {
		return Session{}, err
	}
	now := p.now()
	approval, err := loadValidApproval(ctx, p.Approvals, s.ApprovalID, s.EngagementID, now)
	if err != nil {
		return Session{}, err
	}
	if isNilValue(p.Runtime) {
		return Session{}, platform.Errorf(platform.CodeMITMProxyUnavailable, "lab MITM proxy runtime is not configured")
	}
	if s.ID == "" {
		s.ID = "mitm_" + uuid.NewString()
	}
	if err := validateSessionID(s.ID); err != nil {
		return Session{}, platform.Errorf(platform.CodeMITMProxyUnavailable, "mitm session id is invalid")
	}
	if s.Profile == "" {
		s.Profile = "lab-mitm"
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sessions == nil {
		p.sessions = map[string]Session{}
	}
	if p.usedApprovals == nil {
		p.usedApprovals = map[string]struct{}{}
	}
	if _, exists := p.sessions[s.ID]; exists {
		return Session{}, platform.Errorf(platform.CodeMITMProxyUnavailable, "mitm session is already active")
	}
	if _, used := p.usedApprovals[s.ApprovalID]; used {
		return Session{}, platform.Errorf(platform.CodeApprovalRequired,
			"mitm_capture approval was already used for another session")
	}
	p.usedApprovals[s.ApprovalID] = struct{}{}
	approvalConsumed := false
	if consumer, ok := p.Approvals.(ApprovalConsumer); ok && approval.InvocationHash != "" {
		if _, err := consumer.ConsumeApproval(ctx, approval.ID, approval.InvocationHash, "mitm_capture", s.ID, now); err != nil {
			delete(p.usedApprovals, s.ApprovalID)
			return Session{}, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval could not be consumed")
		}
		approvalConsumed = true
	}
	if p.CAs == nil {
		p.CAs = NewMemoryCAStore()
	}
	ca, err := p.CAs.Ensure(ctx, s.EngagementID)
	if err != nil {
		if !approvalConsumed {
			delete(p.usedApprovals, s.ApprovalID)
		}
		return Session{}, platform.Errorf(platform.CodeMITMProxyUnavailable, "per-engagement CA generation failed")
	}
	s.CARef = ca.Ref
	s.CAFingerprint = ca.FingerprintSHA256
	s.Status = SessionStatusStarting
	spec := RuntimeSpec{
		SessionID:        s.ID,
		EngagementID:     s.EngagementID,
		TargetID:         s.TargetID,
		AppArtifactID:    s.AppArtifactID,
		ImageRef:         p.ImageRef,
		Network:          p.Network,
		Listen:           listen,
		CARef:            ca.Ref,
		CAFingerprint:    ca.FingerprintSHA256,
		CACertificatePEM: append([]byte(nil), ca.CertificatePEM...),
		CAPrivateKeyPEM:  append([]byte(nil), ca.PrivateKeyPEM...),
		AddonPath:        AddonPath,
		ConfigPath:       ConfigPath,
		ScopeRules:       cloneScopeRules(p.ScopeRules),
		MaxBytes:         p.maxBytes(),
	}
	if err := p.Runtime.Start(ctx, spec); err != nil {
		if !p.hasEngagementSessionLocked(s.EngagementID) {
			_ = p.CAs.Destroy(ctx, s.EngagementID)
		}
		if !approvalConsumed {
			delete(p.usedApprovals, s.ApprovalID)
		}
		return Session{}, platform.Errorf(platform.CodeMITMProxyUnavailable, "lab MITM proxy runtime failed to start")
	}
	s.Status = SessionStatusRunning
	p.sessions[s.ID] = s
	return s, nil
}

// Stop stops a running session, destroys the per-engagement CA when no other
// session for that engagement is active, and is idempotent for unknown or
// already-stopped sessions. Runtime/CA cleanup failures are returned, never
// silently swallowed.
func (p *Proxy) Stop(ctx context.Context, id string) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sessions == nil {
		return nil
	}
	session, ok := p.sessions[id]
	if !ok {
		return nil
	}
	session.Status = SessionStatusStopping
	p.sessions[id] = session
	if p.Runtime != nil {
		if err := p.Runtime.Stop(ctx, id); err != nil {
			// Keep the session and per-engagement CA intact so the caller can
			// retry Stop; cleanup failures are never silently swallowed.
			session.Status = SessionStatusRunning
			p.sessions[id] = session
			return platform.Errorf(platform.CodeMITMProxyUnavailable, "lab MITM proxy runtime failed to stop")
		}
	}
	delete(p.sessions, id)
	if !p.hasEngagementSessionLocked(session.EngagementID) && p.CAs != nil {
		if err := p.CAs.Destroy(ctx, session.EngagementID); err != nil {
			return platform.Errorf(platform.CodeMITMProxyUnavailable, "per-engagement CA cleanup failed")
		}
	}
	return nil
}

func (p *Proxy) hasEngagementSessionLocked(engagementID string) bool {
	for _, session := range p.sessions {
		if session.EngagementID == engagementID {
			return true
		}
	}
	return false
}

// HasSession reports whether id is an active (running/starting) session.
func (p *Proxy) HasSession(id string) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.sessions[id]
	return ok
}

func (p *Proxy) activeSessionIDs() []string {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.sessions))
	for id := range p.sessions {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func captureURLPort(raw string) int {
	u, err := url.Parse(raw)
	if err != nil {
		return 0
	}
	scheme := strings.ToLower(u.Scheme)
	port := 80
	if scheme == "https" || scheme == "wss" {
		port = 443
	}
	if p := u.Port(); p != "" {
		var n int
		if _, err := fmt.Sscanf(p, "%d", &n); err == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	return port
}

// FilterCapture enforces the scope allowlist BEFORE capture: out-of-scope
// HTTP/WebSocket/gRPC records (including cross-host SNI) are dropped and an
// explicit scope_denied error is returned alongside the filtered capture. A
// clean in-scope capture returns nil error.
func (p *Proxy) FilterCapture(c Capture) (Capture, error) {
	out := Capture{
		EngagementID: c.EngagementID,
		CARef:        c.CARef,
		Limitations:  copyLimitations(c.Limitations),
		EvidenceIDs:  append([]string(nil), c.EvidenceIDs...),
	}
	denied := 0
	for _, rec := range c.HTTP {
		if err := p.CheckURL(rec.URL); err != nil {
			denied++
			continue
		}
		if rec.SNI != "" {
			if err := p.CheckSNI(rec.SNI, captureURLPort(rec.URL)); err != nil {
				denied++
				continue
			}
		}
		out.HTTP = append(out.HTTP, copyHTTPRecord(rec))
	}
	for _, frame := range c.WS {
		if err := p.CheckURL(frame.URL); err != nil {
			denied++
			continue
		}
		if frame.SNI != "" {
			if err := p.CheckSNI(frame.SNI, captureURLPort(frame.URL)); err != nil {
				denied++
				continue
			}
		}
		out.WS = append(out.WS, frame)
	}
	for _, call := range c.GRPC {
		if err := p.CheckURL(call.URL); err != nil {
			denied++
			continue
		}
		if call.SNI != "" {
			if err := p.CheckSNI(call.SNI, captureURLPort(call.URL)); err != nil {
				denied++
				continue
			}
		}
		out.GRPC = append(out.GRPC, copyGRPCCall(call))
	}
	if denied > 0 {
		limSeen := map[string]struct{}{}
		for _, msg := range out.Limitations {
			limSeen[msg] = struct{}{}
		}
		appendLimitation(&out.Limitations, limSeen, fmt.Sprintf("scope_filtered: %d out-of-scope record(s) dropped", denied))
		return out, platform.Errorf(platform.CodeScopeDenied, "%d capture record(s) outside approved scope were dropped", denied)
	}
	return out, nil
}
