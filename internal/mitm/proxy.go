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
	"pwnix/internal/policy"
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

	mitmCleanupTimeout = 10 * time.Second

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

type approvalProposal struct {
	class          string
	targetURL      string
	targetHost     string
	targetPort     int
	sessionID      string
	targetID       string
	appArtifactID  string
	invocationHash string
}

func mapStringField(value map[string]any, keys ...string) string {
	for _, key := range keys {
		if raw, ok := value[key]; ok {
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func mapIntField(value map[string]any, keys ...string) int {
	for _, key := range keys {
		raw, ok := value[key]
		if !ok {
			continue
		}
		switch typed := raw.(type) {
		case float64:
			if typed == float64(int(typed)) && typed >= 1 && typed <= 65535 {
				return int(typed)
			}
		case int:
			if typed >= 1 && typed <= 65535 {
				return typed
			}
		case string:
			var n int
			if _, err := fmt.Sscanf(strings.TrimSpace(typed), "%d", &n); err == nil && n >= 1 && n <= 65535 {
				return n
			}
		}
	}
	return 0
}

func parseApprovalProposal(raw string) (approvalProposal, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return approvalProposal{}, fmt.Errorf("missing proposed action")
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(trimmed), &value); err != nil {
		return approvalProposal{}, err
	}
	prop := approvalProposal{
		class:          mapStringField(value, "approval_class"),
		targetURL:      mapStringField(value, "target_url"),
		targetHost:     mapStringField(value, "target_host", "host"),
		targetPort:     mapIntField(value, "target_port", "port"),
		sessionID:      mapStringField(value, "session_id", "session_action_id"),
		targetID:       mapStringField(value, "target_id"),
		appArtifactID:  mapStringField(value, "app_artifact_id"),
		invocationHash: mapStringField(value, "invocation_hash"),
	}
	if prop.targetURL == "" || prop.sessionID == "" || prop.targetPort == 0 {
		if rawArgs, exists := value["args"]; exists {
			if args, ok := rawArgs.(map[string]any); ok {
				if prop.targetURL == "" {
					prop.targetURL = mapStringField(args, "target_url")
				}
				if prop.targetHost == "" {
					prop.targetHost = mapStringField(args, "target_host", "host")
				}
				if prop.targetPort == 0 {
					prop.targetPort = mapIntField(args, "target_port", "port")
				}
				if prop.sessionID == "" {
					prop.sessionID = mapStringField(args, "session_id", "session_action_id")
				}
				if prop.targetID == "" {
					prop.targetID = mapStringField(args, "target_id")
				}
				if prop.appArtifactID == "" {
					prop.appArtifactID = mapStringField(args, "app_artifact_id")
				}
				if prop.invocationHash == "" {
					prop.invocationHash = mapStringField(args, "invocation_hash")
				}
			}
		}
	}
	if prop.class == "" {
		if effective, ok := value["effective_policy"].(map[string]any); ok {
			prop.class = mapStringField(effective, "approval_class")
		}
	}
	if prop.class == "" {
		return approvalProposal{}, fmt.Errorf("missing approval class")
	}
	if prop.targetURL == "" && prop.targetHost == "" {
		return approvalProposal{}, fmt.Errorf("approval is not bound to a target")
	}
	return prop, nil
}

func approvalClassFromProposed(raw string) (string, error) {
	prop, err := parseApprovalProposal(raw)
	if err != nil {
		return "", err
	}
	return prop.class, nil
}

type canonicalTarget struct {
	scheme string
	host   string
	port   int
	path   string
}

func canonicalizeApprovalTarget(raw string) (canonicalTarget, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\x00\r\n") {
		return canonicalTarget{}, fmt.Errorf("invalid target")
	}
	parsed, err := scope.ParseTarget(normalizeScopeURL(raw))
	if err != nil {
		return canonicalTarget{}, fmt.Errorf("invalid target")
	}
	path := parsed.Path
	if path == "" {
		path = "/"
	}
	return canonicalTarget{scheme: parsed.Scheme, host: parsed.Host, port: parsed.Port, path: path}, nil
}

func normalizeApprovalHost(raw string) (string, int, error) {
	value := strings.TrimSpace(raw)
	if value == "" || strings.ContainsAny(value, "/\\?#@ \t\r\n\x00") {
		return "", 0, fmt.Errorf("invalid approval target host")
	}
	port := 0
	if strings.HasPrefix(value, "[") {
		// IPv6 literal, optionally bracketed with :port.
		if strings.Contains(value, "]:") {
			host, portText, err := net.SplitHostPort(value)
			if err != nil {
				return "", 0, fmt.Errorf("invalid approval target host")
			}
			if n, err := net.LookupPort("tcp", portText); err != nil || n < 1 || n > 65535 {
				return "", 0, fmt.Errorf("invalid approval target port")
			} else {
				port = n
			}
			value = host
		} else {
			value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
		}
	} else if strings.Count(value, ":") == 1 {
		host, portText, err := net.SplitHostPort(value)
		if err == nil {
			n, err := net.LookupPort("tcp", portText)
			if err != nil || n < 1 || n > 65535 {
				return "", 0, fmt.Errorf("invalid approval target port")
			}
			value = host
			port = n
		}
	}
	value = strings.ToLower(strings.TrimRight(value, "."))
	if ip := net.ParseIP(value); ip != nil {
		value = ip.String()
	}
	if value == "" {
		return "", 0, fmt.Errorf("invalid approval target host")
	}
	return value, port, nil
}

// MITMInvocationHash computes the canonical approval invocation hash binding
// one MITM session to its engagement, canonical target URL, target/artifact
// IDs and session ID. Approvals must store this hash (or it is verified
// against Approved.ProposedActionJSON["invocation_hash"]).
func MITMInvocationHash(s Session) (string, error) {
	if strings.TrimSpace(s.EngagementID) == "" || s.EngagementID != strings.TrimSpace(s.EngagementID) {
		return "", platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval requires an engagement binding")
	}
	if strings.TrimSpace(s.ID) == "" || s.ID != strings.TrimSpace(s.ID) {
		return "", platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval requires a session binding")
	}
	target, err := canonicalizeApprovalTarget(s.TargetURL)
	if err != nil {
		return "", platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval target is invalid")
	}
	payload := map[string]any{
		"approval_class":  MITMApprovalClass,
		"engagement_id":   s.EngagementID,
		"target_url":      fmt.Sprintf("%s://%s:%d%s", target.scheme, target.host, target.port, target.path),
		"target_id":       s.TargetID,
		"app_artifact_id": s.AppArtifactID,
		"session_id":      s.ID,
	}
	hash, err := policy.CanonicalApprovalHash(MITMApprovalClass, payload)
	if err != nil {
		return "", platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval hash could not be computed")
	}
	return hash, nil
}

// ComputeMITMApprovalHash is an alias for MITMInvocationHash.
func ComputeMITMApprovalHash(s Session) (string, error) { return MITMInvocationHash(s) }

func proposalMatchesSession(prop approvalProposal, s Session) error {
	sessionTarget, err := canonicalizeApprovalTarget(s.TargetURL)
	if err != nil {
		return platform.Errorf(platform.CodeApprovalRequired, "mitm_capture session target is invalid")
	}
	if prop.targetURL != "" {
		approvalTarget, err := canonicalizeApprovalTarget(prop.targetURL)
		if err != nil {
			return platform.Errorf(platform.CodeApprovalRequired, "approval target is invalid")
		}
		if approvalTarget != sessionTarget {
			return platform.Errorf(platform.CodeApprovalRequired, "approval target does not match the session target")
		}
	}
	if prop.targetHost != "" {
		host, port, err := normalizeApprovalHost(prop.targetHost)
		if err != nil {
			return platform.Errorf(platform.CodeApprovalRequired, "approval target host is invalid")
		}
		if prop.targetPort > 0 {
			port = prop.targetPort
		}
		if host != sessionTarget.host {
			return platform.Errorf(platform.CodeApprovalRequired, "approval target host does not match the session target")
		}
		if port > 0 && port != sessionTarget.port {
			return platform.Errorf(platform.CodeApprovalRequired, "approval target port does not match the session target")
		}
	}
	if prop.sessionID != "" && prop.sessionID != s.ID {
		return platform.Errorf(platform.CodeApprovalRequired, "approval session binding does not match the session")
	}
	if prop.targetID != "" && prop.targetID != s.TargetID {
		return platform.Errorf(platform.CodeApprovalRequired, "approval target id does not match the session")
	}
	if prop.appArtifactID != "" && prop.appArtifactID != s.AppArtifactID {
		return platform.Errorf(platform.CodeApprovalRequired, "approval artifact binding does not match the session")
	}
	return nil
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

func loadValidApproval(ctx context.Context, source ApprovalLookup, approvalID, engagementID string, now time.Time) (*domain.Approval, approvalProposal, error) {
	var zero approvalProposal
	if approvalID == "" || strings.TrimSpace(approvalID) != approvalID {
		return nil, zero, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture requires an approved approval id")
	}
	if engagementID == "" || strings.TrimSpace(engagementID) != engagementID {
		return nil, zero, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture requires an engagement binding")
	}
	if isNilValue(source) {
		return nil, zero, platform.Errorf(platform.CodeApprovalRequired, "approval lookup is not configured for mitm_capture")
	}
	approval, err := source.GetApproval(ctx, approvalID)
	if err != nil || approval == nil {
		return nil, zero, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval is missing or unavailable")
	}
	if approval.EngagementID != engagementID {
		return nil, zero, platform.Errorf(platform.CodeApprovalRequired, "approval does not belong to the engagement")
	}
	if approval.Status != domain.ApprovalApproved {
		return nil, zero, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval is not approved")
	}
	if !approval.ConsumedAt.IsZero() {
		return nil, zero, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval was already consumed")
	}
	if approval.ExpiresAt.IsZero() || !now.Before(approval.ExpiresAt) {
		return nil, zero, platform.Errorf(platform.CodeApprovalRequired, "mitm_capture approval is expired")
	}
	prop, err := parseApprovalProposal(approval.ProposedActionJSON)
	if err != nil || prop.class != MITMApprovalClass {
		return nil, zero, platform.Errorf(platform.CodeApprovalRequired, "approval class or target binding is invalid")
	}
	return approval, prop, nil
}

func validateApprovalForSession(ctx context.Context, source ApprovalLookup, approvalID string, s Session, now time.Time) (*domain.Approval, string, error) {
	approval, prop, err := loadValidApproval(ctx, source, approvalID, s.EngagementID, now)
	if err != nil {
		return nil, "", err
	}
	if err := proposalMatchesSession(prop, s); err != nil {
		return nil, "", err
	}
	expectedHash, err := MITMInvocationHash(s)
	if err != nil {
		return nil, "", err
	}
	if prop.invocationHash != "" && prop.invocationHash != expectedHash {
		return nil, "", platform.Errorf(platform.CodeApprovalRequired, "approval proposed invocation hash does not match the session")
	}
	if approval.InvocationHash != "" && approval.InvocationHash != expectedHash {
		return nil, "", platform.Errorf(platform.CodeApprovalRequired, "approval invocation hash does not match the session")
	}
	if _, consumerBacked := source.(ApprovalConsumer); consumerBacked {
		if approval.InvocationHash == "" {
			return nil, "", platform.Errorf(platform.CodeApprovalRequired, "consumer-backed approval is missing its invocation hash")
		}
	}
	return approval, expectedHash, nil
}

// RequireApproval validates that approvalID refers to an approved, unexpired,
// unconsumed U1 approval for engagementID whose approval class is mitm_capture
// and whose proposed action carries a target binding. Session-bound target/
// session/hash validation is performed by Start/RequireApprovalForSession.
func RequireApproval(ctx context.Context, source ApprovalLookup, approvalID, engagementID string, now time.Time) error {
	_, _, err := loadValidApproval(ctx, source, approvalID, engagementID, now)
	return err
}

// RequireApprovalForSession validates a mitm_capture approval against a
// concrete session target, session ID and canonical invocation hash.
func RequireApprovalForSession(ctx context.Context, source ApprovalLookup, approvalID string, s Session, now time.Time) error {
	_, _, err := validateApprovalForSession(ctx, source, approvalID, s, now)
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
	if err := p.validateScopeRules(); err != nil {
		return "", err
	}
	return listen, nil
}

func (p *Proxy) validateScopeRules() error {
	if p == nil || len(p.ScopeRules) == 0 {
		return platform.Errorf(platform.CodeMITMProxyUnavailable, "MITM proxy scope rules are not configured for the addon")
	}
	if _, err := scope.Compile(p.ScopeRules); err != nil {
		return platform.Errorf(platform.CodeMITMProxyUnavailable, "MITM proxy scope rules are invalid")
	}
	return nil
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
	now := p.now()
	approval, expectedApprovalHash, err := validateApprovalForSession(ctx, p.Approvals, s.ApprovalID, s, now)
	if err != nil {
		return Session{}, err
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
	if _, consumerBacked := p.Approvals.(ApprovalConsumer); consumerBacked && approval.InvocationHash == "" {
		return Session{}, platform.Errorf(platform.CodeApprovalRequired,
			"consumer-backed approval is missing its invocation hash")
	}
	p.usedApprovals[s.ApprovalID] = struct{}{}
	approvalConsumed := false
	if consumer, ok := p.Approvals.(ApprovalConsumer); ok {
		if _, err := consumer.ConsumeApproval(ctx, approval.ID, expectedApprovalHash, "mitm_capture", s.ID, now); err != nil {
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
	cleanupCtx, cancelCleanup := context.WithTimeout(context.WithoutCancel(ctx), mitmCleanupTimeout)
	defer cancelCleanup()
	if p.Runtime != nil {
		if err := p.Runtime.Stop(cleanupCtx, id); err != nil {
			// Keep the session and per-engagement CA intact so the caller can
			// retry Stop; cleanup failures are never silently swallowed.
			session.Status = SessionStatusRunning
			p.sessions[id] = session
			return platform.Errorf(platform.CodeMITMProxyUnavailable, "lab MITM proxy runtime failed to stop")
		}
	}
	if !p.hasOtherEngagementSessionLocked(id, session.EngagementID) && p.CAs != nil {
		if err := p.CAs.Destroy(cleanupCtx, session.EngagementID); err != nil {
			// Restore the session so Stop can be retried and the active CA is
			// never orphaned after a failed destroy.
			session.Status = SessionStatusRunning
			p.sessions[id] = session
			return platform.Errorf(platform.CodeMITMProxyUnavailable, "per-engagement CA cleanup failed")
		}
	}
	delete(p.sessions, id)
	return nil
}

func (p *Proxy) hasOtherEngagementSessionLocked(excludeID, engagementID string) bool {
	for id, session := range p.sessions {
		if id == excludeID || session.EngagementID != engagementID {
			continue
		}
		return true
	}
	return false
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
