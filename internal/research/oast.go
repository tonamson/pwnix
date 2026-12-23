package research

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	oastclient "pwnix/internal/oast"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// V2 U5 Task 10 — self-hosted OAST (interactsh) integration.
//
// Routing/callback policy:
//   - PWNIX_OAST_CALLBACK_MODE only supports "operator_tunnel". The
//     self-hosted interactsh listener runs on the internal dind network
//     oast-net, reachable only by the poller and attached lab replicas.
//   - Neither this code nor compose/runtime specs publish host ports for the
//     listener. External callbacks require operator-owned wildcard DNS
//     *.<PWNIX_OAST_DOMAIN> and an explicit operator tunnel/port-forward.
//   - Missing/invalid domain/mode when enabled fails closed with
//     ErrOASTNotConfigured and a research_tool_unavailable audit event; no
//     listener container is started.
//   - Per-session auth tokens are generated randomly, sealed with
//     secrets.Sealer, and stored only in oast_sessions.token_encrypted. Raw
//     tokens and interaction secrets never reach DB text, events, artifacts,
//     logs, errors, or API responses.

const (
	// DefaultOASTPollInterval is the default interaction polling interval.
	DefaultOASTPollInterval = 5 * time.Second
	// MinOASTPollInterval and MaxOASTPollInterval bound polling cadence.
	MinOASTPollInterval = time.Second
	MaxOASTPollInterval = 5 * time.Minute
	// DefaultOASTTTL is the default session lifetime (3600s / 60m).
	DefaultOASTTTL = 60 * time.Minute
	// MaxOASTTTL is the hard session TTL ceiling (14400s / 4h).
	MaxOASTTTL = 4 * time.Hour
	// DefaultOASTCallbackMode is the only supported callback routing mode.
	DefaultOASTCallbackMode = "operator_tunnel"
	// OASTNetworkName is the dedicated internal dind network for the listener.
	OASTNetworkName = "oast-net"
	// MaxOASTResponseBytes bounds one poll HTTP response (4 MiB).
	MaxOASTResponseBytes int64 = 4 << 20
	// MaxOASTRawFieldBytes bounds each stored raw request/response field.
	MaxOASTRawFieldBytes = 64 << 10
	// OASTPollHTTPTimeout bounds one poll HTTP request.
	OASTPollHTTPTimeout = 15 * time.Second
	// MaxOASTPollInteractions bounds interactions parsed from one poll.
	MaxOASTPollInteractions = 100
	// OASTSecretDir is the anonymous-volume mount used to stage the listener's
	// transient config file (token is never placed in args/env/labels).
	OASTSecretDir = "/run/oast"
	// OASTConfigPath is the in-container interactsh-server config path.
	OASTConfigPath = OASTSecretDir + "/interactsh.yaml"
)

var (
	// ErrOASTNotConfigured reports disabled/invalid OAST configuration:
	// missing or invalid domain, unsupported callback mode, missing image or
	// sealing/auth configuration. Callers must fail closed with no listener
	// container and append research_tool_unavailable.
	ErrOASTNotConfigured = errors.New("research: oast is not configured")
	// ErrOASTAuthFailed reports a sanitized poll authentication failure. The
	// response body, token and request secret are never included.
	ErrOASTAuthFailed = errors.New("research: oast authentication failed")
	// ErrOASTResponseTooLarge reports a poll response over MaxOASTResponseBytes.
	ErrOASTResponseTooLarge = errors.New("research: oast response exceeds size limit")
	// ErrOASTSessionExpired reports a poll on a session past its TTL.
	ErrOASTSessionExpired = errors.New("research: oast session expired")
	// ErrOASTSessionStopped reports a poll on a stopped/failed session.
	ErrOASTSessionStopped = errors.New("research: oast session is stopped")
)

const oastCleanupPlanJSON = `{"cleanup":"oast_listener_verified_removed","network":"oast-net"}`

// OASTProvider is the low-level self-hosted OAST listener/API transport.
// Production uses the built-in dind interactsh provider; tests may inject a
// fake provider via OASTAdapter.Provider.
type OASTProvider interface {
	Start(ctx context.Context, req StartRequest) (Endpoint, error)
	Poll(ctx context.Context, sessionID string) ([]Interaction, error)
	Stop(ctx context.Context, sessionID string) error
}

// StartRequest is the lower-level provider start request. It never carries a
// raw auth token; the adapter passes the transient token only through an
// internal context carrier to the built-in provider.
type StartRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	ApprovalID   string
	ApprovalHash string
	TTL          time.Duration
}

// Endpoint is the non-secret public view of a started OAST listener. It never
// contains the auth token or its sealed ciphertext.
type Endpoint struct {
	SessionID         string `json:"session_id"`
	CorrelationDomain string `json:"correlation_domain"`
	URL               string `json:"url"`
}

// Interaction is one raw OAST callback returned by a provider before adapter
// redaction and persistence.
type Interaction struct {
	CorrelationID string
	Protocol      string
	RemoteAddr    string
	RawRequest    []byte
	RawResponse   []byte
	ReceivedAt    time.Time
}

// OASTRequest is the adapter session-create input.
type OASTRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	ApprovalID   string
	ApprovalHash string
	TTL          time.Duration
}

// OASTConfig is the runtime configuration for the OAST adapter.
type OASTConfig struct {
	Enabled      bool
	ImageRef     string
	Domain       string
	CallbackMode string
	// PollInterval is the bounded engine poll-job cadence (validated/normalized
	// 1s..5m; Poll itself does not sleep or loop on this interval).
	PollInterval time.Duration
	DefaultTTL   time.Duration
	MaxTTL       time.Duration
	// ServerBaseURL is the fixed operator-configured internal interactsh API
	// URL (required for the built-in provider; SSRF-safe validation applies).
	ServerBaseURL string
}

// OASTAdapter implements approval-gated OAST listener lifecycle, bounded
// interaction polling, redaction, dedupe and evidence correlation.
type OASTAdapter struct {
	Store        *store.Store
	Artifacts    *artifacts.Store
	Redactor     *vault.Redactor
	Runner       SandboxRunner
	Availability *ToolAvailability
	Sealer       *secrets.Sealer
	Approvals    *ResearchApprovals
	Caps         *Caps
	Config       OASTConfig
	Now          func() time.Time

	// Provider optionally overrides the built-in dind interactsh provider.
	// When nil, Runner must implement SandboxServiceRunner and the built-in
	// provider stages the pinned listener on internal oast-net with zero host
	// port bindings.
	Provider OASTProvider

	oastMu       sync.Mutex
	oastProtocol map[string]*oastclient.ProtocolSession
}

// SandboxServiceFile is one transient secret/config file staged into the
// listener's anonymous /run/oast volume (mode 0400/0444, uid/gid 65532). The
// content is excluded from JSON/log representations and never persisted in
// artifacts or events.
type SandboxServiceFile struct {
	Path    string `json:"path"`
	Content []byte `json:"-"`
	Mode    int64  `json:"mode,omitempty"`
}

// SandboxServiceRequest describes one long-running hardened service container
// (currently the self-hosted interactsh listener). It deliberately has no
// host port fields: U5 never publishes host ports.
type SandboxServiceRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	SessionID    string
	Kind         string
	ImageRef     string
	NetworkName  string
	Args         []string
	TTL          time.Duration
	Labels       map[string]string
	SecretFiles  []SandboxServiceFile
}

// SandboxServiceRef identifies a started service container. ContainerName is
// deterministic from SessionID so cleanup works after a control-plane restart.
type SandboxServiceRef struct {
	ContainerID   string
	ContainerName string
	NetworkName   string
	SessionID     string
}

// SandboxServiceRunner is the optional persistent-container extension of
// SandboxRunner implemented by DindSandboxRunner. StopService must verify
// removal.
type SandboxServiceRunner interface {
	StartService(ctx context.Context, req SandboxServiceRequest) (SandboxServiceRef, error)
	StopService(ctx context.Context, ref SandboxServiceRef) error
}

// ValidateOASTDomain is the research-package entry point for the shared domain
// callback FQDN validator.
func ValidateOASTDomain(domainName string) error {
	return domain.ValidateOASTDomain(domainName)
}

// GenerateCorrelationID returns the deterministic safe lowercase correlation
// label for an experiment/session identifier.
func GenerateCorrelationID(experimentID string) string {
	return domain.GenerateCorrelationID(experimentID)
}

func (s *OASTAdapter) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *OASTAdapter) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func normalizeOASTConfig(cfg OASTConfig) OASTConfig {
	if strings.TrimSpace(cfg.CallbackMode) == "" {
		cfg.CallbackMode = DefaultOASTCallbackMode
	} else {
		cfg.CallbackMode = strings.ToLower(strings.TrimSpace(cfg.CallbackMode))
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultOASTPollInterval
	}
	if cfg.PollInterval < MinOASTPollInterval {
		cfg.PollInterval = MinOASTPollInterval
	}
	if cfg.PollInterval > MaxOASTPollInterval {
		cfg.PollInterval = MaxOASTPollInterval
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = DefaultOASTTTL
	}
	if cfg.MaxTTL <= 0 || cfg.MaxTTL > MaxOASTTTL {
		cfg.MaxTTL = MaxOASTTTL
	}
	if cfg.MaxTTL < time.Second {
		cfg.MaxTTL = MaxOASTTTL
	}
	if cfg.DefaultTTL > cfg.MaxTTL {
		cfg.DefaultTTL = cfg.MaxTTL
	}
	return cfg
}

func normalizeOASTTTL(reqTTL time.Duration, cfg OASTConfig) (time.Duration, error) {
	if reqTTL < 0 {
		return 0, errors.New("research: oast ttl must not be negative")
	}
	ttl := reqTTL
	if ttl == 0 {
		ttl = cfg.DefaultTTL
	}
	if ttl < time.Second {
		ttl = time.Second
	}
	if ttl > cfg.MaxTTL {
		ttl = cfg.MaxTTL
	}
	if ttl > MaxOASTTTL {
		ttl = MaxOASTTTL
	}
	return ttl, nil
}

func sanitizeOASTIDField(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("research: oast %s is required", field)
		}
		return nil
	}
	if value != strings.TrimSpace(value) || len(value) > 256 || !utf8.ValidString(value) || hasControlRune(value) {
		return fmt.Errorf("research: invalid oast %s", field)
	}
	return nil
}

func (s *OASTAdapter) appendToolUnavailable(ctx context.Context, engagementID, runID, reason string) error {
	if s == nil || s.Store == nil {
		return nil
	}
	return AppendToolUnavailableEvent(ctx, s.Store, engagementID, runID, "oast_listener", reason)
}

func (s *OASTAdapter) oastConfigError(ctx context.Context, engagementID, runID, reason string) error {
	base := fmt.Errorf("%w: %w: %s", ErrOASTNotConfigured, ErrToolUnavailable, reason)
	if s == nil || s.Store == nil {
		return base
	}
	if eventErr := s.appendToolUnavailable(ctx, engagementID, runID, reason); eventErr != nil {
		return errors.Join(base, eventErr)
	}
	return base
}

func (s *OASTAdapter) oastToolError(ctx context.Context, engagementID, runID, reason string, cause error) error {
	base := fmt.Errorf("%w: %s", ErrToolUnavailable, reason)
	if cause != nil {
		if errors.Is(cause, ErrOASTNotConfigured) || errors.Is(cause, ErrOASTAuthFailed) ||
			errors.Is(cause, ErrOASTResponseTooLarge) || errors.Is(cause, store.ErrNotFound) {
			base = errors.Join(base, cause)
		}
	}
	if s != nil && s.Store != nil {
		if eventErr := s.appendToolUnavailable(ctx, engagementID, runID, reason); eventErr != nil {
			return errors.Join(base, eventErr)
		}
	}
	return base
}

func (s *OASTAdapter) validateStartConfig(ctx context.Context, engagementID, runID string) (OASTConfig, error) {
	cfg := normalizeOASTConfig(s.Config)
	if !cfg.Enabled {
		return cfg, s.oastConfigError(ctx, engagementID, runID, "oast_disabled")
	}
	if cfg.CallbackMode != DefaultOASTCallbackMode {
		return cfg, s.oastConfigError(ctx, engagementID, runID, "oast_callback_mode_invalid")
	}
	if strings.TrimSpace(cfg.Domain) == "" {
		return cfg, s.oastConfigError(ctx, engagementID, runID, "oast_domain_missing")
	}
	if err := domain.ValidateOASTDomain(cfg.Domain); err != nil {
		return cfg, s.oastConfigError(ctx, engagementID, runID, "oast_domain_invalid")
	}
	// Fixed polling/registration URL is validated before availability probes,
	// approvals, caps or container creation. The built-in provider requires it.
	if strings.TrimSpace(cfg.ServerBaseURL) == "" {
		if s.Provider == nil {
			return cfg, s.oastConfigError(ctx, engagementID, runID, "oast_server_url_missing")
		}
	} else {
		normalized, verr := validateOASTServerBaseURL(cfg.ServerBaseURL)
		if verr != nil {
			return cfg, s.oastConfigError(ctx, engagementID, runID, "oast_server_url_invalid")
		}
		cfg.ServerBaseURL = normalized
	}
	imageRef := strings.TrimSpace(cfg.ImageRef)
	if imageRef == "" {
		return cfg, s.oastToolError(ctx, engagementID, runID, "oast_image_unset", nil)
	}
	if err := validateSandboxImageRef(imageRef); err != nil {
		return cfg, s.oastToolError(ctx, engagementID, runID, "oast_image_invalid", nil)
	}
	if s.Provider == nil && s.Runner == nil {
		return cfg, s.oastToolError(ctx, engagementID, runID, "oast_runner_unavailable", nil)
	}
	if s.Sealer == nil {
		return cfg, s.oastConfigError(ctx, engagementID, runID, "oast_sealer_unavailable")
	}
	if s.Availability == nil {
		return cfg, s.oastToolError(ctx, engagementID, runID, "oast_image_unavailable", nil)
	}
	if err := s.Availability.Require(ctx, imageRef); err != nil {
		return cfg, s.oastToolError(ctx, engagementID, runID, "oast_image_unavailable", err)
	}
	cfg.ImageRef = imageRef
	return cfg, nil
}

func (s *OASTAdapter) validateRunScope(ctx context.Context, engagementID, runID string) error {
	if runID == "" {
		return nil
	}
	run, err := s.Store.GetRun(ctx, runID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: run not found in engagement", ErrScopeDenied)
		}
		return err
	}
	if run == nil || run.EngagementID != engagementID {
		return fmt.Errorf("%w: run does not belong to engagement", ErrScopeDenied)
	}
	return nil
}

type oastApprovalBinding struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	NodeID       string `json:"node_id"`
	Domain       string `json:"domain"`
	TTLSeconds   int    `json:"ttl_seconds"`
}

type oastBlastRadius struct {
	CallbackMode  string `json:"callback_mode"`
	Network       string `json:"network"`
	TTLSeconds    int    `json:"ttl_seconds"`
	HostPortsOpen int    `json:"host_ports_open"`
}

func (s *OASTAdapter) newOASTTokenSealed() (string, []byte, error) {
	if s == nil || s.Sealer == nil {
		return "", nil, fmt.Errorf("%w: oast sealer is not configured", ErrOASTNotConfigured)
	}
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", nil, errors.New("research: generate oast auth token failed")
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sealed, err := s.Sealer.Seal([]byte(token))
	if err != nil {
		return "", nil, errors.New("research: seal oast auth token failed")
	}
	return token, append([]byte(nil), sealed...), nil
}

type oastStartContextKey struct{}

type oastStartContextValue struct {
	SessionID string
	Token     string
}

func withOASTStartContext(ctx context.Context, sessionID, token string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, oastStartContextKey{}, oastStartContextValue{SessionID: sessionID, Token: token})
}

func oastStartContextFrom(ctx context.Context) oastStartContextValue {
	if ctx == nil {
		return oastStartContextValue{}
	}
	value, _ := ctx.Value(oastStartContextKey{}).(oastStartContextValue)
	return value
}

func validateOASTEndpoint(ep Endpoint, domainName string) error {
	if strings.TrimSpace(ep.SessionID) == "" || ep.SessionID != strings.TrimSpace(ep.SessionID) ||
		len(ep.SessionID) > 256 || hasControlRune(ep.SessionID) {
		return errors.New("research: oast provider returned invalid session id")
	}
	corr := strings.TrimSpace(ep.CorrelationDomain)
	if corr == "" || corr != ep.CorrelationDomain || len(corr) > 512 {
		return errors.New("research: oast provider returned invalid correlation domain")
	}
	u, err := url.Parse(corr)
	if err != nil || strings.ToLower(u.Scheme) != "https" || u.User != nil || u.Port() != "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("research: oast correlation domain must be an https subdomain")
	}
	host := strings.ToLower(u.Hostname())
	suffix := "." + strings.ToLower(domainName)
	if !strings.HasSuffix(host, suffix) || host == strings.TrimPrefix(suffix, ".") {
		return errors.New("research: oast correlation domain must be under configured domain")
	}
	label := strings.TrimSuffix(host, suffix)
	if label == "" || strings.Contains(label, ".") || len(label) > 63 || !oastSafeLabelRE.MatchString(label) {
		return errors.New("research: oast correlation domain has invalid correlation label")
	}
	if host != u.Hostname() {
		return errors.New("research: oast correlation domain must be lowercase")
	}
	if ep.URL != "" {
		if ep.URL != strings.TrimSpace(ep.URL) || len(ep.URL) > 2048 || hasControlRune(ep.URL) {
			return errors.New("research: oast provider returned invalid server url")
		}
		uu, err := url.Parse(ep.URL)
		if err != nil || (strings.ToLower(uu.Scheme) != "http" && strings.ToLower(uu.Scheme) != "https") ||
			uu.Hostname() == "" || uu.User != nil {
			return errors.New("research: oast provider returned invalid server url")
		}
	}
	return nil
}

var oastSafeLabelRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func oastStableID(prefix string, parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(p))
	}
	return prefix + "-" + hex.EncodeToString(h.Sum(nil)[:12])
}

func oastOpaqueLabel(raw string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = 128
	}
	s := strings.ToValidUTF8(raw, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
		if b.Len() >= maxLen {
			break
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		return ""
	}
	return out
}

func sanitizeOASTPlainText(s string, maxRunes int) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r == 0 || r == 0x7f || r < 0x20 || (r >= 0x80 && r <= 0x9f) || unicode.IsControl(r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if maxRunes > 0 {
		out = truncateRunes(out, maxRunes)
	}
	return out
}

func (s *OASTAdapter) appendOASTEvent(ctx context.Context, kind string, payload any, runID, nodeID string) error {
	if s == nil || s.Store == nil {
		return errors.New("research: oast store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var runPtr *string
	if strings.TrimSpace(runID) != "" {
		r := strings.TrimSpace(runID)
		runPtr = &r
	}
	actorID := ""
	if m, ok := payload.(map[string]any); ok {
		if v, _ := m["engagement_id"].(string); v != "" {
			actorID = v
		}
	}
	if actorID == "" {
		switch p := payload.(type) {
		case oastSessionCreatedEventPayload:
			actorID = p.EngagementID
		case oastSessionStoppedEventPayload:
			actorID = p.EngagementID
		case oastInteractionEventPayload:
			actorID = p.EngagementID
		}
	}
	if actorID == "" {
		actorID = "research"
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          s.nowUTC(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     actorID,
		NodeID:      nodeID,
		PayloadJSON: string(encoded),
	})
	if err != nil {
		return fmt.Errorf("research: append %s event: %w", kind, err)
	}
	return nil
}

type oastSessionCreatedEventPayload struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
	SessionID    string `json:"session_id"`
}

type oastSessionStoppedEventPayload struct {
	EngagementID    string `json:"engagement_id"`
	RunID           string `json:"run_id,omitempty"`
	NodeID          string `json:"node_id,omitempty"`
	SessionID       string `json:"session_id"`
	CleanupActionID string `json:"cleanup_action_id"`
}

type oastInteractionEventPayload struct {
	EngagementID        string `json:"engagement_id"`
	RunID               string `json:"run_id,omitempty"`
	NodeID              string `json:"node_id,omitempty"`
	SessionID           string `json:"session_id"`
	InteractionID       string `json:"interaction_id"`
	CorrelationID       string `json:"correlation_id"`
	Protocol            string `json:"protocol"`
	ArtifactID          string `json:"artifact_id"`
	MatchedExperimentID string `json:"matched_experiment_id,omitempty"`
}

type oastCleanupCommand struct {
	Type          string `json:"type"`
	SessionID     string `json:"session_id"`
	Network       string `json:"network"`
	ContainerName string `json:"container_name"`
}

type oastCleanupAttestation struct {
	Stopped                  bool `json:"stopped"`
	ContainerRemoved         bool `json:"container_removed"`
	NetworkAttachmentRemoved bool `json:"network_attachment_removed"`
	Verified                 bool `json:"verified"`
}

func encodeCanonicalOASTJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return policy.CanonicalApprovalJSON(raw)
}

func (s *OASTAdapter) registerOASTCleanup(ctx context.Context, session *domain.OASTSession, imageRef string) (string, error) {
	if s == nil || s.Store == nil || session == nil {
		return "", errors.New("research: oast store is not configured")
	}
	now := s.nowUTC()
	command, err := json.Marshal(oastCleanupCommand{
		Type:          "oast_listener",
		SessionID:     session.ID,
		Network:       OASTNetworkName,
		ContainerName: oastContainerName(session.ID),
	})
	if err != nil {
		return "", err
	}
	action := domain.CleanupAction{
		ID:              oastStableID("cln-oast", session.ID),
		EngagementID:    session.EngagementID,
		RunID:           session.RunID,
		Kind:            domain.CleanupKindOther,
		TargetRef:       session.ID,
		CommandJSON:     string(command),
		Status:          domain.CleanupStatusPending,
		AttestationJSON: "{}",
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := s.Store.CreateCleanupAction(ctx, action); err != nil {
		return "", fmt.Errorf("research: register oast cleanup action: %w", err)
	}
	return action.ID, nil
}

func (s *OASTAdapter) completeOASTCleanup(ctx context.Context, session *domain.OASTSession) (string, error) {
	now := s.nowUTC()
	att, err := json.Marshal(oastCleanupAttestation{
		Stopped: true, ContainerRemoved: true, NetworkAttachmentRemoved: true, Verified: true,
	})
	if err != nil {
		return "", err
	}
	actionID := oastStableID("cln-oast", session.ID)
	action, getErr := s.Store.GetCleanupAction(ctx, actionID)
	if errors.Is(getErr, store.ErrNotFound) {
		command, _ := json.Marshal(oastCleanupCommand{
			Type: "oast_listener", SessionID: session.ID, Network: OASTNetworkName,
			ContainerName: oastContainerName(session.ID),
		})
		if err := s.Store.CreateCleanupAction(ctx, domain.CleanupAction{
			ID: actionID, EngagementID: session.EngagementID, RunID: session.RunID,
			Kind: domain.CleanupKindOther, TargetRef: session.ID, CommandJSON: string(command),
			Status: domain.CleanupStatusPending, AttestationJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return "", fmt.Errorf("research: create oast cleanup action: %w", err)
		}
		action = &domain.CleanupAction{ID: actionID, Status: domain.CleanupStatusPending}
	} else if getErr != nil {
		return "", fmt.Errorf("research: load oast cleanup action: %w", getErr)
	}
	switch action.Status {
	case domain.CleanupStatusDone:
		return actionID, nil
	case domain.CleanupStatusPending:
		if err := s.Store.UpdateCleanupAction(ctx, actionID, domain.CleanupStatusRunning, "", "{}"); err != nil {
			return "", fmt.Errorf("research: mark oast cleanup running: %w", err)
		}
		fallthrough
	case domain.CleanupStatusRunning:
		if err := s.Store.UpdateCleanupAction(ctx, actionID, domain.CleanupStatusDone, "", string(att)); err != nil {
			return "", fmt.Errorf("research: mark oast cleanup done: %w", err)
		}
	default:
		return "", fmt.Errorf("research: oast cleanup action is in terminal state %s", action.Status)
	}
	return actionID, nil
}

func (s *OASTAdapter) releaseOASTCap(ctx context.Context, engagementID, runID, metric string) {
	if s == nil || s.Store == nil {
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = s.Store.ReleaseCapCounter(cleanupCtx, engagementID, runID, metric, 1, s.nowUTC())
}

func (s *OASTAdapter) releaseOASTCaps(ctx context.Context, engagementID, runID string) {
	s.releaseOASTCap(ctx, engagementID, runID, domain.CapMetricSessions)
	s.releaseOASTCap(ctx, engagementID, runID, domain.CapMetricActions)
}

func (s *OASTAdapter) storeOASTProtocol(sessionID string, ps *oastclient.ProtocolSession) {
	if s == nil || sessionID == "" || ps == nil {
		return
	}
	s.oastMu.Lock()
	defer s.oastMu.Unlock()
	if s.oastProtocol == nil {
		s.oastProtocol = map[string]*oastclient.ProtocolSession{}
	}
	s.oastProtocol[sessionID] = ps
}

func (s *OASTAdapter) loadOASTProtocol(sessionID string) (*oastclient.ProtocolSession, bool) {
	if s == nil || sessionID == "" {
		return nil, false
	}
	s.oastMu.Lock()
	defer s.oastMu.Unlock()
	ps, ok := s.oastProtocol[sessionID]
	return ps, ok
}

func (s *OASTAdapter) deleteOASTProtocol(sessionID string) {
	if s == nil || sessionID == "" {
		return
	}
	s.oastMu.Lock()
	defer s.oastMu.Unlock()
	delete(s.oastProtocol, sessionID)
}

func (s *OASTAdapter) oastProvider() OASTProvider {
	if s != nil && s.Provider != nil {
		return s.Provider
	}
	return &interactshOASTProvider{adapter: s}
}

// evaluateOASTPolicy applies both the oauth_listener research action class and
// the default mapped c2_listener approval class fail-closed: any deny wins,
// and explicit c2_listener step-up/deny rules override an oast_listener
// auto_allow campaign rule. The default c2_listener step-up-class floor does
// not force approval when no c2_listener rule matches and an oast_listener
// auto_allow rule explicitly allows the lab action.
func (s *OASTAdapter) evaluateOASTPolicy(ctx context.Context, engagementID string) (policy.DecisionV2, bool, error) {
	oastDecision, err := s.Approvals.Evaluate(ctx, engagementID, "oast_listener", "high", "")
	if err != nil {
		return policy.DecisionV2{}, false, err
	}
	c2Decision, err := s.Approvals.evaluateAuxiliaryHighRisk(ctx, engagementID, "c2_listener", "")
	if err != nil {
		return policy.DecisionV2{}, false, err
	}
	if oastDecision.Decision == policy.DecisionDeny {
		return oastDecision, false, fmt.Errorf("%w: %s", ErrScopeOrPolicyDenied, sanitizeResearchEventLabel(oastDecision.Reason, 200))
	}
	if c2Decision.Decision == policy.DecisionDeny {
		return c2Decision, false, fmt.Errorf("%w: %s", ErrScopeOrPolicyDenied, sanitizeResearchEventLabel(c2Decision.Reason, 200))
	}
	needApproval := false
	switch oastDecision.Decision {
	case policy.DecisionAutoAllow:
	case policy.DecisionStepUp:
		needApproval = true
	default:
		return policy.DecisionV2{}, false, fmt.Errorf("%w: %s", ErrScopeOrPolicyDenied, sanitizeResearchEventLabel(oastDecision.Reason, 200))
	}
	// An explicit c2_listener step_up campaign rule (RuleID non-empty) always
	// requires step-up even when oast_listener is auto-allowed. A bare default
	// c2_listener step-up-class result (no matching rule) preserves the
	// documented lab oast_listener auto_allow behavior.
	if c2Decision.Decision == policy.DecisionStepUp && c2Decision.RuleID != "" {
		needApproval = true
	}
	return oastDecision, needApproval, nil
}

func addOASTStepUpApprovalClass(err error) error {
	var step *StepUpRequiredError
	if errors.As(err, &step) && step != nil {
		for _, class := range step.RequiredClasses {
			if class == "c2_listener" {
				return err
			}
		}
		step.RequiredClasses = append(step.RequiredClasses, "c2_listener")
	}
	return err
}

// CreateSession validates OAST configuration/domain/availability, evaluates
// oast_listener policy, consumes the single-use step-up research_action
// approval when required, consumes actions+sessions caps, starts the pinned
// listener on internal oast-net with zero host port bindings, seals/stores the
// per-session auth token only in oast_sessions.token_encrypted, registers a
// cleanup action, and records an IDs-only oast_session_created event. Missing
// approval returns *StepUpRequiredError with no session row or side effect.
func (s *OASTAdapter) CreateSession(ctx context.Context, req OASTRequest) (*domain.OASTSession, *Endpoint, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return nil, nil, errors.New("research: oast adapter is not configured")
	}
	engID := strings.TrimSpace(req.EngagementID)
	runID := strings.TrimSpace(req.RunID)
	nodeID := strings.TrimSpace(req.NodeID)
	if err := sanitizeOASTIDField("engagement_id", engID, true); err != nil {
		return nil, nil, err
	}
	if err := sanitizeOASTIDField("run_id", runID, false); err != nil {
		return nil, nil, err
	}
	if err := sanitizeOASTIDField("node_id", nodeID, false); err != nil {
		return nil, nil, err
	}
	cfg, err := s.validateStartConfig(ctx, engID, runID)
	if err != nil {
		return nil, nil, err
	}
	if err := s.validateRunScope(ctx, engID, runID); err != nil {
		return nil, nil, err
	}
	if s.Approvals == nil || s.Caps == nil {
		return nil, nil, errors.New("research: oast approvals/caps are not configured")
	}
	ttl, err := normalizeOASTTTL(req.TTL, cfg)
	if err != nil {
		return nil, nil, err
	}
	plannedSessionID := uuid.NewString()

	decision, needApproval, err := s.evaluateOASTPolicy(ctx, engID)
	if err != nil {
		return nil, nil, err
	}
	_ = decision
	ttlSeconds := int(ttl / time.Second)
	payload := oastApprovalBinding{
		EngagementID: engID,
		RunID:        runID,
		NodeID:       nodeID,
		Domain:       cfg.Domain,
		TTLSeconds:   ttlSeconds,
	}
	blast, err := encodeCanonicalOASTJSON(oastBlastRadius{
		CallbackMode: cfg.CallbackMode, Network: OASTNetworkName,
		TTLSeconds: ttlSeconds, HostPortsOpen: 0,
	})
	if err != nil {
		return nil, nil, err
	}
	actionReq := ResearchActionRequest{
		EngagementID:    engID,
		RunID:           runID,
		NodeID:          nodeID,
		ActionClass:     "oast_listener",
		Risk:            "high",
		Description:     "Start self-hosted OAST listener",
		Payload:         payload,
		BlastRadiusJSON: string(blast),
		CleanupPlanJSON: oastCleanupPlanJSON,
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	approvalHash := strings.TrimSpace(req.ApprovalHash)
	toolPreapproved := hasToolInvocationApproval(ctx, s.Store, engID, runID, nodeID)
	if !toolPreapproved && hasInvalidEngineApprovalMarker(ctx) {
		return nil, nil, fmt.Errorf("%w: forged or stale engine approval marker", store.ErrApprovalInvalid)
	}
	if needApproval && !toolPreapproved {
		consumed, err := s.Approvals.RequireOrConsume(ctx, actionReq, approvalID, approvalHash, "operator", "oast_session:"+plannedSessionID)
		if err != nil {
			return nil, nil, addOASTStepUpApprovalClass(err)
		}
		if consumed != nil {
			approvalID = consumed.ID
			approvalHash = consumed.InvocationHash
		}
	}

	consumedActions := false
	consumedSessions := false
	if !capsAlreadyReserved(ctx, runID, nodeID, domain.CapMetricActions) {
		if err := s.Caps.Consume(ctx, engID, runID, nodeID, domain.CapMetricActions, 1); err != nil {
			return nil, nil, err
		}
		consumedActions = true
	}
	if !capsAlreadyReserved(ctx, runID, nodeID, domain.CapMetricSessions) {
		if err := s.Caps.Consume(ctx, engID, runID, nodeID, domain.CapMetricSessions, 1); err != nil {
			if consumedActions {
				s.releaseOASTCap(ctx, engID, runID, domain.CapMetricActions)
			}
			return nil, nil, err
		}
		consumedSessions = true
	}
	releaseCreateCaps := func() {
		if consumedSessions {
			s.releaseOASTCap(ctx, engID, runID, domain.CapMetricSessions)
			consumedSessions = false
		}
		if consumedActions {
			s.releaseOASTCap(ctx, engID, runID, domain.CapMetricActions)
			consumedActions = false
		}
	}

	token, sealedToken, err := s.newOASTTokenSealed()
	if err != nil {
		releaseCreateCaps()
		return nil, nil, err
	}
	startCtx := withOASTStartContext(ctx, plannedSessionID, token)
	endpoint, err := s.oastProvider().Start(startCtx, StartRequest{
		EngagementID: engID,
		RunID:        runID,
		NodeID:       nodeID,
		ApprovalID:   approvalID,
		ApprovalHash: approvalHash,
		TTL:          ttl,
	})
	token = ""
	if err != nil {
		releaseCreateCaps()
		return nil, nil, sanitizeOASTProviderError(err)
	}
	if err := validateOASTEndpoint(endpoint, cfg.Domain); err != nil {
		_ = s.oastProvider().Stop(ctx, endpoint.SessionID)
		releaseCreateCaps()
		return nil, nil, err
	}
	now := s.nowUTC()
	corrLabel := oastCorrelationHandleFromDomain(endpoint.CorrelationDomain, cfg.Domain)
	session := &domain.OASTSession{
		ID:                endpoint.SessionID,
		EngagementID:      engID,
		RunID:             runID,
		NodeID:            nodeID,
		ServerURL:         endpoint.URL,
		ClientID:          corrLabel,
		CorrelationDomain: endpoint.CorrelationDomain,
		Status:            domain.OASTStatusRunning,
		TokenEncrypted:    sealedToken,
		TTLSeconds:        ttlSeconds,
		ExpiresAt:         now.Add(ttl),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := s.Store.CreateOASTSession(ctx, *session); err != nil {
		_ = s.oastProvider().Stop(ctx, endpoint.SessionID)
		releaseCreateCaps()
		return nil, nil, fmt.Errorf("research: create oast session: %w", err)
	}
	cleanupID, err := s.registerOASTCleanup(ctx, session, cfg.ImageRef)
	if err != nil {
		_ = s.oastProvider().Stop(ctx, endpoint.SessionID)
		_ = s.Store.UpdateOASTSession(ctx, domain.OASTSession{ID: session.ID, Status: domain.OASTStatusFailed, UpdatedAt: s.nowUTC()})
		releaseCreateCaps()
		return nil, nil, err
	}
	_ = cleanupID
	if err := s.appendOASTEvent(ctx, "oast_session_created", oastSessionCreatedEventPayload{
		EngagementID: engID, RunID: runID, NodeID: nodeID, SessionID: session.ID,
	}, runID, nodeID); err != nil {
		_ = s.oastProvider().Stop(ctx, endpoint.SessionID)
		_ = s.Store.UpdateOASTSession(ctx, domain.OASTSession{ID: session.ID, Status: domain.OASTStatusFailed, UpdatedAt: s.nowUTC()})
		releaseCreateCaps()
		return nil, nil, err
	}
	saved, err := s.Store.GetOASTSession(ctx, session.ID)
	if err != nil {
		saved = session
	}
	return saved, &endpoint, nil
}

func oastCorrelationHandleFromDomain(corrDomain, cfgDomain string) string {
	u, err := url.Parse(corrDomain)
	if err != nil {
		return ""
	}
	label := oastOpaqueLabel(strings.TrimSuffix(u.Hostname(), "."+strings.ToLower(cfgDomain)), 128)
	if len(label) >= oastclient.ProtocolCorrelationLength &&
		oastclient.ValidProtocolCorrelationID(label[:oastclient.ProtocolCorrelationLength]) {
		return label[:oastclient.ProtocolCorrelationLength]
	}
	return label
}

func sanitizeOASTProviderError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrOASTNotConfigured), errors.Is(err, ErrOASTAuthFailed),
		errors.Is(err, ErrOASTResponseTooLarge), errors.Is(err, ErrOASTSessionExpired),
		errors.Is(err, ErrOASTSessionStopped), errors.Is(err, store.ErrNotFound):
		return err
	default:
		return fmt.Errorf("%w: oast provider request failed", ErrToolUnavailable)
	}
}

type oastRedactedError struct {
	msg   string
	cause error
}

func (e *oastRedactedError) Error() string { return e.msg }
func (e *oastRedactedError) Unwrap() error { return e.cause }

func sanitizeOASTProviderErrorWithRedactor(err error, redactor *vault.Redactor) error {
	sanitized := sanitizeOASTProviderError(err)
	if sanitized == nil || redactor == nil {
		return sanitized
	}
	msg := redactor.RedactString(sanitized.Error())
	if msg == sanitized.Error() {
		return sanitized
	}
	return &oastRedactedError{msg: msg, cause: sanitized}
}

func sanitizeOASTRawBytes(raw []byte, redactor *vault.Redactor) []byte {
	if len(raw) == 0 {
		return nil
	}
	s := strings.ToValidUTF8(string(raw), "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r == 0 || r == 0x7f || r < 0x20 || (r >= 0x80 && r <= 0x9f) || unicode.IsControl(r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	out = intel.RedactSecrets(out, nil)
	if redactor != nil {
		out = redactor.RedactString(out)
	}
	out = intel.RedactSecrets(out, nil)
	if len(out) > MaxOASTRawFieldBytes {
		cut := MaxOASTRawFieldBytes
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	return []byte(out)
}

type oastRawArtifactPayload struct {
	Untrusted     bool   `json:"untrusted"`
	Protocol      string `json:"protocol"`
	CorrelationID string `json:"correlation_id"`
	RemoteAddr    string `json:"remote_addr,omitempty"`
	ReceivedAt    string `json:"received_at"`
	RawRequest    string `json:"raw_request,omitempty"`
	RawResponse   string `json:"raw_response,omitempty"`
}

func (s *OASTAdapter) matchOASTCorrelation(ctx context.Context, session *domain.OASTSession, correlationID string) (matchedID, targetCaseID string) {
	if s == nil || s.Store == nil || session == nil || correlationID == "" {
		return "", ""
	}
	var exps []domain.Experiment
	if session.RunID != "" {
		run, err := s.Store.GetRun(ctx, session.RunID)
		if err != nil || run == nil || run.EngagementID != session.EngagementID {
			// Never correlate across engagement boundaries.
			return "", ""
		}
		if list, err := s.Store.ListExperimentsByRun(ctx, session.RunID); err == nil {
			exps = list
		}
	}
	var cases []domain.CaseItem
	if session.RunID != "" {
		if list, err := s.Store.ListCaseItemsByRun(ctx, session.RunID); err == nil {
			cases = list
		}
	} else if session.EngagementID != "" {
		if list, err := s.Store.ListCaseItemsByEngagement(ctx, session.EngagementID); err == nil {
			cases = list
		}
	}
	caseMap := make(map[string]bool, len(cases))
	matchedCase := ""
	for _, item := range cases {
		caseMap[item.ID] = true
		switch item.Kind {
		case domain.CaseHypothesis, domain.CaseObservation, domain.CaseFinding, domain.CaseNote:
		default:
			continue
		}
		if item.ID == correlationID || strings.Contains(item.ContentJSON, correlationID) || strings.Contains(item.Title, correlationID) {
			if matchedCase == "" || item.Kind == domain.CaseHypothesis {
				matchedCase = item.ID
			}
		}
	}
	matchedExp := ""
	for _, exp := range exps {
		if exp.ID == correlationID || strings.Contains(exp.SetupJSON, correlationID) || strings.Contains(exp.ResultJSON, correlationID) {
			matchedExp = exp.ID
			break
		}
	}
	if matchedExp == "" && matchedCase != "" {
		for _, exp := range exps {
			if exp.HypothesisID == matchedCase {
				matchedExp = exp.ID
				break
			}
		}
	}
	if matchedCase == "" && matchedExp != "" {
		for _, exp := range exps {
			if exp.ID == matchedExp && exp.HypothesisID != "" && caseMap[exp.HypothesisID] {
				matchedCase = exp.HypothesisID
				break
			}
		}
	}
	if matchedCase != "" && !caseMap[matchedCase] {
		matchedCase = ""
	}
	if matchedCase != "" {
		targetCaseID = matchedCase
	}
	if matchedExp != "" {
		matchedID = matchedExp
	} else if matchedCase != "" {
		matchedID = matchedCase
	}
	return matchedID, targetCaseID
}

// Poll fetches interactions for a running session over the fixed
// Config.ServerBaseURL, opens the sealed token transiently for auth/redaction,
// bounds time/response/raw fields, redacts secrets, stores untrusted raw
// artifacts, dedupes via CreateOASTInteractionIfNew, correlates
// correlation_id to an experiment/hypothesis, creates evidence_for evidence,
// and appends IDs/protocol-only oast_interaction events.
func (s *OASTAdapter) Poll(ctx context.Context, sessionID string) ([]domain.OASTInteraction, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return nil, errors.New("research: oast adapter is not configured")
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil, errors.New("research: oast session_id is required")
	}
	session, err := s.Store.GetOASTSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("research: oast session not found: %w", store.ErrNotFound)
		}
		return nil, err
	}
	if session == nil {
		return nil, fmt.Errorf("research: oast session not found: %w", store.ErrNotFound)
	}
	if session.Status == domain.OASTStatusStopped || session.Status == domain.OASTStatusFailed {
		return nil, fmt.Errorf("%w: session %s", ErrOASTSessionStopped, session.ID)
	}
	if session.Status != domain.OASTStatusRunning && session.Status != domain.OASTStatusStarting {
		return nil, fmt.Errorf("research: oast session %s is not running", session.ID)
	}
	now := s.nowUTC()
	if !session.ExpiresAt.IsZero() && !now.Before(session.ExpiresAt) {
		return nil, fmt.Errorf("%w: session %s", ErrOASTSessionExpired, session.ID)
	}
	if s.Sealer == nil {
		return nil, fmt.Errorf("%w: oast sealer is not configured", ErrOASTNotConfigured)
	}
	if len(session.TokenEncrypted) == 0 {
		return nil, fmt.Errorf("%w: oast session token missing", ErrOASTAuthFailed)
	}
	tokenBytes, err := s.Sealer.Open(session.TokenEncrypted)
	if err != nil || len(tokenBytes) == 0 {
		return nil, fmt.Errorf("%w: oast session token unavailable", ErrOASTAuthFailed)
	}
	rawToken := string(tokenBytes)
	redactor := s.redactor().Clone()
	redactor.AddSecret(rawToken)
	// The per-session interactsh poll secret-key is also a credential sent to
	// /poll. Register it with the interaction redactor before any provider
	// response/error is sanitized or persisted.
	if protocolSession, ok := s.loadOASTProtocol(session.ID); ok && protocolSession != nil {
		redactor.AddSecret(protocolSession.SecretKey)
	}
	rawInteractions, err := s.oastProvider().Poll(ctx, session.ID)
	if err != nil {
		return nil, sanitizeOASTProviderErrorWithRedactor(err, redactor)
	}
	if len(rawInteractions) > MaxOASTPollInteractions {
		rawInteractions = rawInteractions[:MaxOASTPollInteractions]
	}
	existing, err := s.Store.ListOASTInteractionsBySession(ctx, session.ID)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(existing))
	for _, in := range existing {
		seen[in.CorrelationID+"\x00"+in.RawSHA256] = true
	}
	matchCache := map[string][2]string{}
	for _, raw := range rawInteractions {
		correlationID := oastOpaqueLabel(redactor.RedactString(raw.CorrelationID), 128)
		if correlationID == "" {
			continue
		}
		protocol := sanitizeOASTPlainText(redactor.RedactString(raw.Protocol), 32)
		if protocol == "" {
			protocol = "unknown"
		}
		remoteAddr := sanitizeOASTPlainText(redactor.RedactString(raw.RemoteAddr), 128)
		rawReq := sanitizeOASTRawBytes(raw.RawRequest, redactor)
		rawResp := sanitizeOASTRawBytes(raw.RawResponse, redactor)
		receivedAt := raw.ReceivedAt.UTC()
		receivedAtText := ""
		if !receivedAt.IsZero() {
			receivedAtText = receivedAt.Format(time.RFC3339Nano)
		}
		// Missing timestamps use a deterministic empty value in the hashed
		// payload so repeated timestamp-less polls dedupe by raw sha256
		// instead of minting a new artifact on every poll.
		payloadBytes, err := json.Marshal(oastRawArtifactPayload{
			Untrusted:     true,
			Protocol:      protocol,
			CorrelationID: correlationID,
			RemoteAddr:    remoteAddr,
			ReceivedAt:    receivedAtText,
			RawRequest:    string(rawReq),
			RawResponse:   string(rawResp),
		})
		if err != nil {
			return nil, err
		}
		sha := sha256.Sum256(payloadBytes)
		rawSHA := hex.EncodeToString(sha[:])
		dedupeKey := correlationID + "\x00" + rawSHA
		if seen[dedupeKey] {
			continue
		}
		seen[dedupeKey] = true
		matchedID, targetCaseID := "", ""
		if cached, ok := matchCache[correlationID]; ok {
			matchedID, targetCaseID = cached[0], cached[1]
		} else {
			matchedID, targetCaseID = s.matchOASTCorrelation(ctx, session, correlationID)
			matchCache[correlationID] = [2]string{matchedID, targetCaseID}
		}
		artifact, err := s.Artifacts.Put(ctx, session.RunID, "oast:"+session.ID+":"+correlationID,
			domain.ArtifactUntrusted, "application/json", payloadBytes)
		if err != nil {
			return nil, errors.New("research: store oast interaction artifact failed")
		}
		evidenceID := oastStableID("ev-oast", session.ID, correlationID, rawSHA)
		evidenceProv, _ := json.Marshal(map[string]any{
			"session_id":     session.ID,
			"correlation_id": correlationID,
			"protocol":       protocol,
			"raw_sha256":     rawSHA,
			"artifact_id":    artifact.ID,
			"received_at":    receivedAtText,
		})
		ev := domain.Evidence{
			ID:             evidenceID,
			EngagementID:   session.EngagementID,
			RunID:          session.RunID,
			Kind:           domain.EvidenceKindArtifact,
			Title:          truncateRunes("OAST "+protocol+" interaction", 240),
			ArtifactID:     artifact.ID,
			SHA256:         artifact.SHA256,
			ProvenanceJSON: string(evidenceProv),
			Trust:          domain.EvidenceTrustUntrusted,
			Citation:       "oast:" + session.ID,
			CreatedAt:      s.nowUTC(),
		}
		if err := s.Store.CreateEvidence(ctx, ev); err != nil && !errors.Is(err, store.ErrConflict) {
			return nil, fmt.Errorf("research: create oast evidence: %w", err)
		}
		if targetCaseID != "" && session.RunID != "" {
			evidenceCaseID := oastStableID("case-oast", session.ID, correlationID, rawSHA)
			content, _ := json.Marshal(map[string]any{
				"artifact_id":    artifact.ID,
				"raw_sha256":     rawSHA,
				"session_id":     session.ID,
				"correlation_id": correlationID,
				"protocol":       protocol,
				"evidence_id":    evidenceID,
				"untrusted":      true,
			})
			artifactRefs, _ := json.Marshal([]string{artifact.ID})
			caseItem := domain.CaseItem{
				ID:               evidenceCaseID,
				RunID:            session.RunID,
				Kind:             domain.CaseObservation,
				Trust:            domain.CaseTrustUntrusted,
				Status:           domain.CaseStatusOpen,
				Title:            truncateRunes("OAST "+protocol+" interaction", 240),
				ContentJSON:      string(content),
				ProvenanceAgent:  "research:oast",
				ProvenanceNode:   session.NodeID,
				ProvenanceSource: "oast:" + session.ID,
				ArtifactRefsJSON: string(artifactRefs),
				CreatedAt:        s.nowUTC(),
				UpdatedAt:        s.nowUTC(),
			}
			if err := s.Store.CreateCaseItem(ctx, caseItem); err != nil && !errors.Is(err, store.ErrConflict) {
				return nil, fmt.Errorf("research: create oast evidence case item: %w", err)
			}
			link := domain.CaseLink{
				ID:         oastStableID("link-oast", evidenceCaseID, targetCaseID),
				FromCaseID: evidenceCaseID,
				ToCaseID:   targetCaseID,
				Kind:       domain.CaseLinkEvidenceFor,
				CreatedAt:  s.nowUTC(),
			}
			if err := s.Store.CreateCaseLink(ctx, link); err != nil && !errors.Is(err, store.ErrConflict) {
				return nil, fmt.Errorf("research: create oast evidence link: %w", err)
			}
		}
		interaction := domain.OASTInteraction{
			ID:                  oastStableID("int-oast", session.ID, correlationID, rawSHA),
			SessionID:           session.ID,
			CorrelationID:       correlationID,
			Protocol:            protocol,
			RemoteAddr:          remoteAddr,
			RawArtifactID:       artifact.ID,
			RawSHA256:           rawSHA,
			MatchedExperimentID: matchedID,
			CreatedAt:           s.nowUTC(),
		}
		createdInteraction, created, err := s.Store.CreateOASTInteractionIfNew(ctx, interaction)
		if err != nil {
			return nil, fmt.Errorf("research: persist oast interaction: %w", err)
		}
		if !created {
			continue
		}
		evPayload := oastInteractionEventPayload{
			EngagementID:        session.EngagementID,
			RunID:               session.RunID,
			NodeID:              session.NodeID,
			SessionID:           session.ID,
			InteractionID:       createdInteraction.ID,
			CorrelationID:       correlationID,
			Protocol:            protocol,
			ArtifactID:          artifact.ID,
			MatchedExperimentID: matchedID,
		}
		if err := s.appendOASTEvent(ctx, "oast_interaction", evPayload, session.RunID, session.NodeID); err != nil {
			return nil, err
		}
	}
	out, err := s.Store.ListOASTInteractionsBySession(ctx, session.ID)
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []domain.OASTInteraction{}
	}
	return out, nil
}

// Stop stops and verifies removal of the listener container, completes the
// registered cleanup action with a verified attestation, marks the session
// stopped, and appends an IDs-only oast_session_stopped event. Repeated calls
// are idempotent and do not duplicate events.
func (s *OASTAdapter) Stop(ctx context.Context, sessionID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return errors.New("research: oast adapter is not configured")
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return errors.New("research: oast session_id is required")
	}
	session, err := s.Store.GetOASTSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("research: oast session not found: %w", store.ErrNotFound)
		}
		return err
	}
	if session == nil {
		return fmt.Errorf("research: oast session not found: %w", store.ErrNotFound)
	}
	if session.Status == domain.OASTStatusStopped || session.Status == domain.OASTStatusFailed {
		return nil
	}
	if err := s.oastProvider().Stop(ctx, session.ID); err != nil {
		return sanitizeOASTProviderError(err)
	}
	cleanupID, err := s.completeOASTCleanup(ctx, session)
	if err != nil {
		return err
	}
	if err := s.Store.UpdateOASTSession(ctx, domain.OASTSession{
		ID: session.ID, Status: domain.OASTStatusStopped, UpdatedAt: s.nowUTC(),
	}); err != nil {
		return fmt.Errorf("research: mark oast session stopped: %w", err)
	}
	if err := s.appendOASTEvent(ctx, "oast_session_stopped", oastSessionStoppedEventPayload{
		EngagementID:    session.EngagementID,
		RunID:           session.RunID,
		NodeID:          session.NodeID,
		SessionID:       session.ID,
		CleanupActionID: cleanupID,
	}, session.RunID, session.NodeID); err != nil {
		return err
	}
	return nil
}

// --- Built-in dind interactsh provider -------------------------------------

type interactshOASTProvider struct {
	adapter *OASTAdapter
}

func oastContainerName(sessionID string) string {
	sum := sha256.Sum256([]byte("pwnix-oast-container:v1:" + sessionID))
	return "pwnix-oast-" + hex.EncodeToString(sum[:8])
}

func (p *interactshOASTProvider) runner() (SandboxServiceRunner, error) {
	if p == nil || p.adapter == nil || p.adapter.Runner == nil {
		return nil, fmt.Errorf("%w: oast sandbox runner is not configured", ErrToolUnavailable)
	}
	sr, ok := p.adapter.Runner.(SandboxServiceRunner)
	if !ok {
		return nil, fmt.Errorf("%w: sandbox runner does not support persistent listener services", ErrToolUnavailable)
	}
	return sr, nil
}

func oastInteractshServerArgs(domainName string) []string {
	// Pinned interactsh-server v1.4.1 flags: high unprivileged ports,
	// non-routable IP placeholder (avoids startup public-IP network lookup),
	// internal-only bind, ACME/update checks disabled, and config file mounted
	// from the anonymous secret volume. The token itself is never in argv.
	return []string{
		"-config", OASTConfigPath,
		"-domain", domainName,
		"-ip", "127.0.0.1",
		"-listen-ip", "0.0.0.0",
		"-dns-port", "5353",
		"-http-port", "8080",
		"-https-port", "8443",
		"-smtp-port", "2525",
		"-smtps-port", "5870",
		"-smtp-autotls-port", "4650",
		"-ldap-port", "1389",
		"-skip-acme",
		"-disable-update-check",
		"-no-eviction",
	}
}

func oastServerTokenConfigYAML(token string) []byte {
	// goflags config YAML accepts top-level long-flag keys. Token is the only
	// secret; it is uploaded into the anonymous /run/oast config volume with
	// mode 0400 owned by 65532 and removed with the container volume.
	return []byte("token: \"" + token + "\"\n")
}

func (p *interactshOASTProvider) Start(ctx context.Context, req StartRequest) (Endpoint, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s := p.adapter
	if s == nil {
		return Endpoint{}, fmt.Errorf("%w: oast adapter is not configured", ErrOASTNotConfigured)
	}
	cfg := normalizeOASTConfig(s.Config)
	if !cfg.Enabled || cfg.CallbackMode != DefaultOASTCallbackMode || domain.ValidateOASTDomain(cfg.Domain) != nil {
		return Endpoint{}, fmt.Errorf("%w: invalid oast configuration", ErrOASTNotConfigured)
	}
	if err := validateSandboxImageRef(cfg.ImageRef); err != nil {
		return Endpoint{}, err
	}
	baseURL, err := validateOASTServerBaseURL(cfg.ServerBaseURL)
	if err != nil {
		return Endpoint{}, fmt.Errorf("%w: invalid oast server base url", ErrOASTNotConfigured)
	}
	sr, err := p.runner()
	if err != nil {
		return Endpoint{}, err
	}
	startCtx := oastStartContextFrom(ctx)
	sessionID := strings.TrimSpace(startCtx.SessionID)
	if sessionID == "" {
		sessionID = uuid.NewString()
	}
	token := strings.TrimSpace(startCtx.Token)
	if token == "" {
		return Endpoint{}, fmt.Errorf("%w: oast auth token unavailable for listener", ErrOASTAuthFailed)
	}
	protocol, err := oastclient.NewProtocolSession()
	if err != nil {
		return Endpoint{}, fmt.Errorf("%w: oast protocol session unavailable", ErrToolUnavailable)
	}
	correlationDomain := "https://" + protocol.CallbackHost(cfg.Domain)
	ttl, err := normalizeOASTTTL(req.TTL, cfg)
	if err != nil {
		return Endpoint{}, err
	}
	labels := map[string]string{
		"research.kind":          "oast_listener",
		"research.session_id":    sessionID,
		"research.callback_mode": DefaultOASTCallbackMode,
	}
	ref, err := sr.StartService(ctx, SandboxServiceRequest{
		EngagementID: req.EngagementID,
		RunID:        req.RunID,
		NodeID:       req.NodeID,
		SessionID:    sessionID,
		Kind:         "oast_listener",
		ImageRef:     cfg.ImageRef,
		NetworkName:  OASTNetworkName,
		Args:         oastInteractshServerArgs(cfg.Domain),
		TTL:          ttl,
		Labels:       labels,
		SecretFiles: []SandboxServiceFile{{
			Path:    "interactsh.yaml",
			Content: oastServerTokenConfigYAML(token),
			Mode:    0o400,
		}},
	})
	if err != nil {
		p.adapter.deleteOASTProtocol(sessionID)
		return Endpoint{}, sanitizeOASTProviderError(err)
	}
	if err := p.registerProtocol(ctx, baseURL, token, protocol); err != nil {
		_ = sr.StopService(ctx, ref)
		p.adapter.deleteOASTProtocol(sessionID)
		return Endpoint{}, err
	}
	p.adapter.storeOASTProtocol(sessionID, protocol)
	return Endpoint{SessionID: sessionID, CorrelationDomain: correlationDomain, URL: baseURL}, nil
}

func (p *interactshOASTProvider) registerProtocol(ctx context.Context, baseURL, token string, protocol *oastclient.ProtocolSession) error {
	if protocol == nil {
		return fmt.Errorf("%w: oast protocol session unavailable", ErrToolUnavailable)
	}
	body, err := protocol.RegisterJSON()
	if err != nil {
		return fmt.Errorf("%w: oast callback registration encode failed", ErrToolUnavailable)
	}
	client, err := newOASTHTTPClientForBase(baseURL)
	if err != nil {
		return fmt.Errorf("%w: oast callback registration client unavailable", ErrOASTNotConfigured)
	}
	var lastErr error
	for attempt := 0; attempt < 20; attempt++ {
		respBody, status, reqErr := oastProtocolHTTPRequest(ctx, client, http.MethodPost, baseURL, "/register", nil, body, token)
		if reqErr != nil {
			if errors.Is(reqErr, ErrOASTResponseTooLarge) {
				return reqErr
			}
			lastErr = fmt.Errorf("%w: oast callback registration request failed", ErrToolUnavailable)
			if attempt == 19 {
				break
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("%w: oast callback registration request failed", ErrToolUnavailable)
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return fmt.Errorf("%w: oast callback registration rejected (http %d)", ErrOASTAuthFailed, status)
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("%w: oast callback registration failed (http %d)", ErrToolUnavailable, status)
		}
		if err := oastclient.ValidateProtocolRegisterResponse(respBody); err != nil {
			return fmt.Errorf("%w: oast callback registration response rejected", ErrToolUnavailable)
		}
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("%w: oast callback registration failed", ErrToolUnavailable)
	}
	return lastErr
}

func (p *interactshOASTProvider) Poll(ctx context.Context, sessionID string) ([]Interaction, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s := p.adapter
	if s == nil || s.Store == nil || s.Sealer == nil {
		return nil, fmt.Errorf("%w: oast poll is not configured", ErrOASTNotConfigured)
	}
	session, err := s.Store.GetOASTSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("research: oast session not found: %w", store.ErrNotFound)
		}
		return nil, err
	}
	if session == nil || len(session.TokenEncrypted) == 0 {
		return nil, fmt.Errorf("%w: oast session token missing", ErrOASTAuthFailed)
	}
	tokenBytes, err := s.Sealer.Open(session.TokenEncrypted)
	if err != nil || len(tokenBytes) == 0 {
		return nil, fmt.Errorf("%w: oast session token unavailable", ErrOASTAuthFailed)
	}
	cfg := normalizeOASTConfig(s.Config)
	baseURL, err := validateOASTServerBaseURL(cfg.ServerBaseURL)
	if err != nil {
		return nil, fmt.Errorf("%w: oast server base url unavailable", ErrOASTNotConfigured)
	}
	protocol, ok := s.loadOASTProtocol(sessionID)
	if !ok || protocol == nil {
		return nil, fmt.Errorf("%w: oast protocol state unavailable", ErrOASTNotConfigured)
	}
	client, err := newOASTHTTPClientForBase(baseURL)
	if err != nil {
		return nil, fmt.Errorf("%w: oast poll client unavailable", ErrOASTNotConfigured)
	}
	respBody, status, reqErr := oastProtocolHTTPRequest(ctx, client, http.MethodGet, baseURL, "/poll", protocol.PollQuery(), nil, string(tokenBytes))
	if reqErr != nil {
		if errors.Is(reqErr, ErrOASTResponseTooLarge) {
			return nil, reqErr
		}
		return nil, fmt.Errorf("%w: oast poll request failed", ErrToolUnavailable)
	}
	if status != http.StatusOK {
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return nil, fmt.Errorf("%w: poll rejected (http %d)", ErrOASTAuthFailed, status)
		}
		return nil, fmt.Errorf("%w: poll rejected (http %d)", ErrToolUnavailable, status)
	}
	parsed, derr := protocol.DecodeProtocolPollResponse(respBody)
	if derr != nil {
		if errors.Is(derr, oastclient.ErrUnavailable) {
			return nil, fmt.Errorf("%w: oast poll response invalid", ErrToolUnavailable)
		}
		return nil, fmt.Errorf("%w: oast poll response decode failed", ErrToolUnavailable)
	}
	out := make([]Interaction, 0, len(parsed))
	for _, item := range parsed {
		var receivedAt time.Time
		if item.Timestamp != "" {
			if t, perr := time.Parse(time.RFC3339Nano, item.Timestamp); perr == nil {
				receivedAt = t.UTC()
			} else if t, perr := time.Parse(time.RFC3339, item.Timestamp); perr == nil {
				receivedAt = t.UTC()
			}
		}
		out = append(out, Interaction{
			CorrelationID: protocol.CorrelationID,
			Protocol:      item.Protocol,
			RemoteAddr:    item.RemoteAddress,
			RawRequest:    []byte(item.RawRequest),
			RawResponse:   []byte(item.RawResponse),
			ReceivedAt:    receivedAt,
		})
	}
	return out, nil
}

func (p *interactshOASTProvider) Stop(ctx context.Context, sessionID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil || p.adapter == nil {
		return fmt.Errorf("%w: oast adapter is not configured", ErrOASTNotConfigured)
	}
	p.adapter.deleteOASTProtocol(sessionID)
	sr, err := p.runner()
	if err != nil {
		return err
	}
	ref := SandboxServiceRef{
		SessionID:     sessionID,
		ContainerName: oastContainerName(sessionID),
		NetworkName:   OASTNetworkName,
	}
	if err := sr.StopService(ctx, ref); err != nil {
		return sanitizeOASTProviderError(err)
	}
	return nil
}

func oastProtocolHTTPRequest(ctx context.Context, client *http.Client, method, baseURL, endpoint string, query url.Values, body []byte, token string) ([]byte, int, error) {
	requestCtx, cancel := context.WithTimeout(ctx, OASTPollHTTPTimeout)
	defer cancel()
	target := baseURL + endpoint
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(requestCtx, method, target, reader)
	if err != nil {
		return nil, 0, errors.New("oast request build failed")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, errors.New("oast request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		return nil, resp.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxOASTResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, errors.New("oast response read failed")
	}
	if int64(len(data)) > MaxOASTResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("%w: > %d bytes", ErrOASTResponseTooLarge, MaxOASTResponseBytes)
	}
	return data, resp.StatusCode, nil
}

func newOASTHTTPClientForBase(baseURL string) (*http.Client, error) {
	normalized, err := validateOASTServerBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(normalized)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("oast server base url is invalid")
	}
	scheme := strings.ToLower(u.Scheme)
	expectedHost := strings.ToLower(u.Hostname())
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:               nil,
		TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives:   true,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, errors.New("oast dial address invalid")
			}
			if !strings.EqualFold(host, expectedHost) {
				return nil, errors.New("oast dial host mismatch")
			}
			addrs, resolveErr := resolveOASTServerHost(dctx, expectedHost, scheme)
			if resolveErr != nil {
				return nil, resolveErr
			}
			var lastErr error
			for _, ip := range addrs {
				conn, derr := dialer.DialContext(dctx, network, net.JoinHostPort(ip.String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			if lastErr == nil {
				lastErr = errors.New("oast dial failed")
			}
			return nil, errors.New("oast dial failed")
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   OASTPollHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

var oastServerHostLabelRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func oastDangerousAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	if addr == netip.MustParseAddr("169.254.169.254") || addr == netip.MustParseAddr("fd00:ec2::254") {
		return true
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	if addr.Is4() {
		a4 := addr.As4()
		if a4[0] == 0 || addr == netip.MustParseAddr("255.255.255.255") {
			return true
		}
		for _, prefix := range []netip.Prefix{
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("192.0.0.0/24"),
			netip.MustParsePrefix("198.18.0.0/15"),
			netip.MustParsePrefix("240.0.0.0/4"),
		} {
			if prefix.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// oastInternalConfiguredHost reports whether host is an explicit internal/lab
// host form for which private or loopback addresses are permitted. Public
// hostnames resolving to private/loopback addresses are rejected.
func oastInternalConfiguredHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range []string{".localhost", ".local", ".lan", ".test", ".home.arpa"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

func validateOASTResolvedIP(host, scheme string, ip netip.Addr) error {
	ip = ip.Unmap()
	if oastDangerousAddr(ip) {
		return errors.New("oast server address is not allowed")
	}
	if ip.IsPrivate() || ip.IsLoopback() {
		if !oastInternalConfiguredHost(host) {
			return errors.New("oast server host resolves to private/loopback address")
		}
		return nil
	}
	if !ip.IsGlobalUnicast() {
		return errors.New("oast server address is not allowed")
	}
	if strings.EqualFold(scheme, "http") && !oastInternalConfiguredHost(host) {
		return errors.New("oast server http requires internal host")
	}
	return nil
}

func resolveOASTServerHost(ctx context.Context, host, scheme string) ([]netip.Addr, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return nil, errors.New("oast server host is required")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if verr := validateOASTResolvedIP(host, scheme, ip); verr != nil {
			return nil, verr
		}
		return []netip.Addr{ip.Unmap()}, nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return nil, errors.New("oast server host resolution failed")
	}
	seen := map[netip.Addr]bool{}
	out := make([]netip.Addr, 0, len(addrs))
	for _, ip := range addrs {
		ip = ip.Unmap()
		if seen[ip] {
			continue
		}
		if verr := validateOASTResolvedIP(host, scheme, ip); verr != nil {
			return nil, verr
		}
		seen[ip] = true
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, errors.New("oast server host resolution failed")
	}
	return out, nil
}

func validateOASTServerBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed != raw || len(trimmed) > 2048 {
		return "", errors.New("oast server base url is required")
	}
	if hasControlRune(trimmed) || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", errors.New("oast server base url contains invalid characters")
	}
	if strings.Contains(trimmed, "..") || strings.Contains(trimmed, "\\") {
		return "", errors.New("oast server base url must not contain traversal")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return "", errors.New("oast server base url is invalid")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", errors.New("oast server base url scheme must be http or https")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("oast server base url must not include userinfo, query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("oast server base url must not include a path")
	}
	if u.EscapedPath() != "" && u.EscapedPath() != "/" {
		return "", errors.New("oast server base url must not include an encoded path")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.HasSuffix(host, ".") || strings.Contains(host, "%") {
		return "", errors.New("oast server base url host is invalid")
	}
	port := u.Port()
	if port != "" {
		p, perr := strconv.Atoi(port)
		if perr != nil || p < 1 || p > 65535 {
			return "", errors.New("oast server base url port is invalid")
		}
	}
	if ip, ierr := netip.ParseAddr(host); ierr == nil {
		if verr := validateOASTResolvedIP(host, scheme, ip); verr != nil {
			return "", verr
		}
		host = ip.Unmap().String()
	} else {
		if len(host) > 253 {
			return "", errors.New("oast server base url host is invalid")
		}
		for _, label := range strings.Split(host, ".") {
			if label == "" || !oastServerHostLabelRE.MatchString(label) {
				return "", errors.New("oast server base url host is invalid")
			}
		}
		switch host {
		case "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal":
			return "", errors.New("oast server base url metadata host is not allowed")
		}
		if strings.HasSuffix(host, ".internal") || strings.Contains(host, "metadata.") {
			return "", errors.New("oast server base url host is not allowed")
		}
		if scheme == "http" && !oastInternalConfiguredHost(host) {
			return "", errors.New("oast server base url http requires internal host")
		}
	}
	hostPort := host
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	normalized := scheme + "://" + hostPort
	if _, err := url.Parse(normalized); err != nil {
		return "", errors.New("oast server base url is invalid")
	}
	return normalized, nil
}

// --- DindSandboxRunner persistent service extension -----------------------

func ensureInternalOASTNetwork(ctx context.Context, engine *dind.Client) error {
	info, found, err := engine.NetworkInspectInfo(ctx, OASTNetworkName)
	if err != nil {
		return errors.New("research: inspect oast network failed")
	}
	if found {
		if !info.Internal {
			return errors.New("research: oast-net network must be internal")
		}
		return nil
	}
	_, err = engine.NetworkCreateWithOptions(ctx, dind.NetworkCreateOptions{
		Name:     OASTNetworkName,
		Driver:   "bridge",
		Internal: true,
		Labels: map[string]string{
			"rt.oast_network": "true",
			"rt.isolation":    "internal-no-egress",
		},
		Options: map[string]string{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
			"com.docker.network.bridge.gateway_mode_ipv4":    "none",
			"com.docker.network.bridge.gateway_mode_ipv6":    "none",
		},
	})
	if err != nil {
		return errors.New("research: create internal oast network failed")
	}
	info, found, err = engine.NetworkInspectInfo(ctx, OASTNetworkName)
	if err != nil || !found || !info.Internal {
		return errors.New("research: verify internal oast network failed")
	}
	return nil
}

func validateOASTServiceArgs(args []string) error {
	if len(args) > 64 {
		return errors.New("research: too many oast service args")
	}
	for _, arg := range args {
		if !utf8.ValidString(arg) || hasControlRune(arg) || hasShellMetacharacters(arg) {
			return errors.New("research: unsafe oast service argument")
		}
		if looksLikeSecret(arg) {
			return errors.New("research: oast service args must not contain secrets")
		}
	}
	if len(args) > 0 && isShellBinary(args[0]) {
		return errors.New("research: shell interpreters are not allowed for oast service")
	}
	return nil
}

func validateOASTServiceSecretFiles(files []SandboxServiceFile) ([]dind.TarFile, error) {
	if len(files) > 8 {
		return nil, errors.New("research: too many oast service secret files")
	}
	seen := map[string]bool{}
	tarFiles := make([]dind.TarFile, 0, len(files))
	for _, f := range files {
		if f.Path == "" || len(f.Path) > 128 || f.Path != strings.TrimSpace(f.Path) ||
			hasControlRune(f.Path) || strings.ContainsAny(f.Path, "/\\") ||
			strings.Contains(f.Path, "..") || f.Path == "." {
			return nil, errors.New("research: invalid oast service secret file path")
		}
		if seen[f.Path] {
			return nil, errors.New("research: duplicate oast service secret file path")
		}
		seen[f.Path] = true
		if f.Mode != 0o400 && f.Mode != 0o444 {
			return nil, errors.New("research: oast service secret file mode must be 0400 or 0444")
		}
		if len(f.Content) == 0 || len(f.Content) > 64<<10 {
			return nil, errors.New("research: oast service secret file content is empty or too large")
		}
		tarFiles = append(tarFiles, dind.TarFile{
			Name: f.Path,
			Data: append([]byte(nil), f.Content...),
			Mode: f.Mode,
			UID:  sandboxFileUID,
			GID:  sandboxFileGID,
		})
	}
	return tarFiles, nil
}

// StartService creates and starts a hardened long-running listener container
// on the internal oast-net network. It deliberately has zero host port
// bindings (PortBindings/ExposedPorts are never set), no secret environment,
// read-only rootfs, non-root user, CapDrop ALL and no-new-privileges.
func (r *DindSandboxRunner) StartService(ctx context.Context, req SandboxServiceRequest) (SandboxServiceRef, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	engine, err := r.engine()
	if err != nil {
		return SandboxServiceRef{}, err
	}
	if err := validateSandboxID("engagement id", req.EngagementID, true); err != nil {
		return SandboxServiceRef{}, err
	}
	if err := validateSandboxID("run id", req.RunID, false); err != nil {
		return SandboxServiceRef{}, err
	}
	if err := validateSandboxID("node id", req.NodeID, false); err != nil {
		return SandboxServiceRef{}, err
	}
	if err := validateSandboxID("session id", req.SessionID, true); err != nil {
		return SandboxServiceRef{}, err
	}
	if req.Kind != "oast_listener" {
		return SandboxServiceRef{}, errors.New("research: unsupported sandbox service kind")
	}
	if err := validateSandboxImageRef(req.ImageRef); err != nil {
		return SandboxServiceRef{}, err
	}
	if strings.TrimSpace(req.NetworkName) != OASTNetworkName {
		return SandboxServiceRef{}, errors.New("research: oast listener must use internal oast-net network")
	}
	if err := validateOASTServiceArgs(req.Args); err != nil {
		return SandboxServiceRef{}, err
	}
	labels := make(map[string]string, len(req.Labels)+6)
	for key, value := range req.Labels {
		if strings.TrimSpace(key) == "" || key != strings.TrimSpace(key) || len(key) > 256 || hasControlRune(key) {
			return SandboxServiceRef{}, errors.New("research: invalid oast service label key")
		}
		if strings.HasPrefix(key, "rt.") {
			return SandboxServiceRef{}, errors.New("research: reserved rt. label prefix")
		}
		if len(value) > 4096 || !utf8.ValidString(value) || hasControlRune(value) || looksLikeSecret(key+"="+value) {
			return SandboxServiceRef{}, errors.New("research: invalid oast service label value")
		}
		labels[key] = value
	}
	labels["rt.engagement"] = req.EngagementID
	labels["rt.run"] = req.RunID
	labels["rt.node"] = req.NodeID
	labels["rt.session"] = req.SessionID
	labels["rt.kind"] = string(runtime.KindSession)
	if err := ensureInternalOASTNetwork(ctx, engine); err != nil {
		return SandboxServiceRef{}, fmt.Errorf("%w: %s", ErrToolUnavailable, "oast_network_unavailable")
	}
	if req.TTL < 0 {
		return SandboxServiceRef{}, errors.New("research: oast service ttl must not be negative")
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = DefaultOASTTTL
	}
	if ttl < time.Second {
		ttl = time.Second
	}
	if ttl > MaxOASTTTL {
		ttl = MaxOASTTTL
	}
	// TTL is persisted as an enforcement/audit label; the engine poll job
	// reconciles expiry and StopService verifies removal.
	labels["research.ttl_seconds"] = strconv.Itoa(int(ttl / time.Second))
	secretTars, err := validateOASTServiceSecretFiles(req.SecretFiles)
	if err != nil {
		return SandboxServiceRef{}, err
	}
	cpus, memory, pidsInt := normalizeSandboxLimits(SandboxLimits{})
	pids := int64(pidsInt)
	tmpfs := map[string]string{
		"/tmp": "rw,noexec,nosuid,nodev,size=64m",
	}
	var mounts []dind.Mount
	if len(secretTars) > 0 {
		// Anonymous volume staged 0600/0400-owned by 65532 before start and
		// removed with the container (v=1) on cleanup.
		mounts = append(mounts, dind.Mount{Type: "volume", Target: OASTSecretDir})
	}
	spec := dind.ContainerSpec{
		Image:          req.ImageRef,
		Cmd:            append([]string(nil), req.Args...),
		User:           sandboxUser,
		WorkingDir:     "/tmp",
		Labels:         labels,
		ReadOnlyRootfs: true,
		Tmpfs:          tmpfs,
		Mounts:         mounts,
		LogConfig: &dind.LogConfig{
			Type:   "json-file",
			Config: map[string]string{"max-size": "1m", "max-file": "1"},
		},
		Memory:      memory,
		PidsLimit:   &pids,
		NanoCPUs:    int64(cpus) * 1_000_000_000,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges"},
		NetworkMode: OASTNetworkName,
		AutoRemove:  false,
		// PortBindings and ExposedPorts are intentionally left empty: U5 never
		// publishes host ports for the OAST listener.
	}
	name := oastContainerName(req.SessionID)
	id, err := engine.ContainerCreate(ctx, name, spec)
	if err != nil {
		return SandboxServiceRef{}, fmt.Errorf("%w: create oast listener container failed", ErrToolUnavailable)
	}
	cleanupFailed := func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sandboxCleanupTimeout)
		defer cancel()
		_ = engine.ContainerRemoveWithVolumes(cleanupCtx, id, true, true)
	}
	if len(secretTars) > 0 {
		tarBytes, tarErr := dind.BuildTarArchive(secretTars)
		if tarErr != nil {
			cleanupFailed()
			return SandboxServiceRef{}, fmt.Errorf("%w: stage oast secret config failed", ErrToolUnavailable)
		}
		if err := engine.ContainerPutArchive(ctx, id, OASTSecretDir, tarBytes); err != nil {
			cleanupFailed()
			return SandboxServiceRef{}, fmt.Errorf("%w: upload oast secret config failed", ErrToolUnavailable)
		}
	}
	if err := engine.ContainerStart(ctx, id); err != nil {
		cleanupFailed()
		return SandboxServiceRef{}, fmt.Errorf("%w: start oast listener container failed", ErrToolUnavailable)
	}
	info, err := engine.ContainerInspect(ctx, id)
	if err != nil || !info.Running {
		cleanupFailed()
		return SandboxServiceRef{}, fmt.Errorf("%w: oast listener container is not running", ErrToolUnavailable)
	}
	return SandboxServiceRef{ContainerID: id, ContainerName: name, NetworkName: OASTNetworkName, SessionID: req.SessionID}, nil
}

// StopService force-removes the listener container with its anonymous volumes
// and verifies via inspect that the container (and therefore its network
// attachment) is gone. Missing containers are treated as already removed.
func (r *DindSandboxRunner) StopService(ctx context.Context, ref SandboxServiceRef) error {
	if ctx == nil {
		ctx = context.Background()
	}
	engine, err := r.engine()
	if err != nil {
		return err
	}
	target := strings.TrimSpace(ref.ContainerID)
	if target == "" {
		target = strings.TrimSpace(ref.ContainerName)
	}
	if target == "" && strings.TrimSpace(ref.SessionID) != "" {
		target = oastContainerName(ref.SessionID)
	}
	if target == "" {
		return errors.New("research: oast service reference is empty")
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sandboxCleanupTimeout)
	defer cancel()
	if err := engine.ContainerRemoveWithVolumes(cleanupCtx, target, true, true); err != nil {
		return fmt.Errorf("%w: remove oast listener container failed", ErrToolUnavailable)
	}
	if _, err := engine.ContainerInspect(cleanupCtx, target); err == nil {
		return fmt.Errorf("%w: oast listener container still present", ErrToolUnavailable)
	} else if !errors.Is(err, dind.ErrNotFound) {
		return fmt.Errorf("%w: verify oast listener removal failed", ErrToolUnavailable)
	}
	return nil
}

var _ SandboxServiceRunner = (*DindSandboxRunner)(nil)
