package oast

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/uuid"

	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

const (
	maxServerURLLen = 2048
	maxTokenLen     = 4096
	maxPayloadBytes = 256 << 10
	xidAlphabet     = "0123456789abcdefghijklmnopqrstuv"
	correlationLen  = 20
)

// HostResolver resolves OAST server hostnames for the SSRF guard. Defaults to
// net.DefaultResolver.
type HostResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Service is the rtw control-plane OAST/interactsh client. It never launches a
// sandbox container and never passes the OAST token to any tool. Sessions
// (RSA private key, secret key, server URL) are held only in memory.
type Service struct {
	Store    *store.Store
	Sealer   *secrets.Sealer
	Now      func() time.Time
	Resolver HostResolver

	configMu sync.Mutex

	mu       sync.Mutex
	sessions map[string]*session
}

type session struct {
	privKey      *rsa.PrivateKey
	secretKey    string
	serverURL    string
	serverHost   string
	nonce        string
	callbackHost string
	engagement   string
	createdAt    time.Time
	lastPolled   time.Time
}

// NewService builds an OAST service over the shared store/sealer.
func NewService(st *store.Store, sealer *secrets.Sealer) *Service {
	return &Service{
		Store:    st,
		Sealer:   sealer,
		Now:      time.Now,
		sessions: map[string]*session{},
	}
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) resolver() HostResolver {
	if s != nil && s.Resolver != nil {
		return s.Resolver
	}
	return net.DefaultResolver
}

func (s *Service) loadConfig(ctx context.Context) (Config, error) {
	if s == nil || s.Store == nil {
		return Config{}, fmt.Errorf("%w: store is not configured", ErrUnavailable)
	}
	raw, err := s.Store.GetSetting(ctx, ConfigKey)
	if errors.Is(err, store.ErrNotFound) {
		return Config{}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("%w: load OAST settings failed", ErrUnavailable)
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("%w: stored OAST settings are invalid", ErrUnavailable)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("%w: stored OAST settings contain trailing data", ErrUnavailable)
	}
	return cfg, nil
}

func settingsFromConfig(cfg Config) Settings {
	return Settings{
		Enabled:      cfg.Enabled,
		ServerURL:    cfg.ServerURL,
		AllowPrivate: cfg.AllowPrivate,
		TokenSet:     strings.TrimSpace(cfg.TokenEncrypted) != "",
	}
}

// GetSettings returns the safe token-free settings view.
func (s *Service) GetSettings(ctx context.Context) (Settings, error) {
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return Settings{}, err
	}
	return settingsFromConfig(cfg), nil
}

// UpdateConfig validates/persists OAST settings. The token is write-only:
// omitting it or passing an empty string preserves the existing sealed token.
// Validation errors wrap ErrValidation; an unallowlisted server host wraps
// ErrAllowlistDenied.
func (s *Service) UpdateConfig(ctx context.Context, input UpdateInput) (Settings, error) {
	if s == nil || s.Store == nil {
		return Settings{}, fmt.Errorf("%w: store is not configured", ErrUnavailable)
	}
	// Serialize the read-modify-write so concurrent PUTs cannot overwrite each
	// other's token/enabled changes with a stale snapshot.
	s.configMu.Lock()
	defer s.configMu.Unlock()
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return Settings{}, err
	}
	cfg.Enabled = input.Enabled
	cfg.AllowPrivate = input.AllowPrivate
	serverURL := strings.TrimSpace(input.ServerURL)
	if serverURL != "" {
		normalized, parsed, verr := ValidateServerURL(serverURL, input.AllowPrivate)
		if verr != nil {
			return Settings{}, fmt.Errorf("%w: %v", ErrValidation, verr)
		}
		if err := CheckResearchAllowlistHost(ctx, s.Store, parsed.Hostname()); err != nil {
			return Settings{}, err
		}
		cfg.ServerURL = normalized
	} else {
		if input.Enabled {
			return Settings{}, fmt.Errorf("%w: server_url is required when OAST is enabled", ErrValidation)
		}
		cfg.ServerURL = ""
	}
	if token := strings.TrimSpace(input.Token); token != "" {
		validToken, verr := validateToken(token)
		if verr != nil {
			return Settings{}, fmt.Errorf("%w: %v", ErrValidation, verr)
		}
		if s.Sealer == nil {
			return Settings{}, fmt.Errorf("%w: sealer is not configured", ErrUnavailable)
		}
		sealed, serr := s.Sealer.Seal([]byte(validToken))
		if serr != nil {
			return Settings{}, fmt.Errorf("%w: seal token failed", ErrUnavailable)
		}
		cfg.TokenEncrypted = base64.StdEncoding.EncodeToString(sealed)
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return Settings{}, fmt.Errorf("%w: encode OAST settings failed", ErrUnavailable)
	}
	if err := s.Store.PutSetting(ctx, ConfigKey, string(encoded), s.now()); err != nil {
		return Settings{}, fmt.Errorf("%w: persist OAST settings failed", ErrUnavailable)
	}
	return settingsFromConfig(cfg), nil
}

func validateToken(raw string) (string, error) {
	if raw == "" || len(raw) > maxTokenLen {
		return "", fmt.Errorf("token must be 1..%d characters", maxTokenLen)
	}
	if raw != strings.TrimSpace(raw) {
		return "", errors.New("token must not have surrounding whitespace")
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", errors.New("token must contain only non-whitespace printable characters")
		}
	}
	return raw, nil
}

func (s *Service) openToken(cfg Config) (string, error) {
	if strings.TrimSpace(cfg.TokenEncrypted) == "" {
		return "", nil
	}
	if s == nil || s.Sealer == nil {
		return "", fmt.Errorf("%w: sealer is not configured", ErrUnavailable)
	}
	sealed, err := base64.StdEncoding.DecodeString(cfg.TokenEncrypted)
	if err != nil {
		return "", fmt.Errorf("%w: invalid token ciphertext", ErrUnavailable)
	}
	plain, err := s.Sealer.Open(sealed)
	if err != nil {
		return "", fmt.Errorf("%w: token decryption failed", ErrUnavailable)
	}
	token := string(plain)
	if token == "" {
		return "", fmt.Errorf("%w: token decryption produced empty token", ErrUnavailable)
	}
	return token, nil
}

// ValidateServerURL validates and normalizes an interactsh server URL. It
// requires https for public hosts; http is allowed only with allowPrivate=true
// and a loopback/RFC1918/lab target. Metadata/link-local/unspecified/multicast
// addresses are always rejected. The returned URL has no path/query/fragment
// and no trailing slash.
func ValidateServerURL(raw string, allowPrivate bool) (string, *url.URL, error) {
	if raw == "" || len(raw) > maxServerURLLen {
		return "", nil, errors.New("server_url must be a non-empty URL up to 2048 characters")
	}
	if raw != strings.TrimSpace(raw) || strings.ContainsAny(raw, " \t\r\n\x00") {
		return "", nil, errors.New("server_url must not contain whitespace or control characters")
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", nil, errors.New("server_url must not contain control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return "", nil, errors.New("server_url is invalid")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", nil, errors.New("server_url scheme must be https (or http only for allow_private lab targets)")
	}
	if u.User != nil {
		return "", nil, errors.New("server_url must not include userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", nil, errors.New("server_url must not include query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return "", nil, errors.New("server_url must not include a path")
	}
	if u.EscapedPath() != "" && u.EscapedPath() != "/" {
		return "", nil, errors.New("server_url must not include an encoded path")
	}
	host := strings.ToLower(u.Hostname())
	if strings.HasSuffix(host, ".") || strings.Contains(host, "%") {
		return "", nil, errors.New("server_url host is invalid")
	}
	port := u.Port()
	if port != "" {
		p, perr := strconv.Atoi(port)
		if perr != nil || p < 1 || p > 65535 {
			return "", nil, errors.New("server_url port must be between 1 and 65535")
		}
	}
	if host == "" {
		return "", nil, errors.New("server_url host is required")
	}

	if addr, ipErr := netip.ParseAddr(host); ipErr == nil {
		addr = addr.Unmap()
		if err := checkServerIP(addr, allowPrivate); err != nil {
			return "", nil, fmt.Errorf("server_url host is not allowed: %v", err)
		}
		if scheme == "http" && !(allowPrivate && (addr.IsLoopback() || addr.IsPrivate())) {
			return "", nil, errors.New("server_url http scheme requires allow_private with a loopback or private address")
		}
		if !allowPrivate && (addr.IsLoopback() || addr.IsPrivate()) {
			return "", nil, errors.New("server_url private/loopback address requires allow_private")
		}
		host = addr.String()
	} else {
		if err := validateServerHostname(host); err != nil {
			return "", nil, errors.New(err.Error())
		}
		if isMetadataHostname(host) {
			return "", nil, errors.New("server_url metadata hostnames are not allowed")
		}
		if isLabHostnamePrivate(host) && !allowPrivate {
			return "", nil, errors.New("server_url lab/private hostname requires allow_private")
		}
		if scheme == "http" {
			if !allowPrivate {
				return "", nil, errors.New("server_url http scheme requires allow_private")
			}
			if !isLabHostnameForHTTP(host) {
				return "", nil, errors.New("server_url http scheme is only allowed for loopback/RFC1918/lab hosts")
			}
		}
	}

	var normalized string
	hostPort := host
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	normalized = scheme + "://" + hostPort
	parsed, err := url.Parse(normalized)
	if err != nil {
		return "", nil, errors.New("server_url is invalid")
	}
	return normalized, parsed, nil
}

func validateServerHostname(host string) error {
	if host == "" || len(host) > 253 {
		return errors.New("server_url host is invalid")
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return errors.New("server_url host is invalid")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("server_url host is invalid")
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				continue
			}
			return errors.New("server_url host is invalid")
		}
	}
	return nil
}

func isMetadataHostname(host string) bool {
	switch strings.ToLower(strings.TrimSuffix(host, ".")) {
	case "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal":
		return true
	}
	return false
}

func isLabHostnamePrivate(host string) bool {
	host = strings.ToLower(host)
	if host == "localhost" {
		return true
	}
	if !strings.Contains(host, ".") {
		// Docker Compose/service name (for example rt-oast).
		return true
	}
	for _, suffix := range []string{".localhost", ".local", ".lab", ".internal", ".lan", ".home.arpa"} {
		if host == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

func isLabHostnameForHTTP(host string) bool {
	host = strings.ToLower(host)
	if isLabHostnamePrivate(host) {
		return true
	}
	// Reserved .test names are accepted only for explicit allow_private HTTP
	// lab servers; public HTTPS test-named hosts do not require allow_private.
	return host == "test" || strings.HasSuffix(host, ".test")
}

var oastReservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // RFC 6598 carrier-grade NAT shared address space
	netip.MustParsePrefix("192.0.0.0/24"),  // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"), // RFC 2544 benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved (includes limited broadcast)
}

var nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

// nat64EmbeddedIPv4 unwraps the IPv4 address embedded in the well-known NAT64
// prefix so SSRF policy is applied to the address that is actually reached.
func nat64EmbeddedIPv4(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() || !nat64WellKnownPrefix.Contains(addr) {
		return netip.Addr{}, false
	}
	b := addr.As16()
	return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
}

func isDangerousOASTAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return errors.New("invalid address")
	}
	if addr.Zone() != "" {
		return errors.New("zoned address")
	}
	if embedded, ok := nat64EmbeddedIPv4(addr); ok {
		if err := isDangerousOASTAddr(embedded); err != nil {
			return err
		}
	}
	if addr == netip.MustParseAddr("169.254.169.254") || addr == netip.MustParseAddr("fd00:ec2::254") {
		return errors.New("metadata address")
	}
	switch {
	case addr.IsUnspecified():
		return errors.New("unspecified address")
	case addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast():
		return errors.New("link-local address")
	case addr.IsMulticast(), addr.IsInterfaceLocalMulticast():
		return errors.New("multicast address")
	}
	if addr.Is4() && addr == netip.MustParseAddr("255.255.255.255") {
		return errors.New("broadcast address")
	}
	if addr.Is4() && addr.As4()[0] == 0 {
		return errors.New("reserved address")
	}
	for _, prefix := range oastReservedPrefixes {
		if prefix.Contains(addr) {
			return errors.New("reserved address")
		}
	}
	return nil
}

func checkServerIP(addr netip.Addr, allowPrivate bool) error {
	addr = addr.Unmap()
	if err := isDangerousOASTAddr(addr); err != nil {
		return err
	}
	// Apply private/loopback policy to the NAT64-embedded IPv4 address, since
	// that is the address the kernel actually routes to.
	checked := addr
	if embedded, ok := nat64EmbeddedIPv4(addr); ok {
		checked = embedded
	}
	if checked.IsLoopback() || checked.IsPrivate() {
		if !allowPrivate {
			return errors.New("private/loopback address requires allow_private")
		}
		return nil
	}
	if !checked.IsGlobalUnicast() {
		return errors.New("non-global-unicast address")
	}
	return nil
}

func normalizeAllowlistHost(raw string) string {
	v := strings.TrimSpace(strings.ToLower(raw))
	if v == "" {
		return ""
	}
	if strings.Contains(v, "://") {
		if u, err := url.Parse(v); err == nil && u.Hostname() != "" {
			v = u.Hostname()
		}
	}
	v = strings.TrimPrefix(v, "*.")
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	if host, port, err := net.SplitHostPort(v); err == nil {
		if _, perr := strconv.Atoi(port); perr == nil {
			v = host
		}
	}
	v = strings.TrimPrefix(strings.TrimPrefix(v, "["), "]")
	v = strings.TrimSuffix(v, ".")
	return v
}

// CheckResearchAllowlistHost requires the server host to be explicitly present
// in the existing research allowlist (intel.LoadResearchAllowlist).
func CheckResearchAllowlistHost(ctx context.Context, st *store.Store, host string) error {
	if st == nil {
		return fmt.Errorf("%w: store is not configured", ErrUnavailable)
	}
	needle := normalizeAllowlistHost(host)
	if needle == "" {
		return ErrAllowlistDenied
	}
	allow, err := intel.LoadResearchAllowlist(ctx, st)
	if err != nil {
		return fmt.Errorf("%w: load research allowlist failed", ErrUnavailable)
	}
	for _, entry := range allow {
		if normalizeAllowlistHost(entry) == needle {
			return nil
		}
	}
	return ErrAllowlistDenied
}

// encodePublicKey produces the exact base64(PEM(PKIX)) representation that
// interactsh v1.4.1 storage.ParseB64RSAPublicKeyFromPEM expects (the PEM block
// type string is "RSA PUBLIC KEY" while the DER bytes are PKIX, matching the
// upstream client).
func encodePublicKey(pub *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der})
	return base64.StdEncoding.EncodeToString(pemBytes), nil
}

func generateCorrelationID() (string, error) {
	out := make([]byte, correlationLen)
	buf := make([]byte, 32)
	limit := 256 - (256 % len(xidAlphabet)) // 224
	for i := 0; i < correlationLen; {
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			out[i] = xidAlphabet[int(b)%len(xidAlphabet)]
			i++
			if i == correlationLen {
				break
			}
		}
	}
	return string(out), nil
}

const (
	// nonceLength matches interactsh's callback nonce length.
	nonceLength     = 13
	zbase32Alphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"
)

// generateNonce produces an interactsh-compatible zbase32 nonce. 256 is a
// multiple of the 32-character alphabet, so byte modulo is uniform.
func generateNonce() (string, error) {
	buf := make([]byte, nonceLength)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	for i, b := range buf {
		buf[i] = zbase32Alphabet[int(b)%len(zbase32Alphabet)]
	}
	return string(buf), nil
}

type registerRequest struct {
	PublicKey     string `json:"public-key"`
	SecretKey     string `json:"secret-key"`
	CorrelationID string `json:"correlation-id"`
}

type registerResponse struct {
	Message      string          `json:"message"`
	Capabilities json.RawMessage `json:"capabilities,omitempty"`
}

type pollResponse struct {
	Data    []string `json:"data"`
	Extra   []string `json:"extra"`
	AESKey  string   `json:"aes_key"`
	TLDData []string `json:"tlddata,omitempty"`
}

type interactshInteraction struct {
	Protocol      string              `json:"protocol"`
	UniqueID      string              `json:"unique-id"`
	FullID        string              `json:"full-id"`
	QType         string              `json:"q-type,omitempty"`
	RawRequest    string              `json:"raw-request,omitempty"`
	RawResponse   string              `json:"raw-response,omitempty"`
	SMTPFrom      string              `json:"smtp-from,omitempty"`
	RemoteAddress string              `json:"remote-address"`
	Timestamp     time.Time           `json:"timestamp"`
	AsnInfo       []map[string]string `json:"asninfo,omitempty"`
}

func strictDecodeJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing content")
	}
	return nil
}

func (s *Service) pruneSessionsLocked(now time.Time) {
	for id, sess := range s.sessions {
		if now.Sub(sess.createdAt) > SessionTTL || now.Sub(sess.lastPolled) > SessionTTL {
			delete(s.sessions, id)
		}
	}
}

func (s *Service) storeSession(id string, sess *session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions == nil {
		s.sessions = map[string]*session{}
	}
	now := s.now()
	s.pruneSessionsLocked(now)
	for len(s.sessions) >= MaxSessions {
		var oldestID string
		var oldest time.Time
		for cid, existing := range s.sessions {
			if oldestID == "" || existing.createdAt.Before(oldest) {
				oldestID = cid
				oldest = existing.createdAt
			}
		}
		if oldestID == "" {
			break
		}
		delete(s.sessions, oldestID)
	}
	s.sessions[id] = sess
	return nil
}

func (s *Service) getSession(id string) (*session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return nil, false
	}
	now := s.now()
	if now.Sub(sess.createdAt) > SessionTTL || now.Sub(sess.lastPolled) > SessionTTL {
		delete(s.sessions, id)
		return nil, false
	}
	cp := *sess
	return &cp, true
}

func (s *Service) touchSession(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[id]; ok {
		sess.lastPolled = s.now()
	}
}

// ServerHostFor returns the non-secret OAST server host bound to a live
// correlation session, or "" when the session is unknown/expired.
func (s *Service) ServerHostFor(correlationID string) string {
	sess, ok := s.getSession(correlationID)
	if !ok {
		return ""
	}
	return sess.serverHost
}

func (s *Service) deleteSession(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
}

func (s *Service) appendAudit(ctx context.Context, kind string, payload map[string]any) error {
	if s == nil || s.Store == nil {
		return fmt.Errorf("%w: store is not configured", ErrUnavailable)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("%w: encode audit event failed", ErrUnavailable)
	}
	if _, err := s.Store.AppendEvent(ctx, domain.Event{
		Ts:          s.now(),
		Kind:        kind,
		ActorType:   domain.EventActorTool,
		ActorID:     "interactsh_poll",
		PayloadJSON: string(encoded),
	}); err != nil {
		return fmt.Errorf("%w: append audit event failed", ErrUnavailable)
	}
	return nil
}

// Register creates a fresh interactsh session via POST /register and returns
// the correlation ID (20 lowercase xid-alphabet chars) used by Poll and as the
// callback correlation prefix. Audit event oast_registered contains no token.
func (s *Service) Register(ctx context.Context, engagementID string) (string, error) {
	reg, err := s.RegisterSession(ctx, engagementID)
	return reg.CorrelationID, err
}

// RegisterSession is Register plus the non-secret callback details the agent
// needs to construct interactsh callback URLs: the server host, the zbase32
// nonce, and the full "<correlation><nonce>.<server-host>" callback host.
// Neither the OAST token nor the poll secret key is ever included.
func (s *Service) RegisterSession(ctx context.Context, engagementID string) (Registration, error) {
	if s == nil || s.Store == nil {
		return Registration{}, fmt.Errorf("%w: service is not configured", ErrUnavailable)
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return Registration{}, fmt.Errorf("%w: engagement_id is required", ErrUnavailable)
	}
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return Registration{}, err
	}
	if !cfg.Enabled {
		return Registration{}, ErrDisabled
	}
	serverURL, parsed, err := ValidateServerURL(cfg.ServerURL, cfg.AllowPrivate)
	if err != nil {
		return Registration{}, fmt.Errorf("%w: invalid server_url", ErrUnavailable)
	}
	if err := CheckResearchAllowlistHost(ctx, s.Store, parsed.Hostname()); err != nil {
		return Registration{}, err
	}
	token, err := s.openToken(cfg)
	if err != nil {
		return Registration{}, err
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return Registration{}, fmt.Errorf("%w: generate key failed", ErrUnavailable)
	}
	pubEncoded, err := encodePublicKey(&priv.PublicKey)
	if err != nil {
		return Registration{}, fmt.Errorf("%w: encode public key failed", ErrUnavailable)
	}
	correlationID, err := generateCorrelationID()
	if err != nil {
		return Registration{}, fmt.Errorf("%w: generate correlation id failed", ErrUnavailable)
	}
	nonce, err := generateNonce()
	if err != nil {
		return Registration{}, fmt.Errorf("%w: generate nonce failed", ErrUnavailable)
	}
	secretKey := uuid.NewString()
	reqBody, err := json.Marshal(registerRequest{
		PublicKey:     pubEncoded,
		SecretKey:     secretKey,
		CorrelationID: correlationID,
	})
	if err != nil {
		return Registration{}, fmt.Errorf("%w: encode register request failed", ErrUnavailable)
	}
	respBody, err := s.doRequest(ctx, cfg, serverURL, http.MethodPost, "/register", nil, reqBody, token)
	if err != nil {
		return Registration{}, err
	}
	var resp registerResponse
	if err := strictDecodeJSON(respBody, &resp); err != nil {
		return Registration{}, fmt.Errorf("%w: invalid register response", ErrUnavailable)
	}
	if resp.Message != "registration successful" {
		return Registration{}, fmt.Errorf("%w: registration rejected", ErrUnavailable)
	}
	if len(bytes.TrimSpace(resp.Capabilities)) > 0 && !json.Valid(resp.Capabilities) {
		return Registration{}, fmt.Errorf("%w: invalid register response capabilities", ErrUnavailable)
	}
	serverHost := parsed.Hostname()
	callbackHost := correlationID + nonce + "." + serverHost
	sess := &session{
		privKey:      priv,
		secretKey:    secretKey,
		serverURL:    serverURL,
		serverHost:   serverHost,
		nonce:        nonce,
		callbackHost: callbackHost,
		engagement:   engagementID,
		createdAt:    s.now(),
		lastPolled:   s.now(),
	}
	if err := s.storeSession(correlationID, sess); err != nil {
		return Registration{}, err
	}
	if err := s.appendAudit(ctx, "oast_registered", map[string]any{
		"engagement_id":  engagementID,
		"correlation_id": correlationID,
		"server_host":    serverHost,
		"status":         "ok",
	}); err != nil {
		s.deleteSession(correlationID)
		return Registration{}, err
	}
	return Registration{
		CorrelationID: correlationID,
		ServerHost:    serverHost,
		Nonce:         nonce,
		CallbackHost:  callbackHost,
	}, nil
}

// Poll fetches and decrypts interactions for a previously registered
// correlation ID via GET /poll?id=...&secret=... (self-hosted interactsh
// v1.4.1 protocol). Returned interactions are bounded, redacted, and marked
// untrusted. Audit event oast_polled contains no token/secret.
func (s *Service) Poll(ctx context.Context, correlationID string) ([]Interaction, error) {
	if s == nil || s.Store == nil {
		return nil, fmt.Errorf("%w: service is not configured", ErrUnavailable)
	}
	if !validCorrelationHandle(correlationID) {
		return nil, fmt.Errorf("%w: invalid correlation_id", ErrUnavailable)
	}
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	serverURL, parsed, err := ValidateServerURL(cfg.ServerURL, cfg.AllowPrivate)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid server_url", ErrUnavailable)
	}
	if err := CheckResearchAllowlistHost(ctx, s.Store, parsed.Hostname()); err != nil {
		return nil, err
	}
	token, err := s.openToken(cfg)
	if err != nil {
		return nil, err
	}
	sess, ok := s.getSession(correlationID)
	if !ok {
		return nil, fmt.Errorf("%w: unknown or expired correlation_id", ErrUnavailable)
	}
	if sess.serverURL != serverURL {
		return nil, fmt.Errorf("%w: server_url changed since registration", ErrUnavailable)
	}
	query := url.Values{}
	query.Set("id", correlationID)
	query.Set("secret", sess.secretKey)
	respBody, err := s.doRequest(ctx, cfg, serverURL, http.MethodGet, "/poll", query, nil, token)
	if err != nil {
		return nil, err
	}
	var resp pollResponse
	if err := strictDecodeJSON(respBody, &resp); err != nil {
		return nil, fmt.Errorf("%w: invalid poll response", ErrUnavailable)
	}
	if len(resp.AESKey) > 4096 {
		return nil, fmt.Errorf("%w: poll aes key is too large", ErrUnavailable)
	}
	var interactions []Interaction
	decryptAttempts := 0
	appendEncrypted := func(entries []string) error {
		for _, entry := range entries {
			if len(interactions) >= MaxInteractions || decryptAttempts >= maxDecryptAttempts {
				return nil
			}
			if len(entry) > maxPayloadBytes {
				return fmt.Errorf("%w: poll interaction payload is too large", ErrUnavailable)
			}
			// Count every RSA-OAEP attempt, not only successfully parsed
			// interactions, so a malicious server cannot force unbounded
			// private-key operations with undecryptable entries.
			decryptAttempts++
			plain, derr := decryptInteraction(sess.privKey, resp.AESKey, entry)
			if derr != nil {
				// Skip undecryptable/malformed attacker-influenced entries.
				continue
			}
			if item, ok := parseInteraction(plain); ok {
				interactions = append(interactions, item)
			}
		}
		return nil
	}
	if err := appendEncrypted(resp.Data); err != nil {
		return nil, err
	}
	appendPlain := func(entries []string) {
		for _, entry := range entries {
			if len(interactions) >= MaxInteractions {
				return
			}
			if len(entry) > maxPayloadBytes {
				continue
			}
			if item, ok := parseInteraction([]byte(entry)); ok {
				interactions = append(interactions, item)
			}
		}
	}
	appendPlain(resp.Extra)
	appendPlain(resp.TLDData)
	s.touchSession(correlationID)
	if err := s.appendAudit(ctx, "oast_polled", map[string]any{
		"engagement_id":     sess.engagement,
		"correlation_id":    correlationID,
		"server_host":       parsed.Hostname(),
		"status":            "ok",
		"interaction_count": len(interactions),
	}); err != nil {
		return nil, err
	}
	return interactions, nil
}

func validCorrelationHandle(raw string) bool {
	if raw == "" || len(raw) > 64 {
		return false
	}
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

func decryptInteraction(priv *rsa.PrivateKey, encryptedKey, secureMessage string) ([]byte, error) {
	if priv == nil || encryptedKey == "" || secureMessage == "" {
		return nil, errors.New("missing encryption material")
	}
	decodedKey, err := base64.StdEncoding.DecodeString(encryptedKey)
	if err != nil {
		return nil, err
	}
	keyPlaintext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, decodedKey, nil)
	if err != nil {
		return nil, err
	}
	if len(keyPlaintext) != 32 {
		return nil, errors.New("invalid AES key length")
	}
	cipherText, err := base64.StdEncoding.DecodeString(secureMessage)
	if err != nil {
		return nil, err
	}
	if len(cipherText) < aes.BlockSize {
		return nil, errors.New("ciphertext too short")
	}
	block, err := aes.NewCipher(keyPlaintext)
	if err != nil {
		return nil, err
	}
	iv := cipherText[:aes.BlockSize]
	cipherText = cipherText[aes.BlockSize:]
	stream := cipher.NewCTR(block, iv)
	decoded := make([]byte, len(cipherText))
	stream.XORKeyStream(decoded, cipherText)
	return decoded, nil
}

func sanitizeOastText(s string, maxRunes int) string {
	s = strings.ToValidUTF8(s, "")
	s = intel.RedactSecrets(s, nil)
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f || unicode.IsControl(r):
			return -1
		default:
			return r
		}
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if maxRunes > 0 && len(runes) > maxRunes {
		s = string(runes[:maxRunes])
	}
	return s
}

func parseInteraction(raw []byte) (Interaction, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return Interaction{}, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var in interactshInteraction
	if err := dec.Decode(&in); err != nil {
		return Interaction{}, false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Interaction{}, false
	}
	timestamp := ""
	if !in.Timestamp.IsZero() {
		timestamp = in.Timestamp.UTC().Format(time.RFC3339Nano)
	}
	item := Interaction{
		Untrusted:     true,
		Protocol:      sanitizeOastText(in.Protocol, 32),
		UniqueID:      sanitizeOastText(in.UniqueID, 256),
		FullID:        sanitizeOastText(in.FullID, 256),
		QType:         sanitizeOastText(in.QType, 32),
		RawRequest:    sanitizeOastText(in.RawRequest, 4096),
		RawResponse:   sanitizeOastText(in.RawResponse, 4096),
		SMTPFrom:      sanitizeOastText(in.SMTPFrom, 256),
		RemoteAddress: sanitizeOastText(in.RemoteAddress, 128),
		Timestamp:     sanitizeOastText(timestamp, 64),
	}
	if item.Protocol == "" && item.UniqueID == "" && item.RawRequest == "" && item.RawResponse == "" && item.RemoteAddress == "" {
		return Interaction{}, false
	}
	return item, true
}

func (s *Service) doRequest(ctx context.Context, cfg Config, serverURL, method, endpoint string, query url.Values, body []byte, token string) ([]byte, error) {
	base, err := url.Parse(serverURL)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid server_url", ErrUnavailable)
	}
	host := base.Hostname()
	port := base.Port()
	if port == "" {
		if base.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	ips, err := s.resolveServerIPs(ctx, host, cfg.AllowPrivate)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: server host resolved to no usable addresses", ErrUnavailable)
	}
	endpointURL := *base
	endpointURL.Path = endpoint
	endpointURL.RawPath = ""
	endpointURL.RawQuery = query.Encode()
	if query == nil {
		endpointURL.RawQuery = ""
	}
	requestCtx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(requestCtx, method, endpointURL.String(), bodyReader)
	if err != nil {
		return nil, fmt.Errorf("%w: create request failed", ErrUnavailable)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	targets := make([]string, 0, len(ips))
	for _, ip := range ips {
		targets = append(targets, net.JoinHostPort(ip.String(), port))
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			for _, target := range targets {
				conn, derr := dialer.DialContext(dctx, network, target)
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			if lastErr == nil {
				lastErr = errors.New("no dial target")
			}
			return nil, lastErr
		},
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   RequestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects are not allowed")
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		// Never surface url.Error/transport errors: poll URLs carry secret
		// query parameters and transport errors may echo the URL.
		return nil, fmt.Errorf("%w: request failed", ErrUnavailable)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		return nil, fmt.Errorf("%w: server returned http %d", ErrUnavailable, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read response failed", ErrUnavailable)
	}
	if len(data) > MaxBodyBytes {
		return nil, fmt.Errorf("%w: response body exceeds %d bytes", ErrUnavailable, MaxBodyBytes)
	}
	return data, nil
}

func (s *Service) resolveServerIPs(ctx context.Context, host string, allowPrivate bool) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if err := checkServerIP(addr, allowPrivate); err != nil {
			return nil, fmt.Errorf("%w: server host not allowed", ErrUnavailable)
		}
		return []netip.Addr{addr}, nil
	}
	addrs, err := s.resolver().LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve server host failed", ErrUnavailable)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: server host resolved to no addresses", ErrUnavailable)
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, a := range addrs {
		if a.IP == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return nil, fmt.Errorf("%w: invalid resolved address", ErrUnavailable)
		}
		addr = addr.Unmap()
		if err := checkServerIP(addr, allowPrivate); err != nil {
			return nil, fmt.Errorf("%w: server host resolves to disallowed address", ErrUnavailable)
		}
		if seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: server host resolved to no usable addresses", ErrUnavailable)
	}
	return out, nil
}
