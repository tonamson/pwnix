package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"pwnix/internal/platform"
)

const authCookieName = "rt_token"

// Operator permission names used by scoped bearer tokens. The primary
// operator token has all permissions; scoped tokens are default-deny and each
// protected API route maps to a resource:action permission below.
const (
	PermissionEvidenceRawRead = "evidence_raw:read"
	PermissionEvidenceVerify  = "evidence:verify"
	PermissionCryptoRead      = "crypto:read"
	PermissionCryptoWrite     = "crypto:write"
)

// authPrincipal is the authenticated operator identity and permission set
// attached to a request by Auth.Middleware. The primary operator token has
// all permissions; additive scoped tokens grant an explicit subset (for
// example a token without evidence_raw:read).
type authPrincipal struct {
	actor string
	perms map[string]struct{}
	all   bool
}

type authPrincipalKey struct{}

type Auth struct {
	token  string
	mu     sync.RWMutex
	scoped map[string]authPrincipal
}

func LoadOrCreateToken(path string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if b, err := os.ReadFile(path); err == nil {
		tok := strings.TrimSpace(string(b))
		if len(tok) < 32 {
			return "", errors.New("auth token too short")
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return "", err
		}
		return tok, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
		return "", err
	}
	return tok, nil
}

func NewAuth(token string) *Auth {
	return &Auth{token: token, scoped: map[string]authPrincipal{}}
}

// AddScopedToken registers an additional bearer token with an explicit
// permission subset. The token never grants permissions beyond those listed;
// the primary operator token always has full access.
func (a *Auth) AddScopedToken(token string, permissions ...string) error {
	return a.AddScopedTokenFor(token, "operator", permissions...)
}

// AddScopedTokenFor is AddScopedToken with an explicit audit actor name.
func (a *Auth) AddScopedTokenFor(token, actor string, permissions ...string) error {
	if a == nil {
		return errors.New("auth is not configured")
	}
	token = strings.TrimSpace(token)
	if len(token) < 8 || token != strings.TrimSpace(token) || strings.ContainsAny(token, " \t\r\n") {
		return errors.New("scoped token is invalid")
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(a.token)) == 1 {
		return errors.New("scoped token must differ from the primary token")
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "operator"
	}
	if len(actor) > 128 {
		return errors.New("scoped token actor is invalid")
	}
	for _, r := range actor {
		if r < 0x20 || r == 0x7f {
			return errors.New("scoped token actor is invalid")
		}
	}
	perms := make(map[string]struct{}, len(permissions))
	for _, p := range permissions {
		p = strings.TrimSpace(p)
		if p != "" {
			perms[p] = struct{}{}
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.scoped == nil {
		a.scoped = map[string]authPrincipal{}
	}
	if _, exists := a.scoped[token]; exists {
		return errors.New("scoped token already registered")
	}
	a.scoped[token] = authPrincipal{actor: actor, perms: perms}
	return nil
}

func (a *Auth) authenticate(presented string, allowScoped bool) (authPrincipal, bool) {
	if a == nil || presented == "" {
		return authPrincipal{}, false
	}
	if subtle.ConstantTimeCompare([]byte(presented), []byte(a.token)) == 1 {
		return authPrincipal{actor: "operator", all: true}, true
	}
	if !allowScoped {
		return authPrincipal{}, false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	var matched authPrincipal
	found := false
	for token, principal := range a.scoped {
		if subtle.ConstantTimeCompare([]byte(presented), []byte(token)) == 1 {
			matched = authPrincipal{actor: principal.actor, perms: make(map[string]struct{}, len(principal.perms))}
			for p := range principal.perms {
				matched.perms[p] = struct{}{}
			}
			found = true
		}
	}
	return matched, found
}

func authPrincipalFromRequest(r *http.Request) (authPrincipal, bool) {
	if r == nil {
		return authPrincipal{}, false
	}
	p, ok := r.Context().Value(authPrincipalKey{}).(authPrincipal)
	return p, ok
}

func (p authPrincipal) hasPermission(permission string) bool {
	if p.all {
		return true
	}
	_, allowed := p.perms[permission]
	return allowed
}

func requestHasPermission(r *http.Request, permission string) bool {
	p, ok := authPrincipalFromRequest(r)
	if !ok {
		return false
	}
	return p.hasPermission(permission)
}

// requiredPermissionForRequest derives the explicit permission required for a
// protected operator API request. Scoped tokens are default-deny: any path
// without a mapped permission is rejected by the middleware.
func requiredPermissionForRequest(r *http.Request) (string, bool) {
	if r == nil || r.URL == nil || r.Method == "" {
		return "", false
	}
	path := strings.Trim(r.URL.Path, "/")
	if path == "api/v1" {
		return "", false
	}
	if !strings.HasPrefix(path, "api/v1/") {
		return "", false
	}
	rest := strings.TrimPrefix(path, "api/v1/")
	if rest == "" {
		return "", false
	}
	segments := strings.Split(rest, "/")
	if len(segments) == 0 || segments[0] == "" {
		return "", false
	}
	method := strings.ToUpper(r.Method)
	if segments[0] == "evidence" && len(segments) == 3 {
		switch segments[2] {
		case "raw":
			if method == http.MethodGet || method == http.MethodHead {
				return PermissionEvidenceRawRead, true
			}
		case "verify":
			if method == http.MethodPost {
				return PermissionEvidenceVerify, true
			}
		}
	}
	if segments[0] == "auth" && len(segments) == 2 && segments[1] == "logout" {
		return "auth:logout", true
	}
	action := "write"
	if method == http.MethodGet || method == http.MethodHead {
		action = "read"
	}
	// Evidence metadata list is readable by scoped evidence-read tokens; raw
	// reads remain gated by evidence_raw:read above.
	if segments[0] == "engagements" && len(segments) == 3 && segments[2] == "evidence" &&
		(method == http.MethodGet || method == http.MethodHead) {
		return "evidence:read", true
	}
	// V5 crypto API routes require explicit crypto:read/crypto:write scoped
	// permissions (default deny for tokens without them).
	if isCryptoAPIPath(segments) {
		return "crypto:" + action, true
	}
	resource := strings.ReplaceAll(segments[0], "-", "_")
	return resource + ":" + action, true
}

// isCryptoAPIPath reports whether the /api/v1 path segments address the V5
// crypto proof/settings/destination/capability API.
func isCryptoAPIPath(segments []string) bool {
	if len(segments) == 0 {
		return false
	}
	switch segments[0] {
	case "crypto-proofs":
		return true
	case "crypto":
		return len(segments) >= 1
	case "settings":
		return len(segments) >= 2 && segments[1] == "crypto"
	case "engagements":
		if len(segments) >= 3 {
			switch segments[2] {
			case "crypto-proofs", "crypto-config", "crypto-destinations":
				return true
			}
		}
	}
	return false
}

func isEvidenceRawRequest(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	path := strings.Trim(r.URL.Path, "/")
	if !strings.HasPrefix(path, "api/v1/evidence/") {
		return false
	}
	segments := strings.Split(path, "/")
	return len(segments) == 5 && segments[3] != "" && segments[4] == "raw"
}

func requestActor(r *http.Request) string {
	if p, ok := authPrincipalFromRequest(r); ok && strings.TrimSpace(p.actor) != "" {
		return p.actor
	}
	return "operator"
}

func (a *Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		presented := ""
		allowScoped := false
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			presented = strings.TrimPrefix(h, "Bearer ")
			allowScoped = true
		}
		if c, err := r.Cookie(authCookieName); err == nil && presented == "" {
			presented = c.Value
		}
		principal, ok := a.authenticate(presented, allowScoped)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing token")
			return
		}
		if !principal.all {
			required, mapped := requiredPermissionForRequest(r)
			if !mapped || !principal.hasPermission(required) {
				if isEvidenceRawRequest(r) {
					w.Header().Set("Cache-Control", "no-store")
					w.Header().Set("Pragma", "no-cache")
					w.Header().Set("X-Content-Type-Options", "nosniff")
					writeError(w, http.StatusForbidden, platform.CodeTargetEvidenceUnauthorized, "evidence access is not authorized")
					return
				}
				writeError(w, http.StatusForbidden, "forbidden", "token lacks required permission")
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), authPrincipalKey{}, principal)))
	})
}

// isLoopbackHost reports whether a Host header refers to the local loopback
// interface. The unauthenticated bootstrap endpoint hands out a full-permission
// token, so it is served to loopback callers only: a non-loopback Host (such as
// an attacker hostname surfaced via DNS rebinding) is refused here, independent
// of the daemon-level host guard.
func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		host = strings.Trim(host, "[]")
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// sameOriginBootstrap gates the unauthenticated token-bootstrap endpoint. The
// token is full-permission, so bootstrap is loopback-only (a second line of
// defense behind the daemon host guard). On loopback, a same-origin CSRF check
// still applies: a browser fetch from the local UI is same-origin, while a
// cross-site request carries a non-same-origin Sec-Fetch-Site or a mismatched
// Origin and is denied. Non-browser local callers (CLI) send neither header.
// Remote deployments must authenticate via the login endpoint instead.
func sameOriginBootstrap(r *http.Request) bool {
	if !isLoopbackHost(r.Host) {
		return false
	}
	if site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); site != "" {
		return site == "same-origin"
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" {
			return false
		}
		return strings.EqualFold(u.Host, r.Host)
	}
	return true
}

// BootstrapToken returns the local operator token to the same-origin web UI so
// a local single-operator install needs no manual token-entry setup step. The
// bearer/cookie middleware remains required for every protected API route and
// cross-site requests are rejected.
func (a *Auth) BootstrapToken(w http.ResponseWriter, r *http.Request) {
	if !sameOriginBootstrap(r) {
		writeError(w, http.StatusForbidden, "forbidden", "cross-origin token bootstrap is not allowed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"token": a.token})
}

func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if subtle.ConstantTimeCompare([]byte(body.Token), []byte(a.token)) != 1 {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid token")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: authCookieName, Value: a.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: authCookieName, Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	w.WriteHeader(http.StatusNoContent)
}
