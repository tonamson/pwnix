package oast

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

func newOASTTestEnv(t *testing.T, allowHosts []string) (*Service, *store.Store, *secrets.Sealer) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	allowJSON, err := json.Marshal(allowHosts)
	require.NoError(t, err)
	require.NoError(t, st.UpsertIntelSettings(ctx, domain.IntelSettings{
		EnabledSourcesJSON:    "[]",
		CacheTTLSec:           3600,
		FreshSinceDays:        7,
		WatchIntervalHours:    24,
		ResearchAllowlistJSON: string(allowJSON),
		DefaultQuotaPerMinute: 30,
		UpdatedAt:             time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
	}))
	sealer, err := secrets.New(bytes.Repeat([]byte{0x41}, 32))
	require.NoError(t, err)
	svc := NewService(st, sealer)
	svc.Now = func() time.Time { return time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC) }
	return svc, st, sealer
}

func oastTestConfig(t *testing.T, svc *Service, serverURL string, allowPrivate bool, token string) Settings {
	t.Helper()
	settings, err := svc.UpdateConfig(context.Background(), UpdateInput{
		Enabled:      true,
		ServerURL:    serverURL,
		AllowPrivate: allowPrivate,
		Token:        token,
	})
	require.NoError(t, err)
	return settings
}

func readOASTFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return string(data)
}

func TestValidateServerURL(t *testing.T) {
	okCases := []struct {
		raw          string
		allowPrivate bool
		want         string
	}{
		{"https://oast.example.com", false, "https://oast.example.com"},
		{"HTTPS://Oast.Example.COM/", false, "https://oast.example.com"},
		{"https://oast.example.com:8443", false, "https://oast.example.com:8443"},
		{"http://127.0.0.1:8080", true, "http://127.0.0.1:8080"},
		{"http://10.0.0.5:8080", true, "http://10.0.0.5:8080"},
		{"http://192.168.1.10:8080", true, "http://192.168.1.10:8080"},
		{"http://172.16.0.5", true, "http://172.16.0.5"},
		{"http://[::1]:8080", true, "http://[::1]:8080"},
		{"http://oast.local:8080", true, "http://oast.local:8080"},
		{"http://oast.example.test", true, "http://oast.example.test"},
		{"http://rt-oast:8080", true, "http://rt-oast:8080"},
		{"https://127.0.0.1:8443", true, "https://127.0.0.1:8443"},
		{"https://localhost:8443", true, "https://localhost:8443"},
		{"https://[64:ff9b::808:808]", false, "https://[64:ff9b::808:808]"},
	}
	for _, tc := range okCases {
		t.Run("ok/"+tc.raw+fmt.Sprintf("/%v", tc.allowPrivate), func(t *testing.T) {
			got, parsed, err := ValidateServerURL(tc.raw, tc.allowPrivate)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
			require.NotNil(t, parsed)
			require.Empty(t, parsed.Path)
		})
	}

	badCases := []struct {
		name         string
		raw          string
		allowPrivate bool
	}{
		{"empty", "", true},
		{"ftp", "ftp://oast.example.com", true},
		{"http public without private", "http://oast.example.com", false},
		{"http public even with private", "http://oast.example.com", true},
		{"http private without allow_private", "http://127.0.0.1:8080", false},
		{"http rfc1918 without allow_private", "http://10.0.0.5:8080", false},
		{"https private without allow_private", "https://127.0.0.1:8443", false},
		{"https localhost without allow_private", "https://localhost:8443", false},
		{"http local suffix without allow_private", "http://oast.local:8080", false},
		{"metadata ip http even private", "http://169.254.169.254/latest/meta-data", true},
		{"metadata ip https even private", "https://169.254.169.254", true},
		{"metadata ipv6", "https://[fd00:ec2::254]", true},
		{"link-local ipv4", "https://169.254.1.2", true},
		{"link-local ipv6", "https://[fe80::1]", true},
		{"metadata hostname", "https://metadata.google.internal", true},
		{"unspecified", "https://0.0.0.0", true},
		{"multicast", "https://224.0.0.1", true},
		{"broadcast", "https://255.255.255.255", true},
		{"cgnat", "https://100.64.0.1", true},
		{"ietf protocol assignments", "https://192.0.0.8", true},
		{"benchmarking", "https://198.18.0.5", true},
		{"reserved 240/4", "https://240.0.0.1", true},
		{"nat64 embedded private", "https://[64:ff9b::a00:1]", false},
		{"nat64 embedded loopback", "https://[64:ff9b::7f00:1]", false},
		{"nat64 embedded metadata", "https://[64:ff9b::a9fe:a9fe]", true},
		{"nat64 embedded cgnat", "https://[64:ff9b::6440:1]", true},
		{"userinfo", "https://user:pass@oast.example.com", true},
		{"query", "https://oast.example.com?token=1", true},
		{"fragment", "https://oast.example.com#x", true},
		{"path", "https://oast.example.com/api", true},
		{"missing host", "https:///path", true},
		{"trailing dot", "https://oast.example.com.", true},
		{"whitespace", " https://oast.example.com", true},
		{"newline", "https://oast.example.com\n", true},
		{"invalid port", "https://oast.example.com:99999", true},
		{"oversize", "https://" + strings.Repeat("a", 2100) + ".example.com", true},
	}
	for _, tc := range badCases {
		t.Run("bad/"+tc.name, func(t *testing.T) {
			_, _, err := ValidateServerURL(tc.raw, tc.allowPrivate)
			require.Error(t, err)
		})
	}
}

func TestServiceConfigTokenWriteOnlyAndAllowlist(t *testing.T) {
	ctx := context.Background()
	svc, st, sealer := newOASTTestEnv(t, []string{"oast.example.test"})

	// Defaults.
	settings, err := svc.GetSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, Settings{}, settings)

	// Enabled requires a server URL.
	_, err = svc.UpdateConfig(ctx, UpdateInput{Enabled: true})
	require.ErrorIs(t, err, ErrValidation)

	// Host must be explicitly present in the research allowlist.
	_, err = svc.UpdateConfig(ctx, UpdateInput{Enabled: true, ServerURL: "https://not-listed.example.test"})
	require.ErrorIs(t, err, ErrAllowlistDenied)

	// Public http is rejected.
	_, err = svc.UpdateConfig(ctx, UpdateInput{Enabled: true, ServerURL: "http://oast.example.test"})
	require.ErrorIs(t, err, ErrValidation)

	// Metadata is rejected even with allow_private.
	_, err = svc.UpdateConfig(ctx, UpdateInput{Enabled: true, ServerURL: "https://169.254.169.254", AllowPrivate: true})
	require.ErrorIs(t, err, ErrValidation)

	token := "oast-token-super-secret-123456"
	settings, err = svc.UpdateConfig(ctx, UpdateInput{
		Enabled: true, ServerURL: "https://oast.example.test/", AllowPrivate: false, Token: token,
	})
	require.NoError(t, err)
	require.True(t, settings.Enabled)
	require.Equal(t, "https://oast.example.test", settings.ServerURL)
	require.False(t, settings.AllowPrivate)
	require.True(t, settings.TokenSet)
	require.NotContains(t, fmt.Sprint(settings), token)

	// Persisted config has exact keys, sealed token only, never plaintext.
	raw, err := st.GetSetting(ctx, ConfigKey)
	require.NoError(t, err)
	require.NotContains(t, raw, token)
	var stored map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &stored))
	require.Contains(t, stored, "enabled")
	require.Contains(t, stored, "server_url")
	require.Contains(t, stored, "token_encrypted")
	require.Contains(t, stored, "allow_private")
	sealedB64, _ := stored["token_encrypted"].(string)
	require.NotEmpty(t, sealedB64)
	sealed, err := base64.StdEncoding.DecodeString(sealedB64)
	require.NoError(t, err)
	plain, err := sealer.Open(sealed)
	require.NoError(t, err)
	require.Equal(t, token, string(plain))

	// GetSettings never exposes the token/ciphertext.
	settings, err = svc.GetSettings(ctx)
	require.NoError(t, err)
	require.True(t, settings.TokenSet)
	encoded, err := json.Marshal(settings)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), token)
	require.NotContains(t, string(encoded), sealedB64)
	require.NotContains(t, string(encoded), "token_encrypted")

	// Omitting the token preserves the stored ciphertext.
	settings, err = svc.UpdateConfig(ctx, UpdateInput{
		Enabled: true, ServerURL: "https://oast.example.test", AllowPrivate: true, Token: "",
	})
	require.NoError(t, err)
	require.True(t, settings.TokenSet)
	raw2, err := st.GetSetting(ctx, ConfigKey)
	require.NoError(t, err)
	var stored2 map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw2), &stored2))
	require.Equal(t, sealedB64, stored2["token_encrypted"])

	// New token replaces the sealed value.
	newToken := "oast-token-replacement-999"
	_, err = svc.UpdateConfig(ctx, UpdateInput{
		Enabled: true, ServerURL: "https://oast.example.test", AllowPrivate: true, Token: newToken,
	})
	require.NoError(t, err)
	raw3, err := st.GetSetting(ctx, ConfigKey)
	require.NoError(t, err)
	require.NotContains(t, raw3, newToken)
	require.NotContains(t, raw3, token)
	var stored3 map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw3), &stored3))
	sealed3, err := base64.StdEncoding.DecodeString(stored3["token_encrypted"].(string))
	require.NoError(t, err)
	plain3, err := sealer.Open(sealed3)
	require.NoError(t, err)
	require.Equal(t, newToken, string(plain3))

	// Invalid tokens fail validation and leave the stored token unchanged.
	for _, bad := range []string{"bad\ntoken", "bad token", strings.Repeat("a", 5000)} {
		_, err = svc.UpdateConfig(ctx, UpdateInput{
			Enabled: true, ServerURL: "https://oast.example.test", AllowPrivate: true, Token: bad,
		})
		require.ErrorIs(t, err, ErrValidation)
	}
	afterBad, err := st.GetSetting(ctx, ConfigKey)
	require.NoError(t, err)
	require.Equal(t, raw3, afterBad)

	// Disabling with empty URL clears server_url but preserves the sealed token.
	settings, err = svc.UpdateConfig(ctx, UpdateInput{Enabled: false, ServerURL: "", AllowPrivate: false})
	require.NoError(t, err)
	require.False(t, settings.Enabled)
	require.Equal(t, "", settings.ServerURL)
	require.True(t, settings.TokenSet)

	// Explicit allowlist only: suffix entries do not implicitly allow subdomains
	// unless the exact server host is listed.
	_, st2, _ := newOASTTestEnv(t, []string{"example.test"})
	svc2 := NewService(st2, sealer)
	_, err = svc2.UpdateConfig(ctx, UpdateInput{Enabled: true, ServerURL: "https://oast.example.test"})
	require.ErrorIs(t, err, ErrAllowlistDenied)
}

type fakeInteractshServer struct {
	t      *testing.T
	token  string
	server *httptest.Server

	mu              sync.Mutex
	registerCalls   int
	pollCalls       int
	lastRegister    registerRequest
	secrets         map[string]string
	publicKeys      map[string]*rsa.PublicKey
	responses       []string
	rawData         []string
	extra           []string
	tldData         []string
	registerStatus  int
	pollStatus      int
	redirect        bool
	registerBody    []byte
	pollBody        []byte
	malformedRegMsg bool
	authFailures    int
}

func newFakeInteractsh(t *testing.T, token string) *fakeInteractshServer {
	t.Helper()
	f := &fakeInteractshServer{
		t:          t,
		token:      token,
		secrets:    map[string]string{},
		publicKeys: map[string]*rsa.PublicKey{},
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeInteractshServer) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.token != "" && r.Header.Get("Authorization") != f.token {
		f.authFailures++
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/register":
		f.registerCalls++
		if f.redirect {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
			return
		}
		if f.registerStatus != 0 {
			w.WriteHeader(f.registerStatus)
			return
		}
		if f.registerBody != nil {
			_, _ = w.Write(f.registerBody)
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req registerRequest
		if err := json.Unmarshal(body, &req); err != nil || req.PublicKey == "" || req.SecretKey == "" || req.CorrelationID == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		decoded, err := base64.StdEncoding.DecodeString(req.PublicKey)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode(decoded)
		if block == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pub, ok := pubAny.(*rsa.PublicKey)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.lastRegister = req
		f.secrets[req.CorrelationID] = req.SecretKey
		f.publicKeys[req.CorrelationID] = pub
		message := "registration successful"
		if f.malformedRegMsg {
			message = "registration rejected"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": message, "capabilities": map[string]any{},
		})
	case "/poll":
		f.pollCalls++
		if f.redirect {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
			return
		}
		if f.pollStatus != 0 {
			w.WriteHeader(f.pollStatus)
			return
		}
		if f.pollBody != nil {
			_, _ = w.Write(f.pollBody)
			return
		}
		id := r.URL.Query().Get("id")
		secret := r.URL.Query().Get("secret")
		if id == "" || secret == "" || f.secrets[id] == "" || f.secrets[id] != secret {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		aesKey := make([]byte, 32)
		if _, err := rand.Read(aesKey); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		encryptedKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, f.publicKeys[id], aesKey, []byte(""))
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		data := make([]string, 0, len(f.rawData)+len(f.responses))
		data = append(data, f.rawData...)
		for _, item := range f.responses {
			encrypted, err := fakeAESEncrypt(aesKey, []byte(item))
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			data = append(data, encrypted)
		}
		f.rawData = nil
		f.responses = nil
		extra := f.extra
		f.extra = nil
		tld := f.tldData
		f.tldData = nil
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": data, "extra": extra, "aes_key": base64.StdEncoding.EncodeToString(encryptedKey), "tlddata": tld,
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func fakeAESEncrypt(key, message []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	cipherText := make([]byte, aes.BlockSize+len(message))
	iv := cipherText[:aes.BlockSize]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	stream := cipher.NewCTR(block, iv)
	stream.XORKeyStream(cipherText[aes.BlockSize:], message)
	return base64.StdEncoding.EncodeToString(cipherText), nil
}

func eventPayloadStrings(t *testing.T, st *store.Store) []string {
	t.Helper()
	events, err := st.ListEvents(context.Background(), nil, 0, 1000)
	require.NoError(t, err)
	out := make([]string, 0, len(events))
	for _, ev := range events {
		out = append(out, ev.PayloadJSON)
	}
	return out
}

func TestServiceRegisterPollProtocolCryptoAndAudit(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newOASTTestEnv(t, []string{"127.0.0.1"})
	token := "oast-live-token-secret-xyz"
	fake := newFakeInteractsh(t, token)
	configured := oastTestConfig(t, svc, fake.server.URL, true, token)
	require.True(t, configured.TokenSet)

	interaction := readOASTFixture(t, "interaction_http.json")
	fake.responses = []string{interaction}
	fake.extra = []string{`{"protocol":"dns","unique-id":"extra-id","full-id":"extra-id.oast.example.test","raw-request":"dns query password=supersecretvalue","raw-response":"","remote-address":"192.0.2.9","timestamp":"2026-12-18T10:01:00Z"}`}

	cid, err := svc.Register(ctx, "eng-oast-1")
	require.NoError(t, err)
	require.Len(t, cid, correlationLen)
	for _, r := range cid {
		require.Contains(t, xidAlphabet, string(r))
	}
	fake.mu.Lock()
	reg := fake.lastRegister
	require.Equal(t, cid, reg.CorrelationID)
	require.NotEmpty(t, reg.SecretKey)
	require.Equal(t, 1, fake.registerCalls)
	fake.mu.Unlock()
	require.NotEmpty(t, reg.PublicKey)

	interactions, err := svc.Poll(ctx, cid)
	require.NoError(t, err)
	require.Len(t, interactions, 2)
	first := interactions[0]
	require.True(t, first.Untrusted)
	require.Equal(t, "http", first.Protocol)
	require.Equal(t, "abcdefghij0123456789abcd", first.UniqueID)
	require.Equal(t, "abcdefghij0123456789abcd.oast.example.test", first.FullID)
	require.Equal(t, "192.0.2.5", first.RemoteAddress)
	require.Equal(t, "2026-12-18T10:00:00.123456789Z", first.Timestamp)
	require.NotContains(t, first.RawRequest, "sk-abcdef1234567890")
	require.NotContains(t, first.RawRequest, "\x07")
	require.NotContains(t, first.RawRequest, "\r")
	require.Contains(t, first.RawRequest, "[REDACTED]")
	second := interactions[1]
	require.True(t, second.Untrusted)
	require.Equal(t, "dns", second.Protocol)
	require.NotContains(t, second.RawRequest, "supersecretvalue")
	require.Contains(t, second.RawRequest, "[REDACTED]")

	// Server clears interactions on poll; a second poll is empty.
	interactions, err = svc.Poll(ctx, cid)
	require.NoError(t, err)
	require.Empty(t, interactions)

	// Audit events exist without token/secret material.
	events, err := st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	kinds := map[string]int{}
	for _, ev := range events {
		kinds[ev.Kind]++
		require.NotContains(t, ev.PayloadJSON, token)
		require.NotContains(t, ev.PayloadJSON, reg.SecretKey)
		require.NotContains(t, ev.PayloadJSON, "sk-abcdef1234567890")
	}
	require.Equal(t, 1, kinds["oast_registered"])
	require.Equal(t, 2, kinds["oast_polled"])
	for _, payload := range eventPayloadStrings(t, st) {
		require.NotContains(t, payload, token)
		require.NotContains(t, payload, reg.SecretKey)
	}

	// Stored settings never contain the raw token.
	raw, err := st.GetSetting(ctx, ConfigKey)
	require.NoError(t, err)
	require.NotContains(t, raw, token)
}

func TestServiceErrorsDisabledAllowlistUnavailable(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newOASTTestEnv(t, []string{"127.0.0.1"})

	// Disabled by default.
	_, err := svc.Register(ctx, "eng-1")
	require.ErrorIs(t, err, ErrDisabled)
	_, err = svc.Poll(ctx, "abcdefghij0123456789")
	require.ErrorIs(t, err, ErrDisabled)

	fake := newFakeInteractsh(t, "token-123")
	oastTestConfig(t, svc, fake.server.URL, true, "token-123")
	cid, err := svc.Register(ctx, "eng-1")
	require.NoError(t, err)

	// Revoke allowlist after registration: both Register and Poll deny.
	require.NoError(t, st.UpsertIntelSettings(ctx, domain.IntelSettings{
		ResearchAllowlistJSON: `["other.example.test"]`, UpdatedAt: time.Now().UTC(),
	}))
	_, err = svc.Register(ctx, "eng-1")
	require.ErrorIs(t, err, ErrAllowlistDenied)
	_, err = svc.Poll(ctx, cid)
	require.ErrorIs(t, err, ErrAllowlistDenied)

	// Restore allowlist; unknown correlation id and server errors are unavailable.
	require.NoError(t, st.UpsertIntelSettings(ctx, domain.IntelSettings{
		ResearchAllowlistJSON: `["127.0.0.1"]`, UpdatedAt: time.Now().UTC(),
	}))
	_, err = svc.Poll(ctx, "unknown_correlation_id")
	require.ErrorIs(t, err, ErrUnavailable)
	require.NotContains(t, err.Error(), "token-123")

	fake.mu.Lock()
	fake.registerStatus = http.StatusInternalServerError
	fake.mu.Unlock()
	_, err = svc.Register(ctx, "eng-1")
	require.ErrorIs(t, err, ErrUnavailable)
	require.NotContains(t, err.Error(), "token-123")

	// Wrong registration message / invalid JSON / unknown fields fail closed.
	for name, body := range map[string][]byte{
		"wrong message":      []byte(`{"message":"registration rejected"}`),
		"invalid json":       []byte(`not-json`),
		"trailing content":   []byte(`{"message":"registration successful"} trailing`),
		"unknown extra key":  []byte(`{"message":"registration successful","unexpected":true}`),
		"wrong message type": []byte(`{"message":123}`),
	} {
		t.Run(name, func(t *testing.T) {
			fake.mu.Lock()
			fake.registerStatus = 0
			fake.registerBody = body
			fake.mu.Unlock()
			_, err := svc.Register(ctx, "eng-1")
			require.ErrorIs(t, err, ErrUnavailable)
			require.NotContains(t, err.Error(), "token-123")
		})
	}
	fake.mu.Lock()
	fake.registerBody = nil
	fake.mu.Unlock()

	// Poll malformed/unknown field responses fail closed.
	cid, err = svc.Register(ctx, "eng-1")
	require.NoError(t, err)
	for name, body := range map[string][]byte{
		"unknown field": []byte(`{"data":[],"extra":[],"aes_key":"","tlddata":[],"unexpected":true}`),
		"trailing":      []byte(`{"data":[],"extra":[],"aes_key":""} trailing`),
		"wrong type":    []byte(`{"data":"not-array","extra":[],"aes_key":""}`),
		"not json":      []byte(`nope`),
	} {
		t.Run("poll/"+name, func(t *testing.T) {
			fake.mu.Lock()
			fake.pollBody = body
			fake.mu.Unlock()
			_, err := svc.Poll(ctx, cid)
			require.ErrorIs(t, err, ErrUnavailable)
			require.NotContains(t, err.Error(), "token-123")
		})
	}
	fake.mu.Lock()
	fake.pollBody = nil
	fake.mu.Unlock()

}

func TestServiceHTTPHardeningRedirectBodyCapTLSAndSSRF(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newOASTTestEnv(t, []string{"127.0.0.1", "oast.example.test"})
	token := "hardening-token-secret-abc"
	fake := newFakeInteractsh(t, token)
	oastTestConfig(t, svc, fake.server.URL, true, token)

	// Redirect must not be followed.
	fake.mu.Lock()
	fake.redirect = true
	fake.registerCalls = 0
	fake.mu.Unlock()
	_, err := svc.Register(ctx, "eng-1")
	require.ErrorIs(t, err, ErrUnavailable)
	require.NotContains(t, err.Error(), token)
	fake.mu.Lock()
	require.Equal(t, 1, fake.registerCalls)
	fake.redirect = false
	fake.mu.Unlock()

	// Response body > 1 MiB is rejected.
	fake.mu.Lock()
	fake.registerBody = bytes.Repeat([]byte("A"), MaxBodyBytes+1)
	fake.mu.Unlock()
	_, err = svc.Register(ctx, "eng-1")
	require.ErrorIs(t, err, ErrUnavailable)
	require.NotContains(t, err.Error(), token)
	fake.mu.Lock()
	fake.registerBody = nil
	fake.mu.Unlock()

	// Self-signed TLS is rejected (TLS verification enabled).
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"message":"registration successful"}`))
	}))
	t.Cleanup(tlsServer.Close)
	require.Contains(t, tlsServer.URL, "127.0.0.1")
	svcTLS, _, _ := newOASTTestEnv(t, []string{"127.0.0.1"})
	_, err = svcTLS.UpdateConfig(ctx, UpdateInput{
		Enabled: true, ServerURL: tlsServer.URL, AllowPrivate: true, Token: token,
	})
	require.NoError(t, err)
	_, err = svcTLS.Register(ctx, "eng-1")
	require.ErrorIs(t, err, ErrUnavailable)
	require.NotContains(t, err.Error(), token)

	// DNS resolution to private/metadata/link-local addresses is rejected when
	// disallowed by allow_private/always-dangerous rules.
	svcSSRF, _, _ := newOASTTestEnv(t, []string{"oast.example.test"})
	_, err = svcSSRF.UpdateConfig(ctx, UpdateInput{Enabled: true, ServerURL: "https://oast.example.test", AllowPrivate: false})
	require.NoError(t, err)
	for name, ip := range map[string]string{
		"private":     "10.1.2.3",
		"loopback":    "127.0.0.1",
		"metadata":    "169.254.169.254",
		"linklocal":   "169.254.1.2",
		"metadata6":   "fd00:ec2::254",
		"linklocal6":  "fe80::1",
		"cgnat":       "100.64.0.1",
		"ietf":        "192.0.0.8",
		"benchmark":   "198.18.0.5",
		"reserved":    "240.0.0.1",
		"nat64priv":   "64:ff9b::a00:1",
		"nat64meta":   "64:ff9b::a9fe:a9fe",
		"unspecified": "0.0.0.0",
	} {
		t.Run("ssrf/"+name, func(t *testing.T) {
			addr := net.ParseIP(ip)
			require.NotNil(t, addr)
			svcSSRF.Resolver = &staticOASTResolver{addrs: []net.IPAddr{{IP: addr}}}
			_, err := svcSSRF.Register(ctx, "eng-1")
			require.ErrorIs(t, err, ErrUnavailable)
		})
	}
}

type staticOASTResolver struct {
	addrs []net.IPAddr
	err   error
}

func (r *staticOASTResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.addrs, nil
}

func TestServicePollBoundsAndTokenRedactionInErrors(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newOASTTestEnv(t, []string{"127.0.0.1"})
	token := "bounds-token-secret-777"
	fake := newFakeInteractsh(t, token)
	oastTestConfig(t, svc, fake.server.URL, true, token)
	cid, err := svc.Register(ctx, "eng-bounds")
	require.NoError(t, err)
	entries := make([]string, 0, 120)
	for i := 0; i < 120; i++ {
		entries = append(entries, fmt.Sprintf(`{"protocol":"http","unique-id":"id-%d","full-id":"id-%d.oast.example.test","raw-request":"GET /%d token=%s","raw-response":"ok","remote-address":"192.0.2.%d","timestamp":"2026-12-18T10:00:00Z"}`, i, i, i, token, i%250))
	}
	fake.mu.Lock()
	fake.responses = entries
	fake.mu.Unlock()
	interactions, err := svc.Poll(ctx, cid)
	require.NoError(t, err)
	require.Len(t, interactions, MaxInteractions)
	for _, item := range interactions {
		require.True(t, item.Untrusted)
		require.NotContains(t, item.RawRequest, token)
		require.NotContains(t, item.RawRequest, "\x00")
	}
	for _, ev := range eventPayloadStrings(t, st) {
		require.NotContains(t, ev, token)
	}
	raw, err := st.GetSetting(ctx, ConfigKey)
	require.NoError(t, err)
	require.NotContains(t, raw, token)

	// Network failure error must not contain the secret token or poll secret.
	fake.mu.Lock()
	fake.pollStatus = http.StatusInternalServerError
	fake.mu.Unlock()
	_, err = svc.Poll(ctx, cid)
	require.ErrorIs(t, err, ErrUnavailable)
	require.NotContains(t, err.Error(), token)
	require.NotContains(t, err.Error(), fake.secrets[cid])

	// Invalid correlation handle is rejected before network.
	_, err = svc.Poll(ctx, "bad/correlation")
	require.ErrorIs(t, err, ErrUnavailable)
}

func TestServiceInvalidStoredConfigFailsClosed(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newOASTTestEnv(t, []string{"127.0.0.1"})
	// Invalidly sealed token fails closed without echoing the stored value.
	require.NoError(t, st.PutSetting(ctx, ConfigKey, `{"enabled":true,"server_url":"http://127.0.0.1:1","token_encrypted":"not-base64!!","allow_private":true}`, time.Now().UTC()))
	_, err := svc.Register(ctx, "eng-1")
	require.ErrorIs(t, err, ErrUnavailable)
	require.NotContains(t, err.Error(), "not-base64")
}

func TestServiceUpdateConfigConcurrentWritesPreserveState(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newOASTTestEnv(t, []string{"oast.example.test"})
	_, err := svc.UpdateConfig(ctx, UpdateInput{
		Enabled: true, ServerURL: "https://oast.example.test", Token: "initial-token-abcdef",
	})
	require.NoError(t, err)

	const workers = 12
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			in := UpdateInput{Enabled: true, ServerURL: "https://oast.example.test", AllowPrivate: i%2 == 0}
			if i%2 == 1 {
				in.Token = fmt.Sprintf("concurrent-token-%02d-xyz", i)
			}
			_, err := svc.UpdateConfig(ctx, in)
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	settings, err := svc.GetSettings(ctx)
	require.NoError(t, err)
	require.True(t, settings.Enabled, "concurrent update must not lose enabled")
	require.True(t, settings.TokenSet, "concurrent update must not lose the stored token")
	cfg, err := svc.loadConfig(ctx)
	require.NoError(t, err)
	token, err := svc.openToken(cfg)
	require.NoError(t, err)
	require.True(t, token == "initial-token-abcdef" || strings.HasPrefix(token, "concurrent-token-"),
		"stored token must be one of the successfully written values; got %q", token)
}

func TestServiceRegisterSessionCallbackInfoIsNonSecret(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newOASTTestEnv(t, []string{"127.0.0.1"})
	token := "callback-info-token-secret"
	fake := newFakeInteractsh(t, token)
	oastTestConfig(t, svc, fake.server.URL, true, token)

	reg, err := svc.RegisterSession(ctx, "eng-callback")
	require.NoError(t, err)
	require.Len(t, reg.CorrelationID, correlationLen)
	require.Equal(t, "127.0.0.1", reg.ServerHost)
	require.Len(t, reg.Nonce, nonceLength)
	for _, r := range reg.Nonce {
		require.Contains(t, zbase32Alphabet, string(r))
	}
	require.Equal(t, reg.CorrelationID+reg.Nonce+"."+reg.ServerHost, reg.CallbackHost)
	require.Equal(t, "127.0.0.1", svc.ServerHostFor(reg.CorrelationID))

	encoded, err := json.Marshal(reg)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), token)
	fake.mu.Lock()
	secret := fake.secrets[reg.CorrelationID]
	fake.mu.Unlock()
	require.NotEmpty(t, secret)
	require.NotContains(t, string(encoded), secret)
	for _, ev := range eventPayloadStrings(t, st) {
		require.NotContains(t, ev, token)
		require.NotContains(t, ev, secret)
	}
}

func TestServicePollBoundsDecryptAttempts(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newOASTTestEnv(t, []string{"127.0.0.1"})
	token := "decrypt-bound-token-secret"
	fake := newFakeInteractsh(t, token)
	oastTestConfig(t, svc, fake.server.URL, true, token)
	cid, err := svc.Register(ctx, "eng-decrypt-bound")
	require.NoError(t, err)

	garbage := make([]string, 0, maxDecryptAttempts)
	for i := 0; i < maxDecryptAttempts; i++ {
		garbage = append(garbage, "not-base64!!!")
	}
	fake.mu.Lock()
	fake.rawData = garbage
	fake.responses = []string{readOASTFixture(t, "interaction_http.json")}
	fake.mu.Unlock()

	interactions, err := svc.Poll(ctx, cid)
	require.NoError(t, err)
	require.Empty(t, interactions,
		"entries after the RSA-OAEP attempt cap must not be decrypted")
}
