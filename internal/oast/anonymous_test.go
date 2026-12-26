package oast

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const testOnionHost = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"

func seedOASTConfig(t *testing.T, svc *Service, serverURL string) {
	t.Helper()
	sealed, err := svc.Sealer.Seal([]byte("test-token-123456"))
	require.NoError(t, err)
	cfg := Config{
		Enabled:        true,
		ServerURL:      serverURL,
		TokenEncrypted: base64.StdEncoding.EncodeToString(sealed),
	}
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	require.NoError(t, svc.Store.PutSetting(context.Background(), ConfigKey, string(raw), time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type sentinelResolver struct{ calls atomic.Int32 }

func (r *sentinelResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	r.calls.Add(1)
	return nil, errors.New("system resolver must not be called")
}

func TestOASTModeValidation(t *testing.T) {
	require.NoError(t, ValidateOASTEndpoint(OASTDisabled, ""))
	require.ErrorIs(t, ValidateOASTEndpoint(OASTDisabled, "https://"+testOnionHost), ErrOASTDisabled)
	require.NoError(t, ValidateOASTEndpoint(OASTOnionOnly, "https://"+testOnionHost))
	require.NoError(t, ValidateOASTEndpoint(OASTOnionOnly, "https://"+testOnionHost+":8443"))
	require.ErrorIs(t, ValidateOASTEndpoint(OASTOnionOnly, "http://"+testOnionHost), ErrOASTCleartext)
	require.Error(t, ValidateOASTEndpoint(OASTOnionOnly, "https://oast.example.com"))
	require.Error(t, ValidateOASTEndpoint(OASTOnionOnly, "https://localhost"))
	require.Error(t, ValidateOASTEndpoint(OASTOnionOnly, "https://user:pass@"+testOnionHost))
	require.Error(t, ValidateOASTEndpoint(OASTOnionOnly, "https://"+testOnionHost+"/path"))
	require.Error(t, ValidateOASTEndpoint(OASTOnionOnly, "https://"+testOnionHost+"?q=1"))
	require.Error(t, ValidateOASTEndpoint(OASTOnionOnly, "https://short.onion"))
	require.Error(t, ValidateOASTEndpoint(OASTMode("bogus"), ""))
	require.ErrorIs(t, ValidateOASTEndpoint(OASTOnionOnly, ""), ErrOASTPolicyNotConfigured)
}

func TestOASTAnonymousFailClosedAndTorTransport(t *testing.T) {
	svc, _, _ := newOASTTestEnv(t, nil) // allowlist intentionally empty
	reqCtx := context.Background()
	svc.AnonymousRequired = true
	_, err := svc.RegisterSession(reqCtx, "eng-1")
	require.ErrorIs(t, err, ErrOASTPolicyNotConfigured)
	_, err = svc.Poll(reqCtx, "bad")
	require.ErrorIs(t, err, ErrOASTPolicyNotConfigured)

	// ConfigureAnonymous rejects incomplete policies.
	require.ErrorIs(t, svc.ConfigureAnonymous(AnonymousPolicy{Mode: OASTOnionOnly, TorResolver: func(context.Context, string) ([]net.IP, error) { return nil, nil }}), ErrOASTPolicyNotConfigured)
	require.Error(t, svc.ConfigureAnonymous(AnonymousPolicy{Mode: OASTMode("bogus")}))

	// Disabled policy denies registration.
	require.NoError(t, svc.ConfigureAnonymous(AnonymousPolicy{Mode: OASTDisabled}))
	_, err = svc.RegisterSession(reqCtx, "eng-1")
	require.ErrorIs(t, err, ErrOASTDisabled)

	// Onion-only without an allowlisted host or system DNS still registers via
	// the injected Tor transport.
	seedOASTConfig(t, svc, "https://"+testOnionHost)
	var calls atomic.Int32
	var gotURL, gotAuth string
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		gotURL = r.URL.String()
		gotAuth = r.Header.Get("Authorization")
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"message":"registration successful"}`)),
			Request:    r,
		}, nil
	})
	resolver := &sentinelResolver{}
	svc.Resolver = resolver
	require.NoError(t, svc.ConfigureAnonymous(AnonymousPolicy{
		Mode:         OASTOnionOnly,
		TorResolver:  func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("93.184.216.34")}, nil },
		TorTransport: transport,
	}))
	reg, err := svc.RegisterSession(reqCtx, "eng-1")
	require.NoError(t, err)
	require.NotEmpty(t, reg.CorrelationID)
	require.Equal(t, testOnionHost, reg.ServerHost)
	require.EqualValues(t, 1, calls.Load())
	require.Contains(t, gotURL, "https://"+testOnionHost+"/register")
	require.Equal(t, "test-token-123456", gotAuth)
	require.Zero(t, resolver.calls.Load(), "system resolver must never be used in onion mode")

	// Cleartext or clearnet stored URLs are rejected before transport use.
	seedOASTConfig(t, svc, "http://"+testOnionHost)
	_, err = svc.RegisterSession(reqCtx, "eng-1")
	require.ErrorIs(t, err, ErrOASTCleartext)
	seedOASTConfig(t, svc, "https://oast.example.com")
	_, err = svc.RegisterSession(reqCtx, "eng-1")
	require.Error(t, err)
	require.EqualValues(t, 1, calls.Load())

	// Reconfiguring to disabled does not leave old sessions usable.
	require.NoError(t, svc.ConfigureAnonymous(AnonymousPolicy{Mode: OASTDisabled}))
	_, err = svc.Poll(reqCtx, reg.CorrelationID)
	require.ErrorIs(t, err, ErrOASTDisabled)
	_ = bytes.MinRead
}
