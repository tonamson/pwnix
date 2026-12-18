package oasttools

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/oast"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

func decodeToolOutput(t *testing.T, raw string) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &out), raw)
	return out
}

func newOASTToolsTestService(t *testing.T, allowHosts []string) (*oast.Service, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	allowJSON, _ := json.Marshal(allowHosts)
	require.NoError(t, st.UpsertIntelSettings(ctx, domain.IntelSettings{
		EnabledSourcesJSON:    "[]",
		ResearchAllowlistJSON: string(allowJSON),
		UpdatedAt:             time.Now().UTC(),
	}))
	sealer, err := secrets.New(bytes.Repeat([]byte{0x55}, 32))
	require.NoError(t, err)
	return oast.NewService(st, sealer), st
}

func TestServiceExecuteNilUnavailable(t *testing.T) {
	svc := &Service{}
	out, err := svc.Execute(context.Background(), "eng-1", Args{Action: "register"})
	require.NoError(t, err)
	parsed := decodeToolOutput(t, out)
	require.Equal(t, "oast_unavailable", parsed["status"])
	require.Equal(t, "register", parsed["action"])
	require.Equal(t, "not_configured", parsed["reason"])

	out, err = svc.Execute(context.Background(), "eng-1", Args{Action: "poll", CorrelationID: "abc"})
	require.NoError(t, err)
	parsed = decodeToolOutput(t, out)
	require.Equal(t, "oast_unavailable", parsed["status"])
	require.Equal(t, "poll", parsed["action"])
	require.Equal(t, true, parsed["untrusted"])
}

func TestServiceExecuteDisabledAndAllowlistDenied(t *testing.T) {
	ctx := context.Background()
	oastSvc, st := newOASTToolsTestService(t, []string{"127.0.0.1"})

	// Disabled config.
	_, err := oastSvc.UpdateConfig(ctx, oast.UpdateInput{Enabled: false})
	require.NoError(t, err)
	svc := &Service{OAST: oastSvc}
	out, err := svc.Execute(ctx, "eng-1", Args{Action: "register"})
	require.NoError(t, err)
	require.Equal(t, "oast_disabled", decodeToolOutput(t, out)["status"])
	out, err = svc.Execute(ctx, "eng-1", Args{Action: "poll", CorrelationID: "abc"})
	require.NoError(t, err)
	require.Equal(t, "oast_disabled", decodeToolOutput(t, out)["status"])

	// Allowlist denied after configuration is saved.
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"message":"registration successful"}`))
	}))
	t.Cleanup(fake.Close)
	_, err = oastSvc.UpdateConfig(ctx, oast.UpdateInput{
		Enabled: true, ServerURL: fake.URL, AllowPrivate: true, Token: "secret-token-abc",
	})
	require.NoError(t, err)
	require.NoError(t, st.UpsertIntelSettings(ctx, domain.IntelSettings{
		ResearchAllowlistJSON: `["other.example.test"]`, UpdatedAt: time.Now().UTC(),
	}))
	out, err = svc.Execute(ctx, "eng-1", Args{Action: "register"})
	require.NoError(t, err)
	parsed := decodeToolOutput(t, out)
	require.Equal(t, "oast_allowlist_denied", parsed["status"])
	require.NotContains(t, out, "secret-token-abc")
	out, err = svc.Execute(ctx, "eng-1", Args{Action: "poll", CorrelationID: "abc"})
	require.NoError(t, err)
	parsed = decodeToolOutput(t, out)
	require.Equal(t, "oast_allowlist_denied", parsed["status"])
	require.NotContains(t, out, "secret-token-abc")
}

func TestServiceExecuteRegisterPollOutputs(t *testing.T) {
	ctx := context.Background()
	oastSvc, st := newOASTToolsTestService(t, []string{"127.0.0.1"})
	token := "tool-output-secret-token"
	var sawAuth []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = append(sawAuth, r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/register":
			_, _ = w.Write([]byte(`{"message":"registration successful","capabilities":{}}`))
		case "/poll":
			_, _ = w.Write([]byte(`{"data":[],"extra":[],"aes_key":"","tlddata":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(fake.Close)
	_, err := oastSvc.UpdateConfig(ctx, oast.UpdateInput{
		Enabled: true, ServerURL: fake.URL, AllowPrivate: true, Token: token,
	})
	require.NoError(t, err)
	svc := &Service{OAST: oastSvc}

	out, err := svc.Execute(ctx, "eng-1", Args{Action: "register"})
	require.NoError(t, err)
	require.NotContains(t, out, token)
	parsed := decodeToolOutput(t, out)
	require.Equal(t, "oast_registered", parsed["status"])
	require.Equal(t, "register", parsed["action"])
	require.Equal(t, false, parsed["untrusted"])
	cid, _ := parsed["correlation_id"].(string)
	require.Regexp(t, `^[A-Za-z0-9_-]{1,64}$`, cid)
	require.Equal(t, "127.0.0.1", parsed["server_host"])
	nonce, _ := parsed["nonce"].(string)
	require.Regexp(t, `^[a-z0-9]{13}$`, nonce)
	callbackHost, _ := parsed["callback_host"].(string)
	require.Equal(t, cid+nonce+".127.0.0.1", callbackHost)
	regCitations, ok := parsed["citations"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, regCitations)
	require.Equal(t, "127.0.0.1", regCitations[0].(map[string]any)["server_host"])
	require.Equal(t, []string{token}, sawAuth)

	out, err = svc.Execute(ctx, "eng-1", Args{Action: "poll", CorrelationID: cid})
	require.NoError(t, err)
	require.NotContains(t, out, token)
	parsed = decodeToolOutput(t, out)
	require.Equal(t, "oast_polled", parsed["status"])
	require.Equal(t, "poll", parsed["action"])
	require.Equal(t, cid, parsed["correlation_id"])
	require.Equal(t, true, parsed["untrusted"])
	require.Equal(t, float64(0), parsed["count"])
	citations, ok := parsed["citations"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, citations)
	require.Equal(t, "interactsh", citations[0].(map[string]any)["source"])
	require.Equal(t, "127.0.0.1", citations[0].(map[string]any)["server_host"])
	require.Equal(t, token, sawAuth[1])

	// Audit events exist and never contain the token.
	events, err := st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	var registered, polled bool
	for _, ev := range events {
		require.False(t, strings.Contains(ev.PayloadJSON, token))
		if ev.Kind == "oast_registered" {
			registered = true
		}
		if ev.Kind == "oast_polled" {
			polled = true
		}
	}
	require.True(t, registered)
	require.True(t, polled)

	// Unreachable server -> structured oast_unavailable.
	fake.Close()
	out, err = svc.Execute(ctx, "eng-1", Args{Action: "register"})
	require.NoError(t, err)
	parsed = decodeToolOutput(t, out)
	require.Equal(t, "oast_unavailable", parsed["status"])
	require.NotContains(t, out, token)
}
