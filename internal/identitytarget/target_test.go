package identitytarget_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
	"pwnix/internal/domain"
	"pwnix/internal/identitytarget"
)

func m10Engagement() domain.Engagement {
	now := time.Now().UTC()
	return domain.Engagement{
		ID: "eng-m10", Name: "M10", Client: "Assigned", ContractRef: "C-M10", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}
}

func validIdentityTarget() domain.AssignedPlatformTarget {
	return domain.AssignedPlatformTarget{
		ID: "id-tgt", EngagementID: "eng-m10", Platform: "identity", TargetMode: domain.TargetModeAssignedSandbox,
		ProviderKind: "entra", TenantID: "tenant-assigned", Endpoint: "https://login.assigned.example",
		AllowedHosts: []string{"login.assigned.example"}, CredentialRef: "cred-identity",
		Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned sandbox tenant",
	}
}

func TestIdentityTargetValidation(t *testing.T) {
	eng := m10Engagement()
	good := validIdentityTarget()
	require.NoError(t, identitytarget.ValidateIdentityTarget(good, eng))
	base, err := identitytarget.ResolveBaseURL(good)
	require.NoError(t, err)
	require.Equal(t, "https://login.assigned.example", base)

	cases := []struct {
		name string
		mut  func(*domain.AssignedPlatformTarget)
	}{
		{"lab mode", func(t *domain.AssignedPlatformTarget) { t.TargetMode = "lab" }},
		{"production mode", func(t *domain.AssignedPlatformTarget) { t.TargetMode = "production" }},
		{"wrong platform", func(t *domain.AssignedPlatformTarget) { t.Platform = "kubernetes" }},
		{"unknown provider", func(t *domain.AssignedPlatformTarget) { t.ProviderKind = "ping" }},
		{"no tenant", func(t *domain.AssignedPlatformTarget) { t.TenantID = "" }},
		{"no credential", func(t *domain.AssignedPlatformTarget) { t.CredentialRef = "" }},
		{"no auth note", func(t *domain.AssignedPlatformTarget) { t.AuthorizationNote = "" }},
		{"no assigned_by", func(t *domain.AssignedPlatformTarget) { t.AssignedBy = "" }},
		{"http", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "http://login.assigned.example" }},
		{"host not allowed", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "https://evil.assigned.example" }},
		{"userinfo", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "https://user:pass@login.assigned.example" }},
		{"query", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "https://login.assigned.example?x=1" }},
		{"fragment", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "https://login.assigned.example#frag" }},
		{"traversal", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "https://login.assigned.example/v1/../admin" }},
		{"wildcard host", func(t *domain.AssignedPlatformTarget) { t.AllowedHosts = []string{"*.assigned.example"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := good
			tc.mut(&bad)
			require.Error(t, identitytarget.ValidateIdentityTarget(bad, eng))
		})
	}

	// Case/trailing-dot normalization and explicit suffix entries.
	dotted := good
	dotted.Endpoint = "https://LOGIN.ASSIGNED.EXAMPLE./"
	dotted.AllowedHosts = []string{"login.assigned.example"}
	require.NoError(t, identitytarget.ValidateIdentityTarget(dotted, eng))

	suffix := good
	suffix.Endpoint = "https://tenant1.login.assigned.example"
	suffix.AllowedHosts = []string{".login.assigned.example"}
	require.NoError(t, identitytarget.ValidateIdentityTarget(suffix, eng))
	suffix.Endpoint = "https://evillogin.assigned.example"
	require.Error(t, identitytarget.ValidateIdentityTarget(suffix, eng))

	inactive := eng
	inactive.Status = domain.EngagementArchived
	require.Error(t, identitytarget.ValidateIdentityTarget(good, inactive))
}

func TestIdentityEndpointAllowlist(t *testing.T) {
	okSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer okSrv.Close()
	redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.invalid/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()
	bigSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", 4096)))
	}))
	defer bigSrv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(okSrv.Certificate())
	pool.AddCert(redirectSrv.Certificate())
	pool.AddCert(bigSrv.Certificate())
	// InsecureSkipVerify must be forced off even if supplied.
	client, err := identitytarget.NewHTTPClient([]string{"127.0.0.1"}, 5*time.Second, &tls.Config{RootCAs: pool, InsecureSkipVerify: true})
	require.NoError(t, err)
	tr, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	require.False(t, tr.TLSClientConfig.InsecureSkipVerify)
	require.Equal(t, uint16(tls.VersionTLS12), tr.TLSClientConfig.MinVersion)

	ctx := context.Background()
	body, status, err := identitytarget.DoBounded(ctx, client, okSrv.URL, []string{"127.0.0.1"}, 1024)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal(body, &parsed))
	require.Equal(t, true, parsed["ok"])

	// Redirect to a non-allowlisted host is refused during CheckRedirect.
	_, _, err = identitytarget.DoBounded(ctx, client, redirectSrv.URL, []string{"127.0.0.1"}, 1024)
	require.Error(t, err)
	require.Contains(t, err.Error(), "redirect target denied")

	// Oversized body is rejected.
	_, _, err = identitytarget.DoBounded(ctx, client, bigSrv.URL, []string{"127.0.0.1"}, 1024)
	require.Error(t, err)
	require.Contains(t, err.Error(), "exceeds")

	// Non-allowlisted endpoint is rejected before any request.
	_, _, err = identitytarget.DoBounded(ctx, client, okSrv.URL, []string{"other.example"}, 1024)
	require.Error(t, err)
}

func TestIdentityCapabilitySkips(t *testing.T) {
	names := map[string]bool{}
	for _, skip := range attcoverage.PlatformSkips() {
		if skip.Kind == "identity_tool" {
			names[skip.Name] = true
			require.NotEmpty(t, skip.Reason)
		}
	}
	for _, want := range []string{"roadtools_dump", "azurehound_collect", "aadinternals_action", "graphrunner_action"} {
		require.True(t, names[want], want)
	}
}
