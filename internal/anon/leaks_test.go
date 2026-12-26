package anon

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLeakReport(t *testing.T) {
	var checks []Check
	for _, name := range RequiredChecks() {
		checks = append(checks, Check{Name: name, Status: CheckPassed})
	}
	rep := Evaluate(checks)
	require.Equal(t, "passed", rep.Status)
	require.Zero(t, rep.Leaks)
	require.Len(t, rep.Checks, 8)

	checks[0].Status = CheckFailed
	rep = Evaluate(checks)
	require.Equal(t, "failed", rep.Status)
	require.Equal(t, 1, rep.Leaks)

	checks[0].Status = CheckSkipped
	rep = Evaluate(checks)
	require.Equal(t, "inconclusive", rep.Status)
	require.Zero(t, rep.Leaks)
}

type fakeArtifactReader struct {
	data map[string]string
	err  error
}

func (f fakeArtifactReader) Read(_ context.Context, id string, _ int64) ([]byte, string, int64, error) {
	if f.err != nil {
		return nil, "", 0, f.err
	}
	s := f.data[id]
	return []byte(s), "", int64(len(s)), nil
}

func TestLeakRunner(t *testing.T) {
	sentinel := "10.99.88.77"
	redactor := NewIPRedactor([]net.Addr{
		&net.IPAddr{IP: net.ParseIP(sentinel)},
		&net.IPNet{IP: net.ParseIP("2001:db8::77"), Mask: net.CIDRMask(64, 128)},
	})

	var systemResolveCalls atomic.Int32
	var directCalls atomic.Int32
	baseEnv := map[string]string{
		"PWNIX_TOR_SOCKS_ADDR":   "172.28.0.2:9050",
		"PWNIX_TOR_DNS_ADDR":     "172.28.0.2:5353",
		"PWNIX_OAST_MODE":        "onion_only",
		"PWNIX_OAST_SERVER_URL":  "https://" + strings.Repeat("a", 56) + ".onion",
		"PWNIX_BROWSER_VERIFIED": "true",
	}
	fullReq := LeakRequest{
		EngagementID: "eng-1",
		OperationID:  "op-1",
		ProbeDirect: func(context.Context) error {
			directCalls.Add(1)
			return nil
		},
		ProbeIPv6: func(context.Context) error { return nil },
		SystemResolve: func(context.Context, string) ([]net.IP, error) {
			systemResolveCalls.Add(1)
			return nil, errors.New("system resolver must not be called")
		},
		TorResolve: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		},
		Headers:         http.Header{"User-Agent": {"Mozilla/5.0"}},
		CapturedRequest: "GET / HTTP/1.1\r\nHost: example.com\r\n",
		Env:             baseEnv,
		SurfaceText:     []string{"visible M11-VISIBLE-SENTINEL"},
		DBText:          []string{"clean persisted text"},
		LogText:         []string{"clean log line"},
		ArtifactIDs:     []string{"art-1"},
	}
	runner := &Runner{Artifacts: fakeArtifactReader{data: map[string]string{"art-1": "clean artifact"}}, Redactor: redactor}

	rep, err := runner.Run(context.Background(), fullReq)
	require.NoError(t, err)
	require.Equal(t, "passed", rep.Status, "%+v", rep.Checks)
	require.Zero(t, rep.Leaks)
	require.Len(t, rep.Checks, len(RequiredChecks()))
	require.EqualValues(t, 1, directCalls.Load())
	require.Zero(t, systemResolveCalls.Load(), "system resolver must never be invoked")
	rawReport, err := json.Marshal(rep)
	require.NoError(t, err)
	require.NotContains(t, string(rawReport), sentinel)

	// Nil direct probe is skipped, never passed, making the report inconclusive.
	nilProbe := fullReq
	nilProbe.ProbeDirect = nil
	rep, err = runner.Run(context.Background(), nilProbe)
	require.NoError(t, err)
	require.Equal(t, "inconclusive", rep.Status)
	var directStatus CheckStatus
	for _, c := range rep.Checks {
		if c.Name == "direct_dial" {
			directStatus = c.Status
		}
	}
	require.Equal(t, CheckSkipped, directStatus)

	// Each leak input is detected.
	cases := []struct {
		name   string
		mutate func(*LeakRequest)
	}{
		{"surface", func(r *LeakRequest) { r.SurfaceText = append(r.SurfaceText, "leaked "+sentinel) }},
		{"db", func(r *LeakRequest) { r.DBText = append(r.DBText, "row "+sentinel) }},
		{"log", func(r *LeakRequest) { r.LogText = append(r.LogText, "log "+sentinel) }},
		{"headers", func(r *LeakRequest) { r.Headers.Set("X-Forwarded-For", "203.0.113.5") }},
		{"captured", func(r *LeakRequest) { r.CapturedRequest += "Forwarded: for=203.0.113.5\r\n" }},
		{"proxy", func(r *LeakRequest) { r.Env["HTTP_PROXY"] = "http://203.0.113.9:8080" }},
		{"oast", func(r *LeakRequest) { r.Env["PWNIX_OAST_SERVER_URL"] = "http://" + strings.Repeat("a", 56) + ".onion" }},
		{"direct-probe", func(r *LeakRequest) {
			r.ProbeDirect = func(context.Context) error { return errors.New("direct dial succeeded") }
		}},
		{"ipv6-probe", func(r *LeakRequest) {
			r.ProbeIPv6 = func(context.Context) error { return errors.New("ipv6 dial succeeded") }
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := fullReq
			req.Env = map[string]string{}
			for k, v := range baseEnv {
				req.Env[k] = v
			}
			req.Headers = http.Header{"User-Agent": {"Mozilla/5.0"}}
			tc.mutate(&req)
			rep, err := runner.Run(context.Background(), req)
			require.NoError(t, err)
			require.Equal(t, "failed", rep.Status)
			require.NotZero(t, rep.Leaks)
		})
	}

	// Artifact text is scanned through the artifact reader.
	leaky := &Runner{
		Artifacts: fakeArtifactReader{data: map[string]string{"art-1": "body " + sentinel}},
		Redactor:  redactor,
	}
	rep, err = leaky.Run(context.Background(), fullReq)
	require.NoError(t, err)
	require.Equal(t, "failed", rep.Status)
	require.NotContains(t, mustJSON(t, rep), sentinel)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}
