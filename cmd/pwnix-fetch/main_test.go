package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fetchOutput struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Truncated   bool   `json:"truncated"`
}

func runFetch(t *testing.T, args []string, client *http.Client) (int, fetchOutput, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr, client)
	var out fetchOutput
	if stdout.Len() > 0 {
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &out))
	}
	return code, out, stdout.String(), stderr.String()
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func testClient(server *httptest.Server, timeout time.Duration) *http.Client {
	return &http.Client{Transport: server.Client().Transport, Timeout: timeout}
}

func TestRunHonorsProxyEnvironment(t *testing.T) {
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodGet || r.URL.Scheme != "http" || r.URL.Host != "example.invalid" || r.URL.Path != "/through-proxy" {
			http.Error(w, "unexpected proxy request: "+r.Method+" "+r.URL.String(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/x-proxied")
		_, _ = io.WriteString(w, "proxied-body")
	}))
	defer proxy.Close()

	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	t.Setenv("ALL_PROXY", "")
	t.Setenv("all_proxy", "")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	code, out, stdout, stderr := runFetch(t, []string{"-url", "http://example.invalid/through-proxy"}, nil)
	require.Equal(t, 0, code, "stderr=%q stdout=%q", stderr, stdout)
	require.Empty(t, stderr)
	require.Equal(t, 200, out.Status)
	require.Equal(t, "application/x-proxied", out.ContentType)
	require.Equal(t, "proxied-body", out.Body)
	require.False(t, out.Truncated)
	require.EqualValues(t, 1, hits.Load())
}

func TestNewHTTPClient(t *testing.T) {
	c := newHTTPClient(0)
	require.Equal(t, 20*time.Second, c.Timeout)
	tr, ok := c.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, tr.Proxy)

	c = newHTTPClient(30)
	require.Equal(t, 30*time.Second, c.Timeout)
}

type recordedRequest struct {
	method    string
	auth      string
	cookie    string
	proxyAuth string
}

func TestRunGET(t *testing.T) {
	seen := make(chan recordedRequest, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- recordedRequest{
			method:    r.Method,
			auth:      r.Header.Get("Authorization"),
			cookie:    r.Header.Get("Cookie"),
			proxyAuth: r.Header.Get("Proxy-Authorization"),
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `hello <world> & "quotes"`)
	}))
	defer server.Close()

	code, out, stdout, stderr := runFetch(t, []string{"-url", server.URL + "/hello"}, testClient(server, 5*time.Second))
	require.Equal(t, 0, code, "stderr=%q", stderr)
	require.Empty(t, stderr)
	req := <-seen
	require.Equal(t, http.MethodGet, req.method)
	require.Empty(t, req.auth)
	require.Empty(t, req.cookie)
	require.Empty(t, req.proxyAuth)
	require.Equal(t, 200, out.Status)
	require.Equal(t, "text/plain; charset=utf-8", out.ContentType)
	require.Equal(t, `hello <world> & "quotes"`, out.Body)
	require.False(t, out.Truncated)
	require.True(t, json.Valid([]byte(stdout)))
	require.True(t, strings.HasSuffix(stdout, "\n"))
}

func TestRunValidFlagBoundaries(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	code, out, _, stderr := runFetch(t, []string{
		"-X", "GET",
		"-url", server.URL,
		"-max-bytes", "2097152",
		"-timeout-s", "30",
	}, testClient(server, 5*time.Second))
	require.Equal(t, 0, code, "stderr=%q", stderr)
	require.Empty(t, stderr)
	require.Equal(t, 200, out.Status)
	require.Equal(t, "ok", out.Body)
	require.False(t, out.Truncated)
}

func TestRunHEAD(t *testing.T) {
	seen := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Method
		w.Header().Set("Content-Type", "application/pdf")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	code, out, stdout, stderr := runFetch(t, []string{"-X", "HEAD", "-url", server.URL + "/doc.pdf"}, testClient(server, 5*time.Second))
	require.Equal(t, 0, code, "stderr=%q", stderr)
	require.Empty(t, stderr)
	require.Equal(t, http.MethodHead, <-seen)
	require.Equal(t, 200, out.Status)
	require.Equal(t, "application/pdf", out.ContentType)
	require.Empty(t, out.Body)
	require.False(t, out.Truncated)
	require.True(t, json.Valid([]byte(stdout)))
}

func TestRunTruncation(t *testing.T) {
	body := strings.Repeat("x", 100)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()

	t.Run("truncated", func(t *testing.T) {
		code, out, _, stderr := runFetch(t, []string{"-url", server.URL, "-max-bytes", "16"}, testClient(server, 5*time.Second))
		require.Equal(t, 0, code, "stderr=%q", stderr)
		require.Equal(t, strings.Repeat("x", 16), out.Body)
		require.True(t, out.Truncated)
		require.Equal(t, 200, out.Status)
	})

	t.Run("exact limit not truncated", func(t *testing.T) {
		code, out, _, stderr := runFetch(t, []string{"-url", server.URL, "-max-bytes", "100"}, testClient(server, 5*time.Second))
		require.Equal(t, 0, code, "stderr=%q", stderr)
		require.Equal(t, body, out.Body)
		require.False(t, out.Truncated)
	})

	t.Run("over limit truncated", func(t *testing.T) {
		code, out, _, stderr := runFetch(t, []string{"-url", server.URL, "-max-bytes", "99"}, testClient(server, 5*time.Second))
		require.Equal(t, 0, code, "stderr=%q", stderr)
		require.Equal(t, body[:99], out.Body)
		require.True(t, out.Truncated)
	})
}

func TestRunHTTPErrorStatusStillPrintsJSON(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"400", http.StatusBadRequest, "bad request"},
		{"404", http.StatusNotFound, "not found"},
		{"500", http.StatusInternalServerError, "server error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()

			code, out, _, stderr := runFetch(t, []string{"-url", server.URL + "/fail"}, testClient(server, 5*time.Second))
			require.Equal(t, 0, code, "stderr=%q", stderr)
			require.Empty(t, stderr)
			require.Equal(t, tc.status, out.Status)
			require.Equal(t, "text/plain; charset=utf-8", out.ContentType)
			require.Equal(t, tc.body, out.Body)
			require.False(t, out.Truncated)
		})
	}
}

func noNetworkClient() *http.Client {
	return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("unexpected network request")
	})}
}

func TestRunRejectsInvalidArguments(t *testing.T) {
	validURL := "http://example.invalid/test"
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"missing url", nil, "url"},
		{"empty url", []string{"-url", ""}, "url"},
		{"relative url", []string{"-url", "/relative/path"}, "scheme"},
		{"scheme relative url", []string{"-url", "//example.com/path"}, "scheme"},
		{"ftp scheme", []string{"-url", "ftp://example.com/file"}, "scheme"},
		{"file scheme", []string{"-url", "file:///etc/passwd"}, "scheme"},
		{"url without host", []string{"-url", "http://"}, "host"},
		{"url with whitespace", []string{"-url", "http://exa mple.com/"}, "whitespace"},
		{"invalid method post", []string{"-url", validURL, "-X", "POST"}, "method"},
		{"lowercase method", []string{"-url", validURL, "-X", "get"}, "method"},
		{"empty method", []string{"-url", validURL, "-X", ""}, "method"},
		{"zero max bytes", []string{"-url", validURL, "-max-bytes", "0"}, "max-bytes"},
		{"negative max bytes", []string{"-url", validURL, "-max-bytes", "-1"}, "max-bytes"},
		{"too large max bytes", []string{"-url", validURL, "-max-bytes", "2097153"}, "max-bytes"},
		{"zero timeout", []string{"-url", validURL, "-timeout-s", "0"}, "timeout-s"},
		{"negative timeout", []string{"-url", validURL, "-timeout-s", "-3"}, "timeout-s"},
		{"too large timeout", []string{"-url", validURL, "-timeout-s", "31"}, "timeout-s"},
		{"unknown flag", []string{"-bogus", "x"}, "flag"},
		{"invalid flag value", []string{"-url", validURL, "-max-bytes", "not-a-number"}, "max-bytes"},
		{"missing flag value", []string{"-url"}, "flag"},
		{"unexpected positional argument", []string{"-url", validURL, "extra"}, "unexpected"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stdout, stderr := runFetch(t, tc.args, noNetworkClient())
			require.Equal(t, 1, code)
			require.Empty(t, stdout)
			require.NotEmpty(t, stderr)
			require.Contains(t, strings.ToLower(stderr), tc.want)
		})
	}
}

func TestRunNetworkErrorExitsOne(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	target := server.URL
	server.Close()

	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	code, _, stdout, stderr := runFetch(t, []string{"-url", target}, client)
	require.Equal(t, 1, code)
	require.Empty(t, stdout)
	require.NotEmpty(t, stderr)
	require.Contains(t, strings.ToLower(stderr), "request")
}

func TestRunClientTimeoutExitsOne(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(300 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	}))
	defer server.Close()

	start := time.Now()
	code, _, stdout, stderr := runFetch(t, []string{"-url", server.URL}, testClient(server, 30*time.Millisecond))
	require.Equal(t, 1, code)
	require.Less(t, time.Since(start), 250*time.Millisecond)
	require.Empty(t, stdout)
	require.NotEmpty(t, stderr)
	require.Contains(t, strings.ToLower(stderr), "request")
}
