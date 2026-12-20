package intel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeResolver struct {
	mu    sync.Mutex
	ips   map[string][]net.IPAddr
	calls map[string]int
	err   error
}

func (f *fakeResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[host]++
	if f.err != nil {
		return nil, f.err
	}
	if addrs, ok := f.ips[host]; ok {
		return addrs, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f *fakeResolver) callCount(host string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[host]
}

func testClient(hosts ...string) *Client {
	return &Client{
		AllowHTTP:         true,
		AllowPrivateHosts: hosts,
	}
}

func localTestClient() *Client {
	return testClient("127.0.0.1")
}

func serverURLForHost(t *testing.T, srv *httptest.Server, host string) string {
	t.Helper()
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	u.Host = net.JoinHostPort(host, u.Port())
	return u.String()
}

func TestGetJSONHappyPathAndStrictDecode(t *testing.T) {
	var gotUA, gotAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotAccept = r.Header.Get("Accept")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"hello":"world","extra_field":123}` + "\n"))
	}))
	defer srv.Close()

	cl := localTestClient()
	var out struct {
		Hello string `json:"hello"`
	}
	err := cl.GetJSON(context.Background(), srv.URL, []string{"127.0.0.1"}, &out)
	require.NoError(t, err)
	require.Equal(t, "world", out.Hello)
	require.Equal(t, defaultUserAgent, gotUA)
	require.Equal(t, "application/json", gotAccept)

	// Duplicate call just to ensure nullable behavior isn't flaky.
	var out2 map[string]any
	require.NoError(t, cl.GetJSON(context.Background(), srv.URL, []string{"127.0.0.1"}, &out2))
	require.Equal(t, float64(123), out2["extra_field"])
}

func TestGetJSONRejectsInvalidAndTrailingJSON(t *testing.T) {
	cases := map[string]string{
		"invalid":          `{"a":`,
		"empty":            ``,
		"trailing-object":  `{"a":1}{"a":2}`,
		"trailing-garbage": `{"a":1} not-json`,
		"truncated":        `{"a":1`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			var out map[string]any
			err := localTestClient().GetJSON(context.Background(), srv.URL, []string{"127.0.0.1"}, &out)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrInvalidJSON)
		})
	}
}

func TestSSRFGuardProductionDefaults(t *testing.T) {
	ctx := context.Background()
	var out map[string]any

	t.Run("http rejected", func(t *testing.T) {
		cl := &Client{}
		err := cl.GetJSON(ctx, "http://93.184.216.34/x", []string{"93.184.216.34"}, &out)
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "scheme")
	})

	t.Run("empty allowlist denies", func(t *testing.T) {
		cl := &Client{}
		err := cl.GetJSON(ctx, "https://example.com/x", nil, &out)
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "not in allowlist")
	})

	t.Run("unlisted host denied before resolve", func(t *testing.T) {
		res := &fakeResolver{ips: map[string][]net.IPAddr{"unlisted.example": {{IP: net.ParseIP("93.184.216.34")}}}}
		cl := &Client{Resolver: res}
		err := cl.GetJSON(ctx, "https://unlisted.example/x", []string{"allowed.example"}, &out)
		require.ErrorIs(t, err, ErrBlocked)
		require.Equal(t, 0, res.callCount("unlisted.example"))
	})

	t.Run("missing host userinfo and invalid host", func(t *testing.T) {
		cl := &Client{}
		require.ErrorIs(t, cl.GetJSON(ctx, "https:///x", []string{"example.com"}, &out), ErrBlocked)
		require.ErrorIs(t, cl.GetJSON(ctx, "https://user:pass@example.com/x", []string{"example.com"}, &out), ErrBlocked)
		require.ErrorIs(t, cl.GetJSON(ctx, "https://bad!host/x", []string{"bad!host"}, &out), ErrBlocked)
	})

	privateIPs := []string{
		"127.0.0.1",
		"127.1.2.3",
		"10.0.0.5",
		"172.16.5.5",
		"192.168.1.10",
		"169.254.169.254",
		"100.100.100.200",
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"64:ff9b::7f00:1",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b:1::1",
		"2002:7f00:1::1",
		"2001::1",
		"::7f00:1",
		"fec0::1",
		"2001:db8::1",
	}
	for _, ipStr := range privateIPs {
		t.Run("private "+ipStr, func(t *testing.T) {
			res := &fakeResolver{ips: map[string][]net.IPAddr{
				"evil.example": {{IP: net.ParseIP(ipStr)}},
			}}
			cl := &Client{Resolver: res}
			err := cl.GetJSON(ctx, "https://evil.example/x", []string{"evil.example"}, &out)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrBlocked)
			require.Contains(t, err.Error(), "private/loopback/link-local")
			require.Equal(t, 1, res.callCount("evil.example"))
		})
	}

	t.Run("mixed public and private rejected", func(t *testing.T) {
		res := &fakeResolver{ips: map[string][]net.IPAddr{
			"evil.example": {
				{IP: net.ParseIP("93.184.216.34")},
				{IP: net.ParseIP("10.0.0.1")},
			},
		}}
		cl := &Client{Resolver: res}
		err := cl.GetJSON(ctx, "https://evil.example/x", []string{"evil.example"}, &out)
		require.ErrorIs(t, err, ErrBlocked)
	})

	t.Run("resolver error wrapped", func(t *testing.T) {
		res := &fakeResolver{err: errors.New("dns down")}
		cl := &Client{Resolver: res}
		err := cl.GetJSON(ctx, "https://example.com/x", []string{"example.com"}, &out)
		require.Error(t, err)
		require.Contains(t, err.Error(), "dns down")
	})
}

func TestHostAllowlistMatching(t *testing.T) {
	require.True(t, hostAllowed("example.com", []string{"example.com"}))
	require.True(t, hostAllowed("api.example.com", []string{"example.com"}))
	require.True(t, hostAllowed("API.Example.COM.", []string{"example.com"}))
	require.False(t, hostAllowed("badexample.com", []string{"example.com"}))
	require.False(t, hostAllowed("example.com", nil))
	require.False(t, hostAllowed("example.com", []string{"*"}))
	require.False(t, hostAllowed("example.com", []string{"com"}))
	require.True(t, hostAllowed("127.0.0.1", []string{"127.0.0.1"}))
	require.False(t, hostAllowed("127.0.0.1", []string{"0.0.1"}))
	require.True(t, hostAllowed("::1", []string{"[::1]"}))
}

func TestIsBlockedIPAllowsPublicAddresses(t *testing.T) {
	for _, addr := range []string{"93.184.216.34", "8.8.8.8", "2001:4860:4860::8888", "2606:4700:4700::1111"} {
		require.False(t, isBlockedIP(net.ParseIP(addr)), addr)
	}
}

func TestResolverNotConsultedAgainForDial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	res := &fakeResolver{ips: map[string][]net.IPAddr{
		"intel.test": {{IP: net.ParseIP("127.0.0.1")}},
	}}
	target := serverURLForHost(t, srv, "intel.test")
	cl := &Client{
		AllowHTTP:         true,
		AllowPrivateHosts: []string{"intel.test"},
		Resolver:          res,
	}
	var out map[string]any
	err := cl.GetJSON(context.Background(), target, []string{"intel.test"}, &out)
	require.NoError(t, err)
	require.Equal(t, 1, res.callCount("intel.test"), "resolver must only be used once before dialing validated IP")
}

func TestRedirectGuards(t *testing.T) {
	t.Run("allowlisted same-host redirect allowed", func(t *testing.T) {
		var finalAuth string
		mux := http.NewServeMux()
		mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/final", http.StatusFound)
		})
		mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
			finalAuth = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"ok":true}`))
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()
		var out map[string]any
		err := localTestClient().DoJSON(context.Background(), http.MethodGet, srv.URL+"/start",
			[]string{"127.0.0.1"}, nil,
			RequestOptions{APIKey: "samehostkey", APIKeyHeader: "Authorization", APIKeyPrefix: "Bearer "}, &out)
		require.NoError(t, err)
		require.Equal(t, "Bearer samehostkey", finalAuth)
	})

	t.Run("redirect port change strips authorization and api key", func(t *testing.T) {
		var finalAuth, finalAPIKey string
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			finalAuth = r.Header.Get("Authorization")
			finalAPIKey = r.Header.Get("apiKey")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer dest.Close()
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, dest.URL+"/final", http.StatusFound)
		}))
		defer front.Close()
		opts := RequestOptions{
			Headers:      map[string]string{"apiKey": "nvdheaderkey"},
			APIKey:       "bearer-secret-token",
			APIKeyHeader: "Authorization",
			APIKeyPrefix: "Bearer ",
		}
		var out map[string]any
		err := localTestClient().DoJSON(context.Background(), http.MethodGet, front.URL+"/start",
			[]string{"127.0.0.1"}, nil, opts, &out)
		require.NoError(t, err)
		require.Empty(t, finalAuth)
		require.Empty(t, finalAPIKey)
	})

	t.Run("redirect to non-allowlisted host rejected", func(t *testing.T) {
		var hits int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			http.Redirect(w, r, "https://other.example/steal", http.StatusFound)
		}))
		defer srv.Close()
		var out map[string]any
		err := localTestClient().GetJSON(context.Background(), srv.URL+"/start", []string{"127.0.0.1"}, &out)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "not in allowlist")
		require.Equal(t, 1, hits)
	})

	t.Run("redirect to allowlisted host allowed", func(t *testing.T) {
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"dest":true}`))
		}))
		defer dest.Close()
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, dest.URL+"/ok", http.StatusTemporaryRedirect)
		}))
		defer front.Close()
		var out map[string]any
		err := localTestClient().GetJSON(context.Background(), front.URL, []string{"127.0.0.1"}, &out)
		require.NoError(t, err)
		require.Equal(t, true, out["dest"])
	})

	t.Run("redirect loop exceeds max redirects", func(t *testing.T) {
		var hits int
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			http.Redirect(w, r, srv.URL+"/loop", http.StatusFound)
		}))
		defer srv.Close()
		var out map[string]any
		err := localTestClient().GetJSON(context.Background(), srv.URL+"/loop", []string{"127.0.0.1"}, &out)
		require.ErrorIs(t, err, ErrTooManyRedirects)
		require.Equal(t, defaultMaxRedirects+1, hits)

		hits = 0
		cl := localTestClient()
		cl.MaxRedirects = 1
		err = cl.GetJSON(context.Background(), srv.URL+"/loop", []string{"127.0.0.1"}, &out)
		require.ErrorIs(t, err, ErrTooManyRedirects)
		require.Equal(t, 2, hits)
	})

	t.Run("redirect to private target rejected even if host allowed", func(t *testing.T) {
		var redirectedHits int
		var destPort string
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectedHits++
			_, _ = w.Write([]byte(`{}`))
		}))
		defer dest.Close()
		du, err := url.Parse(dest.URL)
		require.NoError(t, err)
		destPort = du.Port()

		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://private.example:"+destPort+"/x", http.StatusFound)
		}))
		defer front.Close()

		res := &fakeResolver{ips: map[string][]net.IPAddr{
			"private.example": {{IP: net.ParseIP("127.0.0.1")}},
		}}
		cl := &Client{
			AllowHTTP:         true,
			AllowPrivateHosts: []string{"127.0.0.1"},
			Resolver:          res,
		}
		var out map[string]any
		err = cl.GetJSON(context.Background(), front.URL, []string{"127.0.0.1", "private.example"}, &out)
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "private/loopback/link-local")
		require.Equal(t, 0, redirectedHits)
		require.Equal(t, 1, res.callCount("private.example"))
	})

	t.Run("cross-host redirect strips authorization and api key", func(t *testing.T) {
		var firstAuth, firstAPIKey, finalAuth, finalAPIKey, finalCustom string
		var destPort string
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			finalAuth = r.Header.Get("Authorization")
			finalAPIKey = r.Header.Get("apiKey")
			finalCustom = r.Header.Get("X-Custom")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer dest.Close()
		du, err := url.Parse(dest.URL)
		require.NoError(t, err)
		destPort = du.Port()
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			firstAuth = r.Header.Get("Authorization")
			firstAPIKey = r.Header.Get("apiKey")
			http.Redirect(w, r, "http://other.test:"+destPort+"/final", http.StatusFound)
		}))
		defer front.Close()

		res := &fakeResolver{ips: map[string][]net.IPAddr{
			"first.test": {{IP: net.ParseIP("127.0.0.1")}},
			"other.test": {{IP: net.ParseIP("127.0.0.1")}},
		}}
		cl := &Client{
			AllowHTTP:         true,
			AllowPrivateHosts: []string{"first.test", "other.test"},
			Resolver:          res,
		}
		opts := RequestOptions{
			Headers:      map[string]string{"apiKey": "nvdheaderkey", "X-Custom": "keep-me"},
			APIKey:       "bearer-secret-token",
			APIKeyHeader: "Authorization",
			APIKeyPrefix: "Bearer ",
		}
		var out map[string]any
		start := serverURLForHost(t, front, "first.test") + "/start"
		err = cl.DoJSON(context.Background(), http.MethodGet, start, []string{"first.test", "other.test"}, nil, opts, &out)
		require.NoError(t, err)
		require.Equal(t, "Bearer bearer-secret-token", firstAuth)
		require.Equal(t, "nvdheaderkey", firstAPIKey)
		require.Empty(t, finalAuth, "Authorization must be stripped on cross-host redirect")
		require.Empty(t, finalAPIKey, "API key header must be stripped on cross-host redirect")
		require.Equal(t, "keep-me", finalCustom)
		require.Equal(t, 1, res.callCount("first.test"))
		require.Equal(t, 1, res.callCount("other.test"))
	})
}

func TestBodySizeCap(t *testing.T) {
	t.Run("custom small cap", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("a", 33)))
		}))
		defer srv.Close()
		cl := localTestClient()
		cl.MaxBytes = 32
		var out map[string]any
		err := cl.GetJSON(context.Background(), srv.URL, []string{"127.0.0.1"}, &out)
		require.ErrorIs(t, err, ErrBodyTooLarge)
	})

	t.Run("default 2MiB cap", func(t *testing.T) {
		payload := make([]byte, (2<<20)+1)
		for i := range payload {
			payload[i] = ' '
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(payload)
		}))
		defer srv.Close()
		cl := localTestClient()
		var out map[string]any
		err := cl.GetJSON(context.Background(), srv.URL, []string{"127.0.0.1"}, &out)
		require.ErrorIs(t, err, ErrBodyTooLarge)
	})

	t.Run("exact cap ok", func(t *testing.T) {
		body := `{"a":"` + strings.Repeat("x", 20) + `"}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()
		cl := localTestClient()
		cl.MaxBytes = int64(len(body))
		var out map[string]any
		require.NoError(t, cl.GetJSON(context.Background(), srv.URL, []string{"127.0.0.1"}, &out))
	})
}

func TestHTTPErrorRetryAfterAndSanitization(t *testing.T) {
	fixedNow := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	secret := "super-secret-api-key-12345"
	token := "ghp_bearer_secret_987654"

	t.Run("retry-after seconds and body redaction", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprintf(w, "quota exceeded apiKey=%s Authorization: Bearer %s %s", secret, token, strings.Repeat("x", 900))
		}))
		defer srv.Close()
		var out map[string]any
		opts := RequestOptions{
			Headers:      map[string]string{"Authorization": "Bearer " + token},
			APIKey:       secret,
			APIKeyHeader: "apiKey",
		}
		err := localTestClient().DoJSON(context.Background(), http.MethodGet, srv.URL, []string{"127.0.0.1"}, nil, opts, &out)
		require.Error(t, err)
		var httpErr *HTTPError
		require.ErrorAs(t, err, &httpErr)
		require.Equal(t, http.StatusTooManyRequests, httpErr.StatusCode)
		require.Equal(t, 2*time.Second, httpErr.RetryAfter)
		require.LessOrEqual(t, len(httpErr.Body), 500)
		require.NotContains(t, err.Error(), secret)
		require.NotContains(t, err.Error(), token)
		require.NotContains(t, httpErr.Body, secret)
		require.Contains(t, httpErr.Body, "[REDACTED]")
	})

	t.Run("retry-after http date", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", fixedNow.Add(7*time.Second).Format(http.TimeFormat))
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		cl := localTestClient()
		cl.Now = func() time.Time { return fixedNow }
		var out map[string]any
		err := cl.GetJSON(context.Background(), srv.URL, []string{"127.0.0.1"}, &out)
		var httpErr *HTTPError
		require.ErrorAs(t, err, &httpErr)
		require.Equal(t, http.StatusServiceUnavailable, httpErr.StatusCode)
		require.Equal(t, 7*time.Second, httpErr.RetryAfter)
	})

	t.Run("status with no body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		var out map[string]any
		err := localTestClient().GetJSON(context.Background(), srv.URL, []string{"127.0.0.1"}, &out)
		var httpErr *HTTPError
		require.ErrorAs(t, err, &httpErr)
		require.Equal(t, http.StatusInternalServerError, httpErr.StatusCode)
		require.Empty(t, httpErr.Body)
		require.Zero(t, httpErr.RetryAfter)
	})

	t.Run("parseRetryAfter table", func(t *testing.T) {
		d, ok := ParseRetryAfter("5", fixedNow)
		require.True(t, ok)
		require.Equal(t, 5*time.Second, d)
		d, ok = ParseRetryAfter("0", fixedNow)
		require.True(t, ok)
		require.Zero(t, d)
		d, ok = ParseRetryAfter("-3", fixedNow)
		require.True(t, ok)
		require.Zero(t, d)
		d, ok = ParseRetryAfter(fixedNow.Add(9*time.Second).Format(http.TimeFormat), fixedNow)
		require.True(t, ok)
		require.Equal(t, 9*time.Second, d)
		d, ok = ParseRetryAfter(fixedNow.Add(-time.Minute).Format(http.TimeFormat), fixedNow)
		require.True(t, ok)
		require.Zero(t, d)
		_, ok = ParseRetryAfter("later", fixedNow)
		require.False(t, ok)
		_, ok = ParseRetryAfter("", fixedNow)
		require.False(t, ok)
	})
}

func TestRequestHeaderInjectionRejected(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	badOpts := []RequestOptions{
		{Headers: map[string]string{"X-Test": "a\r\nInjected: 1"}},
		{Headers: map[string]string{"X-Test": "a\nb"}},
		{Headers: map[string]string{"Host": "evil.example"}},
		{Headers: map[string]string{"Bad Header": "v"}},
		{APIKey: "k", APIKeyHeader: "apiKey\r\nX: y"},
		{APIKey: "k\r\nX: y", APIKeyHeader: "apiKey"},
		{APIKey: "k", APIKeyHeader: ""},
		{APIKey: "k", APIKeyHeader: "Bad Header"},
		{APIKey: "k", APIKeyHeader: "Host"},
		{APIKey: "k", APIKeyHeader: "host"},
	}
	for i, opts := range badOpts {
		var out map[string]any
		err := localTestClient().DoJSON(context.Background(), http.MethodGet, srv.URL, []string{"127.0.0.1"}, nil, opts, &out)
		require.Error(t, err, "case %d", i)
	}
	require.Equal(t, 0, hits, "invalid header options must fail before any request")

	var out map[string]any
	badUA := localTestClient()
	badUA.UserAgent = "pwnix\r\nX-Injected: 1"
	err := badUA.GetJSON(context.Background(), srv.URL, []string{"127.0.0.1"}, &out)
	require.Error(t, err)
	require.Contains(t, err.Error(), "User-Agent")
	require.Equal(t, 0, hits, "invalid User-Agent must fail before any request")

	// Sanity: valid custom headers reach the server.
	var seen string
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("apiKey")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv2.Close()
	out = map[string]any{}
	err = localTestClient().DoJSON(context.Background(), http.MethodGet, srv2.URL, []string{"127.0.0.1"}, nil,
		RequestOptions{APIKey: "valid-key", APIKeyHeader: "apiKey"}, &out)
	require.NoError(t, err)
	require.Equal(t, "valid-key", seen)
}

func TestContextAndClientTimeout(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(300 * time.Millisecond):
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer slow.Close()

	t.Run("context deadline exceeded", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		var out map[string]any
		err := localTestClient().GetJSON(ctx, slow.URL, []string{"127.0.0.1"}, &out)
		require.Error(t, err)
		require.True(t, errors.Is(err, context.DeadlineExceeded), "err=%v", err)
	})

	t.Run("client HTTP timeout", func(t *testing.T) {
		cl := localTestClient()
		cl.HTTP = &http.Client{Timeout: 30 * time.Millisecond}
		var out map[string]any
		err := cl.GetJSON(context.Background(), slow.URL, []string{"127.0.0.1"}, &out)
		require.Error(t, err)
		low := strings.ToLower(err.Error())
		require.True(t, strings.Contains(low, "timeout") || strings.Contains(low, "deadline"), "err=%v", err)
	})
}

func TestDoRawReturnsBodyAndDoesNotDecode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain,csv\ndata"))
	}))
	defer srv.Close()
	data, err := localTestClient().DoRaw(context.Background(), http.MethodGet, srv.URL, []string{"127.0.0.1"}, nil, RequestOptions{})
	require.NoError(t, err)
	require.Equal(t, "plain,csv\ndata", string(data))
}

func TestJSONErrorDoesNotLeakSecret(t *testing.T) {
	secret := "verysecretvalue"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(secret + " trailing"))
	}))
	defer srv.Close()
	var out map[string]any
	err := localTestClient().DoJSON(context.Background(), http.MethodGet, srv.URL, []string{"127.0.0.1"}, nil,
		RequestOptions{APIKey: secret, APIKeyHeader: "apiKey"}, &out)
	require.Error(t, err)
	require.NotContains(t, err.Error(), secret)
}

func TestRedirectPostBecomesGetAndDropsBody(t *testing.T) {
	var gotMethod, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			w.Header().Set("Location", "/final")
			w.WriteHeader(http.StatusSeeOther)
			return
		}
		gotMethod = r.Method
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	var out map[string]any
	err := localTestClient().DoJSON(context.Background(), http.MethodPost, srv.URL+"/start", []string{"127.0.0.1"},
		[]byte(`{"q":1}`), RequestOptions{}, &out)
	require.NoError(t, err)
	require.Equal(t, http.MethodGet, gotMethod)
	require.Empty(t, gotBody)
}

func TestClientNilSafety(t *testing.T) {
	var cl *Client
	var out map[string]any
	require.Error(t, cl.GetJSON(context.Background(), "https://example.com", []string{"example.com"}, &out))
	_, err := cl.DoRaw(context.Background(), http.MethodGet, "https://example.com", []string{"example.com"}, nil, RequestOptions{})
	require.Error(t, err)
}

type leakyJSON struct{}

func (leakyJSON) UnmarshalJSON(data []byte) error {
	return fmt.Errorf("bad value: %s", data)
}

func TestDecodeErrorRedactsSecrets(t *testing.T) {
	secret := "decode-secret-token-42"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"v":%q}`, secret)
	}))
	defer srv.Close()
	var out struct {
		V leakyJSON `json:"v"`
	}
	err := localTestClient().DoJSON(context.Background(), http.MethodGet, srv.URL, []string{"127.0.0.1"}, nil,
		RequestOptions{APIKey: secret, APIKeyHeader: "apiKey"}, &out)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrInvalidJSON)
	require.NotContains(t, err.Error(), secret)
	require.Contains(t, err.Error(), "[REDACTED]")
}

func TestAllowedPortsGuard(t *testing.T) {
	t.Run("AllowedPorts 443 rejects initial non-443 URL", func(t *testing.T) {
		res := &fakeResolver{ips: map[string][]net.IPAddr{
			"allowed.example": {{IP: net.ParseIP("93.184.216.34")}},
		}}
		cl := &Client{Resolver: res, AllowedPorts: []int{443}}
		var out map[string]any
		err := cl.GetJSON(context.Background(), "https://allowed.example:8443/x", []string{"allowed.example"}, &out)
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "port")
		require.Equal(t, 0, res.callCount("allowed.example"), "port check must run before resolve/dial")
	})

	t.Run("AllowedPorts 443 rejects explicit non-443 redirect target", func(t *testing.T) {
		// resolveTarget is invoked for every hop; verify a non-443 redirect
		// target is rejected by the port guard directly as well.
		res := &fakeResolver{ips: map[string][]net.IPAddr{
			"allowed.example": {{IP: net.ParseIP("93.184.216.34")}},
		}}
		cl := &Client{Resolver: res, AllowedPorts: []int{443}}
		target, err := url.Parse("https://allowed.example:9443/final")
		require.NoError(t, err)
		_, err = cl.resolveTarget(context.Background(), target, []string{"allowed.example"})
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "port")
		require.Equal(t, 0, res.callCount("allowed.example"))
	})

	t.Run("AllowedPorts 443 accepts effective port 443", func(t *testing.T) {
		res := &fakeResolver{ips: map[string][]net.IPAddr{
			"allowed.example": {{IP: net.ParseIP("93.184.216.34")}},
		}}
		cl := &Client{Resolver: res, AllowedPorts: []int{443}}
		target, err := url.Parse("https://allowed.example/x")
		require.NoError(t, err)
		ips, err := cl.resolveTarget(context.Background(), target, []string{"allowed.example"})
		require.NoError(t, err)
		require.Len(t, ips, 1)
		require.Equal(t, 1, res.callCount("allowed.example"))
	})

	t.Run("AllowedPorts blocks non-allowed redirect hop", func(t *testing.T) {
		var destHits int
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			destHits++
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer dest.Close()
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, dest.URL+"/final", http.StatusFound)
		}))
		defer front.Close()
		fu, err := url.Parse(front.URL)
		require.NoError(t, err)
		du, err := url.Parse(dest.URL)
		require.NoError(t, err)
		require.NotEqual(t, fu.Port(), du.Port(), "simultaneously listening httptest servers must have distinct ports")
		frontPort, err := strconv.Atoi(fu.Port())
		require.NoError(t, err)

		cl := localTestClient()
		cl.AllowedPorts = []int{frontPort}
		var out map[string]any
		err = cl.GetJSON(context.Background(), front.URL+"/start", []string{"127.0.0.1"}, &out)
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "port")
		require.Equal(t, 0, destHits, "redirect target on a disallowed port must not be requested")
	})

	t.Run("AllowedPorts allows matching redirect port", func(t *testing.T) {
		var starts, finals int
		var srv *httptest.Server
		mux := http.NewServeMux()
		mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
			starts++
			http.Redirect(w, r, srv.URL+"/final", http.StatusFound)
		})
		mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
			finals++
			_, _ = w.Write([]byte(`{"dest":true}`))
		})
		srv = httptest.NewServer(mux)
		defer srv.Close()
		su, err := url.Parse(srv.URL)
		require.NoError(t, err)
		port, err := strconv.Atoi(su.Port())
		require.NoError(t, err)
		cl := localTestClient()
		cl.AllowedPorts = []int{port}
		var out map[string]any
		require.NoError(t, cl.GetJSON(context.Background(), srv.URL+"/start", []string{"127.0.0.1"}, &out))
		require.Equal(t, true, out["dest"])
		require.Equal(t, 1, starts)
		require.Equal(t, 1, finals, "allowed redirect hop must be followed")
	})

	t.Run("nil AllowedPorts preserves existing behavior", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()
		cl := localTestClient()
		require.Nil(t, cl.AllowedPorts)
		var out map[string]any
		require.NoError(t, cl.GetJSON(context.Background(), srv.URL, []string{"127.0.0.1"}, &out))
		cl.AllowedPorts = []int{}
		require.NoError(t, cl.GetJSON(context.Background(), srv.URL, []string{"127.0.0.1"}, &out))
	})
}
