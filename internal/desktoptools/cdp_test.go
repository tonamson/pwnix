package desktoptools

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
)

func TestCDPLoopbackOnly(t *testing.T) {
	ctx := context.Background()

	for _, endpoint := range []string{
		"http://10.0.0.5:9223",
		"https://192.168.1.20:9222",
		"http://example.com:9222",
		"http://127.0.0.1.evil.test:9222",
		"http://user:pass@127.0.0.1:9222",
		"http://127.0.0.1",
		"ws://10.0.0.5:9222",
		"http://[::ffff:10.0.0.5]:9222",
		"",
	} {
		rep, err := ProbeCDP(ctx, endpoint, "target-1", 1<<20)
		require.Error(t, err, endpoint)
		require.Equal(t, platform.CodeDesktopLabUnavailable, platform.Code(err), endpoint)
		require.Empty(t, rep.Targets, endpoint)
		require.Empty(t, rep.Pages, endpoint)
	}

	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"id":"target-1","type":"page","title":"Lab App\u0000 Title","url":"http://127.0.0.1:3000/index.html?token=supersecret#frag","attached":true,"webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/page/secret-ws-token"},
			{"id":"worker-1","type":"service_worker","title":"sw","url":"http://127.0.0.1:3000/sw.js?key=another-secret"}
		]`))
	}))
	defer srv.Close()

	rep, err := ProbeCDP(ctx, srv.URL, "", 1<<20)
	require.NoError(t, err)
	require.Equal(t, "/json/list", gotPath)
	require.ElementsMatch(t, []string{"target-1", "worker-1"}, rep.Targets)
	require.Len(t, rep.Pages, 2)
	require.NotEmpty(t, rep.Limitations)

	encoded, err := json.Marshal(rep)
	require.NoError(t, err)
	text := string(encoded)
	for _, secret := range []string{"supersecret", "secret-ws-token", "another-secret", "token=", "#frag"} {
		require.NotContains(t, text, secret)
	}
	require.NotContains(t, text, "\x00")
	for _, page := range rep.Pages {
		require.LessOrEqual(t, len(page.ID), 128)
		require.LessOrEqual(t, len(page.Type), 64)
		require.LessOrEqual(t, len(page.Title), 256)
		require.LessOrEqual(t, len(page.URL), 512)
	}

	filtered, err := ProbeCDP(ctx, srv.URL, "target-1", 1<<20)
	require.NoError(t, err)
	require.Equal(t, []string{"target-1"}, filtered.Targets)
	require.Len(t, filtered.Pages, 1)
	require.Equal(t, "page", filtered.Pages[0].Type)

	_, err = ProbeCDP(ctx, srv.URL, "missing-target", 1<<20)
	require.Equal(t, platform.CodeDesktopLabUnavailable, platform.Code(err), err)

	_, err = ProbeCDP(ctx, srv.URL, "bad target id!", 1<<20)
	require.Equal(t, platform.CodeDesktopLabUnavailable, platform.Code(err), err)
}

type fakeCDPResolver struct {
	addrs []net.IPAddr
	err   error
	calls int
}

func (f *fakeCDPResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	f.calls++
	return f.addrs, f.err
}

func TestCDPLoopbackResolutionPreflight(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name     string
		resolver *fakeCDPResolver
	}{
		{
			name:     "hostname resolves non-loopback",
			resolver: &fakeCDPResolver{addrs: []net.IPAddr{{IP: net.ParseIP("10.0.0.5")}}},
		},
		{
			name: "mixed loopback and non-loopback rejects all before dial",
			resolver: &fakeCDPResolver{addrs: []net.IPAddr{
				{IP: net.ParseIP("127.0.0.1")},
				{IP: net.ParseIP("10.0.0.5")},
			}},
		},
		{
			name:     "resolver error fails closed",
			resolver: &fakeCDPResolver{err: errors.New("resolver poisoned")},
		},
		{
			name:     "empty resolution fails closed",
			resolver: &fakeCDPResolver{addrs: []net.IPAddr{}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dialCalls := 0
			dial := func(context.Context, string, string) (net.Conn, error) {
				dialCalls++
				t.Fatalf("dial must not be called when loopback preflight fails")
				return nil, nil
			}
			rep, err := ProbeCDPWithOptions(ctx, "http://localhost:9222", "", 1<<20, CDPProbeOptions{
				Resolver: tc.resolver,
				Dial:     dial,
			})
			require.Error(t, err)
			require.Equal(t, platform.CodeDesktopLabUnavailable, platform.Code(err), err)
			require.Empty(t, rep.Targets)
			require.Equal(t, 0, dialCalls)
		})
	}

	t.Run("validated loopback resolution dials IP literal", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":"target-1","type":"page","title":"ok","url":"http://127.0.0.1:3000/"}]`))
		}))
		defer srv.Close()
		parsed, err := url.Parse(srv.URL)
		require.NoError(t, err)
		port := parsed.Port()
		require.NotEmpty(t, port)

		dialer := &net.Dialer{Timeout: 2 * time.Second}
		var dialed []string
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return dialer.DialContext(ctx, network, addr)
		}
		resolver := &fakeCDPResolver{addrs: []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}}
		rep, err := ProbeCDPWithOptions(ctx, "http://localhost:"+port, "", 1<<20, CDPProbeOptions{
			Resolver: resolver,
			Dial:     dial,
		})
		require.NoError(t, err)
		require.Equal(t, []string{"target-1"}, rep.Targets)
		require.Equal(t, 1, resolver.calls)
		require.Equal(t, []string{"127.0.0.1:" + port}, dialed)

		// Literal loopback endpoints bypass resolver lookup entirely.
		literalResolver := &fakeCDPResolver{err: errors.New("must not resolve literal loopback")}
		dialed = nil
		rep, err = ProbeCDPWithOptions(ctx, srv.URL, "", 1<<20, CDPProbeOptions{
			Resolver: literalResolver,
			Dial:     dial,
		})
		require.NoError(t, err)
		require.Equal(t, []string{"target-1"}, rep.Targets)
		require.Equal(t, 0, literalResolver.calls)
		require.Equal(t, []string{"127.0.0.1:" + port}, dialed)
	})
}

func TestCDPRejectsRedirectsAndOversize(t *testing.T) {
	ctx := context.Background()

	t.Run("redirect rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://10.0.0.5:9223/json/list", http.StatusFound)
		}))
		defer srv.Close()
		_, err := ProbeCDP(ctx, srv.URL, "", 1<<20)
		require.Equal(t, platform.CodeDesktopLabUnavailable, platform.Code(err), err)
	})

	t.Run("oversize response rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("[" + strings.Repeat(" ", 4096) + "]"))
		}))
		defer srv.Close()
		_, err := ProbeCDP(ctx, srv.URL, "", 1024)
		require.Equal(t, platform.CodeDesktopLabUnavailable, platform.Code(err), err)
	})

	t.Run("non-200 rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "nope", http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		_, err := ProbeCDP(ctx, srv.URL, "", 1<<20)
		require.Equal(t, platform.CodeDesktopLabUnavailable, platform.Code(err), err)
	})

	t.Run("invalid JSON rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"not":"an array"}`))
		}))
		defer srv.Close()
		_, err := ProbeCDP(ctx, srv.URL, "", 1<<20)
		require.Equal(t, platform.CodeDesktopLabUnavailable, platform.Code(err), err)
	})

	t.Run("context timeout rejected", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer srv.Close()
		defer close(release)
		reqCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		_, err := ProbeCDP(reqCtx, srv.URL, "", 1<<20)
		require.Equal(t, platform.CodeDesktopLabUnavailable, platform.Code(err), err)
	})
}
