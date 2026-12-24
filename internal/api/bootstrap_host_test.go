package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsLoopbackHost(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:8787": true,
		"127.0.0.1":      true,
		"localhost:8787": true,
		"localhost":      true,
		"[::1]:8787":     true,
		"[::1]":          true,
		"::1":            true,
		"attacker.com":   false,
		"10.0.0.5:8787":  false,
		"":               false,
	}
	for host, want := range cases {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestSameOriginBootstrap(t *testing.T) {
	cases := []struct {
		name    string
		host    string
		headers map[string]string
		want    bool
	}{
		{"loopback cli no headers", "127.0.0.1:8787", nil, true},
		{"loopback same-origin fetch", "127.0.0.1:8787", map[string]string{"Sec-Fetch-Site": "same-origin"}, true},
		{"loopback same-origin matching origin", "127.0.0.1:8787", map[string]string{"Origin": "http://127.0.0.1:8787"}, true},
		{"loopback none rejected", "127.0.0.1:8787", map[string]string{"Sec-Fetch-Site": "none"}, false},
		{"loopback cross-site rejected", "127.0.0.1:8787", map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
		{"loopback same-site rejected", "127.0.0.1:8787", map[string]string{"Sec-Fetch-Site": "same-site"}, false},
		{"loopback mismatched origin rejected", "127.0.0.1:8787", map[string]string{"Origin": "http://evil.com"}, false},
		// DNS-rebinding: attacker hostname, same-origin fetch — rejected by loopback gate.
		{"rebind same-origin rejected", "attacker.com:8787", map[string]string{"Sec-Fetch-Site": "same-origin"}, false},
		{"non-loopback cli rejected", "attacker.com:8787", nil, false},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", nil)
		req.Host = c.host
		for k, v := range c.headers {
			req.Header.Set(k, v)
		}
		if got := sameOriginBootstrap(req); got != c.want {
			t.Errorf("%s: sameOriginBootstrap = %v, want %v", c.name, got, c.want)
		}
	}
}
