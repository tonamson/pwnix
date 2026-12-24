package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAllowedHosts(t *testing.T) {
	t.Setenv("PWNIX_ALLOWED_HOSTS", "ops.internal, EXTRA.example ")
	set := allowedHosts("127.0.0.1:8787")
	for _, h := range []string{"127.0.0.1", "::1", "localhost", "ops.internal", "extra.example"} {
		if !set[h] {
			t.Fatalf("expected %q allowed", h)
		}
	}
	if set["attacker.com"] {
		t.Fatal("attacker.com must not be allowed")
	}
	// Wildcard bind contributes no specific host.
	if allowedHosts("0.0.0.0:8787")["0.0.0.0"] {
		t.Fatal("wildcard bind host must not be allow-listed")
	}
}

func TestHostGuard(t *testing.T) {
	allow := map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	guard := hostGuard(allow, next)

	cases := []struct {
		host string
		want int
	}{
		{"127.0.0.1:8787", http.StatusOK},
		{"localhost:8787", http.StatusOK},
		{"127.0.0.1", http.StatusOK},
		{"[::1]:8787", http.StatusOK},
		{"[::1]", http.StatusOK},
		{"attacker.com:8787", http.StatusForbidden}, // DNS-rebinding: attacker hostname
		{"attacker.com", http.StatusForbidden},
		{"", http.StatusForbidden},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", nil)
		req.Host = c.host
		rec := httptest.NewRecorder()
		guard.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("host %q: got %d want %d", c.host, rec.Code, c.want)
		}
	}
}
