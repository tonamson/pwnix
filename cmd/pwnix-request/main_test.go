package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func exec(t *testing.T, srv *httptest.Server, args ...string) (int, requestResult, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, srv.Client())
	var res requestResult
	if out.Len() > 0 {
		_ = json.Unmarshal(out.Bytes(), &res)
	}
	return code, res, errb.String()
}

func TestRequestGetPostHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo-Method", r.Method)
		w.Header().Set("X-Echo-Auth", r.Header.Get("Authorization"))
		w.Header().Add("Set-Cookie", "sid=abc; Path=/")
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(201)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	// POST with body + Authorization header; response headers (incl Set-Cookie) returned.
	code, res, errs := exec(t, srv, "-X", "POST", "-url", srv.URL, "-data", `{"q":1}`,
		"-H", "Authorization: Bearer tok", "-H", "Content-Type: application/json")
	if code != 0 {
		t.Fatalf("exit %d, stderr=%s", code, errs)
	}
	if res.Status != 201 {
		t.Fatalf("status=%d", res.Status)
	}
	if res.Body != `{"q":1}` {
		t.Fatalf("body echo=%q", res.Body)
	}
	if got := res.Headers["X-Echo-Method"]; len(got) != 1 || got[0] != "POST" {
		t.Fatalf("method not sent: %v", res.Headers)
	}
	if got := res.Headers["X-Echo-Auth"]; len(got) != 1 || got[0] != "Bearer tok" {
		t.Fatalf("auth header not sent: %v", res.Headers)
	}
	if got := res.Headers["Set-Cookie"]; len(got) != 1 || !strings.HasPrefix(got[0], "sid=abc") {
		t.Fatalf("set-cookie not returned: %v", res.Headers)
	}
}

func TestRequestRejects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	cases := [][]string{
		{"-X", "CONNECT", "-url", srv.URL},             // method not allowed
		{"-X", "GET", "-url", "ftp://x/y"},             // bad scheme
		{"-X", "GET", "-url", srv.URL, "-H", "Bad"},    // header missing colon
		{"-X", "GET", "-url", srv.URL, "-H", "X: a\r"}, // CRLF injection
		{"-X", "GET"},                                  // url required
	}
	for i, c := range cases {
		if code, _, _ := exec(t, srv, c...); code == 0 {
			t.Fatalf("case %d should fail: %v", i, c)
		}
	}
}
