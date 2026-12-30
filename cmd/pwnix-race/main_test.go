package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestRaceBurst(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	var out, errb bytes.Buffer
	code := run([]string{"-X", "GET", "-url", srv.URL, "-n", "10"}, &out, &errb, srv.Client())
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var res raceResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("bad json: %v (%s)", err, out.String())
	}
	if res.Count != 10 || res.Sent != 10 {
		t.Fatalf("count=%d sent=%d", res.Count, res.Sent)
	}
	if res.Statuses["200"] != 10 {
		t.Fatalf("statuses=%v", res.Statuses)
	}
	if atomic.LoadInt64(&hits) != 10 {
		t.Fatalf("server saw %d hits", hits)
	}
}

func TestRaceRejects(t *testing.T) {
	cases := [][]string{
		{"-X", "CONNECT", "-url", "https://x.test"},              // bad method
		{"-X", "GET", "-url", "ftp://x.test"},                    // bad scheme
		{"-X", "GET"},                                            // missing url
		{"-X", "GET", "-url", "https://x.test", "-n", "0"},       // n too small
		{"-X", "GET", "-url", "https://x.test", "-n", "999"},     // n too big
		{"-X", "GET", "-url", "https://x.test", "-H", "nocolon"}, // bad header
	}
	for i, args := range cases {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb, nil); code == 0 {
			t.Fatalf("case %d should fail: %v", i, args)
		}
	}
}
