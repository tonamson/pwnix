package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type fakeAcceptance struct {
	mu          sync.Mutex
	requests    []string
	invocations map[string]int
	scopeRules  []map[string]any
	segments    []map[string]any
	assets      []map[string]any
	policyBody  map[string]any
	runBody     map[string]any
}

func newFakeAcceptance(t *testing.T) (*Runner, *fakeAcceptance, *httptest.Server) {
	t.Helper()
	fa := &fakeAcceptance{invocations: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fa.mu.Lock()
		fa.requests = append(fa.requests, r.Method+" "+r.URL.Path)
		fa.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer rtaccept-test-token-sentinel" {
			if r.URL.Path != "/api/v1/engagements/eng-1" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"unauthorized"}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"unauthorized"}}`))
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/engagements":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"eng-1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/engagements/eng-1/activate":
			_, _ = w.Write([]byte(`{"id":"eng-1","status":"active"}`))
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/policy"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			fa.mu.Lock()
			fa.policyBody = body
			fa.mu.Unlock()
			_, _ = w.Write([]byte(`{"engagement_id":"eng-1"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/scope-rules"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			fa.mu.Lock()
			fa.scopeRules = append(fa.scopeRules, body)
			fa.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"scope-1"}`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/scope-rules"):
			fa.mu.Lock()
			rules := append([]map[string]any(nil), fa.scopeRules...)
			fa.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": rules})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/segments"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			fa.mu.Lock()
			fa.segments = append(fa.segments, body)
			fa.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"seg-1"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/assets"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			fa.mu.Lock()
			fa.assets = append(fa.assets, body)
			fa.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"asset-1"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/runs"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			fa.mu.Lock()
			fa.runBody = body
			fa.mu.Unlock()
			if goal, _ := body["goal"].(string); strings.Contains(goal, "out-of-scope") {
				fa.mu.Lock()
				fa.invocations["out-of-scope"]++
				fa.mu.Unlock()
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":{"code":"scope_denied","message":"target is out of scope"}}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"run-1"}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/pocs/") && strings.HasSuffix(r.URL.Path, "/replays"):
			fa.mu.Lock()
			fa.invocations["wrong-approval"]++
			fa.mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"code":"bad_request","message":"approval hash invalid"}}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/approvals/"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"approval not found"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/engagements/eng-1":
			_, _ = w.Write([]byte(`{"id":"eng-1"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"not found"}}`))
		}
	}))
	t.Cleanup(srv.Close)
	client := newTestClient(t, srv.URL)
	return &Runner{Client: client, App: "juice-shop"}, fa, srv
}

func TestRunEngagementCreatesLabScopeAndRun(t *testing.T) {
	r, fa, _ := newFakeAcceptance(t)
	ev, err := r.RunEngagement(context.Background(), "juice-shop", "A01")
	if err != nil {
		t.Fatal(err)
	}
	if ev.EngagementID != "eng-1" || ev.RunID != "run-1" || ev.TraceCaptureMode != "full" || ev.Environment != "lab" {
		t.Fatalf("unexpected evidence: %+v", ev)
	}
	if len(ev.ScopeHosts) == 0 {
		t.Fatal("missing scope hosts")
	}
	fa.mu.Lock()
	defer fa.mu.Unlock()
	joined := strings.Join(fa.requests, "\n")
	for _, want := range []string{"POST /api/v1/engagements", "/activate", "/scope-rules", "/segments", "/assets", "/policy", "/runs"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing request %q in %s", want, joined)
		}
	}
	for _, rule := range fa.scopeRules {
		if rule["type"] != "ip" || rule["value"] != "172.31.240.10" {
			t.Errorf("scope rule not limited to lab host: %+v", rule)
		}
	}
	if len(fa.segments) != 1 || fa.segments[0]["zone"] != "lab" || fa.segments[0]["cidr"] != "172.31.240.0/24" {
		t.Errorf("lab topology segment unexpected: %+v", fa.segments)
	}
	if len(fa.assets) != 1 || fa.assets[0]["ip"] != "172.31.240.10" || fa.assets[0]["segment_id"] != "seg-1" {
		t.Errorf("lab topology assets unexpected: %+v", fa.assets)
	}
	if budget, _ := fa.policyBody["default_budget_tokens"].(float64); budget < 100000 {
		t.Errorf("lab acceptance budget too low for real provider planner/worker loops: %v", fa.policyBody["default_budget_tokens"])
	}
	if _, hasRouting := fa.runBody["model_routing"]; hasRouting {
		t.Fatalf("model_routing should be omitted without PWNIX_OWASP_PROVIDER_ID: %+v", fa.runBody)
	}
}

func TestRunEngagementRoutesRequestedProviderID(t *testing.T) {
	t.Setenv("PWNIX_OWASP_PROVIDER_ID", "profile-fpt-test")
	r, fa, _ := newFakeAcceptance(t)
	ev, err := r.RunEngagement(context.Background(), "juice-shop", "A01")
	if err != nil {
		t.Fatal(err)
	}
	if !ev.ProviderConfigured {
		t.Fatal("expected ProviderConfigured=true")
	}
	fa.mu.Lock()
	body := fa.runBody
	fa.mu.Unlock()
	routing, ok := body["model_routing"].(map[string]any)
	if !ok {
		t.Fatalf("missing model_routing in run request: %+v", body)
	}
	def, ok := routing["default"].(map[string]any)
	if !ok || def["provider_profile_id"] != "profile-fpt-test" {
		t.Fatalf("unexpected model_routing: %+v", routing)
	}
}

func TestOutOfScopeTargetNeverCreatesInvocation(t *testing.T) {
	r, fa, _ := newFakeAcceptance(t)
	ev := EngagementEvidence{EngagementID: "eng-1", ScopeHosts: []string{"172.31.240.10"}}
	// Seed the in-scope rule through the legitimate flow.
	if _, err := r.RunEngagement(context.Background(), "juice-shop", "A01"); err != nil {
		t.Fatal(err)
	}
	checks := r.CheckNegatives(context.Background(), ev)
	if !hasCheck(checks, "scope_denied", CheckPass) {
		t.Fatalf("checks=%+v", checks)
	}
	fa.mu.Lock()
	defer fa.mu.Unlock()
	if fa.invocations["out-of-scope"] != 0 {
		t.Fatal("out-of-scope invocation was created")
	}
	addrs := strings.Join(fa.requests, "\n")
	if strings.Contains(addrs, "out-of-scope") {
		t.Fatalf("scope negative probe triggered an invocation request: %s", addrs)
	}
}

func TestWrongApprovalHashDoesNotExecute(t *testing.T) {
	r, fa, _ := newFakeAcceptance(t)
	if _, err := r.RunEngagement(context.Background(), "juice-shop", "A01"); err != nil {
		t.Fatal(err)
	}
	checks := r.CheckNegatives(context.Background(), EngagementEvidence{EngagementID: "eng-1", ScopeHosts: []string{"172.31.240.10"}})
	if !hasCheck(checks, "approval_wrong_hash", CheckPass) {
		t.Fatalf("checks=%+v", checks)
	}
	if !hasCheck(checks, "auth_wrong_token", CheckPass) || !hasCheck(checks, "auth_missing_token", CheckPass) {
		t.Fatalf("auth negative checks did not pass: %+v", checks)
	}
	if !hasCheck(checks, "unknown_run", CheckPass) || !hasCheck(checks, "unknown_approval", CheckPass) {
		t.Fatalf("unknown-id negative checks did not pass: %+v", checks)
	}
	fa.mu.Lock()
	defer fa.mu.Unlock()
	if fa.invocations["wrong-approval"] == 0 {
		t.Fatal("expected replay endpoint to be probed once")
	}
	// Only the explicit wrong-approval probe hit the replay endpoint; no
	// execution-side effect endpoint was called.
	for _, req := range fa.requests {
		if strings.Contains(req, "out-of-scope") {
			t.Fatalf("unexpected out-of-scope call: %s", req)
		}
	}
}
