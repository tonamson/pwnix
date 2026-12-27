package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRuntimeState struct {
	mu           sync.Mutex
	sessions     map[string]string // id -> status
	actions      map[string][]map[string]any
	pending      map[string]map[string]any // approval id -> kind
	approvalSeq  int
	execCommands []string
	stops        int
	created      int
}

func newFakeRuntimeAPI(t *testing.T) (*Runner, *fakeRuntimeState) {
	t.Helper()
	st := &fakeRuntimeState{
		sessions: map[string]string{},
		actions:  map[string][]map[string]any{},
		pending:  map[string]map[string]any{},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer rtaccept-test-token-sentinel" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"unauthorized"}}`))
			return
		}
		body := map[string]any{}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/sessions":
			if _, ok := body["approval_id"]; !ok {
				st.approvalSeq++
				id := "appr-rt"
				hash := "hash-rt"
				st.pending[id] = map[string]any{"status": "pending", "hash": hash}
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"step_up_required","approval_id":"appr-rt","approval_hash":"hash-rt","reason":"step up"}`))
				return
			}
			sid := "sess-1"
			st.created++
			st.sessions[sid] = "creating"
			go func() {
				time.Sleep(5 * time.Millisecond)
				st.mu.Lock()
				st.sessions[sid] = "running"
				st.mu.Unlock()
			}()
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"session": map[string]any{"id": sid, "status": "creating", "provider": "dind", "kind": "shell"}, "job_id": "job-1"})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/approvals/") && strings.HasSuffix(r.URL.Path, "/approve"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/approvals/"), "/approve")
			appr, ok := st.pending[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			appr["status"] = "approved"
			_ = json.NewEncoder(w).Encode(map[string]any{"approval_id": id, "status": "approved"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/sessions":
			out := []map[string]any{}
			for id, status := range st.sessions {
				out = append(out, map[string]any{"id": id, "status": status, "provider": "dind", "container_id": "ctr-1"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": out})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions"):
			sid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/sessions/"), "/actions")
			action, _ := body["action"].(string)
			if _, ok := body["approval_id"]; !ok {
				st.pending["appr-act"] = map[string]any{"status": "pending"}
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"step_up_required","approval_id":"appr-act","approval_hash":"hash-act","reason":"step up"}`))
				return
			}
			aid := "act-" + action
			if action == "exec" {
				raw, _ := json.Marshal(body["command"])
				st.execCommands = append(st.execCommands, string(raw))
			}
			st.actions[sid] = append(st.actions[sid], map[string]any{
				"id": aid, "action": action, "status": "done",
				"output_artifact_id": "art-out", "error": "",
			})
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"action": map[string]any{"id": aid, "action": action, "status": "pending"}, "action_id": aid, "job_id": "job-2"})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/actions"):
			sid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/sessions/"), "/actions")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": st.actions[sid]})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/stop"):
			sid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/sessions/"), "/stop")
			if _, ok := body["approval_id"]; !ok {
				st.pending["appr-stop"] = map[string]any{"status": "pending"}
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"step_up_required","approval_id":"appr-stop","approval_hash":"hash-stop","reason":"step up"}`))
				return
			}
			st.stops++
			if _, ok := st.sessions[sid]; ok {
				st.sessions[sid] = "cleaned"
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"session_id":"sess-1","job_id":"job-3"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/tools":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"name": "labmap_query", "network_mode": "local", "requires_approval": false}}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/engagements":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "eng-1", "name": "OWASP Phase 2 acceptance lab", "environment": "lab"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"not found"}}`))
		}
	}))
	t.Cleanup(srv.Close)
	client := newTestClient(t, srv.URL)
	return &Runner{Client: client, PollInterval: time.Millisecond, PollTimeout: 2 * time.Second}, st
}

func TestSessionRuntimeApprovalExecAndCleanup(t *testing.T) {
	r, st := newFakeRuntimeAPI(t)
	c := r.CheckSessionRuntime(context.Background(), EngagementEvidence{EngagementID: "eng-1"})
	if c.Status != CheckPass {
		t.Fatalf("session runtime check failed: %+v", c)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.stops != 1 {
		t.Fatalf("stops=%d", st.stops)
	}
	if len(st.execCommands) != 1 || !strings.Contains(st.execCommands[0], "id") {
		t.Fatalf("exec commands=%v", st.execCommands)
	}
}

func TestScriptExecutionUploadsAndExecsWithCleanup(t *testing.T) {
	r, st := newFakeRuntimeAPI(t)
	c := r.CheckScriptExecution(context.Background(), EngagementEvidence{EngagementID: "eng-1"})
	if c.Status != CheckPass {
		t.Fatalf("script execution check failed: %+v", c)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.execCommands) != 1 || !strings.Contains(st.execCommands[0], "rtaccept-helper.sh") {
		t.Fatalf("exec commands=%v", st.execCommands)
	}
	if st.stops != 1 {
		t.Fatalf("stops=%d", st.stops)
	}
}

func TestChainMapToolMatchesMapAndCatalog(t *testing.T) {
	r, _ := newFakeRuntimeAPI(t)
	c := r.CheckChainMapTool(context.Background(), EngagementEvidence{EngagementID: "eng-1"})
	if c.Status != CheckPass {
		t.Fatalf("chain map check failed: %+v", c)
	}
	// Missing tool in catalog fails.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()
	rr := &Runner{Client: newTestClient(t, srv.URL)}
	if c := rr.CheckChainMapTool(context.Background(), EngagementEvidence{EngagementID: "eng-1"}); c.Status != CheckFail {
		t.Fatalf("missing tool should fail: %+v", c)
	}
}
