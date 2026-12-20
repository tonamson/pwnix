package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAuthToken = "test-auth-token-super-secret-0123456789"
	testAPIKey    = "sk-test-api-key-super-secret-9876543210"
)

type mockMode int

const (
	modeHappy mockMode = iota
	modeConflict
	modeFilterOnly
	modeFailed
	modeNeverRun
	modePaused
	modeImmediateComplete
)

type mockAPI struct {
	t    *testing.T
	srv  *httptest.Server
	mode mockMode
	tok  string

	mu sync.Mutex

	existingProvider    bool
	existingBaseURL     string
	existingModel       string
	providerID          string
	providerCreateCalls int
	providerCreateBody  map[string]any

	engagementCreateCalls int
	engagementActivated   bool
	scopeRuleCalls        int
	policy                policyRequest

	rateRules            map[string]rateRuleResponse
	rateRuleCreateCalls  int
	rateRuleDeleteCalls  int
	rateRuleConflictOnce bool

	threadCreateCalls int
	messagePostCalls  int
	postedText        string
	threadMessages    []threadMessage
	threadMessageGets int

	listRunsCalls    int
	listRunsHook     func(calls int)
	approvals        map[string]*approval
	approved         map[string]bool
	approveCalls     []string
	approveReason    map[string]string
	approveFailOnce  bool
	approveFailCalls int
	unexpectedApp    []string
	conflictOK       bool

	usageCalls int
	artifacts  map[string]int
	unexpected []string
}

func newMockAPI(t *testing.T, mode mockMode, existingProvider bool) *mockAPI {
	t.Helper()
	m := &mockAPI{
		t:                t,
		mode:             mode,
		tok:              testAuthToken,
		existingProvider: existingProvider,
		providerID:       "prov-1",
		rateRules:        map[string]rateRuleResponse{},
		approvals:        map[string]*approval{},
		approved:         map[string]bool{},
		approveReason:    map[string]string{},
		artifacts:        map[string]int{},
	}
	if existingProvider {
		m.providerID = "prov-existing"
		m.existingBaseURL = defaultLLMBaseURL
		m.existingModel = defaultLLMModel
	}
	now := time.Now().UTC()
	m.threadMessages = []threadMessage{
		{ID: "msg-0", ThreadID: "thread-1", Role: "operator", ContentJSON: json.RawMessage(`{"text":"goal"}`), CreatedAt: now},
		{ID: "msg-r1", ThreadID: "thread-1", Role: "supervisor", ContentJSON: json.RawMessage(`{"text":"started run"}`), CreatedAt: now.Add(time.Second)},
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func mockWriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func mockWriteError(w http.ResponseWriter, status int, code, msg string) {
	mockWriteJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func (m *mockAPI) ensureApprovalLocked(id, runID string) *approval {
	if a, ok := m.approvals[id]; ok {
		return a
	}
	now := time.Now().UTC()
	a := &approval{
		ID:                 id,
		RunID:              runID,
		NodeID:             "node-" + id,
		ToolInvocationID:   "inv-" + id,
		Description:        "Run http_fetch against " + defaultLabIP,
		Risk:               "medium",
		ProposedActionJSON: `{"tool":"http_fetch","url":"http://` + defaultLabIP + `:3000/"}`,
		InvocationHash:     "hash-" + id,
		Status:             "pending",
		RequestedAt:        now,
		ExpiresAt:          now.Add(15 * time.Minute),
	}
	m.approvals[id] = a
	return a
}

func (m *mockAPI) ensureApprovalsForModeLocked() {
	switch m.mode {
	case modeHappy:
		if m.listRunsCalls < 2 {
			return
		}
		m.ensureApprovalLocked("appr-1", "run-1")
		m.ensureApprovalLocked("appr-2", "run-other")
	case modeConflict:
		m.ensureApprovalLocked("appr-1", "run-1")
	case modeFilterOnly:
		m.ensureApprovalLocked("appr-unrelated", "run-other")
	}
}

func (m *mockAPI) currentRunsLocked() []RunInfo {
	now := time.Now().UTC()
	base := RunInfo{
		ID:           "run-1",
		EngagementID: "eng-1",
		Goal:         "Test lab",
		Origin:       "supervisor",
		Status:       "running",
		CreatedAt:    now,
		StartedAt:    now,
	}
	switch m.mode {
	case modeHappy:
		if m.listRunsCalls < 2 {
			return []RunInfo{}
		}
		m.ensureApprovalsForModeLocked()
		if m.approved["appr-1"] {
			base.Status = "completed"
			base.EndedAt = now
		}
		return []RunInfo{base}
	case modeConflict:
		m.ensureApprovalsForModeLocked()
		if m.conflictOK {
			base.Status = "completed"
			base.EndedAt = now
		}
		return []RunInfo{base}
	case modeFilterOnly:
		m.ensureApprovalsForModeLocked()
		if m.listRunsCalls >= 3 {
			base.Status = "completed"
			base.EndedAt = now
		}
		return []RunInfo{base}
	case modeFailed:
		base.Status = "failed"
		base.Error = "planner failed: boom"
		base.EndedAt = now
		return []RunInfo{base}
	case modePaused:
		base.Status = "paused"
		return []RunInfo{base}
	case modeImmediateComplete:
		base.Status = "completed"
		base.EndedAt = now
		return []RunInfo{base}
	default:
		return []RunInfo{}
	}
}

func (m *mockAPI) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if r.Header.Get("Authorization") != "Bearer "+m.tok {
		mockWriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing token")
		return
	}

	path := r.URL.Path
	parts := strings.Split(strings.Trim(path, "/"), "/")
	now := time.Now().UTC()
	decode := func(dst any) bool {
		if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
			mockWriteError(w, http.StatusBadRequest, "bad_request", err.Error())
			return false
		}
		return true
	}
	unexpected := func() {
		m.unexpected = append(m.unexpected, r.Method+" "+path)
		mockWriteError(w, http.StatusNotFound, "not_found", "unexpected mock route")
	}

	switch {
	case r.Method == http.MethodGet && path == "/api/v1/providers":
		data := []providerProfile{}
		if m.existingProvider {
			baseURL := m.existingBaseURL
			if baseURL == "" {
				baseURL = defaultLLMBaseURL
			}
			model := m.existingModel
			if model == "" {
				model = defaultLLMModel
			}
			data = append(data, providerProfile{
				ID: "prov-existing", Name: defaultProviderName, Protocol: "openai_chat",
				BaseURL: baseURL, DefaultModel: model,
				Models: []string{model}, Status: "active",
			})
		}
		mockWriteJSON(w, http.StatusOK, map[string]any{"data": data})

	case r.Method == http.MethodPost && path == "/api/v1/providers":
		var body map[string]any
		if !decode(&body) {
			return
		}
		m.providerCreateCalls++
		m.providerCreateBody = body
		mockWriteJSON(w, http.StatusCreated, providerProfile{
			ID: m.providerID, Name: fmt.Sprint(body["name"]), Protocol: fmt.Sprint(body["protocol"]),
			BaseURL: fmt.Sprint(body["base_url"]), DefaultModel: fmt.Sprint(body["default_model"]),
			Models: []string{fmt.Sprint(body["default_model"])}, Status: "active",
		})

	case r.Method == http.MethodPost && path == "/api/v1/engagements":
		var body engagementCreateRequest
		if !decode(&body) {
			return
		}
		m.engagementCreateCalls++
		mockWriteJSON(w, http.StatusCreated, engagementResponse{
			ID: "eng-1", Name: body.Name, Status: "draft", CreatedAt: now, UpdatedAt: now,
		})

	case r.Method == http.MethodPost && len(parts) == 5 && parts[0] == "api" && parts[1] == "v1" &&
		parts[2] == "engagements" && parts[4] == "activate":
		m.engagementActivated = true
		mockWriteJSON(w, http.StatusOK, engagementResponse{ID: parts[3], Status: "active", CreatedAt: now, UpdatedAt: now})

	case r.Method == http.MethodPost && len(parts) == 5 && parts[0] == "api" && parts[1] == "v1" &&
		parts[2] == "engagements" && parts[4] == "scope-rules":
		var body scopeRuleRequest
		if !decode(&body) {
			return
		}
		m.scopeRuleCalls++
		mockWriteJSON(w, http.StatusCreated, scopeRuleResponse{
			ID: "scope-1", EngagementID: parts[3], Type: body.Type, Value: body.Value, Ports: body.Ports, Note: body.Note,
		})

	case r.Method == http.MethodPut && len(parts) == 5 && parts[0] == "api" && parts[1] == "v1" &&
		parts[2] == "engagements" && parts[4] == "policy":
		var body policyRequest
		if !decode(&body) {
			return
		}
		m.policy = body
		mockWriteJSON(w, http.StatusOK, map[string]any{"engagement_id": parts[3], "approval_mode": body.ApprovalMode})

	case r.Method == http.MethodGet && path == "/api/v1/settings/rate-limits/rules":
		data := []rateRuleResponse{}
		for _, rule := range m.rateRules {
			data = append(data, rule)
		}
		mockWriteJSON(w, http.StatusOK, map[string]any{"data": data})

	case r.Method == http.MethodPost && path == "/api/v1/settings/rate-limits/rules":
		var body rateRuleRequest
		if !decode(&body) {
			return
		}
		if m.rateRuleConflictOnce {
			m.rateRuleConflictOnce = false
			race := rateRuleResponse{
				ID: "rule-race", Pattern: strings.ToLower(body.Pattern), RequestsPerMinute: body.RequestsPerMinute,
				Burst: body.Burst, MaxConcurrent: body.MaxConcurrent, DNSQueriesPerMinute: body.DNSQueriesPerMinute,
				MaxRequestsPerRunPerDomain: body.MaxRequestsPerRunPerDomain, Enabled: body.Enabled,
				Note: tempRateRuleNote, UpdatedAt: now,
			}
			m.rateRules[race.ID] = race
			mockWriteError(w, http.StatusConflict, "conflict", "rate limit rule pattern already exists")
			return
		}
		for _, rule := range m.rateRules {
			if strings.EqualFold(rule.Pattern, body.Pattern) {
				mockWriteError(w, http.StatusConflict, "conflict", "rate limit rule pattern already exists")
				return
			}
		}
		m.rateRuleCreateCalls++
		id := fmt.Sprintf("rule-%d", m.rateRuleCreateCalls)
		rule := rateRuleResponse{
			ID: id, Pattern: strings.ToLower(body.Pattern), RequestsPerMinute: body.RequestsPerMinute,
			Burst: body.Burst, MaxConcurrent: body.MaxConcurrent, DNSQueriesPerMinute: body.DNSQueriesPerMinute,
			MaxRequestsPerRunPerDomain: body.MaxRequestsPerRunPerDomain, Enabled: body.Enabled,
			Note: body.Note, UpdatedAt: now,
		}
		m.rateRules[id] = rule
		mockWriteJSON(w, http.StatusCreated, rule)

	case r.Method == http.MethodDelete && len(parts) == 6 && parts[0] == "api" && parts[1] == "v1" &&
		parts[2] == "settings" && parts[3] == "rate-limits" && parts[4] == "rules":
		id := parts[5]
		if _, ok := m.rateRules[id]; !ok {
			mockWriteError(w, http.StatusNotFound, "not_found", "rate limit rule not found")
			return
		}
		delete(m.rateRules, id)
		m.rateRuleDeleteCalls++
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodPost && len(parts) == 5 && parts[0] == "api" && parts[1] == "v1" &&
		parts[2] == "engagements" && parts[4] == "threads":
		var body struct {
			Title string `json:"title"`
		}
		if !decode(&body) {
			return
		}
		m.threadCreateCalls++
		mockWriteJSON(w, http.StatusCreated, threadResponse{
			ID: "thread-1", EngagementID: parts[3], Title: body.Title, CreatedAt: now, UpdatedAt: now,
		})

	case r.Method == http.MethodPost && len(parts) == 6 && parts[0] == "api" && parts[1] == "v1" &&
		parts[2] == "supervisor" && parts[3] == "threads" && parts[5] == "messages":
		var body postMessageRequest
		if !decode(&body) {
			return
		}
		m.messagePostCalls++
		m.postedText = body.Content.Text
		content, _ := json.Marshal(map[string]string{"text": body.Content.Text})
		mockWriteJSON(w, http.StatusAccepted, postMessageResponse{
			Message: threadMessage{ID: "msg-1", ThreadID: parts[4], Role: "operator", ContentJSON: content, CreatedAt: now},
			JobID:   "job-1",
		})

	case r.Method == http.MethodGet && len(parts) == 6 && parts[0] == "api" && parts[1] == "v1" &&
		parts[2] == "supervisor" && parts[3] == "threads" && parts[5] == "messages":
		m.threadMessageGets++
		mockWriteJSON(w, http.StatusOK, map[string]any{"data": m.threadMessages})

	case r.Method == http.MethodGet && path == "/api/v1/runs":
		m.listRunsCalls++
		calls := m.listRunsCalls
		if m.listRunsHook != nil {
			m.listRunsHook(calls)
		}
		mockWriteJSON(w, http.StatusOK, map[string]any{"data": m.currentRunsLocked()})

	case r.Method == http.MethodGet && len(parts) == 4 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "runs":
		runID := parts[3]
		for _, run := range m.currentRunsLocked() {
			if run.ID == runID {
				mockWriteJSON(w, http.StatusOK, run)
				return
			}
		}
		mockWriteError(w, http.StatusNotFound, "not_found", "run not found")

	case r.Method == http.MethodGet && len(parts) == 5 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "runs":
		runID, kind := parts[3], parts[4]
		m.artifacts[kind]++
		switch kind {
		case "nodes":
			mockWriteJSON(w, http.StatusOK, map[string]any{"data": []any{
				map[string]any{"id": "node-1", "run_id": runID, "type": "plan", "agent_role": "planner", "status": "done", "title": "Plan"},
			}})
		case "edges":
			mockWriteJSON(w, http.StatusOK, map[string]any{"data": []any{
				map[string]any{"from_node": "node-1", "to_node": "node-2", "kind": "sequence"},
			}})
		case "graph-snapshots":
			mockWriteJSON(w, http.StatusOK, map[string]any{"data": []any{
				map[string]any{
					"id": "snap-1", "run_id": runID, "seq": 1, "label": "final",
					"nodes":       []any{map[string]any{"id": "node-1"}, map[string]any{"id": "node-2"}},
					"edges":       []any{map[string]any{"from_node": "node-1", "to_node": "node-2"}},
					"artifact_id": "art-1", "created_at": now,
				},
			}})
		case "case-items":
			mockWriteJSON(w, http.StatusOK, map[string]any{"data": []any{
				map[string]any{
					"id": "case-1", "run_id": runID, "kind": "finding", "trust": "untrusted",
					"status": "open", "title": "Finding 1", "content_json": map[string]any{"text": "candidate issue"},
					"provenance_agent": "worker_web", "provenance_node": "node-2", "provenance_source": "http_fetch",
					"artifact_refs_json": []any{}, "created_at": now, "updated_at": now,
				},
			}})
		case "report":
			report := map[string]any{
				"id": "case-report", "run_id": runID, "kind": "note", "trust": "derived",
				"status": "open", "title": "Report",
				"content_json": map[string]any{
					"report_kind": "report",
					"markdown":    "# Validation Report\n\nFinding summary",
					"summary":     "summary",
				},
				"provenance_agent": "reporter", "provenance_node": "node-3", "provenance_source": "reporter",
				"artifact_refs_json": []any{}, "created_at": now, "updated_at": now,
			}
			mockWriteJSON(w, http.StatusOK, map[string]any{"report": report})
		default:
			unexpected()
		}

	case r.Method == http.MethodGet && path == "/api/v1/approvals":
		status := r.URL.Query().Get("status")
		if status == "" {
			status = "pending"
		}
		m.ensureApprovalsForModeLocked()
		data := []approval{}
		for _, a := range m.approvals {
			if a.Status == status {
				data = append(data, *a)
			}
		}
		mockWriteJSON(w, http.StatusOK, map[string]any{"data": data})

	case r.Method == http.MethodPost && len(parts) == 5 && parts[0] == "api" && parts[1] == "v1" &&
		parts[2] == "approvals" && parts[4] == "approve":
		id := parts[3]
		var body approvalDecisionRequest
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		m.approveCalls = append(m.approveCalls, id)
		m.approveReason[id] = body.Reason
		if m.approveFailOnce {
			m.approveFailOnce = false
			m.approveFailCalls++
			mockWriteError(w, http.StatusInternalServerError, "internal_error", "temporary approval outage")
			return
		}
		a, ok := m.approvals[id]
		if !ok {
			mockWriteError(w, http.StatusNotFound, "not_found", "approval not found")
			return
		}
		if m.mode == modeConflict && id == "appr-1" {
			a.Status = "approved"
			a.Reason = body.Reason
			a.DecidedAt = now
			m.conflictOK = true
			mockWriteError(w, http.StatusConflict, "conflict", "approval is already approved")
			return
		}
		if m.mode == modeHappy && id == "appr-1" && a.Status == "pending" {
			a.Status = "approved"
			a.Reason = body.Reason
			a.DecidedAt = now
			m.approved["appr-1"] = true
			mockWriteJSON(w, http.StatusOK, *a)
			return
		}
		m.unexpectedApp = append(m.unexpectedApp, id)
		mockWriteError(w, http.StatusConflict, "conflict", "approval is already decided")
		if m.mode == modeConflict {
			m.conflictOK = true
		}

	case r.Method == http.MethodGet && path == "/api/v1/stats/usage":
		m.usageCalls++
		mockWriteJSON(w, http.StatusOK, map[string]any{"data": []any{
			map[string]any{
				"model": defaultLLMModel, "provider_profile_id": m.providerID, "agent_role": "planner",
				"input_tokens": 10, "output_tokens": 5, "total_tokens": 15, "requests": 1,
			},
		}})

	default:
		unexpected()
	}
}

func testEnv(apiURL, outPath string, extra map[string]string) func(string) string {
	vals := map[string]string{
		"PWNIX_API_URL":                apiURL,
		"PWNIX_AUTH_TOKEN":             testAuthToken,
		"PWNIX_LLM_API_KEY":            testAPIKey,
		"PWNIX_LLM_BASE_URL":           defaultLLMBaseURL,
		"PWNIX_LLM_MODEL":              defaultLLMModel,
		"PWNIX_LAB_IP":                 defaultLabIP,
		"PWNIX_LAB_PORT":               defaultLabPort,
		"PWNIX_VALIDATION_TIMEOUT":     "5",
		"PWNIX_APPROVAL_POLL_INTERVAL": "2ms",
		"PWNIX_VALIDATION_OUT":         outPath,
	}
	for k, v := range extra {
		vals[k] = v
	}
	return func(k string) string { return vals[k] }
}

func testConfig(apiURL string) Config {
	return Config{
		APIURL:       apiURL,
		AuthToken:    testAuthToken,
		LLMBaseURL:   defaultLLMBaseURL,
		LLMModel:     defaultLLMModel,
		LLMAPIKey:    testAPIKey,
		ProviderName: defaultProviderName,
		LabIP:        defaultLabIP,
		LabPort:      defaultLabPort,
		Goal:         fmt.Sprintf("Test http://%s:%s for OWASP Top 10 issues", defaultLabIP, defaultLabPort),
		Timeout:      3 * time.Second,
		PollInterval: 2 * time.Millisecond,
		HTTPTimeout:  5 * time.Second,
		OutPath:      filepath.Join("", "unused"),
	}
}

func readSummaryFile(t *testing.T, path string) (Summary, []byte) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read summary file: %v", err)
	}
	var s Summary
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatalf("parse summary file: %v", err)
	}
	return s, data
}

func assertNoSecret(t *testing.T, label, text string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(text, secret) {
			t.Fatalf("%s leaked a secret value", label)
		}
	}
}

func TestConfigDefaultsAndValidation(t *testing.T) {
	baseEnv := func(extra map[string]string) func(string) string {
		vals := map[string]string{
			"PWNIX_AUTH_TOKEN":  testAuthToken,
			"PWNIX_LLM_API_KEY": testAPIKey,
		}
		for k, v := range extra {
			vals[k] = v
		}
		return func(k string) string { return vals[k] }
	}

	cfg, err := configFromEnv(baseEnv(nil))
	if err != nil {
		t.Fatalf("configFromEnv defaults: %v", err)
	}
	if cfg.APIURL != defaultAPIURL || cfg.LLMBaseURL != defaultLLMBaseURL || cfg.LLMModel != defaultLLMModel {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.ProviderName != defaultProviderName || cfg.LabIP != defaultLabIP || cfg.LabPort != defaultLabPort {
		t.Fatalf("unexpected lab/provider defaults")
	}
	wantGoal := fmt.Sprintf("Test http://%s:%s for OWASP Top 10 issues", defaultLabIP, defaultLabPort)
	if cfg.Goal != wantGoal {
		t.Fatalf("goal = %q, want %q", cfg.Goal, wantGoal)
	}
	if cfg.Timeout != defaultTimeout || cfg.PollInterval != defaultPollInterval || cfg.HTTPTimeout != defaultHTTPTimeout {
		t.Fatalf("unexpected duration defaults")
	}
	if cfg.KeepRateRule || cfg.BudgetTokens != 0 {
		t.Fatalf("unexpected boolean/budget defaults")
	}

	cfg, err = configFromEnv(baseEnv(map[string]string{
		"PWNIX_BUDGET_TOKENS":          "1234",
		"PWNIX_VALIDATION_TIMEOUT":     "90",
		"PWNIX_APPROVAL_POLL_INTERVAL": "250ms",
		"PWNIX_KEEP_RATE_RULE":         "1",
		"PWNIX_GOAL":                   "custom goal",
		"PWNIX_LAB_IP":                 "172.32.42.10",
		"PWNIX_LAB_PORT":               "3001",
	}))
	if err != nil {
		t.Fatalf("configFromEnv overrides: %v", err)
	}
	if cfg.BudgetTokens != 1234 || cfg.Timeout != 90*time.Second || cfg.PollInterval != 250*time.Millisecond || !cfg.KeepRateRule {
		t.Fatalf("overrides not applied")
	}
	if cfg.Goal != "custom goal" || cfg.LabIP != "172.32.42.10" || cfg.LabPort != "3001" {
		t.Fatalf("lab/goal overrides not applied")
	}

	// Missing auth token must not echo the API key.
	_, err = configFromEnv(func(k string) string {
		if k == "PWNIX_LLM_API_KEY" {
			return testAPIKey
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "PWNIX_AUTH_TOKEN") {
		t.Fatalf("expected PWNIX_AUTH_TOKEN error, got %v", err)
	}
	assertNoSecret(t, "missing auth token error", err.Error(), testAPIKey)

	// Missing LLM API key is allowed: an existing DB provider profile may be reused.
	cfg, err = configFromEnv(func(k string) string {
		if k == "PWNIX_AUTH_TOKEN" {
			return testAuthToken
		}
		return ""
	})
	if err != nil {
		t.Fatalf("configFromEnv without PWNIX_LLM_API_KEY: %v", err)
	}
	if cfg.LLMAPIKey != "" {
		t.Fatalf("expected empty LLMAPIKey when env unset")
	}

	badCases := []map[string]string{
		{"PWNIX_BUDGET_TOKENS": "-1"},
		{"PWNIX_BUDGET_TOKENS": "abc"},
		{"PWNIX_VALIDATION_TIMEOUT": "0"},
		{"PWNIX_VALIDATION_TIMEOUT": "bogus"},
		{"PWNIX_APPROVAL_POLL_INTERVAL": "-5ms"},
		{"PWNIX_LAB_IP": "not-an-ip"},
		{"PWNIX_LAB_PORT": "99999"},
		{"PWNIX_API_URL": "ftp://example.com"},
		{"PWNIX_LLM_BASE_URL": "not-a-url"},
	}
	for _, extra := range badCases {
		if _, err := configFromEnv(baseEnv(extra)); err == nil {
			t.Fatalf("expected validation error for %v", extra)
		}
	}
}

func TestRunMainMissingSecrets(t *testing.T) {
	var stderr, stdout bytes.Buffer
	code := runMain(nil, func(k string) string {
		if k == "PWNIX_LLM_API_KEY" {
			return testAPIKey
		}
		return ""
	}, &stderr, &stdout)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "PWNIX_AUTH_TOKEN") {
		t.Fatalf("stderr missing PWNIX_AUTH_TOKEN guidance: %q", stderr.String())
	}
	assertNoSecret(t, "runMain missing auth stderr", stderr.String(), testAPIKey)
}

func TestHappyPathNewProvider(t *testing.T) {
	mock := newMockAPI(t, modeHappy, false)
	outPath := filepath.Join(t.TempDir(), "summary.json")
	var stderr, stdout bytes.Buffer
	code := runMain([]string{"-out", outPath}, testEnv(mock.srv.URL, outPath, nil), &stderr, &stdout)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout should be empty when -out is set, got %q", stdout.String())
	}
	summary, raw := readSummaryFile(t, outPath)
	assertNoSecret(t, "summary file", string(raw), testAPIKey, testAuthToken)
	assertNoSecret(t, "stderr log", stderr.String(), testAPIKey, testAuthToken)
	if !summary.Completed || summary.Outcome != outcomeCompleted {
		t.Fatalf("summary outcome = %q completed=%v, want completed", summary.Outcome, summary.Completed)
	}
	if !summary.ProviderCreated || summary.ProviderProfileID != "prov-1" {
		t.Fatalf("provider id=%q created=%v", summary.ProviderProfileID, summary.ProviderCreated)
	}
	if summary.EngagementID != "eng-1" || summary.ScopeRuleID != "scope-1" || !summary.PolicyApplied {
		t.Fatalf("engagement setup summary incomplete")
	}
	if summary.RateRuleID != "rule-1" || !summary.RateRuleOwned || !summary.RateRuleDeleted || summary.RateRuleKept {
		t.Fatalf("rate rule cleanup fields unexpected: id=%q owned=%v deleted=%v kept=%v", summary.RateRuleID, summary.RateRuleOwned, summary.RateRuleDeleted, summary.RateRuleKept)
	}
	if summary.ThreadID != "thread-1" || summary.MessageID != "msg-1" || summary.JobID != "job-1" {
		t.Fatalf("thread/message fields unexpected")
	}
	if len(summary.Approvals) != 1 {
		t.Fatalf("approvals = %d, want 1", len(summary.Approvals))
	}
	audit := summary.Approvals[0]
	if audit.ID != "appr-1" || audit.RunID != "run-1" || audit.Result != "approved" || audit.Status != "approved" {
		t.Fatalf("approval audit unexpected: %+v", audit)
	}
	if !strings.Contains(audit.Reason, "eng-1") || audit.ApprovedAt.IsZero() {
		t.Fatalf("approval audit reason/timestamp missing")
	}
	if len(summary.RunIDs) != 1 || summary.RunIDs[0] != "run-1" {
		t.Fatalf("run ids = %v", summary.RunIDs)
	}
	if len(summary.Runs) != 1 {
		t.Fatalf("runs collected = %d, want 1", len(summary.Runs))
	}
	run := summary.Runs[0]
	if run.Detail.Status != "completed" || len(run.Nodes) != 1 || len(run.Edges) != 1 || len(run.CaseItems) != 1 {
		t.Fatalf("run artifacts incomplete: status=%q nodes=%d edges=%d cases=%d", run.Detail.Status, len(run.Nodes), len(run.Edges), len(run.CaseItems))
	}
	if len(run.GraphSnapshots) != 1 || run.GraphSnapshots[0].NodeCount != 2 || run.GraphSnapshots[0].EdgeCount != 1 {
		t.Fatalf("graph snapshot metadata unexpected: %+v", run.GraphSnapshots)
	}
	if run.Report == nil || !strings.Contains(run.ReportMarkdown, "# Validation Report") {
		t.Fatalf("report not collected or markdown missing")
	}
	if len(summary.ThreadMessages) != 2 {
		t.Fatalf("thread messages = %d, want 2", len(summary.ThreadMessages))
	}
	if len(summary.Usage) != 1 {
		t.Fatalf("usage rows = %d, want 1", len(summary.Usage))
	}
	if len(run.CollectionErrors) != 0 {
		t.Fatalf("unexpected collection errors: %v", run.CollectionErrors)
	}

	// Mock-side assertions on API interactions.
	if mock.providerCreateCalls != 1 {
		t.Fatalf("provider create calls = %d, want 1", mock.providerCreateCalls)
	}
	if mock.providerCreateBody["api_key"] != testAPIKey {
		t.Fatalf("provider create did not include API key")
	}
	if mock.providerCreateBody["protocol"] != "openai_chat" {
		t.Fatalf("provider protocol = %v", mock.providerCreateBody["protocol"])
	}
	if !mock.engagementActivated || mock.scopeRuleCalls != 1 || mock.engagementCreateCalls != 1 {
		t.Fatalf("engagement setup calls unexpected")
	}
	if mock.policy.ApprovalMode != "risk_based" || mock.policy.MaxRatePerMin != 0 {
		t.Fatalf("policy payload unexpected: %+v", mock.policy)
	}
	if mock.rateRuleCreateCalls != 1 || mock.rateRuleDeleteCalls != 1 {
		t.Fatalf("rate rule create/delete = %d/%d, want 1/1", mock.rateRuleCreateCalls, mock.rateRuleDeleteCalls)
	}
	if len(mock.approveCalls) != 1 || mock.approveCalls[0] != "appr-1" {
		t.Fatalf("approve calls = %v, want only appr-1", mock.approveCalls)
	}
	if len(mock.unexpectedApp) != 0 {
		t.Fatalf("unexpected approvals: %v", mock.unexpectedApp)
	}
	if !strings.Contains(mock.approveReason["appr-1"], "eng-1") {
		t.Fatalf("approve reason did not include engagement id: %q", mock.approveReason["appr-1"])
	}
	if mock.postedText != summary.Goal {
		t.Fatalf("posted goal mismatch")
	}
	if len(mock.unexpected) != 0 {
		t.Fatalf("unexpected API routes: %v", mock.unexpected)
	}
}

func TestHappyPathExistingProviderReused(t *testing.T) {
	mock := newMockAPI(t, modeHappy, true)
	outPath := filepath.Join(t.TempDir(), "summary.json")
	var stderr, stdout bytes.Buffer
	code := runMain([]string{"-out", outPath}, testEnv(mock.srv.URL, outPath, nil), &stderr, &stdout)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
	summary, _ := readSummaryFile(t, outPath)
	if summary.ProviderProfileID != "prov-existing" || summary.ProviderCreated {
		t.Fatalf("expected reuse of existing provider, got id=%q created=%v", summary.ProviderProfileID, summary.ProviderCreated)
	}
	if summary.ProviderReusedMismatch {
		t.Fatalf("matching provider should not set provider_reused_mismatch")
	}
	if mock.providerCreateCalls != 0 {
		t.Fatalf("provider should not be created when one with the same name exists")
	}
}

func TestExistingProviderReusedWithEmptyAPIKey(t *testing.T) {
	mock := newMockAPI(t, modeHappy, true)
	outPath := filepath.Join(t.TempDir(), "summary.json")
	var stderr, stdout bytes.Buffer
	env := testEnv(mock.srv.URL, outPath, map[string]string{"PWNIX_LLM_API_KEY": ""})
	code := runMain([]string{"-out", outPath}, env, &stderr, &stdout)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
	summary, raw := readSummaryFile(t, outPath)
	assertNoSecret(t, "summary file", string(raw), testAuthToken)
	assertNoSecret(t, "stderr log", stderr.String(), testAuthToken)
	if summary.ProviderProfileID != "prov-existing" || summary.ProviderCreated {
		t.Fatalf("expected existing provider reuse without key, got id=%q created=%v", summary.ProviderProfileID, summary.ProviderCreated)
	}
	if mock.providerCreateCalls != 0 {
		t.Fatalf("provider create should not be called when profile exists")
	}
	if !strings.Contains(stderr.String(), "PWNIX_LLM_API_KEY not provided") {
		t.Fatalf("logs missing reuse-without-key notice")
	}
}

func TestNoProviderAndEmptyAPIKeyFailsClearly(t *testing.T) {
	mock := newMockAPI(t, modeHappy, false)
	outPath := filepath.Join(t.TempDir(), "summary.json")
	var stderr, stdout bytes.Buffer
	env := testEnv(mock.srv.URL, outPath, map[string]string{"PWNIX_LLM_API_KEY": ""})
	code := runMain([]string{"-out", outPath}, env, &stderr, &stdout)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	summary, raw := readSummaryFile(t, outPath)
	assertNoSecret(t, "summary file", string(raw), testAuthToken)
	assertNoSecret(t, "stderr log", stderr.String(), testAuthToken)
	if summary.Completed || summary.Outcome != outcomeError {
		t.Fatalf("outcome = %q completed=%v, want api_error", summary.Outcome, summary.Completed)
	}
	if !strings.Contains(summary.Error, "PWNIX_LLM_API_KEY") || !strings.Contains(summary.Error, defaultProviderName) {
		t.Fatalf("error should mention PWNIX_LLM_API_KEY and provider name: %q", summary.Error)
	}
	if mock.providerCreateCalls != 0 {
		t.Fatalf("provider create must not be attempted without a key")
	}
	if summary.EngagementID != "" || summary.RateRuleID != "" {
		t.Fatalf("setup should stop after provider check failure")
	}
}

func TestExistingProviderMismatchReportedInSummary(t *testing.T) {
	mock := newMockAPI(t, modeHappy, true)
	mock.existingBaseURL = "http://other-llm:9999/v1"
	mock.existingModel = "other-model"
	outPath := filepath.Join(t.TempDir(), "summary.json")
	var stderr, stdout bytes.Buffer
	env := testEnv(mock.srv.URL, outPath, map[string]string{"PWNIX_LLM_API_KEY": ""})
	code := runMain([]string{"-out", outPath}, env, &stderr, &stdout)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
	summary, raw := readSummaryFile(t, outPath)
	assertNoSecret(t, "summary file", string(raw), testAuthToken)
	if !summary.ProviderReusedMismatch {
		t.Fatalf("expected provider_reused_mismatch=true")
	}
	if len(summary.ProviderReusedMismatchDetails) == 0 {
		t.Fatalf("expected provider_reused_mismatch_details")
	}
	joined := strings.Join(summary.ProviderReusedMismatchDetails, "; ")
	if !strings.Contains(joined, "base_url") || !strings.Contains(joined, "other-model") {
		t.Fatalf("mismatch details incomplete: %q", joined)
	}
	if !strings.Contains(stderr.String(), "configuration mismatch") {
		t.Fatalf("stderr missing provider mismatch warning")
	}
}

func TestUnrelatedApprovalNotFoundOrApproved(t *testing.T) {
	mock := newMockAPI(t, modeFilterOnly, false)
	cfg := testConfig(mock.srv.URL)
	var logs bytes.Buffer
	summary, err := execute(context.Background(), cfg, &logs)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !summary.Completed || summary.Outcome != outcomeCompleted {
		t.Fatalf("expected completed outcome, got %q", summary.Outcome)
	}
	if len(mock.approveCalls) != 0 {
		t.Fatalf("unrelated approval was approved: %v", mock.approveCalls)
	}
	if len(summary.Approvals) != 0 {
		t.Fatalf("unrelated approval appeared in audit: %+v", summary.Approvals)
	}
	if len(mock.unexpectedApp) != 0 {
		t.Fatalf("unexpected approval attempts: %v", mock.unexpectedApp)
	}
}

func TestApprovalConflictResolved(t *testing.T) {
	mock := newMockAPI(t, modeConflict, false)
	cfg := testConfig(mock.srv.URL)
	var logs bytes.Buffer
	summary, err := execute(context.Background(), cfg, &logs)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !summary.Completed || summary.Outcome != outcomeCompleted {
		t.Fatalf("expected completion after conflict, got %q", summary.Outcome)
	}
	if len(summary.Approvals) != 1 {
		t.Fatalf("approvals = %d, want 1", len(summary.Approvals))
	}
	a := summary.Approvals[0]
	if a.ID != "appr-1" || a.Result != "conflict" || a.Status != "approved" {
		t.Fatalf("conflict audit unexpected: %+v", a)
	}
	if a.Error == "" || !strings.Contains(a.Error, "409") {
		t.Fatalf("conflict error should be recorded with status: %q", a.Error)
	}
	if len(mock.approveCalls) != 1 || mock.approveCalls[0] != "appr-1" {
		t.Fatalf("approve calls = %v, want single attempt", mock.approveCalls)
	}
	if len(mock.unexpectedApp) != 0 {
		t.Fatalf("unexpected approvals: %v", mock.unexpectedApp)
	}
}

func TestFailedRunWritesSummaryAndReturnsError(t *testing.T) {
	mock := newMockAPI(t, modeFailed, false)
	outPath := filepath.Join(t.TempDir(), "summary.json")
	var stderr, stdout bytes.Buffer
	code := runMain([]string{"-out", outPath}, testEnv(mock.srv.URL, outPath, nil), &stderr, &stdout)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	summary, raw := readSummaryFile(t, outPath)
	assertNoSecret(t, "summary file", string(raw), testAPIKey, testAuthToken)
	assertNoSecret(t, "stderr log", stderr.String(), testAPIKey, testAuthToken)
	if summary.Completed || summary.Outcome != outcomeFailed {
		t.Fatalf("outcome = %q completed=%v, want failed", summary.Outcome, summary.Completed)
	}
	if !strings.Contains(summary.Error, "failed") || !strings.Contains(summary.Error, "planner failed: boom") {
		t.Fatalf("summary error = %q", summary.Error)
	}
	if len(summary.Runs) != 1 || summary.Runs[0].Detail.Status != "failed" {
		t.Fatalf("failed run detail missing: %+v", summary.Runs)
	}
	if len(summary.ThreadMessages) != 2 {
		t.Fatalf("diagnostic thread messages = %d, want 2", len(summary.ThreadMessages))
	}
	if !summary.RateRuleDeleted {
		t.Fatalf("temporary rate rule was not cleaned up on failed run")
	}
	if !strings.Contains(stderr.String(), "run run-1 finished with status failed") {
		t.Fatalf("stderr missing failure progress log")
	}
}

func TestTimeoutNoRunDiagnostics(t *testing.T) {
	mock := newMockAPI(t, modeNeverRun, false)
	outPath := filepath.Join(t.TempDir(), "summary.json")
	env := testEnv(mock.srv.URL, outPath, map[string]string{
		"PWNIX_VALIDATION_TIMEOUT":     "80ms",
		"PWNIX_APPROVAL_POLL_INTERVAL": "5ms",
	})
	var stderr, stdout bytes.Buffer
	code := runMain([]string{"-out", outPath}, env, &stderr, &stdout)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	summary, raw := readSummaryFile(t, outPath)
	assertNoSecret(t, "summary file", string(raw), testAPIKey, testAuthToken)
	if summary.Completed || summary.Outcome != outcomeNoRun {
		t.Fatalf("outcome = %q completed=%v, want %q", summary.Outcome, summary.Completed, outcomeNoRun)
	}
	if !strings.Contains(summary.Error, "no run was created") {
		t.Fatalf("timeout error = %q", summary.Error)
	}
	if len(summary.ThreadMessages) != 2 {
		t.Fatalf("diagnostic thread messages = %d, want 2", len(summary.ThreadMessages))
	}
	if mock.threadMessageGets == 0 {
		t.Fatalf("thread messages were not fetched for diagnostics")
	}
	if !summary.RateRuleDeleted || mock.rateRuleDeleteCalls != 1 {
		t.Fatalf("temporary rate rule not deleted on timeout")
	}
}

func TestPausedWithoutApprovalAborts(t *testing.T) {
	mock := newMockAPI(t, modePaused, false)
	cfg := testConfig(mock.srv.URL)
	cfg.PollInterval = time.Millisecond
	cfg.Timeout = 2 * time.Second
	var logs bytes.Buffer
	start := time.Now()
	summary, err := execute(context.Background(), cfg, &logs)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected error for paused run without pending approval")
	}
	if summary.Outcome != outcomePaused || summary.Completed {
		t.Fatalf("outcome = %q, want %q", summary.Outcome, outcomePaused)
	}
	if !strings.Contains(summary.Error, "paused") {
		t.Fatalf("error = %q, want paused diagnostics", summary.Error)
	}
	if elapsed > time.Second {
		t.Fatalf("paused detection took too long: %s", elapsed)
	}
}

func TestCancelledContextStillCollectsDiagnostics(t *testing.T) {
	mock := newMockAPI(t, modeFilterOnly, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mock.listRunsHook = func(calls int) {
		if calls == 2 {
			cancel()
		}
	}
	cfg := testConfig(mock.srv.URL)
	cfg.Timeout = 2 * time.Second
	cfg.PollInterval = 5 * time.Millisecond
	var logs bytes.Buffer
	summary, err := execute(ctx, cfg, &logs)
	if err == nil {
		t.Fatalf("expected error when cancelled")
	}
	if summary.Outcome != outcomeCancelled || summary.Completed {
		t.Fatalf("outcome = %q, want cancelled", summary.Outcome)
	}
	if len(summary.ThreadMessages) != 2 {
		t.Fatalf("diagnostic messages not collected after cancel: %d", len(summary.ThreadMessages))
	}
	if !summary.RateRuleDeleted {
		t.Fatalf("temporary rate rule not cleaned up after cancel")
	}
}

func TestKeepRateRuleSkipsDelete(t *testing.T) {
	mock := newMockAPI(t, modeHappy, false)
	cfg := testConfig(mock.srv.URL)
	cfg.KeepRateRule = true
	var logs bytes.Buffer
	summary, err := execute(context.Background(), cfg, &logs)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !summary.RateRuleKept || summary.RateRuleDeleted {
		t.Fatalf("rate rule flags kept=%v deleted=%v, want kept=true deleted=false", summary.RateRuleKept, summary.RateRuleDeleted)
	}
	if mock.rateRuleDeleteCalls != 0 {
		t.Fatalf("rate rule delete calls = %d, want 0", mock.rateRuleDeleteCalls)
	}
	if len(mock.rateRules) != 1 {
		t.Fatalf("rate rule should remain present")
	}
	if !strings.Contains(logs.String(), "keeping temporary rate rule") {
		t.Fatalf("logs missing keep notice")
	}
}

func TestTransientApprovalFailureRetried(t *testing.T) {
	mock := newMockAPI(t, modeHappy, false)
	mock.approveFailOnce = true
	cfg := testConfig(mock.srv.URL)
	var logs bytes.Buffer
	summary, err := execute(context.Background(), cfg, &logs)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !summary.Completed || summary.Outcome != outcomeCompleted {
		t.Fatalf("expected completion after transient approval failure, got %q", summary.Outcome)
	}
	if mock.approveFailCalls != 1 {
		t.Fatalf("approve failure count = %d, want 1", mock.approveFailCalls)
	}
	if len(mock.approveCalls) != 2 || mock.approveCalls[0] != "appr-1" || mock.approveCalls[1] != "appr-1" {
		t.Fatalf("approve calls = %v, want two attempts for appr-1", mock.approveCalls)
	}
	if len(summary.Approvals) != 2 {
		t.Fatalf("approval audit entries = %d, want 2", len(summary.Approvals))
	}
	first, second := summary.Approvals[0], summary.Approvals[1]
	if first.ID != "appr-1" || first.Result != "error" || !strings.Contains(first.Error, "500") {
		t.Fatalf("first audit entry unexpected: %+v", first)
	}
	if second.ID != "appr-1" || second.Result != "approved" || second.Status != "approved" {
		t.Fatalf("second audit entry unexpected: %+v", second)
	}
	if len(mock.unexpectedApp) != 0 {
		t.Fatalf("unexpected approvals: %v", mock.unexpectedApp)
	}
}

func TestPreExistingRateRuleReusedNotDeleted(t *testing.T) {
	mock := newMockAPI(t, modeHappy, false)
	mock.rateRules["rule-existing"] = rateRuleResponse{
		ID: "rule-existing", Pattern: defaultLabIP, RequestsPerMinute: 30, Burst: 5,
		MaxConcurrent: 1, DNSQueriesPerMinute: 30, Enabled: true,
		Note: "operator managed rule", UpdatedAt: time.Now().UTC(),
	}
	cfg := testConfig(mock.srv.URL)
	var logs bytes.Buffer
	summary, err := execute(context.Background(), cfg, &logs)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !summary.Completed {
		t.Fatalf("expected completed validation")
	}
	if summary.RateRuleID != "rule-existing" || summary.RateRuleOwned {
		t.Fatalf("rate rule reuse unexpected: id=%q owned=%v", summary.RateRuleID, summary.RateRuleOwned)
	}
	if summary.RateRuleDeleted || summary.RateRuleKept {
		t.Fatalf("pre-existing rule flags deleted=%v kept=%v, want both false", summary.RateRuleDeleted, summary.RateRuleKept)
	}
	if mock.rateRuleCreateCalls != 0 {
		t.Fatalf("rate rule create calls = %d, want 0", mock.rateRuleCreateCalls)
	}
	if mock.rateRuleDeleteCalls != 0 {
		t.Fatalf("rate rule delete calls = %d, want 0", mock.rateRuleDeleteCalls)
	}
	if len(mock.rateRules) != 1 {
		t.Fatalf("pre-existing rate rule should remain present")
	}
	if !strings.Contains(logs.String(), "reusing pre-existing rate rule") {
		t.Fatalf("logs missing pre-existing rule reuse notice")
	}
	if !strings.Contains(logs.String(), "leaving pre-existing rate rule") {
		t.Fatalf("logs missing pre-existing rule keep notice")
	}
}

func TestRateRuleCreateConflictRaceReuse(t *testing.T) {
	mock := newMockAPI(t, modeHappy, false)
	mock.rateRuleConflictOnce = true
	cfg := testConfig(mock.srv.URL)
	var logs bytes.Buffer
	summary, err := execute(context.Background(), cfg, &logs)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !summary.Completed {
		t.Fatalf("expected completed validation")
	}
	if mock.rateRuleCreateCalls != 0 {
		t.Fatalf("rate rule create calls = %d, want 0 (race insert)", mock.rateRuleCreateCalls)
	}
	if summary.RateRuleID != "rule-race" || !summary.RateRuleOwned || !summary.RateRuleDeleted {
		t.Fatalf("race rate rule handling unexpected: id=%q owned=%v deleted=%v", summary.RateRuleID, summary.RateRuleOwned, summary.RateRuleDeleted)
	}
	if mock.rateRuleDeleteCalls != 1 {
		t.Fatalf("rate rule delete calls = %d, want 1", mock.rateRuleDeleteCalls)
	}
	if len(mock.rateRules) != 0 {
		t.Fatalf("temporary race rule should have been deleted")
	}
}

func TestTimeoutBoundaryCompletedRunDetected(t *testing.T) {
	mock := newMockAPI(t, modeImmediateComplete, false)
	cfg := testConfig(mock.srv.URL)
	cfg.Timeout = time.Nanosecond
	cfg.PollInterval = time.Millisecond
	var logs bytes.Buffer
	summary, err := execute(context.Background(), cfg, &logs)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !summary.Completed || summary.Outcome != outcomeCompleted {
		t.Fatalf("outcome = %q completed=%v, want completed from final run refresh", summary.Outcome, summary.Completed)
	}
	if summary.Error != "" {
		t.Fatalf("completed summary error should be empty, got %q", summary.Error)
	}
	if mock.listRunsCalls < 1 {
		t.Fatalf("final list runs was not called")
	}
	if len(summary.Runs) != 1 || summary.Runs[0].Detail.Status != "completed" {
		t.Fatalf("completed run artifacts missing: %+v", summary.Runs)
	}
	if !strings.Contains(logs.String(), "detected during final run refresh") {
		t.Fatalf("logs missing timeout-boundary completion notice")
	}
}

func TestAPIErrorSanitization(t *testing.T) {
	secretBody := fmt.Sprintf(`{"error":{"code":"internal_error","message":"boom token=%s key=%s"}}`, testAuthToken, testAPIKey)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, secretBody)
	}))
	defer ts.Close()
	red := newRedactor(testAuthToken, testAPIKey)
	client := newAPIClient(ts.URL, testAuthToken, 5*time.Second, red)
	_, err := client.listProviders(context.Background())
	if err == nil {
		t.Fatalf("expected API error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "status 500") || !strings.Contains(msg, "internal_error") || !strings.Contains(msg, "[REDACTED]") {
		t.Fatalf("sanitized error unexpected: %q", msg)
	}
	assertNoSecret(t, "api error", msg, testAuthToken, testAPIKey)

	// Non-JSON long body is truncated and sanitized.
	ts2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, strings.Repeat("x", 900)+testAPIKey)
	}))
	defer ts2.Close()
	client2 := newAPIClient(ts2.URL, testAuthToken, 5*time.Second, red)
	_, err = client2.listProviders(context.Background())
	if err == nil {
		t.Fatalf("expected API error")
	}
	assertNoSecret(t, "truncated api error", err.Error(), testAPIKey, testAuthToken)
	if len(err.Error()) > 900 {
		t.Fatalf("error message was not truncated: length=%d", len(err.Error()))
	}

	// Transport error does not leak tokens.
	client3 := newAPIClient("http://127.0.0.1:1", testAuthToken, 500*time.Millisecond, red)
	_, err = client3.listProviders(context.Background())
	if err == nil {
		t.Fatalf("expected transport error")
	}
	assertNoSecret(t, "transport error", err.Error(), testAPIKey, testAuthToken)
}

func TestWriteSummaryRedactsSecrets(t *testing.T) {
	summary := &Summary{
		Outcome: outcomeFailed,
		Error:   "leaked " + testAuthToken + " and " + testAPIKey,
		Goal:    "goal " + testAPIKey,
	}
	red := newRedactor(testAuthToken, testAPIKey)
	outPath := filepath.Join(t.TempDir(), "nested", "summary.json")
	if err := writeSummary(outPath, io.Discard, summary, red); err != nil {
		t.Fatalf("writeSummary: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read summary: %v", err)
	}
	assertNoSecret(t, "written summary", string(raw), testAuthToken, testAPIKey)
	if !strings.Contains(string(raw), "[REDACTED]") {
		t.Fatalf("expected redaction marker in summary")
	}
	var parsed Summary
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("redacted summary is not valid JSON: %v", err)
	}
}
