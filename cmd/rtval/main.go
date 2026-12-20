// Command rtval drives an end-to-end LLM validation run against the RT
// Research API (rtd) and OWASP Juice Shop lab. It configures a provider
// profile, creates an engagement/scope/policy and temporary rate rule, posts
// a Supervisor chat goal, auto-approves pending tool approvals for this
// engagement's runs with an audit trail, waits for a terminal run, and writes
// a machine-readable JSON summary.
//
// It never logs request bodies containing secrets and never writes the
// provider API key or operator auth token to logs, errors, or the summary.
// PWNIX_LLM_API_KEY is optional: when a provider profile with the configured name
// already exists (its key is stored encrypted in the DB), rtval reuses it; the
// key is only needed to create a new provider profile.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"pwnix/internal/envx"
)

const (
	defaultAPIURL       = "http://rtd:8787"
	defaultLLMBaseURL   = "http://host.docker.internal:20128/v1"
	defaultLLMModel     = "cmd/deepseek/deepseek-v4.1-flash"
	defaultProviderName = "Local OpenAI-compatible LLM (validation)"
	defaultLabIP        = "172.31.240.10"
	defaultLabPort      = "3000"
	defaultTimeout      = 1800 * time.Second
	defaultPollInterval = time.Second
	defaultHTTPTimeout  = 30 * time.Second

	tempRateRuleNotePrefix = "temporary validation"
	tempRateRuleNote       = "temporary validation rate rule (rtval)"

	approvalReasonPrefix = "auto-approved by rtval validation loop for engagement "

	pausedNoApprovalLimit    = 5
	maxConsecutivePollErrors = 10

	outcomeCompleted = "completed"
	outcomeFailed    = "failed"
	outcomeTimeout   = "timeout"
	outcomeNoRun     = "no_run"
	outcomePaused    = "paused_no_approval"
	outcomeCancelled = "cancelled"
	outcomeError     = "api_error"

	usageTimeLayout = "2006-01-02T15:04:05.000000000Z"
)

// Config holds the validated runtime configuration for rtval.
type Config struct {
	APIURL       string
	AuthToken    string
	LLMBaseURL   string
	LLMModel     string
	LLMAPIKey    string
	ProviderName string
	LabIP        string
	LabPort      string
	Goal         string
	BudgetTokens int
	Timeout      time.Duration
	PollInterval time.Duration
	HTTPTimeout  time.Duration
	KeepRateRule bool
	OutPath      string
}

func parseDurationSetting(name, raw string, def time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def, nil
	}
	if n, err := strconv.Atoi(raw); err == nil {
		if n <= 0 {
			return 0, fmt.Errorf("%s must be positive", name)
		}
		return time.Duration(n) * time.Second, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration (seconds or Go duration, e.g. 1800 or 30m)", name)
	}
	return d, nil
}

// configFromEnv reads and validates rtval configuration from getenv. Error
// messages never include secret values.
func configFromEnv(getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	cfg := Config{
		APIURL:       strings.TrimRight(get("PWNIX_API_URL", defaultAPIURL), "/"),
		AuthToken:    strings.TrimSpace(getenv("PWNIX_AUTH_TOKEN")),
		LLMBaseURL:   strings.TrimRight(get("PWNIX_LLM_BASE_URL", defaultLLMBaseURL), "/"),
		LLMModel:     get("PWNIX_LLM_MODEL", defaultLLMModel),
		LLMAPIKey:    strings.TrimSpace(getenv("PWNIX_LLM_API_KEY")),
		ProviderName: get("PWNIX_LLM_PROVIDER_NAME", defaultProviderName),
		LabIP:        get("PWNIX_LAB_IP", defaultLabIP),
		LabPort:      get("PWNIX_LAB_PORT", defaultLabPort),
		Goal:         strings.TrimSpace(getenv("PWNIX_GOAL")),
		Timeout:      defaultTimeout,
		PollInterval: defaultPollInterval,
		HTTPTimeout:  defaultHTTPTimeout,
		KeepRateRule: strings.TrimSpace(getenv("PWNIX_KEEP_RATE_RULE")) == "1",
		OutPath:      strings.TrimSpace(getenv("PWNIX_VALIDATION_OUT")),
	}
	if cfg.AuthToken == "" {
		return Config{}, errors.New("PWNIX_AUTH_TOKEN is required")
	}
	if u, err := url.Parse(cfg.APIURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Config{}, errors.New("PWNIX_API_URL must be an http(s) URL")
	}
	if u, err := url.Parse(cfg.LLMBaseURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Config{}, errors.New("PWNIX_LLM_BASE_URL must be an http(s) URL")
	}
	if cfg.ProviderName == "" {
		return Config{}, errors.New("PWNIX_LLM_PROVIDER_NAME must not be empty")
	}
	if net.ParseIP(cfg.LabIP) == nil {
		return Config{}, errors.New("PWNIX_LAB_IP must be a valid IP address")
	}
	port, err := strconv.Atoi(cfg.LabPort)
	if err != nil || port <= 0 || port > 65535 {
		return Config{}, errors.New("PWNIX_LAB_PORT must be a valid TCP port")
	}
	if raw := strings.TrimSpace(getenv("PWNIX_BUDGET_TOKENS")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			return Config{}, errors.New("PWNIX_BUDGET_TOKENS must be a non-negative integer")
		}
		cfg.BudgetTokens = v
	}
	if raw := getenv("PWNIX_VALIDATION_TIMEOUT"); strings.TrimSpace(raw) != "" {
		d, err := parseDurationSetting("PWNIX_VALIDATION_TIMEOUT", raw, defaultTimeout)
		if err != nil {
			return Config{}, err
		}
		cfg.Timeout = d
	}
	if raw := getenv("PWNIX_APPROVAL_POLL_INTERVAL"); strings.TrimSpace(raw) != "" {
		d, err := parseDurationSetting("PWNIX_APPROVAL_POLL_INTERVAL", raw, defaultPollInterval)
		if err != nil {
			return Config{}, err
		}
		cfg.PollInterval = d
	}
	if raw := getenv("PWNIX_HTTP_TIMEOUT"); strings.TrimSpace(raw) != "" {
		d, err := parseDurationSetting("PWNIX_HTTP_TIMEOUT", raw, defaultHTTPTimeout)
		if err != nil {
			return Config{}, err
		}
		cfg.HTTPTimeout = d
	}
	if cfg.Goal == "" {
		cfg.Goal = fmt.Sprintf("Test http://%s:%s for OWASP Top 10 issues", cfg.LabIP, cfg.LabPort)
	}
	return cfg, nil
}

func main() {
	os.Exit(runMain(os.Args[1:], envx.Getenv, os.Stderr, os.Stdout))
}

func runMain(args []string, getenv func(string) string, stderr, stdout io.Writer) int {
	fs := flag.NewFlagSet("rtval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outFlag := fs.String("out", "", "write validation summary JSON to this path (overrides PWNIX_VALIDATION_OUT; empty prints to stdout)")
	timeoutFlag := fs.String("timeout", "", "poll timeout override in seconds or Go duration (e.g. 1800 or 30m)")
	keepFlag := fs.Bool("keep-rate-rule", false, "keep the temporary rate limit rule after the run")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: rtval [flags]\n\nDrives an OWASP lab + local LLM validation run against the Pwnix API.\nConfiguration is read from PWNIX_* environment variables; secrets are never printed.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "rtval: unexpected positional arguments\n")
		return 2
	}
	cfg, err := configFromEnv(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "rtval: %s\n", err.Error())
		return 2
	}
	if strings.TrimSpace(*outFlag) != "" {
		cfg.OutPath = strings.TrimSpace(*outFlag)
	}
	if strings.TrimSpace(*timeoutFlag) != "" {
		d, err := parseDurationSetting("timeout", *timeoutFlag, cfg.Timeout)
		if err != nil {
			fmt.Fprintf(stderr, "rtval: %s\n", err.Error())
			return 2
		}
		cfg.Timeout = d
	}
	if *keepFlag {
		cfg.KeepRateRule = true
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	red := newRedactor(cfg.AuthToken, cfg.LLMAPIKey)
	summary, execErr := execute(ctx, cfg, stderr)
	if summary != nil {
		if err := writeSummary(cfg.OutPath, stdout, summary, red); err != nil {
			fmt.Fprintf(stderr, "rtval: write summary: %s\n", red.String(err.Error()))
			return 1
		}
		if cfg.OutPath != "" {
			fmt.Fprintf(stderr, "[rtval] summary written to %s\n", cfg.OutPath)
		}
	}
	if execErr != nil {
		fmt.Fprintf(stderr, "rtval: %s\n", red.String(execErr.Error()))
		return 1
	}
	return 0
}

// redactor removes known secrets from any string or JSON bytes before they
// reach logs, errors, or the summary file.
type redactor struct {
	secrets []string
}

func newRedactor(secrets ...string) *redactor {
	r := &redactor{}
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		if s != "" {
			r.secrets = append(r.secrets, s)
		}
	}
	return r
}

func (r *redactor) String(s string) string {
	if r == nil || s == "" {
		return s
	}
	out := s
	for _, secret := range r.secrets {
		out = strings.ReplaceAll(out, secret, "[REDACTED]")
	}
	return out
}

func (r *redactor) Bytes(b []byte) []byte {
	if r == nil || len(b) == 0 {
		return b
	}
	out := b
	for _, secret := range r.secrets {
		out = bytes.ReplaceAll(out, []byte(secret), []byte("[REDACTED]"))
		if escaped, err := json.Marshal(secret); err == nil && len(escaped) >= 2 {
			inner := escaped[1 : len(escaped)-1]
			if len(inner) > 0 {
				out = bytes.ReplaceAll(out, inner, []byte("[REDACTED]"))
			}
		}
	}
	return out
}

// progressLogger writes plain progress lines to w, redacting secrets.
type progressLogger struct {
	w   io.Writer
	red *redactor
}

func (l *progressLogger) printf(format string, args ...any) {
	if l == nil || l.w == nil {
		return
	}
	msg := fmt.Sprintf(format, args...)
	if l.red != nil {
		msg = l.red.String(msg)
	}
	fmt.Fprintf(l.w, "[rtval] %s %s\n", time.Now().UTC().Format(time.RFC3339), msg)
}

// apiError is a sanitized non-2xx API response error.
type apiError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *apiError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("api error: status %d (%s): %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("api error: status %d: %s", e.StatusCode, e.Message)
}

func statusCodeOf(err error) int {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.StatusCode
	}
	return 0
}

func isFatalPollError(err error) bool {
	code := statusCodeOf(err)
	return code == http.StatusUnauthorized || code == http.StatusForbidden ||
		code == http.StatusNotFound || code == http.StatusBadRequest
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}

// apiClient is a minimal stdlib JSON client for the rtd API.
type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
	red     *redactor
}

func newAPIClient(baseURL, token string, timeout time.Duration, red *redactor) *apiClient {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	return &apiClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: timeout},
		red:     red,
	}
}

func (c *apiClient) sanitize(s string) string {
	if c.red != nil {
		return c.red.String(s)
	}
	return s
}

func (c *apiClient) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode request: %s", c.sanitize(err.Error()))
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return fmt.Errorf("build request: %s", c.sanitize(err.Error()))
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s failed: %s", method, path, c.sanitize(err.Error()))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("%s %s: read response: %s", method, path, c.sanitize(err.Error()))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		ae := &apiError{StatusCode: resp.StatusCode}
		var env struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(data, &env) == nil && (env.Error.Code != "" || env.Error.Message != "") {
			ae.Code = env.Error.Code
			ae.Message = env.Error.Message
		} else {
			ae.Message = strings.TrimSpace(string(data))
		}
		ae.Message = c.sanitize(truncateRunes(ae.Message, 500))
		return ae
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s %s: decode response: %s", method, path, c.sanitize(err.Error()))
		}
	}
	return nil
}

// --- API response types ---

type providerProfile struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Protocol     string   `json:"protocol"`
	BaseURL      string   `json:"base_url"`
	DefaultModel string   `json:"default_model"`
	Models       []string `json:"models"`
	Status       string   `json:"status"`
}

type providerCreateRequest struct {
	Name         string   `json:"name"`
	Protocol     string   `json:"protocol"`
	BaseURL      string   `json:"base_url"`
	APIKey       string   `json:"api_key"`
	DefaultModel string   `json:"default_model"`
	Models       []string `json:"models"`
}

type engagementResponse struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	ValidFrom time.Time `json:"valid_from"`
	ValidTo   time.Time `json:"valid_to"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type engagementCreateRequest struct {
	Name         string `json:"name"`
	Client       string `json:"client"`
	ContractRef  string `json:"contract_ref"`
	AuthorizedBy string `json:"authorized_by"`
	ValidFrom    string `json:"valid_from"`
	ValidTo      string `json:"valid_to"`
	Notes        string `json:"notes"`
}

type scopeRuleRequest struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Ports string `json:"ports"`
	Note  string `json:"note"`
}

type scopeRuleResponse struct {
	ID           string `json:"id"`
	EngagementID string `json:"engagement_id"`
	Type         string `json:"type"`
	Value        string `json:"value"`
	Ports        string `json:"ports"`
	Note         string `json:"note"`
}

type policyRequest struct {
	ApprovalMode          string   `json:"approval_mode"`
	PassiveSourcesEnabled []string `json:"passive_sources_enabled"`
	AllowedPacksTools     []string `json:"allowed_packs_tools"`
	MaxRatePerMin         int      `json:"max_rate_per_min"`
	AutoWebResearch       bool     `json:"auto_web_research"`
	CVEWatchEnabled       bool     `json:"cve_watch_enabled"`
	DefaultBudgetTokens   int      `json:"default_budget_tokens"`
}

type rateRuleRequest struct {
	Pattern                    string `json:"pattern"`
	RequestsPerMinute          int    `json:"requests_per_minute"`
	Burst                      int    `json:"burst"`
	MaxConcurrent              int    `json:"max_concurrent"`
	DNSQueriesPerMinute        int    `json:"dns_queries_per_minute"`
	MaxRequestsPerRunPerDomain int    `json:"max_requests_per_run_per_domain"`
	Enabled                    bool   `json:"enabled"`
	Note                       string `json:"note"`
}

type rateRuleResponse struct {
	ID                         string    `json:"id"`
	Pattern                    string    `json:"pattern"`
	RequestsPerMinute          int       `json:"requests_per_minute"`
	Burst                      int       `json:"burst"`
	MaxConcurrent              int       `json:"max_concurrent"`
	DNSQueriesPerMinute        int       `json:"dns_queries_per_minute"`
	MaxRequestsPerRunPerDomain int       `json:"max_requests_per_run_per_domain"`
	Enabled                    bool      `json:"enabled"`
	Note                       string    `json:"note"`
	UpdatedAt                  time.Time `json:"updated_at"`
}

type threadResponse struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	Title        string    `json:"title"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type threadMessage struct {
	ID            string          `json:"id"`
	ThreadID      string          `json:"thread_id"`
	Role          string          `json:"role"`
	ContentJSON   json.RawMessage `json:"content_json"`
	AgentRunID    string          `json:"agent_run_id"`
	UsageRecordID string          `json:"usage_record_id"`
	CreatedAt     time.Time       `json:"created_at"`
}

type postMessageRequest struct {
	Content postMessageContent `json:"content"`
}

type postMessageContent struct {
	Text string `json:"text"`
}

type postMessageResponse struct {
	Message threadMessage `json:"message"`
	JobID   string        `json:"job_id"`
}

type approval struct {
	ID                 string    `json:"id"`
	RunID              string    `json:"run_id"`
	NodeID             string    `json:"node_id"`
	ToolInvocationID   string    `json:"tool_invocation_id"`
	Description        string    `json:"description"`
	Risk               string    `json:"risk"`
	ProposedActionJSON string    `json:"proposed_action_json"`
	InvocationHash     string    `json:"invocation_hash"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason"`
	RequestedAt        time.Time `json:"requested_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	DecidedAt          time.Time `json:"decided_at"`
}

type approvalDecisionRequest struct {
	Reason string `json:"reason"`
}

// RunInfo is the run JSON returned by the runs endpoints.
type RunInfo struct {
	ID             string    `json:"id"`
	EngagementID   string    `json:"engagement_id"`
	Goal           string    `json:"goal"`
	Origin         string    `json:"origin"`
	Status         string    `json:"status"`
	PauseRequested bool      `json:"pause_requested"`
	StopRequested  bool      `json:"stop_requested"`
	BudgetTokens   int       `json:"budget_tokens"`
	Error          string    `json:"error"`
	CreatedAt      time.Time `json:"created_at"`
	StartedAt      time.Time `json:"started_at"`
	EndedAt        time.Time `json:"ended_at"`
}

type caseItem struct {
	ID               string          `json:"id"`
	RunID            string          `json:"run_id"`
	Kind             string          `json:"kind"`
	Trust            string          `json:"trust"`
	Status           string          `json:"status"`
	Title            string          `json:"title"`
	ContentJSON      json.RawMessage `json:"content_json"`
	ProvenanceAgent  string          `json:"provenance_agent"`
	ProvenanceNode   string          `json:"provenance_node"`
	ProvenanceSource string          `json:"provenance_source"`
	ArtifactRefsJSON json.RawMessage `json:"artifact_refs_json"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

type graphSnapshotRaw struct {
	ID         string          `json:"id"`
	RunID      string          `json:"run_id"`
	Seq        int             `json:"seq"`
	Label      string          `json:"label"`
	Nodes      json.RawMessage `json:"nodes"`
	Edges      json.RawMessage `json:"edges"`
	ArtifactID string          `json:"artifact_id"`
	CreatedAt  time.Time       `json:"created_at"`
}

// GraphSnapshotMeta is the metadata-only snapshot summary stored in the report.
type GraphSnapshotMeta struct {
	ID         string    `json:"id"`
	RunID      string    `json:"run_id"`
	Seq        int       `json:"seq"`
	Label      string    `json:"label"`
	NodeCount  int       `json:"node_count"`
	EdgeCount  int       `json:"edge_count"`
	ArtifactID string    `json:"artifact_id"`
	CreatedAt  time.Time `json:"created_at"`
}

// --- API methods ---

func (c *apiClient) listProviders(ctx context.Context) ([]providerProfile, error) {
	var out struct {
		Data []providerProfile `json:"data"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/providers", nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

func (c *apiClient) createProvider(ctx context.Context, req providerCreateRequest) (providerProfile, error) {
	var out providerProfile
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/providers", req, &out); err != nil {
		return providerProfile{}, err
	}
	return out, nil
}

func (c *apiClient) createEngagement(ctx context.Context, req engagementCreateRequest) (engagementResponse, error) {
	var out engagementResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/engagements", req, &out); err != nil {
		return engagementResponse{}, err
	}
	return out, nil
}

func (c *apiClient) activateEngagement(ctx context.Context, id string) (engagementResponse, error) {
	var out engagementResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/engagements/"+url.PathEscape(id)+"/activate", nil, &out); err != nil {
		return engagementResponse{}, err
	}
	return out, nil
}

func (c *apiClient) createScopeRule(ctx context.Context, engagementID string, req scopeRuleRequest) (scopeRuleResponse, error) {
	var out scopeRuleResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/engagements/"+url.PathEscape(engagementID)+"/scope-rules", req, &out); err != nil {
		return scopeRuleResponse{}, err
	}
	return out, nil
}

func (c *apiClient) updatePolicy(ctx context.Context, engagementID string, req policyRequest) error {
	return c.doJSON(ctx, http.MethodPut, "/api/v1/engagements/"+url.PathEscape(engagementID)+"/policy", req, nil)
}

func (c *apiClient) listRateRules(ctx context.Context) ([]rateRuleResponse, error) {
	var out struct {
		Data []rateRuleResponse `json:"data"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/settings/rate-limits/rules", nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

func (c *apiClient) createRateRule(ctx context.Context, req rateRuleRequest) (rateRuleResponse, error) {
	var out rateRuleResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/settings/rate-limits/rules", req, &out); err != nil {
		return rateRuleResponse{}, err
	}
	return out, nil
}

func (c *apiClient) deleteRateRule(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/settings/rate-limits/rules/"+url.PathEscape(id), nil, nil)
}

func (c *apiClient) createThread(ctx context.Context, engagementID, title string) (threadResponse, error) {
	var out threadResponse
	body := struct {
		Title string `json:"title"`
	}{Title: title}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/engagements/"+url.PathEscape(engagementID)+"/threads", body, &out); err != nil {
		return threadResponse{}, err
	}
	return out, nil
}

func (c *apiClient) postMessage(ctx context.Context, threadID, text string) (postMessageResponse, error) {
	var out postMessageResponse
	body := postMessageRequest{Content: postMessageContent{Text: text}}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/supervisor/threads/"+url.PathEscape(threadID)+"/messages", body, &out); err != nil {
		return postMessageResponse{}, err
	}
	return out, nil
}

func (c *apiClient) listThreadMessages(ctx context.Context, threadID string) ([]threadMessage, error) {
	var out struct {
		Data []threadMessage `json:"data"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/supervisor/threads/"+url.PathEscape(threadID)+"/messages", nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

func (c *apiClient) listRuns(ctx context.Context, engagementID string) ([]RunInfo, error) {
	var out struct {
		Data []RunInfo `json:"data"`
	}
	path := "/api/v1/runs?engagement_id=" + url.QueryEscape(engagementID)
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

func (c *apiClient) getRun(ctx context.Context, runID string) (RunInfo, error) {
	var out RunInfo
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/runs/"+url.PathEscape(runID), nil, &out); err != nil {
		return RunInfo{}, err
	}
	return out, nil
}

func (c *apiClient) listNodes(ctx context.Context, runID string) ([]json.RawMessage, error) {
	var out struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/runs/"+url.PathEscape(runID)+"/nodes", nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

func (c *apiClient) listEdges(ctx context.Context, runID string) ([]json.RawMessage, error) {
	var out struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/runs/"+url.PathEscape(runID)+"/edges", nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

func jsonArrayLen(raw json.RawMessage) int {
	if len(bytes.TrimSpace(raw)) == 0 {
		return 0
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		return 0
	}
	return len(arr)
}

func (c *apiClient) listGraphSnapshots(ctx context.Context, runID string) ([]GraphSnapshotMeta, error) {
	var out struct {
		Data []graphSnapshotRaw `json:"data"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/runs/"+url.PathEscape(runID)+"/graph-snapshots", nil, &out); err != nil {
		return nil, err
	}
	metas := make([]GraphSnapshotMeta, 0, len(out.Data))
	for _, s := range out.Data {
		metas = append(metas, GraphSnapshotMeta{
			ID:         s.ID,
			RunID:      s.RunID,
			Seq:        s.Seq,
			Label:      s.Label,
			NodeCount:  jsonArrayLen(s.Nodes),
			EdgeCount:  jsonArrayLen(s.Edges),
			ArtifactID: s.ArtifactID,
			CreatedAt:  s.CreatedAt,
		})
	}
	return metas, nil
}

func (c *apiClient) listCaseItems(ctx context.Context, runID string) ([]caseItem, error) {
	var out struct {
		Data []caseItem `json:"data"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/runs/"+url.PathEscape(runID)+"/case-items", nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

func (c *apiClient) getReport(ctx context.Context, runID string) (*caseItem, error) {
	var out struct {
		Report *caseItem `json:"report"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/runs/"+url.PathEscape(runID)+"/report", nil, &out); err != nil {
		if statusCodeOf(err) == http.StatusNotFound {
			return nil, nil
		}
		return nil, err
	}
	return out.Report, nil
}

func (c *apiClient) listApprovals(ctx context.Context, status string) ([]approval, error) {
	var out struct {
		Data []approval `json:"data"`
	}
	path := "/api/v1/approvals?status=" + url.QueryEscape(status)
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

func (c *apiClient) approveApproval(ctx context.Context, id, reason string) (approval, error) {
	var out approval
	body := approvalDecisionRequest{Reason: reason}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/approvals/"+url.PathEscape(id)+"/approve", body, &out); err != nil {
		return approval{}, err
	}
	return out, nil
}

func (c *apiClient) findApprovalStatus(ctx context.Context, id string) (string, error) {
	for _, status := range []string{"approved", "denied", "expired"} {
		list, err := c.listApprovals(ctx, status)
		if err != nil {
			return "", err
		}
		for _, a := range list {
			if a.ID == id {
				if a.Status != "" {
					return a.Status, nil
				}
				return status, nil
			}
		}
	}
	return "", nil
}

func (c *apiClient) usageStats(ctx context.Context, since time.Time) ([]json.RawMessage, error) {
	var out struct {
		Data []json.RawMessage `json:"data"`
	}
	path := "/api/v1/stats/usage?since=" + url.QueryEscape(since.UTC().Format(usageTimeLayout))
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

// --- Summary model ---

// ApprovalAudit records one auto-approval decision attempt.
type ApprovalAudit struct {
	ID                 string    `json:"id"`
	RunID              string    `json:"run_id"`
	NodeID             string    `json:"node_id"`
	ToolInvocationID   string    `json:"tool_invocation_id"`
	Description        string    `json:"description"`
	Risk               string    `json:"risk"`
	ProposedActionJSON string    `json:"proposed_action_json"`
	RequestedAt        time.Time `json:"requested_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	ApprovedAt         time.Time `json:"approved_at"`
	Reason             string    `json:"reason"`
	Status             string    `json:"status"`
	Result             string    `json:"result"`
	Error              string    `json:"error,omitempty"`
}

// ThreadMessageSummary is a sanitized supervisor thread message in the summary.
type ThreadMessageSummary struct {
	ID            string          `json:"id"`
	ThreadID      string          `json:"thread_id"`
	Role          string          `json:"role"`
	ContentJSON   json.RawMessage `json:"content_json"`
	AgentRunID    string          `json:"agent_run_id,omitempty"`
	UsageRecordID string          `json:"usage_record_id,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

// RunArtifacts holds the collected evidence for one run.
type RunArtifacts struct {
	ID               string              `json:"id"`
	Detail           RunInfo             `json:"detail"`
	Nodes            []json.RawMessage   `json:"nodes"`
	Edges            []json.RawMessage   `json:"edges"`
	GraphSnapshots   []GraphSnapshotMeta `json:"graph_snapshots"`
	CaseItems        []caseItem          `json:"case_items"`
	Report           *caseItem           `json:"report,omitempty"`
	ReportMarkdown   string              `json:"report_markdown,omitempty"`
	CollectionErrors []string            `json:"collection_errors,omitempty"`
}

// Summary is the machine-readable validation result written by rtval.
type Summary struct {
	StartedAt                     time.Time              `json:"started_at"`
	FinishedAt                    time.Time              `json:"finished_at"`
	DurationSeconds               float64                `json:"duration_seconds"`
	APIURL                        string                 `json:"api_url"`
	LabIP                         string                 `json:"lab_ip"`
	LabPort                       string                 `json:"lab_port"`
	Goal                          string                 `json:"goal"`
	Model                         string                 `json:"model"`
	BudgetTokens                  int                    `json:"budget_tokens"`
	ProviderProfileName           string                 `json:"provider_profile_name"`
	ProviderProfileID             string                 `json:"provider_profile_id"`
	ProviderCreated               bool                   `json:"provider_created"`
	ProviderReusedMismatch        bool                   `json:"provider_reused_mismatch"`
	ProviderReusedMismatchDetails []string               `json:"provider_reused_mismatch_details,omitempty"`
	EngagementID                  string                 `json:"engagement_id"`
	EngagementName                string                 `json:"engagement_name"`
	ScopeRuleID                   string                 `json:"scope_rule_id"`
	PolicyApplied                 bool                   `json:"policy_applied"`
	RateRuleID                    string                 `json:"rate_rule_id"`
	RateRuleOwned                 bool                   `json:"rate_rule_owned_by_rtval"`
	RateRuleKept                  bool                   `json:"rate_rule_kept"`
	RateRuleDeleted               bool                   `json:"rate_rule_deleted"`
	RateRuleDeleteError           string                 `json:"rate_rule_delete_error,omitempty"`
	ThreadID                      string                 `json:"thread_id"`
	MessageID                     string                 `json:"message_id"`
	JobID                         string                 `json:"job_id"`
	MessagePostedAt               time.Time              `json:"message_posted_at"`
	Outcome                       string                 `json:"outcome"`
	Completed                     bool                   `json:"completed"`
	Error                         string                 `json:"error,omitempty"`
	RunIDs                        []string               `json:"run_ids"`
	Runs                          []RunArtifacts         `json:"runs"`
	Approvals                     []ApprovalAudit        `json:"approvals"`
	ThreadMessages                []ThreadMessageSummary `json:"thread_messages"`
	ThreadMessagesError           string                 `json:"thread_messages_error,omitempty"`
	Usage                         []json.RawMessage      `json:"usage"`
	UsageError                    string                 `json:"usage_error,omitempty"`
	CollectionWarnings            []string               `json:"collection_warnings,omitempty"`
}

func waitPoll(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// execute performs the full validation workflow and always returns a summary,
// including on setup/poll errors, so callers can persist diagnostics.
func execute(ctx context.Context, cfg Config, logw io.Writer) (summary *Summary, retErr error) {
	startedAt := time.Now().UTC()
	red := newRedactor(cfg.AuthToken, cfg.LLMAPIKey)
	log := &progressLogger{w: logw, red: red}
	summary = &Summary{
		StartedAt:           startedAt,
		APIURL:              cfg.APIURL,
		LabIP:               cfg.LabIP,
		LabPort:             cfg.LabPort,
		Goal:                cfg.Goal,
		Model:               cfg.LLMModel,
		BudgetTokens:        cfg.BudgetTokens,
		ProviderProfileName: cfg.ProviderName,
		RunIDs:              []string{},
		Runs:                []RunArtifacts{},
		Approvals:           []ApprovalAudit{},
		ThreadMessages:      []ThreadMessageSummary{},
		Usage:               []json.RawMessage{},
	}
	client := newAPIClient(cfg.APIURL, cfg.AuthToken, cfg.HTTPTimeout, red)

	defer func() {
		summary.FinishedAt = time.Now().UTC()
		summary.DurationSeconds = summary.FinishedAt.Sub(startedAt).Seconds()
		if retErr != nil {
			msg := red.String(retErr.Error())
			if summary.Error == "" {
				summary.Error = msg
			}
			retErr = errors.New(msg)
		}
		if summary.Error != "" {
			summary.Error = red.String(summary.Error)
		}
		if summary.RateRuleID != "" {
			switch {
			case !summary.RateRuleOwned:
				log.printf("leaving pre-existing rate rule %s in place (not created by rtval)", summary.RateRuleID)
			case cfg.KeepRateRule:
				summary.RateRuleKept = true
				log.printf("keeping temporary rate rule %s (PWNIX_KEEP_RATE_RULE=1)", summary.RateRuleID)
			default:
				cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				err := client.deleteRateRule(cleanCtx, summary.RateRuleID)
				cancel()
				if err != nil && statusCodeOf(err) != http.StatusNotFound {
					summary.RateRuleDeleteError = red.String(err.Error())
					log.printf("WARN: failed to delete temporary rate rule %s: %s", summary.RateRuleID, summary.RateRuleDeleteError)
				} else {
					summary.RateRuleDeleted = true
					log.printf("deleted temporary rate rule %s", summary.RateRuleID)
				}
			}
		}
	}()

	fail := func(outcome string, err error) (*Summary, error) {
		summary.Outcome = outcome
		if err != nil && summary.Error == "" {
			summary.Error = red.String(err.Error())
		}
		return summary, err
	}

	// 1. Ensure provider profile.
	log.printf("ensuring provider profile %q (base_url=%s model=%s)", cfg.ProviderName, cfg.LLMBaseURL, cfg.LLMModel)
	providers, err := client.listProviders(ctx)
	if err != nil {
		log.printf("listing providers failed")
		return fail(outcomeError, err)
	}
	for _, p := range providers {
		if p.Name == cfg.ProviderName {
			summary.ProviderProfileID = p.ID
			summary.ProviderCreated = false
			var mismatch []string
			if p.BaseURL != cfg.LLMBaseURL {
				mismatch = append(mismatch, "existing provider profile base_url differs from requested PWNIX_LLM_BASE_URL")
			}
			if p.DefaultModel != cfg.LLMModel {
				mismatch = append(mismatch, fmt.Sprintf("existing provider profile default_model %q differs from requested PWNIX_LLM_MODEL %q", p.DefaultModel, cfg.LLMModel))
			}
			if len(mismatch) > 0 {
				summary.ProviderReusedMismatch = true
				summary.ProviderReusedMismatchDetails = mismatch
				log.printf("WARN: reusing existing provider profile %s with configuration mismatch: %s", p.ID, strings.Join(mismatch, "; "))
			}
			if cfg.LLMAPIKey == "" {
				log.printf("reusing existing provider profile %s (PWNIX_LLM_API_KEY not provided; using the stored encrypted key)", p.ID)
			} else {
				log.printf("reusing existing provider profile %s", p.ID)
			}
			break
		}
	}
	if summary.ProviderProfileID == "" {
		if cfg.LLMAPIKey == "" {
			err := fmt.Errorf("no existing provider profile named %q and PWNIX_LLM_API_KEY is not set; store the provider profile via the API/UI or set PWNIX_LLM_API_KEY to create it", cfg.ProviderName)
			log.printf("provider profile not found and PWNIX_LLM_API_KEY is not set")
			return fail(outcomeError, err)
		}
		created, err := client.createProvider(ctx, providerCreateRequest{
			Name:         cfg.ProviderName,
			Protocol:     "openai_chat",
			BaseURL:      cfg.LLMBaseURL,
			APIKey:       cfg.LLMAPIKey,
			DefaultModel: cfg.LLMModel,
			Models:       []string{cfg.LLMModel},
		})
		if err != nil {
			log.printf("creating provider profile failed")
			return fail(outcomeError, err)
		}
		summary.ProviderProfileID = created.ID
		summary.ProviderCreated = true
		log.printf("created provider profile %s", created.ID)
	}

	// 2. Engagement, scope, policy, temporary rate rule.
	now := time.Now().UTC()
	engName := "LLM validation " + now.Format("2006-01-02T15:04:05Z")
	summary.EngagementName = engName
	eng, err := client.createEngagement(ctx, engagementCreateRequest{
		Name:         engName,
		Client:       "internal",
		ContractRef:  "validation-local-lab",
		AuthorizedBy: "operator",
		ValidFrom:    now.Add(-time.Hour).Format(time.RFC3339),
		ValidTo:      now.Add(24 * time.Hour).Format(time.RFC3339),
		Notes:        "Automated OWASP lab LLM validation run (rtval)",
	})
	if err != nil {
		log.printf("creating engagement failed")
		return fail(outcomeError, err)
	}
	summary.EngagementID = eng.ID
	log.printf("created engagement %s", eng.ID)
	if _, err := client.activateEngagement(ctx, eng.ID); err != nil {
		log.printf("activating engagement failed")
		return fail(outcomeError, err)
	}
	log.printf("activated engagement %s", eng.ID)
	scope, err := client.createScopeRule(ctx, eng.ID, scopeRuleRequest{
		Type:  "ip",
		Value: cfg.LabIP,
		Ports: cfg.LabPort,
		Note:  "OWASP lab validation target",
	})
	if err != nil {
		log.printf("creating scope rule failed")
		return fail(outcomeError, err)
	}
	summary.ScopeRuleID = scope.ID
	log.printf("added scope rule %s (ip %s ports %s)", scope.ID, cfg.LabIP, cfg.LabPort)
	if err := client.updatePolicy(ctx, eng.ID, policyRequest{
		ApprovalMode:          "risk_based",
		PassiveSourcesEnabled: []string{},
		AllowedPacksTools:     []string{},
		MaxRatePerMin:         0,
		AutoWebResearch:       false,
		CVEWatchEnabled:       false,
		DefaultBudgetTokens:   cfg.BudgetTokens,
	}); err != nil {
		log.printf("updating policy failed")
		return fail(outcomeError, err)
	}
	summary.PolicyApplied = true
	log.printf("applied risk_based policy (default_budget_tokens=%d)", cfg.BudgetTokens)

	rules, err := client.listRateRules(ctx)
	if err != nil {
		log.printf("listing rate limit rules failed")
		return fail(outcomeError, err)
	}
	pattern := strings.ToLower(strings.TrimSpace(cfg.LabIP))
	reuseRule := func(list []rateRuleResponse) bool {
		for _, r := range list {
			if strings.ToLower(strings.TrimSpace(r.Pattern)) == pattern {
				summary.RateRuleID = r.ID
				summary.RateRuleOwned = strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Note)), tempRateRuleNotePrefix)
				if summary.RateRuleOwned {
					log.printf("reusing existing temporary rate rule %s (will delete on cleanup unless kept)", r.ID)
				} else {
					log.printf("reusing pre-existing rate rule %s (will not delete)", r.ID)
				}
				return true
			}
		}
		return false
	}
	if !reuseRule(rules) {
		rule, err := client.createRateRule(ctx, rateRuleRequest{
			Pattern:                    cfg.LabIP,
			RequestsPerMinute:          120,
			Burst:                      10,
			MaxConcurrent:              2,
			DNSQueriesPerMinute:        60,
			MaxRequestsPerRunPerDomain: 0,
			Enabled:                    true,
			Note:                       tempRateRuleNote,
		})
		if err != nil {
			if statusCodeOf(err) == http.StatusConflict {
				if rules2, lerr := client.listRateRules(ctx); lerr == nil && reuseRule(rules2) {
					err = nil
				}
			}
			if err != nil {
				log.printf("creating temporary rate rule failed")
				return fail(outcomeError, err)
			}
		} else {
			summary.RateRuleID = rule.ID
			summary.RateRuleOwned = true
			log.printf("created temporary rate rule %s for %s (120 rpm, burst 10, max_concurrent 2)", rule.ID, cfg.LabIP)
		}
	}

	// 3. Supervisor thread + operator goal message.
	thread, err := client.createThread(ctx, eng.ID, "LLM validation")
	if err != nil {
		log.printf("creating supervisor thread failed")
		return fail(outcomeError, err)
	}
	summary.ThreadID = thread.ID
	log.printf("created supervisor thread %s", thread.ID)
	postedAt := time.Now().UTC()
	post, err := client.postMessage(ctx, thread.ID, cfg.Goal)
	if err != nil {
		log.printf("posting supervisor goal failed")
		return fail(outcomeError, err)
	}
	summary.MessageID = post.Message.ID
	summary.JobID = post.JobID
	summary.MessagePostedAt = postedAt
	log.printf("posted supervisor goal (message=%s job=%s)", summary.MessageID, summary.JobID)

	// 4. Poll runs/approvals until terminal state or timeout.
	knownRuns := map[string]bool{}
	seenApprovals := map[string]bool{}
	pausedNoApproval := 0
	consecutivePollErrors := 0
	var lastPollErr error
	outcome := ""
	failureRunID, failureRunStatus, failureRunErr := "", "", ""

	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	deadline := time.Now().Add(cfg.Timeout)

pollLoop:
	for {
		if ctx.Err() != nil {
			outcome = outcomeCancelled
			lastPollErr = fmt.Errorf("validation interrupted: %w", ctx.Err())
			break
		}
		if !time.Now().Before(deadline) {
			outcome = outcomeTimeout
			break
		}

		runs, err := client.listRuns(ctx, eng.ID)
		if err != nil {
			if ctx.Err() != nil {
				outcome = outcomeCancelled
				lastPollErr = fmt.Errorf("validation interrupted: %w", ctx.Err())
				break
			}
			lastPollErr = err
			if isFatalPollError(err) {
				outcome = outcomeError
				break
			}
			consecutivePollErrors++
			log.printf("poll: listing runs failed (attempt %d): %s", consecutivePollErrors, red.String(err.Error()))
			if consecutivePollErrors >= maxConsecutivePollErrors {
				outcome = outcomeError
				break
			}
			wait := pollInterval
			if remaining := time.Until(deadline); remaining < wait {
				wait = remaining
			}
			waitPoll(ctx, wait)
			continue
		}
		consecutivePollErrors = 0
		lastPollErr = nil

		for _, r := range runs {
			if !knownRuns[r.ID] {
				knownRuns[r.ID] = true
				summary.RunIDs = append(summary.RunIDs, r.ID)
				log.printf("run detected: %s status=%s", r.ID, r.Status)
			}
		}

		// Approvals: only for runs belonging to this engagement, with audit.
		approvedThisIteration := 0
		pendingForEngagement := 0
		approvalListOK := true
		pending, perr := client.listApprovals(ctx, "pending")
		if perr != nil {
			if ctx.Err() != nil {
				outcome = outcomeCancelled
				lastPollErr = fmt.Errorf("validation interrupted: %w", ctx.Err())
				break
			}
			approvalListOK = false
			if isFatalPollError(perr) {
				outcome = outcomeError
				lastPollErr = perr
				break
			}
			log.printf("poll: listing pending approvals failed: %s", red.String(perr.Error()))
		} else {
			for _, a := range pending {
				if !knownRuns[a.RunID] {
					continue
				}
				pendingForEngagement++
				if seenApprovals[a.ID] {
					continue
				}
				reason := approvalReasonPrefix + eng.ID
				entry := ApprovalAudit{
					ID:                 a.ID,
					RunID:              a.RunID,
					NodeID:             a.NodeID,
					ToolInvocationID:   a.ToolInvocationID,
					Description:        a.Description,
					Risk:               a.Risk,
					ProposedActionJSON: a.ProposedActionJSON,
					RequestedAt:        a.RequestedAt,
					ExpiresAt:          a.ExpiresAt,
					Reason:             reason,
				}
				log.printf("approving pending approval %s for run %s (risk=%s)", a.ID, a.RunID, a.Risk)
				decided, aerr := client.approveApproval(ctx, a.ID, reason)
				if aerr == nil {
					seenApprovals[a.ID] = true
					entry.Result = "approved"
					entry.Status = decided.Status
					if entry.Status == "" {
						entry.Status = "approved"
					}
					entry.ApprovedAt = decided.DecidedAt
					if entry.ApprovedAt.IsZero() {
						entry.ApprovedAt = time.Now().UTC()
					}
					if strings.TrimSpace(decided.Reason) != "" {
						entry.Reason = decided.Reason
					}
					log.printf("approved approval %s for run %s", a.ID, a.RunID)
					pendingForEngagement--
					approvedThisIteration++
				} else if statusCodeOf(aerr) == http.StatusConflict {
					seenApprovals[a.ID] = true
					entry.Result = "conflict"
					entry.Status = "conflict"
					entry.Error = red.String(aerr.Error())
					log.printf("approve approval %s conflict (already decided?): %s", a.ID, entry.Error)
					if finalStatus, rerr := client.findApprovalStatus(ctx, a.ID); rerr == nil && finalStatus != "" {
						entry.Status = finalStatus
						log.printf("re-fetched approval %s final status: %s", a.ID, finalStatus)
					}
					pendingForEngagement--
				} else {
					entry.Result = "error"
					entry.Status = a.Status
					entry.Error = red.String(aerr.Error())
					log.printf("WARN: failed to approve approval %s (will retry next poll): %s", a.ID, entry.Error)
				}
				summary.Approvals = append(summary.Approvals, entry)
			}
		}

		// Evaluate run state.
		completedRunID := ""
		activeCount := 0
		pausedCount := 0
		for _, r := range runs {
			switch r.Status {
			case "completed":
				if completedRunID == "" {
					completedRunID = r.ID
				}
			case "failed", "stopped":
				if failureRunID == "" {
					failureRunID = r.ID
					failureRunStatus = r.Status
					failureRunErr = r.Error
				}
			case "paused":
				activeCount++
				pausedCount++
			default:
				activeCount++
			}
		}
		if completedRunID != "" {
			outcome = outcomeCompleted
			log.printf("run %s completed", completedRunID)
			break pollLoop
		}
		if failureRunID != "" && activeCount == 0 {
			outcome = outcomeFailed
			log.printf("run %s finished with status %s", failureRunID, failureRunStatus)
			break pollLoop
		}
		if pausedCount > 0 && approvalListOK && pendingForEngagement == 0 && approvedThisIteration == 0 {
			pausedNoApproval++
			log.printf("run paused with no pending approval for this engagement (%d/%d)", pausedNoApproval, pausedNoApprovalLimit)
			if pausedNoApproval >= pausedNoApprovalLimit {
				outcome = outcomePaused
				break pollLoop
			}
		} else {
			pausedNoApproval = 0
		}

		wait := pollInterval
		if remaining := time.Until(deadline); remaining < wait {
			wait = remaining
		}
		waitPoll(ctx, wait)
	}

	switch outcome {
	case outcomeCompleted:
		summary.Outcome = outcomeCompleted
		summary.Completed = true
	case outcomeFailed:
		summary.Outcome = outcomeFailed
		msg := fmt.Sprintf("run %s ended with status %s", failureRunID, failureRunStatus)
		if strings.TrimSpace(failureRunErr) != "" {
			msg += ": " + failureRunErr
		}
		summary.Error = red.String(msg)
	case outcomePaused:
		summary.Outcome = outcomePaused
		summary.Error = fmt.Sprintf("run is paused with no pending approval after %d consecutive polls; aborting diagnostics collection", pausedNoApproval)
	case outcomeTimeout:
		if len(summary.RunIDs) == 0 {
			summary.Outcome = outcomeNoRun
			summary.Error = fmt.Sprintf("no run was created within %s; fetching supervisor thread messages for diagnostics", cfg.Timeout)
		} else {
			summary.Outcome = outcomeTimeout
			summary.Error = fmt.Sprintf("validation timed out after %s with no completed run", cfg.Timeout)
			if lastPollErr != nil {
				summary.Error += fmt.Sprintf(" (last poll error: %s)", red.String(lastPollErr.Error()))
			}
		}
		log.printf("%s", summary.Error)
	case outcomeCancelled:
		summary.Outcome = outcomeCancelled
		if lastPollErr != nil {
			summary.Error = red.String(lastPollErr.Error())
		} else {
			summary.Error = "validation cancelled before completion"
		}
		log.printf("%s", summary.Error)
	case outcomeError:
		summary.Outcome = outcomeError
		if lastPollErr != nil {
			summary.Error = red.String(lastPollErr.Error())
		} else {
			summary.Error = "validation failed while polling"
		}
		log.printf("%s", summary.Error)
	default:
		summary.Outcome = outcomeError
		summary.Error = "validation did not complete"
	}

	// 5. Collect artifacts using a context that survives cancellation/timeout.
	collectCtx, cancelCollect := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancelCollect()

	finalRuns, err := client.listRuns(collectCtx, eng.ID)
	if err != nil {
		msg := red.String(fmt.Sprintf("final list runs failed: %v", err))
		summary.CollectionWarnings = append(summary.CollectionWarnings, msg)
		log.printf("WARN: collecting final runs failed: %s", msg)
	} else {
		for _, r := range finalRuns {
			if !knownRuns[r.ID] {
				knownRuns[r.ID] = true
				summary.RunIDs = append(summary.RunIDs, r.ID)
			}
			if r.Status == "completed" && !summary.Completed &&
				(summary.Outcome == outcomeTimeout || summary.Outcome == outcomeNoRun) {
				summary.Outcome = outcomeCompleted
				summary.Completed = true
				summary.Error = ""
				log.printf("run %s completed (detected during final run refresh at timeout boundary)", r.ID)
			}
		}
	}

	for _, runID := range summary.RunIDs {
		art := RunArtifacts{
			ID:             runID,
			Detail:         RunInfo{ID: runID},
			Nodes:          []json.RawMessage{},
			Edges:          []json.RawMessage{},
			GraphSnapshots: []GraphSnapshotMeta{},
			CaseItems:      []caseItem{},
		}
		addErr := func(label string, err error) {
			msg := red.String(fmt.Sprintf("%s: %v", label, err))
			art.CollectionErrors = append(art.CollectionErrors, msg)
			log.printf("WARN: run %s %s failed: %s", runID, label, msg)
		}
		if detail, err := client.getRun(collectCtx, runID); err != nil {
			addErr("get run", err)
		} else {
			art.Detail = detail
		}
		if nodes, err := client.listNodes(collectCtx, runID); err != nil {
			addErr("list nodes", err)
		} else {
			art.Nodes = nodes
		}
		if edges, err := client.listEdges(collectCtx, runID); err != nil {
			addErr("list edges", err)
		} else {
			art.Edges = edges
		}
		if snaps, err := client.listGraphSnapshots(collectCtx, runID); err != nil {
			addErr("list graph snapshots", err)
		} else {
			art.GraphSnapshots = snaps
		}
		if items, err := client.listCaseItems(collectCtx, runID); err != nil {
			addErr("list case items", err)
		} else {
			art.CaseItems = items
		}
		if report, err := client.getReport(collectCtx, runID); err != nil {
			addErr("get report", err)
		} else if report != nil {
			art.Report = report
			var content struct {
				Markdown string `json:"markdown"`
				Summary  string `json:"summary"`
			}
			if len(report.ContentJSON) > 0 && json.Unmarshal(report.ContentJSON, &content) == nil {
				art.ReportMarkdown = red.String(content.Markdown)
			}
		}
		summary.Runs = append(summary.Runs, art)
	}

	if summary.ThreadID != "" {
		if msgs, err := client.listThreadMessages(collectCtx, summary.ThreadID); err != nil {
			summary.ThreadMessagesError = red.String(err.Error())
			log.printf("WARN: collecting supervisor thread messages failed: %s", summary.ThreadMessagesError)
		} else {
			for _, m := range msgs {
				summary.ThreadMessages = append(summary.ThreadMessages, ThreadMessageSummary{
					ID:            m.ID,
					ThreadID:      m.ThreadID,
					Role:          m.Role,
					ContentJSON:   m.ContentJSON,
					AgentRunID:    m.AgentRunID,
					UsageRecordID: m.UsageRecordID,
					CreatedAt:     m.CreatedAt,
				})
			}
		}
	}
	since := startedAt.Add(-time.Second)
	if usage, err := client.usageStats(collectCtx, since); err != nil {
		summary.UsageError = red.String(err.Error())
		log.printf("WARN: collecting usage stats failed: %s", summary.UsageError)
	} else if usage != nil {
		summary.Usage = usage
	}

	if summary.Completed {
		log.printf("validation completed successfully (engagement=%s runs=%d approvals=%d)", summary.EngagementID, len(summary.Runs), len(summary.Approvals))
		return summary, nil
	}
	if summary.Error == "" {
		summary.Error = "validation did not reach a completed run"
	}
	return summary, errors.New(summary.Error)
}

// writeSummary serializes summary as JSON, redacts any accidental secret
// occurrences, and writes it atomically to outPath or to stdout when empty.
func writeSummary(outPath string, stdout io.Writer, summary *Summary, red *redactor) error {
	b, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if red != nil {
		b = red.Bytes(b)
	}
	if strings.TrimSpace(outPath) == "" {
		_, err = stdout.Write(b)
		return err
	}
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := outPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, outPath)
}
