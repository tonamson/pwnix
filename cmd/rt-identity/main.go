// Command rt-identity is the fixed-action identity provider wrapper for
// identity_action. Target endpoint/tenant/provider come only from preparer
// environment variables; agent input selects a fixed allowlisted action.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/identitytarget"
)

var (
	sleepFn          = time.Sleep
	retryBase        = 2 * time.Second
	retryMax         = 30 * time.Second
	requestTimeout   = 30 * time.Second
	maxLoginAttempts = 5
)

var allowedActions = map[string]bool{
	"token_devicecode": true, "token_client_credentials": true, "graph_users": true,
	"graph_apps": true, "consent_grant": true, "prt_issue": true,
	"oauth_app_register": true, "okta_authn": true, "google_directory_users": true,
}

type config struct {
	Action         string
	TargetMode     string
	MaxItems       int
	Username       string
	BaseURL        string
	Tenant         string
	Provider       string
	CredentialFile string
	SecretOut      string
	RateRPM        int
	RateBurst      int
	MaxRetries     int
}

type credentialFile struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	AccessToken  string `json:"access_token"`
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cfg, err := loadConfig(os.Args[1:], os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, `{"error":"invalid_config"}`)
		os.Exit(2)
	}
	client, err := identitytarget.NewHTTPClient([]string{hostOf(cfg.BaseURL)}, requestTimeout, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, `{"error":"client_config"}`)
		os.Exit(2)
	}
	out, err := run(ctx, cfg, client)
	if err != nil {
		fmt.Fprintln(os.Stderr, `{"error":"action_failed"}`)
		os.Exit(1)
	}
	encoded, _ := json.Marshal(out)
	fmt.Println(string(encoded))
}

func loadConfig(args []string, getenv func(string) string) (config, error) {
	fs := flag.NewFlagSet("rt-identity", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cfg config
	fs.StringVar(&cfg.Action, "action", "", "")
	fs.StringVar(&cfg.TargetMode, "target-mode", "", "")
	fs.IntVar(&cfg.MaxItems, "max-items", 10, "")
	fs.StringVar(&cfg.Username, "username", "", "")
	fs.StringVar(&cfg.CredentialFile, "credential-file", "/work/.rt/cred.json", "")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if fs.NArg() != 0 || !allowedActions[cfg.Action] || cfg.TargetMode != "assigned_sandbox" {
		return cfg, errors.New("invalid action or target mode")
	}
	if cfg.MaxItems < 1 || cfg.MaxItems > 100 {
		return cfg, errors.New("invalid max_items")
	}
	cfg.BaseURL = strings.TrimSpace(getenv("PWNIX_IDENTITY_BASE_URL"))
	cfg.Tenant = strings.TrimSpace(getenv("PWNIX_IDENTITY_TENANT"))
	cfg.Provider = strings.ToLower(strings.TrimSpace(getenv("PWNIX_IDENTITY_PROVIDER")))
	if cfg.BaseURL == "" || cfg.Tenant == "" {
		return cfg, errors.New("missing assigned target env")
	}
	switch cfg.Provider {
	case "entra", "okta", "google":
	default:
		return cfg, errors.New("invalid provider")
	}
	if err := identitytarget.ValidateEndpoint(cfg.BaseURL, []string{hostOf(cfg.BaseURL)}); err != nil {
		return cfg, err
	}
	cfg.SecretOut = strings.TrimSpace(getenv("PWNIX_IDENTITY_SECRET_OUT"))
	if cfg.SecretOut == "" {
		cfg.SecretOut = "/work/secret-out/token"
	}
	if !strings.HasPrefix(cfg.SecretOut, "/work/secret-out/") {
		return cfg, errors.New("secret output path must be under /work/secret-out/")
	}
	cfg.RateRPM = envInt(getenv, "PWNIX_IDENTITY_RATE_RPM", 60)
	cfg.RateBurst = envInt(getenv, "PWNIX_IDENTITY_RATE_BURST", 5)
	cfg.MaxRetries = envInt(getenv, "PWNIX_IDENTITY_MAX_RETRIES", 3)
	if cfg.RateRPM < 1 || cfg.RateBurst < 1 || cfg.MaxRetries < 0 || cfg.MaxRetries > 10 {
		return cfg, errors.New("invalid rate settings")
	}
	return cfg, nil
}

func envInt(getenv func(string) string, key string, def int) int {
	v := strings.TrimSpace(getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

type actionResult struct {
	Action             string `json:"action"`
	Status             string `json:"status"`
	CredentialWritten  bool   `json:"credential_written"`
	CleanupAttestation string `json:"cleanup_attestation"`
	Count              int    `json:"count,omitempty"`
}

// run executes one fixed action with bounded retries/backoff, token-only
// secret output and mutation cleanup attestation.
func run(ctx context.Context, cfg config, client *http.Client) (actionResult, error) {
	cred, _ := readCredentialFile(cfg.CredentialFile)
	res := actionResult{Action: cfg.Action, Status: "ok", CleanupAttestation: "none"}
	var createdID, cleanupKind string
	var tokenOut []byte

	execute := func() error {
		method, path, body, wantsToken, mutation := actionSpec(cfg, cred)
		if mutation {
			cleanupKind = path
		}
		reqBody := ""
		if body != nil {
			encoded, _ := json.Marshal(body)
			reqBody = string(encoded)
		}
		status, resp, err := doWithRetry(ctx, client, cfg, method, cfg.BaseURL+path, reqBody, cred)
		if err != nil {
			return err
		}
		if status == http.StatusNotFound && method == http.MethodDelete {
			return nil
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("unexpected status %d", status)
		}
		var parsed map[string]any
		_ = json.Unmarshal(resp, &parsed)
		if wantsToken {
			if tok := extractToken(parsed); tok != "" {
				tokenOut = []byte(tok)
				if err := writeSecretOut(cfg.SecretOut, tokenOut); err != nil {
					return err
				}
				res.CredentialWritten = true
			}
		} else if mutation {
			createdID = stringField(parsed, "id")
		}
		if items, ok := parsed["value"].([]any); ok {
			res.Count = len(items)
		}
		return nil
	}
	err := execute()
	// Mutation cleanup runs on success and failure paths, bounded and
	// idempotent (404 tolerated).
	if cleanupKind != "" {
		res.CleanupAttestation = "cleanup:failed"
		if createdID != "" {
			deletePath := strings.TrimRight(cleanupKind, "/") + "/" + url.PathEscape(createdID)
			status, _, derr := doWithRetry(ctx, client, cfg, http.MethodDelete, cfg.BaseURL+deletePath, "", cred)
			if derr == nil && (status == http.StatusNotFound || (status >= 200 && status < 300)) {
				res.CleanupAttestation = "cleanup:deleted:" + createdID
			}
		} else {
			res.CleanupAttestation = "cleanup:none_created"
		}
	}
	if err != nil {
		return res, err
	}
	return res, nil
}

func actionSpec(cfg config, cred credentialFile) (method, path string, body map[string]any, wantsToken, mutation bool) {
	switch cfg.Action {
	case "token_devicecode":
		return http.MethodPost, "/oauth2/v2.0/devicecode", map[string]any{"client_id": cred.ClientID, "tenant": cfg.Tenant}, true, false
	case "token_client_credentials":
		return http.MethodPost, "/oauth2/v2.0/token", map[string]any{"grant_type": "client_credentials", "client_id": cred.ClientID, "client_secret": cred.ClientSecret, "tenant": cfg.Tenant}, true, false
	case "prt_issue":
		return http.MethodPost, "/v1.0/prt", map[string]any{"tenant": cfg.Tenant}, true, false
	case "graph_users":
		return http.MethodGet, fmt.Sprintf("/v1.0/users?$top=%d", cfg.MaxItems), nil, false, false
	case "graph_apps":
		return http.MethodGet, fmt.Sprintf("/v1.0/applications?$top=%d", cfg.MaxItems), nil, false, false
	case "consent_grant":
		return http.MethodPost, "/v1.0/oauth2PermissionGrants", map[string]any{"tenant": cfg.Tenant}, false, true
	case "oauth_app_register":
		return http.MethodPost, "/v1.0/applications", map[string]any{"displayName": "rt-assigned"}, false, true
	case "okta_authn":
		return http.MethodGet, fmt.Sprintf("/api/v1/users?limit=%d", cfg.MaxItems), nil, false, false
	case "google_directory_users":
		return http.MethodGet, fmt.Sprintf("/admin/directory/v1/users?maxResults=%d", cfg.MaxItems), nil, false, false
	}
	return http.MethodGet, "/", nil, false, false
}

func doWithRetry(ctx context.Context, client *http.Client, cfg config, method, rawURL, body string, cred credentialFile) (int, []byte, error) {
	maxAttempts := cfg.MaxRetries + 1
	if maxAttempts > maxLoginAttempts {
		maxAttempts = maxLoginAttempts
	}
	delay := retryBase
	for attempt := 0; attempt < maxAttempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Accept", "application/json")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if cred.AccessToken != "" {
			req.Header.Set("Authorization", "Bearer "+cred.AccessToken)
		}
		resp, err := client.Do(req)
		if err != nil {
			if attempt+1 < maxAttempts {
				sleepFn(delay)
				delay = nextDelay(delay)
				continue
			}
			return 0, nil, err
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, identitytarget.DefaultMaxResponseBytes+1))
		resp.Body.Close()
		if rerr != nil {
			return resp.StatusCode, nil, rerr
		}
		if int64(len(data)) > identitytarget.DefaultMaxResponseBytes {
			return resp.StatusCode, nil, errors.New("response too large")
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500) && attempt+1 < maxAttempts {
			wait := delay
			if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
				if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
					wait = time.Duration(secs) * time.Second
					if wait > retryMax {
						wait = retryMax
					}
				}
			}
			sleepFn(wait)
			delay = nextDelay(delay)
			continue
		}
		return resp.StatusCode, data, nil
	}
	return 0, nil, errors.New("retries exhausted")
}

func nextDelay(d time.Duration) time.Duration {
	d *= 2
	if d > retryMax {
		d = retryMax
	}
	return d
}

func readCredentialFile(path string) (credentialFile, error) {
	var cred credentialFile
	raw, err := os.ReadFile(path)
	if err != nil {
		return cred, err
	}
	if len(raw) > 64*1024 {
		return cred, errors.New("credential file too large")
	}
	if err := json.Unmarshal(raw, &cred); err != nil {
		return cred, err
	}
	return cred, nil
}

func extractToken(parsed map[string]any) string {
	for _, key := range []string{"access_token", "token", "prt"} {
		if v := stringField(parsed, key); v != "" {
			return v
		}
	}
	return ""
}

func stringField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func writeSecretOut(path string, data []byte) error {
	if len(data) == 0 || len(data) > 64*1024 {
		return errors.New("secret output invalid size")
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	for i := range data {
		data[i] = 0
	}
	return nil
}
