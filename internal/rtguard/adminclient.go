package rtguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultAdminClientTimeout = 10 * time.Second
	maxAdminResponseBytes     = 8 << 20
	maxAdminErrorBytes        = 4 << 10
)

// defaultAdminHTTPClient is used when AdminClient.HTTP is nil. It is never
// installed globally on http.DefaultClient.
var defaultAdminHTTPClient = &http.Client{Timeout: defaultAdminClientTimeout}

// AdminClient talks to the rtguard admin HTTP API with a shared bearer token.
type AdminClient struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewAdminClient returns an AdminClient using httpClient when non-nil.
func NewAdminClient(baseURL, token string, httpClient *http.Client) *AdminClient {
	return &AdminClient{BaseURL: baseURL, Token: token, HTTP: httpClient}
}

func (c *AdminClient) client() *http.Client {
	if c != nil && c.HTTP != nil {
		return c.HTTP
	}
	return defaultAdminHTTPClient
}

func (c *AdminClient) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	if c == nil || strings.TrimSpace(c.BaseURL) == "" {
		return nil, errors.New("rtguard: admin base URL is required")
	}
	endpoint := strings.TrimRight(c.BaseURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, fmt.Errorf("rtguard: build admin request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

func (c *AdminClient) do(req *http.Request) (*http.Response, error) {
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("rtguard admin %s %s: %w", req.Method, req.URL.Path, err)
	}
	return resp, nil
}

func adminResponseError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxAdminErrorBytes))
	msg := strings.TrimSpace(string(body))
	var payload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &payload) == nil && strings.TrimSpace(payload.Error) != "" {
		msg = strings.TrimSpace(payload.Error)
	}
	if msg == "" {
		return fmt.Errorf("rtguard admin request failed with status %d", resp.StatusCode)
	}
	return fmt.Errorf("rtguard admin request failed with status %d: %s", resp.StatusCode, msg)
}

// Health calls GET /admin/health with the bearer token and expects HTTP 200.
func (c *AdminClient) Health(ctx context.Context) error {
	req, err := c.newRequest(ctx, http.MethodGet, "/admin/health", nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return adminResponseError(resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAdminErrorBytes))
	return nil
}

// PushPolicy validates/sets the snapshot via POST /admin/policy and returns
// the version reported by the server.
func (c *AdminClient) PushPolicy(ctx context.Context, snapshot PolicySnapshot) (int64, error) {
	payload, err := json.Marshal(snapshot)
	if err != nil {
		return 0, fmt.Errorf("rtguard: encode policy snapshot: %w", err)
	}
	req, err := c.newRequest(ctx, http.MethodPost, "/admin/policy", bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	resp, err := c.do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, adminResponseError(resp)
	}
	var out struct {
		Version int64 `json:"version"`
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxAdminResponseBytes))
	if err := dec.Decode(&out); err != nil {
		return 0, fmt.Errorf("rtguard: decode policy response: %w", err)
	}
	if out.Version < 0 {
		return 0, fmt.Errorf("rtguard: invalid policy version %d", out.Version)
	}
	return out.Version, nil
}

// AuditSince calls GET /admin/audit?since=<n> and returns the entries after
// since together with the next sequence cursor.
func (c *AdminClient) AuditSince(ctx context.Context, since int64) ([]AuditEntry, int64, error) {
	if since < 0 {
		return nil, 0, errors.New("rtguard: audit since must not be negative")
	}
	req, err := c.newRequest(ctx, http.MethodGet, "/admin/audit?since="+strconv.FormatInt(since, 10), nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, adminResponseError(resp)
	}
	var out struct {
		Entries []AuditEntry `json:"entries"`
		NextSeq int64        `json:"next_seq"`
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxAdminResponseBytes))
	if err := dec.Decode(&out); err != nil {
		return nil, 0, fmt.Errorf("rtguard: decode audit response: %w", err)
	}
	if out.Entries == nil {
		out.Entries = []AuditEntry{}
	}
	return out.Entries, out.NextSeq, nil
}

// PushAnonymity applies a targeted per-engagement Tor anonymity profile without
// replacing the shared policy snapshot. Password is never included in errors.
func (c *AdminClient) PushAnonymity(ctx context.Context, engagementID string, profile AnonymityProfile, require bool) error {
	if err := profile.Validate(); err != nil {
		return err
	}
	payload := map[string]any{
		"engagement_id":     engagementID,
		"profile":           profile,
		"require_anonymity": require,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return errors.New("rtguard: encode anonymity request failed")
	}
	req, err := c.newRequest(ctx, http.MethodPost, "/admin/anonymity", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.do(req)
	if err != nil {
		return errors.New("rtguard: anonymity push failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAdminErrorBytes))
		return fmt.Errorf("rtguard: anonymity push failed with status %d", resp.StatusCode)
	}
	return nil
}
