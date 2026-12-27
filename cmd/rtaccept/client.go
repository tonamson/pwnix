// Command rtaccept is the OWASP Top 10 Phase 2 acceptance runner.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	maxAPIResponseBytes = 8 << 20
	defaultAPITimeout   = 30 * time.Second
)

type APIError struct {
	Status       int    `json:"status"`
	Code         string `json:"code,omitempty"`
	Message      string `json:"message,omitempty"`
	ApprovalID   string `json:"approval_id,omitempty"`
	ApprovalHash string `json:"approval_hash,omitempty"`
}

func (e *APIError) Error() string {
	if e == nil {
		return "rtaccept: api error"
	}
	if e.Code != "" {
		return fmt.Sprintf("rtaccept: api HTTP %d (%s): %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("rtaccept: api HTTP %d: %s", e.Status, e.Message)
}

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func NewClient(baseURL, tokenFile string) (*Client, error) {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return nil, errors.New("rtaccept: -api-url is required")
	}
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("rtaccept: -api-url must be an http(s) URL")
	}
	tokenFile = strings.TrimSpace(tokenFile)
	if tokenFile == "" {
		return nil, errors.New("rtaccept: -token-file is required")
	}
	info, err := os.Stat(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("rtaccept: token file is unavailable: %w", err)
	}
	if info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("rtaccept: token file must be a regular 0600 file")
	}
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, errors.New("rtaccept: cannot read token file")
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || len(token) > 4096 || strings.ContainsAny(token, "\r\n\x00") {
		return nil, errors.New("rtaccept: token is empty or invalid")
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"), Token: token,
		HTTP: &http.Client{Timeout: defaultAPITimeout},
	}, nil
}

func (c *Client) sanitizeError(raw string) string {
	if c != nil && c.Token != "" {
		raw = strings.ReplaceAll(raw, c.Token, "[REDACTED]")
	}
	raw = strings.ReplaceAll(raw, "\x00", "")
	raw = strings.Join(strings.Fields(raw), " ")
	if len(raw) > 512 {
		raw = raw[:512]
	}
	return raw
}

// Do performs one bounded JSON request. Errors never include the bearer token
// or raw secret-bearing request bodies.
func (c *Client) Do(ctx context.Context, method, path string, body any, out any) error {
	return c.DoHeaders(ctx, method, path, body, out, nil)
}

// DoHeaders is Do with additional request headers (for example approval
// headers on report exports). Authorization is always set from the client
// token and cannot be overridden by callers.
func (c *Client) DoHeaders(ctx context.Context, method, path string, body any, out any, headers map[string]string) error {
	if c == nil || c.HTTP == nil {
		return errors.New("rtaccept: client is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		return errors.New("rtaccept: method is required")
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return errors.New("rtaccept: request encoding failed")
		}
		if len(raw) > 4<<20 {
			return errors.New("rtaccept: request body exceeds bound")
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return errors.New("rtaccept: request creation failed")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	for k, v := range headers {
		if k == "" || strings.EqualFold(k, "Authorization") {
			continue
		}
		req.Header.Set(k, v)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("rtaccept: api request failed")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if err != nil {
		return errors.New("rtaccept: api response read failed")
	}
	if len(data) > maxAPIResponseBytes {
		return errors.New("rtaccept: api response exceeds bound")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{Status: resp.StatusCode}
		var envelope struct {
			Error        json.RawMessage `json:"error"`
			Reason       string          `json:"reason"`
			ApprovalID   string          `json:"approval_id"`
			ApprovalHash string          `json:"approval_hash"`
		}
		if json.Unmarshal(data, &envelope) == nil {
			apiErr.ApprovalID = strings.TrimSpace(envelope.ApprovalID)
			apiErr.ApprovalHash = strings.TrimSpace(envelope.ApprovalHash)
			rawErr := bytes.TrimSpace(envelope.Error)
			if len(rawErr) > 0 && rawErr[0] == '{' {
				var nested struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				}
				if json.Unmarshal(rawErr, &nested) == nil && nested.Message != "" {
					apiErr.Code = nested.Code
					apiErr.Message = c.sanitizeError(nested.Message)
				}
			} else if len(rawErr) > 0 && rawErr[0] == '"' {
				var code string
				if json.Unmarshal(rawErr, &code) == nil {
					apiErr.Code = strings.TrimSpace(code)
					if envelope.Reason != "" {
						apiErr.Message = c.sanitizeError(envelope.Reason)
					} else {
						apiErr.Message = c.sanitizeError(code)
					}
				}
			}
		}
		if apiErr.Code == "" && apiErr.Message == "" {
			apiErr.Message = c.sanitizeError(string(data))
		}
		return apiErr
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return errors.New("rtaccept: api response JSON decode failed")
	}
	return nil
}
