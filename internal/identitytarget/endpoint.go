package identitytarget

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultMaxResponseBytes bounds every identity endpoint response.
	DefaultMaxResponseBytes int64 = 4 << 20
	maxRedirects                  = 10
)

// NewHTTPClient returns a strict HTTPS client that revalidates every redirect
// target against allowedHosts and never disables TLS verification.
func NewHTTPClient(allowedHosts []string, timeout time.Duration, baseTLS *tls.Config) (*http.Client, error) {
	if err := ValidateAllowedHosts(allowedHosts); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if baseTLS != nil {
		tlsCfg = baseTLS.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}
	// TLS verification is mandatory; never permit InsecureSkipVerify.
	tlsCfg.InsecureSkipVerify = false
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:     tlsCfg,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        4,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return errors.New("identitytarget: too many redirects")
		}
		if err := ValidateEndpoint(req.URL.String(), allowedHosts); err != nil {
			return fmt.Errorf("identitytarget: redirect target denied: %w", err)
		}
		return nil
	}
	return client, nil
}

// DoBounded performs a GET with redirect revalidation and a bounded response
// body (≤ maxBytes, default 4 MiB). Symlinks are not applicable over HTTP.
func DoBounded(ctx context.Context, client *http.Client, rawURL string, allowedHosts []string, maxBytes int64) ([]byte, int, error) {
	if client == nil {
		return nil, 0, errors.New("identitytarget: http client is required")
	}
	if err := ValidateEndpoint(rawURL, allowedHosts); err != nil {
		return nil, 0, err
	}
	if maxBytes <= 0 || maxBytes > DefaultMaxResponseBytes {
		maxBytes = DefaultMaxResponseBytes
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if int64(len(data)) > maxBytes {
		return nil, resp.StatusCode, fmt.Errorf("identitytarget: response exceeds %d bytes", maxBytes)
	}
	return data, resp.StatusCode, nil
}

// Origin returns scheme://host for a validated endpoint (no path/query).
func Origin(rawURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("identitytarget: invalid url")
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}
