package providers

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"pwnix/internal/domain"
)

const maxErrorBody = 4096

// streamIdleTimeout bounds how long a response-body read may stall. Provider
// responses stream (SSE) and legitimately take minutes overall, so no total
// timeout is set; but a gap this long between chunks means the connection is
// dead (e.g. the socket was silently killed by a host sleep). Without this
// bound a bufio.Scanner over resp.Body blocks forever, which pins the worker's
// goroutine and leaks its concurrency slot until the container is recreated.
var streamIdleTimeout = 120 * time.Second

var providerHTTPClient = func() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.ResponseHeaderTimeout = 30 * time.Second
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}()

func joinEndpoint(baseURL, path string) string {
	return strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(path, "/")
}

func applyAuth(h http.Header, profile domain.ProviderProfile, apiKey string) {
	if apiKey == "" {
		return
	}
	style := profile.AuthStyle
	if style == "" {
		if profile.Protocol == domain.ProtocolAnthropicMessages {
			style = domain.AuthXAPIKey
		} else {
			style = domain.AuthBearer
		}
	}
	switch style {
	case domain.AuthBearer:
		h.Set("Authorization", "Bearer "+apiKey)
	case domain.AuthCustom:
		name := profile.AuthHeaderName
		if name == "" {
			name = "Authorization"
		}
		h.Set(name, apiKey)
	default:
		h.Set("x-api-key", apiKey)
	}
}

func applyExtraHeaders(h http.Header, creds Credentials) {
	for k, v := range creds.ExtraHeaders {
		h.Set(k, v)
	}
}

// idleTimeoutBody aborts the request (via cancel) when a Read stalls longer
// than d, then keeps returning the underlying read's result. The timer resets
// on every Read, so a healthy stream that keeps delivering chunks never trips.
type idleTimeoutBody struct {
	rc     io.ReadCloser
	cancel context.CancelFunc
	timer  *time.Timer
	d      time.Duration
}

func (b *idleTimeoutBody) Read(p []byte) (int, error) {
	b.timer.Reset(b.d)
	n, err := b.rc.Read(p)
	return n, err
}

func (b *idleTimeoutBody) Close() error {
	b.timer.Stop()
	b.cancel()
	return b.rc.Close()
}

func doRequest(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	req = req.WithContext(ctx)
	resp, err := providerHTTPClient.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = &idleTimeoutBody{
		rc:     resp.Body,
		cancel: cancel,
		timer:  time.AfterFunc(streamIdleTimeout, cancel),
		d:      streamIdleTimeout,
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return nil, &HTTPError{
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(string(b)),
			RetryAfter: resp.Header.Get("Retry-After"),
		}
	}
	return resp, nil
}
