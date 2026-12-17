package providers

import (
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"rtresearch/internal/domain"
)

const maxErrorBody = 4096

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

func doRequest(req *http.Request) (*http.Response, error) {
	resp, err := providerHTTPClient.Do(req)
	if err != nil {
		return nil, err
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
