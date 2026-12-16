package providers

import (
	"io"
	"net/http"
	"strings"

	"rtresearch/internal/domain"
)

const maxErrorBody = 4096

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
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return nil, &HTTPError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(b))}
	}
	return resp, nil
}
