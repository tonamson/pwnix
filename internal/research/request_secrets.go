package research

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"pwnix/internal/vault"
)

func selectRequestRedactor(redactors ...*vault.Redactor) *vault.Redactor {
	for _, r := range redactors {
		if r != nil {
			return r
		}
	}
	return vault.NewRedactor()
}

func secretBearingHeaderName(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	switch strings.ToLower(trimmed) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token":
		return true
	}
	return vault.SensitiveJSONKey(trimmed)
}

func decodeRequestBase64(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 8 {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		decoded, err := enc.DecodeString(trimmed)
		if err == nil && len(decoded) > 0 && string(decoded) != s && utf8.Valid(decoded) {
			return string(decoded), true
		}
	}
	return "", false
}

func requestTextContainsSecret(raw string, r *vault.Redactor, depth int) bool {
	if raw == "" {
		return false
	}
	if r == nil {
		r = vault.NewRedactor()
	}
	if r.RedactString(raw) != raw || r.ContainsEncodedSecret(raw) {
		return true
	}
	trimmed := strings.TrimSpace(raw)
	if json.Valid([]byte(trimmed)) && vault.JSONContainsSensitive(trimmed, r) {
		return true
	}
	if depth < 2 {
		if decoded, ok := decodeRequestBase64(raw); ok {
			if requestTextContainsSecret(decoded, r, depth+1) {
				return true
			}
		}
	}
	return false
}

func requestURLContainsSecret(rawURL string, r *vault.Redactor) bool {
	if requestTextContainsSecret(rawURL, r, 0) {
		return true
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if parsed.User != nil {
		return true
	}
	for key, values := range parsed.Query() {
		if vault.SensitiveJSONKey(key) || requestTextContainsSecret(key, r, 0) {
			return true
		}
		for _, value := range values {
			if requestTextContainsSecret(value, r, 0) {
				return true
			}
		}
	}
	for _, candidate := range []string{parsed.Path, parsed.RawPath, parsed.Fragment} {
		if requestTextContainsSecret(candidate, r, 0) {
			return true
		}
		if unescaped, uerr := url.PathUnescape(candidate); uerr == nil && unescaped != candidate {
			if requestTextContainsSecret(unescaped, r, 0) {
				return true
			}
		}
	}
	return false
}

// CheckRequestSpecSecrets rejects raw secret-bearing headers, bodies, and URLs
// before they can be persisted in experiment setup, jobs, events, or
// approvals. Callers should use credential_ref for auth material. Pass the
// configured vault.Redactor so registered exact secrets and base64-encoded
// forms are rejected as well as pattern-shaped secrets.
func CheckRequestSpecSecrets(spec RequestSpec, redactors ...*vault.Redactor) error {
	r := selectRequestRedactor(redactors...)
	for name, value := range spec.Headers {
		if secretBearingHeaderName(name) {
			return fmt.Errorf("%w: secret-bearing header %q must use credential_ref", ErrDifferentialHeaderRejected, name)
		}
		if r.RedactString(name) != name || r.ContainsEncodedSecret(name) {
			return fmt.Errorf("%w: secret-shaped header name rejected", ErrDifferentialHeaderRejected)
		}
		if requestTextContainsSecret(value, r, 0) {
			return fmt.Errorf("%w: secret-bearing header value rejected", ErrDifferentialHeaderRejected)
		}
	}
	if len(spec.Body) > 0 {
		if requestTextContainsSecret(string(spec.Body), r, 0) || vault.JSONContainsSensitive(string(spec.Body), r) {
			return fmt.Errorf("%w: secret-bearing request body rejected", ErrDifferentialHeaderRejected)
		}
	}
	if strings.TrimSpace(spec.URL) != "" && requestURLContainsSecret(spec.URL, r) {
		return fmt.Errorf("%w: secret-bearing request URL rejected", ErrDifferentialHeaderRejected)
	}
	if requestTextContainsSecret(spec.CredentialRef, r, 0) {
		return fmt.Errorf("%w: credential_ref contains raw secret", ErrDifferentialHeaderRejected)
	}
	return nil
}

// ValidateExperimentRequestSpecs rejects raw secrets in baseline/test request
// specs before experiment setup or job persistence.
func ValidateExperimentRequestSpecs(baseline, test RequestSpec, redactors ...*vault.Redactor) error {
	if err := CheckRequestSpecSecrets(baseline, redactors...); err != nil {
		return err
	}
	return CheckRequestSpecSecrets(test, redactors...)
}

// ValidateExperimentSetupSpecSecrets inspects a serialized experiment setup
// document for object-shaped baseline/test request specs and rejects raw
// secrets. Legacy/non-request setup documents are ignored.
func ValidateExperimentSetupSpecSecrets(setupJSON string, redactors ...*vault.Redactor) error {
	trimmed := strings.TrimSpace(setupJSON)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return nil
	}
	var doc struct {
		Baseline json.RawMessage `json:"baseline"`
		Test     json.RawMessage `json:"test"`
	}
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return nil
	}
	parseSpec := func(raw json.RawMessage) (RequestSpec, bool) {
		raw = json.RawMessage(strings.TrimSpace(string(raw)))
		if len(raw) == 0 || !strings.HasPrefix(string(raw), "{") {
			return RequestSpec{}, false
		}
		var spec RequestSpec
		if err := json.Unmarshal(raw, &spec); err != nil {
			return RequestSpec{}, false
		}
		return spec, true
	}
	baseline, okB := parseSpec(doc.Baseline)
	test, okT := parseSpec(doc.Test)
	if okB || okT {
		return ValidateExperimentRequestSpecs(baseline, test, redactors...)
	}
	return nil
}
