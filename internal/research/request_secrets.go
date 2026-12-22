package research

import (
	"encoding/json"
	"fmt"
	"strings"

	"pwnix/internal/vault"
)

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

// CheckRequestSpecSecrets rejects raw secret-bearing headers and bodies before
// they can be persisted in experiment setup, jobs, events, or approvals.
// Callers should use credential_ref for auth material.
func CheckRequestSpecSecrets(spec RequestSpec) error {
	r := vault.NewRedactor()
	for name, value := range spec.Headers {
		if secretBearingHeaderName(name) {
			return fmt.Errorf("%w: secret-bearing header %q must use credential_ref", ErrDifferentialHeaderRejected, name)
		}
		if r.RedactString(name) != name {
			return fmt.Errorf("%w: secret-shaped header name rejected", ErrDifferentialHeaderRejected)
		}
		if r.RedactString(value) != value {
			return fmt.Errorf("%w: secret-bearing header value rejected", ErrDifferentialHeaderRejected)
		}
	}
	if len(spec.Body) > 0 {
		if vault.JSONContainsSensitive(string(spec.Body), r) {
			return fmt.Errorf("%w: secret-bearing request body rejected", ErrDifferentialHeaderRejected)
		}
	}
	if r.RedactString(spec.CredentialRef) != spec.CredentialRef {
		return fmt.Errorf("%w: credential_ref contains raw secret", ErrDifferentialHeaderRejected)
	}
	return nil
}

// ValidateExperimentRequestSpecs rejects raw secrets in baseline/test request
// specs before experiment setup or job persistence.
func ValidateExperimentRequestSpecs(baseline, test RequestSpec) error {
	if err := CheckRequestSpecSecrets(baseline); err != nil {
		return err
	}
	return CheckRequestSpecSecrets(test)
}

// ValidateExperimentSetupSpecSecrets inspects a serialized experiment setup
// document for object-shaped baseline/test request specs and rejects raw
// secrets. Legacy/non-request setup documents are ignored.
func ValidateExperimentSetupSpecSecrets(setupJSON string) error {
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
		return ValidateExperimentRequestSpecs(baseline, test)
	}
	return nil
}
