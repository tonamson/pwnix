package collection

import (
	"pwnix/internal/intel"
	"pwnix/internal/vault"
)

// RedactBytes applies the exact-secret vault.Redactor and intel.RedactSecrets
// pattern redaction to arbitrary bytes (text and binary alike) and reports
// whether anything changed. All staged/collected content must pass through this
// helper before persistence.
func RedactBytes(redactor *vault.Redactor, data []byte) ([]byte, bool) {
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	if len(data) == 0 {
		return data, false
	}
	first := redactor.RedactBytes(data)
	text := intel.RedactSecrets(string(first), nil)
	out := []byte(text)
	changed := string(first) != string(data) || text != string(first)
	return out, changed
}

// RedactText applies exact-secret and pattern redaction to a string.
func RedactText(redactor *vault.Redactor, text string) string {
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	return intel.RedactSecrets(redactor.RedactString(text), nil)
}
