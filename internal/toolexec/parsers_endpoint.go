package toolexec

import (
	"strings"

	"pwnix/internal/intel"
)

func init() {
	if err := RegisterParser("endpoint-text", parseEndpointStdout); err != nil {
		panic(err)
	}
}

func parseEndpointStdout(input []byte, maxBytes int) (string, bool) {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	if len(input) > maxBytes {
		return "", false
	}
	if len(input) == 0 {
		return "", true
	}
	cleaned := make([]byte, 0, len(input))
	for _, b := range input {
		if b == 0 || (b < 0x20 && b != '\n' && b != '\r' && b != '\t') || b == 0x7f {
			continue
		}
		cleaned = append(cleaned, b)
	}
	out := intel.RedactSecrets(string(cleaned), nil)
	if len(out) > maxBytes {
		return "", false
	}
	return strings.TrimSpace(out), true
}
