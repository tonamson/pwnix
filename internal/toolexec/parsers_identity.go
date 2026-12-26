package toolexec

import (
	"encoding/json"
	"strings"

	"pwnix/internal/intel"
)

func init() {
	if err := RegisterParser("identity-json", parseIdentityStdout); err != nil {
		panic(err)
	}
}

// parseIdentityStdout bounds and validates the wrapper's metadata-only JSON.
// Token/cookie values are never part of stdout (they go to /work/secret-out).
func parseIdentityStdout(input []byte, maxBytes int) (string, bool) {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	if len(input) > maxBytes {
		return "", false
	}
	trimmed := strings.TrimSpace(string(input))
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return "", false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return "", false
	}
	allowed := map[string]bool{
		"action": true, "status": true, "credential_written": true,
		"cleanup_attestation": true, "items": true, "count": true,
	}
	out := map[string]any{}
	for k, v := range obj {
		if allowed[k] {
			out[k] = v
		}
	}
	if _, ok := out["action"]; !ok {
		return "", false
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return "", false
	}
	redacted := intel.RedactSecrets(string(encoded), nil)
	if len(redacted) > maxBytes {
		return "", false
	}
	return redacted, true
}
