package toolexec

import (
	"encoding/json"
	"strings"

	"pwnix/internal/intel"
)

func init() {
	if err := RegisterParser("kubectl-json", parseKubectlStdout); err != nil {
		panic(err)
	}
}

// parseKubectlStdout retains only metadata fields from the wrapper's JSON
// summary; secret values/base64/tokens never reach stdout or parser output.
func parseKubectlStdout(input []byte, maxBytes int) (string, bool) {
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
		"action": true, "status": true, "count": true, "names": true, "keys": true,
		"credential_written": true, "cleanup_attestation": true, "scenario": true,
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
