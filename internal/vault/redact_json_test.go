package vault

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedactJSONStrictNestedSensitiveObjectsAndExactSecrets(t *testing.T) {
	r := NewRedactor()
	r.AddSecret("EXACT-CHILD-KEY-98765")
	input := `{"license":"MIT","advisory":"safe-source","credentials":{"sk-live-1234567890":"v"},"tokens":[{"api_key":"sk-array-1234567890","inner":"value"}],"secret_list":[{"EXACT-CHILD-KEY-98765":"exact-child-value"}],"nested":{"password":"hunter2","shared":"safe-nested"}}`
	out, err := RedactJSONStrict(input, r)
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(out)), out)
	for _, sentinel := range []string{
		"sk-live-1234567890", "sk-array-1234567890", "EXACT-CHILD-KEY-98765",
		"exact-child-value", "hunter2", `"credentials"`, `"password"`, `"api_key"`,
	} {
		require.NotContains(t, out, sentinel, sentinel)
	}
	require.Contains(t, out, "MIT")
	require.Contains(t, out, "safe-source")
	require.Contains(t, out, "safe-nested")
	again, err := RedactJSONStrict(out, r)
	require.NoError(t, err)
	require.Equal(t, out, again, "strict redaction must be idempotent")
}

func TestRedactJSONEncodedExactSecretAndNestedKeys(t *testing.T) {
	r := NewRedactor()
	const secret = "EXACT-B64-SECRET-12345"
	r.AddSecret(secret)
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	input := `{"license":"MIT","body":"` + encoded + `","note":"` + secret + `","provider":{"token":"` + secret + `"}}`
	require.True(t, JSONContainsSensitive(input, r))
	out, err := RedactJSONStrict(input, r)
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(out)), out)
	require.NotContains(t, out, secret)
	require.NotContains(t, out, encoded)
	require.NotContains(t, out, `"token"`)
	require.Contains(t, out, "MIT")
}
