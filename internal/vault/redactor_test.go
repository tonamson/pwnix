package vault

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedactorExactAndPatterns(t *testing.T) {
	r := NewRedactor()
	r.AddSecret("Sup3rSecret!")
	out := r.RedactString("pw=Sup3rSecret! Authorization: Bearer sk-1234567890abcdef")
	require.NotContains(t, out, "Sup3rSecret!")
	require.NotContains(t, out, "sk-1234567890abcdef")
	require.Contains(t, out, RedactionMarker)

	// AWS access key IDs and key/value assignments.
	out = r.RedactString("key AKIAABCDEFGHIJKLMNOP password=hunter2 token: abcdef")
	require.NotContains(t, out, "AKIAABCDEFGHIJKLMNOP")
	require.NotContains(t, out, "hunter2")
	require.NotContains(t, out, "abcdef")
	require.Equal(t, "key "+RedactionMarker+" "+RedactionMarker+" "+RedactionMarker, out)

	// Non-secret text is untouched.
	require.Equal(t, "hello world", r.RedactString("hello world"))
	// A too-short sk- value does not match the sk- pattern.
	require.Equal(t, "sk-short", r.RedactString("sk-short"))
	// Empty input and no matches are returned unchanged.
	require.Equal(t, "", r.RedactString(""))
}

func TestRedactorQuotedAssignmentKeys(t *testing.T) {
	r := NewRedactor()

	// JSON-style double-quoted keys: only the value contents are replaced so
	// the document stays valid JSON.
	require.Equal(t, `{"token": "[REDACTED]", "user": "alice"}`,
		r.RedactString(`{"token": "abcdef123456", "user": "alice"}`))
	require.Equal(t, `"password":"[REDACTED]"`, r.RedactString(`"password":"hunter2"`))

	// Single-quoted keys and values.
	require.Equal(t, `'secret': '[REDACTED]'`, r.RedactString(`'secret': 'hunter2'`))

	// Mixed quoting around the key.
	require.Equal(t, `"pwd"="[REDACTED]"`, r.RedactString(`"pwd"="hunter2"`))

	// Non-regression: unquoted assignments keep the whole pair redacted.
	require.Equal(t, RedactionMarker+" "+RedactionMarker, r.RedactString("password=hunter2 token: abcdef"))

	// Non-secret JSON is untouched.
	require.Equal(t, `{"user": "alice"}`, r.RedactString(`{"user": "alice"}`))

	// An existing marker is never corrupted by quoted-key matching.
	short := NewRedactor()
	short.AddSecret("RED")
	require.Equal(t, `{"password":"`+RedactionMarker+`"}`, short.RedactString(`{"password":"`+RedactionMarker+`"}`))
}

func TestRedactorLongestFirstAndMarkerProtection(t *testing.T) {
	r := NewRedactor()
	r.AddSecret("abcd")
	r.AddSecret("abcdef")
	// Longest match wins: no leftover "ef".
	require.Equal(t, RedactionMarker, r.RedactString("abcdef"))
	require.Equal(t, "x "+RedactionMarker+" y", r.RedactString("x abcdef y"))

	// A short secret never corrupts an existing marker.
	short := NewRedactor()
	short.AddSecret("RED")
	require.Equal(t, RedactionMarker, short.RedactString(RedactionMarker))
	require.Equal(t, RedactionMarker+" tail", short.RedactString(RedactionMarker+" tail"))
}

func TestRedactorCloneIsolation(t *testing.T) {
	base := NewRedactor()
	base.AddSecret("base-secret")
	clone := base.Clone()
	clone.AddSecret("clone-secret")

	require.NotContains(t, clone.RedactString("base-secret clone-secret"), "base-secret")
	require.NotContains(t, clone.RedactString("base-secret clone-secret"), "clone-secret")
	// The clone's additions do not leak back into the original.
	require.Equal(t, "clone-secret", base.RedactString("clone-secret"))
	base.AddSecret("later-secret")
	require.Equal(t, "later-secret", clone.RedactString("later-secret"))

	// Cloning a nil redactor yields a usable default redactor.
	require.NotNil(t, (*Redactor)(nil).Clone())
}

func TestRedactorBytesNoMutation(t *testing.T) {
	r := NewRedactor()
	r.AddSecretBytes([]byte{0xff, 0x00, 'x'})
	in := []byte("pre-\xff\x00x-post")
	out := r.RedactBytes(in)
	require.Equal(t, []byte("pre-"+RedactionMarker+"-post"), out)
	require.Equal(t, []byte("pre-\xff\x00x-post"), in, "input slice must not be mutated")

	// Empty bytes are returned as-is; no secret means no change.
	require.Empty(t, r.RedactBytes(nil))
	require.Equal(t, []byte("plain"), r.RedactBytes([]byte("plain")))
}

func TestRedactorMaskSecret(t *testing.T) {
	r := NewRedactor()
	for _, value := range []string{"", "s", "Sup3rSecret!", "sk-1234567890abcdef"} {
		require.Equal(t, "****", r.MaskSecret(value))
	}
	var nilRedactor *Redactor
	require.Equal(t, "****", nilRedactor.MaskSecret("anything"))
}

func TestRedactorConcurrentUse(t *testing.T) {
	r := NewRedactor()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				r.AddSecret("secret-value")
				_ = r.RedactString("a secret-value b")
				_ = r.Clone().RedactString("secret-value")
			}
		}(i)
	}
	wg.Wait()
	require.Equal(t, "a "+RedactionMarker+" b", r.RedactString("a secret-value b"))
}

func TestRedactorProtectsSecretPlaceholder(t *testing.T) {
	r := NewRedactor()
	r.AddSecret("VaultExact!42")
	in := `{"password":"[REDACTED_SECRET]","api_key":"[REDACTED_SECRET]","Authorization":"[REDACTED_SECRET]","leak":"VaultExact!42"}`
	out := r.RedactString(in)
	require.Equal(t, `{"password":"[REDACTED_SECRET]","api_key":"[REDACTED_SECRET]","Authorization":"[REDACTED_SECRET]","leak":"`+RedactionMarker+`"}`, out)
	require.Equal(t, out, r.RedactString(out))
}
