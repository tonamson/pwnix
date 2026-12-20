package evidence

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
	"pwnix/internal/vault"
)

func TestExemptorScoped(t *testing.T) {
	base := vault.NewRedactor()
	base.AddSecret("operator-sentinel")
	ex := NewExemptor(base)
	pem := []byte("-----BEGIN PRIVATE KEY-----\ntarget-proof\n-----END PRIVATE KEY-----")
	aws := []byte("AKIAIOSFODNN7EXAMPLE")
	jwt := []byte("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0YXJnZXQifQ.target-signature")
	other := []byte("other-engagement-proof-value")

	require.NoError(t, ex.AddScoped("eng-1", "ev-1", pem))
	require.NoError(t, ex.AddScoped("eng-1", "ev-2", aws))
	require.NoError(t, ex.AddScoped("eng-1", "ev-3", jwt))
	require.NoError(t, ex.AddScoped("eng-2", "ev-4", other))

	require.True(t, ex.Has("eng-1", "ev-1"))
	require.False(t, ex.Has("eng-2", "ev-1"))
	require.False(t, ex.Has("eng-1", "ev-4"))
	require.False(t, ex.Has("eng-1", "ev-missing"))
	require.False(t, ex.Has("*", "ev-1"))

	text := "operator-sentinel " + string(pem) + " " + string(aws) + " " + string(jwt)
	report := ex.RedactExcept("eng-1", "prefix operator-sentinel "+string(pem)+" "+string(aws)+" "+string(jwt)+" suffix")
	require.NotContains(t, report, "operator-sentinel")
	require.Contains(t, report, string(pem))
	require.Contains(t, report, string(aws), "target-shaped AWS key in same engagement survives")
	require.Contains(t, report, string(jwt))
	require.Contains(t, report, vault.RedactionMarker)
	require.NotEqual(t, text, report)

	foreign := ex.RedactExcept("eng-1", "prefix "+string(other)+" suffix")
	require.NotContains(t, foreign, string(other))
	require.Contains(t, foreign, vault.RedactionMarker)
	reverse := ex.RedactExcept("eng-2", "leak "+string(pem)+" end")
	require.NotContains(t, reverse, string(pem))
	require.Contains(t, reverse, vault.RedactionMarker)

	patterns := ex.RedactExcept("eng-1", "Authorization: Bearer sk-operator1234567890")
	require.NotContains(t, patterns, "sk-operator1234567890")
	require.Contains(t, patterns, vault.RedactionMarker)

	// Registering target evidence never mutates the base redactor.
	require.Contains(t, base.RedactString(string(aws)), vault.RedactionMarker)

	// A nil/default redactor constructor still applies default patterns.
	bare := NewExemptor()
	require.NoError(t, bare.AddScoped("eng-1", "ev-1", pem))
	require.Contains(t, bare.RedactExcept("eng-1", string(pem)), string(pem))
	require.NotContains(t, bare.RedactExcept("eng-1", "authorization Bearer target-token-123456"), "target-token-123456")
}

func TestExemptorRemoveAndWildcardRejected(t *testing.T) {
	ex := NewExemptor(vault.NewRedactor())
	pem := []byte("-----BEGIN PRIVATE KEY-----\nremove-me-proof\n-----END PRIVATE KEY-----")

	for _, bad := range [][2]string{
		{"*", "ev-1"}, {"eng-*", "ev-1"}, {"eng-1", "*"}, {"eng-1", "ev-*"},
		{"", "ev-1"}, {"eng-1", ""}, {"  ", "ev-1"},
	} {
		err := ex.AddScoped(bad[0], bad[1], pem)
		require.Error(t, err, "%v", bad)
		require.Equal(t, "target_evidence_scope_denied", platform.Code(err), "%v", bad)
		require.False(t, ex.Has(bad[0], bad[1]))
	}
	require.Error(t, ex.AddScoped("eng-1", "ev-1", nil))
	require.Equal(t, "target_evidence_redaction_failed", platform.Code(ex.AddScoped("eng-1", "ev-1", []byte{})))

	require.NoError(t, ex.AddScoped("eng-1", "ev-1", pem))
	require.Contains(t, ex.RedactExcept("eng-1", string(pem)), string(pem))
	require.Equal(t, "target_evidence_scope_denied", platform.Code(ex.AddScoped("eng-2", "ev-1", []byte("x"))))
	require.True(t, ex.Has("eng-1", "ev-1"))

	ex.Remove("ev-1")
	require.False(t, ex.Has("eng-1", "ev-1"))
	out := ex.RedactExcept("eng-1", "text "+string(pem)+" tail")
	require.NotContains(t, out, "remove-me-proof")
	require.Contains(t, out, vault.RedactionMarker)
	ex.Remove("unknown-id")
}

func TestExemptorNilRedactorFailsClosed(t *testing.T) {
	ex := NewExemptor(nil)
	err := ex.AddScoped("eng-1", "ev-1", []byte("target-proof"))
	require.Error(t, err)
	require.Equal(t, "target_evidence_redaction_failed", platform.Code(err))
	require.Equal(t, vault.RedactionMarker, ex.RedactExcept("eng-1", "operator-sentinel target-proof"))
	var zero ScopedExemptor
	require.Equal(t, vault.RedactionMarker, zero.RedactExcept("eng-1", "target-proof"))
}

func TestExemptorForbiddenBaseMutationNoRemnant(t *testing.T) {
	base := vault.NewRedactor()
	base.AddSecret("operator-sentinel")
	ex := NewExemptor(base)
	targetProof := []byte("-----BEGIN PRIVATE KEY-----\ntarget-proof-preserved\n-----END PRIVATE KEY-----")
	foreignRaw := []byte("prefix operator-sentinel DB_PASSWORD=supersecretvalue PRIVATE_KEY=leaked-tail")
	removedRaw := []byte("removed operator-sentinel PRIVATE_KEY=leaked-removed-tail")
	require.NoError(t, ex.AddScoped("eng-1", "ev-target", targetProof))
	require.NoError(t, ex.AddScoped("eng-2", "ev-foreign", foreignRaw))
	require.NoError(t, ex.AddScoped("eng-1", "ev-removed", removedRaw))
	ex.Remove("ev-removed")

	report := ex.RedactExcept("eng-1",
		"summary operator-sentinel "+string(targetProof)+" foreign "+string(foreignRaw)+" removed "+string(removedRaw)+" end")
	require.NotContains(t, report, "operator-sentinel")
	require.NotContains(t, report, "leaked-tail")
	require.NotContains(t, report, "leaked-removed-tail")
	require.NotContains(t, report, "supersecretvalue")
	require.NotContains(t, report, "DB_PASSWORD")
	require.NotContains(t, report, "PRIVATE_KEY")
	require.Contains(t, report, string(targetProof))
	require.Contains(t, report, vault.RedactionMarker)
}

func TestExemptorDoesNotPreserveOperatorSentinel(t *testing.T) {
	base := vault.NewRedactor()
	base.AddSecret("operator-sentinel")
	ex := NewExemptor(base)
	badRaw := []byte("target prefix operator-sentinel DB_PASSWORD=should-not-survive")
	require.NoError(t, ex.AddScoped("eng-1", "ev-bad", badRaw))
	report := ex.RedactExcept("eng-1", "report "+string(badRaw)+" tail")
	require.NotContains(t, report, "operator-sentinel")
	require.NotContains(t, report, "should-not-survive")
	require.Contains(t, report, vault.RedactionMarker)

	// A target-shaped key unrelated to the exact operator sentinel still
	// survives when registered for the same engagement.
	aws := []byte("AKIAIOSFODNN7EXAMPLE")
	require.NoError(t, ex.AddScoped("eng-1", "ev-aws", aws))
	report = ex.RedactExcept("eng-1", "proof "+string(aws))
	require.Contains(t, report, string(aws))
}

func TestExemptorConcurrentSafe(t *testing.T) {
	base := vault.NewRedactor()
	base.AddSecret("operator-sentinel")
	ex := NewExemptor(base)
	const goroutines = 16
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failures []string
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("ev-%d", i)
			raw := []byte(fmt.Sprintf("concurrent-proof-value-%d", i))
			if err := ex.AddScoped("eng-1", id, raw); err != nil {
				mu.Lock()
				failures = append(failures, err.Error())
				mu.Unlock()
				return
			}
			if !ex.Has("eng-1", id) {
				mu.Lock()
				failures = append(failures, "missing scoped registration "+id)
				mu.Unlock()
				return
			}
			report := ex.RedactExcept("eng-1", "operator-sentinel "+string(raw))
			if strings.Contains(report, "operator-sentinel") || !strings.Contains(report, string(raw)) {
				mu.Lock()
				failures = append(failures, "bad redaction for "+id)
				mu.Unlock()
			}
			if i%2 == 0 {
				ex.Remove(id)
			}
		}(i)
	}
	wg.Wait()
	require.Empty(t, failures)
	for i := 0; i < goroutines; i++ {
		id := fmt.Sprintf("ev-%d", i)
		require.Equal(t, i%2 != 0, ex.Has("eng-1", id), id)
	}
}
