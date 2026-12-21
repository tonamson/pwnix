package research

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/vault"
)

const (
	testAWSAccessKey = "AKIAIOSFODNN7EXAMPLE"
	testAWSSecretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	testGitHubToken  = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	testGitHubOAuth  = "gho_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	testGitHubPAT    = "github_pat_11ABCDEFGHIJKLMNOPQRSTUV_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	testJWT          = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlNlbnRpbmVsIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	testBearerToken  = "tok_9f8e7d6c5b4a3210SENTINEL"
	testPassword     = "Hunter2SENTINELpassword!"
	testAPIKey       = "sk-SENTINELabcdefghijklmnop1234567890"
	testPrivateKey   = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAoSENTINELPRIVATEKEYDATA\n-----END RSA PRIVATE KEY-----"
	testGoogleKey    = "AIzaAbCdEfGhIjKlMnOpQrStUvWxYz012345678"
	testAzureKey     = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/=="
)

func TestSecretScanMasksAndRedactsDeterministically(t *testing.T) {
	lines := []string{
		"package fixture",
		`const aws = "` + testAWSAccessKey + `"`,
		`aws_secret_access_key = "` + testAWSSecretKey + `"`,
		`const gh = "` + testGitHubToken + `"`,
		`const gho = "` + testGitHubOAuth + `"`,
		`const pat = "` + testGitHubPAT + `"`,
		"Authorization: Bearer " + testBearerToken,
		`password = "` + testPassword + `"`,
		`const jwt = "` + testJWT + `"`,
		`API_KEY: ` + testAPIKey,
		`google = "` + testGoogleKey + `"`,
		`AccountKey=` + testAzureKey,
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEAoSENTINELPRIVATEKEYDATA",
		"-----END RSA PRIVATE KEY-----",
	}
	content := strings.Join(lines, "\n") + "\n"
	path := "fixtures/secrets.txt"

	findings := ScanSecrets(content, path)
	again := ScanSecrets(content, path)
	require.Equal(t, findings, again, "secret scan must be deterministic")
	require.NotEmpty(t, findings)

	byType := map[string][]SecretFinding{}
	for _, f := range findings {
		byType[f.Type] = append(byType[f.Type], f)
		require.Equal(t, path, f.Path)
		require.Greater(t, f.Line, 0)
		require.NotEmpty(t, f.SnippetHash)
		require.Len(t, f.SnippetHash, 64)
		_, err := hex.DecodeString(f.SnippetHash)
		require.NoError(t, err)
		require.NotEmpty(t, f.MaskedPreview)
		visible := strings.ReplaceAll(strings.ReplaceAll(f.MaskedPreview, "*", ""), "…", "")
		require.LessOrEqual(t, utf8.RuneCountInString(visible), 6, "masked preview must expose <=6 secret chars: %q", f.MaskedPreview)
		require.NotEmpty(t, f.Confidence)
	}
	for _, typ := range []string{
		"aws_access_key", "aws_secret_key", "github_token", "github_token",
		"bearer", "password", "jwt", "api_key", "google_api_key",
		"azure_storage_key", "private_key",
	} {
		require.NotEmpty(t, byType[typ], "missing secret finding type %q", typ)
	}

	// Verify line numbers, normalized enclosing-line hashes and masking.
	aws := byType["aws_access_key"][0]
	require.Equal(t, 2, aws.Line)
	require.Equal(t, sha256Hex(strings.TrimSpace(lines[1])), aws.SnippetHash)
	require.NotContains(t, aws.MaskedPreview, testAWSAccessKey)
	visibleAWS := strings.ReplaceAll(aws.MaskedPreview, "*", "")
	require.LessOrEqual(t, utf8.RuneCountInString(visibleAWS), 6)
	require.Contains(t, aws.MaskedPreview, "*")

	pw := byType["password"][0]
	require.Equal(t, 8, pw.Line)
	require.Equal(t, sha256Hex(strings.TrimSpace(lines[7])), pw.SnippetHash)
	require.NotContains(t, pw.MaskedPreview, testPassword)

	pem := byType["private_key"][0]
	require.Equal(t, 13, pem.Line)
	require.Equal(t, sha256Hex(strings.TrimSpace(lines[12])), pem.SnippetHash)
	require.NotContains(t, pem.MaskedPreview, "PRIVATEKEYDATA")

	// Every raw fixture value is absent from the findings themselves.
	rawFindings := ""
	for _, f := range findings {
		rawFindings += f.Type + "|" + f.Path + "|" + f.SnippetHash + "|" + f.MaskedPreview + "|" + f.Confidence + "\n"
	}
	for _, raw := range []string{
		testAWSAccessKey, testAWSSecretKey, testGitHubToken, testGitHubOAuth,
		testGitHubPAT, testJWT, testBearerToken, testPassword, testAPIKey,
		testGoogleKey, testAzureKey, "SENTINELPRIVATEKEYDATA",
	} {
		require.NotContains(t, rawFindings, raw)
	}

	red := vault.NewRedactor()
	redacted, redactedFindings := scanAndRedact(content, path, red)
	require.Equal(t, findings, redactedFindings)
	redactedAgain, _ := scanAndRedact(content, path, red)
	require.Equal(t, redacted, redactedAgain, "redaction must be deterministic")
	for _, raw := range []string{
		testAWSAccessKey, testAWSSecretKey, testGitHubToken, testGitHubOAuth,
		testGitHubPAT, testJWT, testBearerToken, testPassword, testAPIKey,
		testGoogleKey, testAzureKey, "SENTINELPRIVATEKEYDATA",
	} {
		require.NotContains(t, redacted, raw)
	}
	require.Contains(t, redacted, "[REDACTED_SECRET:aws_access_key:2]")
	require.Contains(t, redacted, "[REDACTED_SECRET:aws_secret_key:3]")
	require.Contains(t, redacted, "[REDACTED_SECRET:github_token:4]")
	require.Contains(t, redacted, "[REDACTED_SECRET:bearer:7]")
	require.Contains(t, redacted, "[REDACTED_SECRET:password:8]")
	require.Contains(t, redacted, "[REDACTED_SECRET:jwt:9]")
	require.Contains(t, redacted, "[REDACTED_SECRET:private_key:13]")
	require.Contains(t, redacted, `password = "[REDACTED_SECRET:password:8]"`)
	require.Contains(t, redacted, "Authorization: Bearer [REDACTED_SECRET:bearer:7]")
}

func TestSecretScanQuotedAssignmentsAndIncompletePrivateKey(t *testing.T) {
	content := strings.Join([]string{
		`{"password": "JsonPasswordSentinel!", "apiKey": "JsonApiKeySentinel!", "client_secret": "JsonClientSecretSentinel!"}`,
		`"aws_secret_access_key": "` + testAWSSecretKey + `"`,
		"-----BEGIN PRIVATE KEY-----",
		"MIIEowIBAAKCAQEAINCOMPLETEPRIVATEKEYSENTINEL",
	}, "\n") + "\n"
	findings := ScanSecrets(content, "config.json")
	types := map[string]bool{}
	for _, f := range findings {
		types[f.Type] = true
		require.NotContains(t, f.MaskedPreview, "Sentinel!")
	}
	require.True(t, types["password"])
	require.True(t, types["api_key"])
	require.True(t, types["secret"])
	require.True(t, types["aws_secret_key"])
	require.True(t, types["private_key"])
	redacted, _ := scanAndRedact(content, "config.json", vault.NewRedactor())
	for _, raw := range []string{
		"JsonPasswordSentinel!", "JsonApiKeySentinel!", "JsonClientSecretSentinel!",
		testAWSSecretKey, "INCOMPLETEPRIVATEKEYSENTINEL",
	} {
		require.NotContains(t, redacted, raw)
	}
	require.Contains(t, redacted, "[REDACTED_SECRET:password:1]")
	require.Contains(t, redacted, "[REDACTED_SECRET:aws_secret_key:2]")
	require.Contains(t, redacted, "[REDACTED_SECRET:private_key:3]")
}

func TestSecretScanAppliesVaultRedactorWithoutManglingMarkers(t *testing.T) {
	const exactSecret = "OperatorExactSecret999"
	red := vault.NewRedactor()
	red.AddSecret(exactSecret)
	content := "first line\n" + exactSecret + "\npassword = \"" + testPassword + "\"\nconstant sk-legacyOperatorKey1234567890\n"
	redacted, findings := scanAndRedact(content, "app/config.go", red)
	require.NotContains(t, redacted, exactSecret)
	require.NotContains(t, redacted, testPassword)
	require.NotContains(t, redacted, "sk-legacyOperatorKey1234567890")
	require.Contains(t, redacted, "[REDACTED]")
	require.Contains(t, redacted, "[REDACTED_SECRET:password:3]")
	require.NotContains(t, redacted, "[REDACTED][REDACTED]")
	require.NotEmpty(t, findings)
}

func TestSanitizeSourceTextPreservesLineEndingsTruncatesAndCaps(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxLineRunes = 10
	longLine := strings.Repeat("a", 12) + "TAIL"
	input := "ok\r\nsecond\n" + longLine + "\r\n" + "x\x01\x02y\tz\n"
	out, truncated := sanitizeSourceText(input, limits)
	require.True(t, truncated)
	require.Equal(t, "ok\r\nsecond\naaaaaaaaaa…[truncated-line]\r\nxy\tz\n", out)
	require.True(t, strings.Contains(out, "\r\n"), "CRLF line endings must be preserved")

	// Dangerous controls are stripped, tab/newline/CR preserved, invalid UTF-8
	// is not passed through as raw bytes.
	clean, _ := sanitizeSourceText("a\x00b\x7fc\td\re\nf", DefaultLimits())
	require.Equal(t, "abc\td\re\nf", clean)

	// Large content is capped at domain.MaxSourceContentBytes on a UTF-8 rune
	// boundary and marked with the documented suffix.
	huge := strings.Repeat("é", domain.MaxSourceContentBytes/2+500)
	capLimits := DefaultLimits()
	capLimits.MaxLineRunes = domain.MaxSourceContentBytes
	capped, truncated := sanitizeSourceText(huge, capLimits)
	require.True(t, truncated)
	require.LessOrEqual(t, len(capped), domain.MaxSourceContentBytes)
	require.True(t, utf8.ValidString(capped))
	require.True(t, strings.HasSuffix(capped, "\n...[truncated-content]"))
	require.NotContains(t, capped, "\uFFFD")

	// Content within bounds is returned unchanged.
	same, truncated := sanitizeSourceText("hello\nworld\n", DefaultLimits())
	require.False(t, truncated)
	require.Equal(t, "hello\nworld\n", same)
}

func TestMaskSecretNeverExposesMoreThanSixCharacters(t *testing.T) {
	for _, secret := range []string{"a", "abc", "abcdef", "abcdefg", testAWSAccessKey, testJWT} {
		preview := maskSecret(secret)
		require.NotEmpty(t, preview)
		require.Contains(t, preview, "*")
		visible := strings.ReplaceAll(preview, "*", "")
		require.LessOrEqual(t, utf8.RuneCountInString(visible), 6, "secret %q preview %q", secret, preview)
		if utf8.RuneCountInString(secret) <= 6 {
			require.Empty(t, visible)
		}
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
