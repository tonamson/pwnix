package toolexec

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"rtresearch/internal/intel"
)

const (
	credPlaceholderUser     = "{{RT_CRED_USER}}"
	credPlaceholderDomain   = "{{RT_CRED_DOMAIN}}"
	credPlaceholderPassword = "{{RT_CRED_PASSWORD}}"
	credPlaceholderNTHash   = "{{RT_CRED_NTHASH}}"
	proxyPlaceholderURL     = "{{RT_PROXY_URL}}"

	maxCredentialFiles      = 8
	maxCredentialFileBytes  = 1 << 20
	maxCredentialTotalBytes = 4 << 20
	// maxCaseInsensitiveSecretBytes bounds regexp compilation for known
	// secrets. Large/binary secrets still get exact literal redaction below.
	maxCaseInsensitiveSecretBytes = 4096

	redactedMarker     = "<redacted>"
	credentialRefToken = "<credential_ref>"
	builtInMarker      = "[REDACTED]"
)

// CredentialResolver resolves a credential reference to runtime-only secret
// material. It is never persisted and production M6 leaves it nil so
// credential-requiring tools fail closed until V2 U1 vault wiring.
type CredentialResolver interface {
	ResolveCredential(ctx context.Context, engagementID, credentialRef string) (CredentialMaterial, error)
}

// CredentialMaterial is runtime-only credential secret material. Files are
// bounded and staged as ephemeral 0400 credential files.
type CredentialMaterial struct {
	User     string
	Domain   string
	Password string
	NTHash   string
	Files    map[string][]byte
}

// ErrCredentialUnavailable is returned when a credential-requiring invocation
// cannot be resolved safely before container creation.
var ErrCredentialUnavailable = errors.New("toolexec: credential unavailable")

func argvUsesPlaceholder(argv []string, token string) bool {
	for _, arg := range argv {
		if strings.Contains(arg, token) {
			return true
		}
	}
	return false
}

func argvUsesCredentialPlaceholder(argv []string) bool {
	for _, token := range []string{
		credPlaceholderUser,
		credPlaceholderDomain,
		credPlaceholderPassword,
		credPlaceholderNTHash,
	} {
		if argvUsesPlaceholder(argv, token) {
			return true
		}
	}
	return false
}

func sanitizeStoredArgv(argv []string) []string {
	out := make([]string, len(argv))
	for i, arg := range argv {
		s := arg
		for _, token := range []string{
			credPlaceholderUser,
			credPlaceholderDomain,
			credPlaceholderPassword,
			credPlaceholderNTHash,
		} {
			s = strings.ReplaceAll(s, token, credentialRefToken)
		}
		s = strings.ReplaceAll(s, proxyPlaceholderURL, redactedMarker)
		out[i] = s
	}
	return out
}

func materialIsEmpty(m CredentialMaterial) bool {
	return m.User == "" && m.Domain == "" && m.Password == "" && m.NTHash == "" && len(m.Files) == 0
}

func validateCredentialFiles(files map[string][]byte) error {
	if len(files) > maxCredentialFiles {
		return fmt.Errorf("%w: credential files exceed %d files", ErrCredentialUnavailable, maxCredentialFiles)
	}
	var total int64
	keys := make([]string, 0, len(files))
	for name := range files {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("%w: credential file name is required", ErrCredentialUnavailable)
		}
		data := files[name]
		if int64(len(data)) > maxCredentialFileBytes {
			return fmt.Errorf("%w: credential file exceeds %d bytes", ErrCredentialUnavailable, maxCredentialFileBytes)
		}
		total += int64(len(data))
		if total > maxCredentialTotalBytes {
			return fmt.Errorf("%w: credential files exceed total %d bytes", ErrCredentialUnavailable, maxCredentialTotalBytes)
		}
	}
	return nil
}

func resolveCredentialMaterial(
	ctx context.Context,
	resolver CredentialResolver,
	engagementID, credentialRef string,
	runtimeArgv []string,
) (CredentialMaterial, error) {
	if resolver == nil {
		return CredentialMaterial{}, fmt.Errorf("%w: resolver is not configured", ErrCredentialUnavailable)
	}
	if strings.TrimSpace(credentialRef) == "" {
		return CredentialMaterial{}, fmt.Errorf("%w: credential_ref is required", ErrCredentialUnavailable)
	}
	material, err := resolver.ResolveCredential(ctx, engagementID, credentialRef)
	if err != nil {
		// Never propagate arbitrary resolver error text: it may contain secret
		// material. The underlying cause is intentionally not wrapped.
		return CredentialMaterial{}, fmt.Errorf("%w: credential resolver failed", ErrCredentialUnavailable)
	}
	if materialIsEmpty(material) {
		return CredentialMaterial{}, fmt.Errorf("%w: credential material is empty", ErrCredentialUnavailable)
	}
	if err := validateCredentialFiles(material.Files); err != nil {
		return CredentialMaterial{}, err
	}
	required := []struct {
		token string
		value string
		name  string
	}{
		{credPlaceholderPassword, material.Password, "password"},
		{credPlaceholderNTHash, material.NTHash, "nthash"},
		{credPlaceholderUser, material.User, "user"},
		{credPlaceholderDomain, material.Domain, "domain"},
	}
	for _, req := range required {
		if argvUsesPlaceholder(runtimeArgv, req.token) && req.value == "" {
			if req.name == "password" && material.NTHash != "" {
				return CredentialMaterial{}, fmt.Errorf("%w: hash-only credential material lacks password required by runtime argv", ErrCredentialUnavailable)
			}
			return CredentialMaterial{}, fmt.Errorf("%w: credential material lacks %s required by runtime argv", ErrCredentialUnavailable, req.name)
		}
	}
	// Return an independent copy so resolver-owned maps cannot mutate staged
	// files or redaction inputs after validation.
	out := CredentialMaterial{
		User:     material.User,
		Domain:   material.Domain,
		Password: material.Password,
		NTHash:   material.NTHash,
	}
	if material.Files != nil {
		out.Files = make(map[string][]byte, len(material.Files))
		for name, data := range material.Files {
			out.Files[name] = append([]byte(nil), data...)
		}
	}
	return out, nil
}

func stageCredentialFiles(material CredentialMaterial) (map[string][]byte, error) {
	if len(material.Files) == 0 {
		return nil, nil
	}
	if err := validateCredentialFiles(material.Files); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(material.Files))
	for name := range material.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	staged := make(map[string][]byte, len(names))
	used := make(map[string]bool, len(names))
	for _, name := range names {
		var dest string
		for {
			var b [12]byte
			if _, err := rand.Read(b[:]); err != nil {
				return nil, fmt.Errorf("toolexec: generate credential file path: %w", err)
			}
			dest = "/work/creds/" + hex.EncodeToString(b[:])
			if !used[dest] {
				break
			}
		}
		used[dest] = true
		staged[dest] = append([]byte(nil), material.Files[name]...)
	}
	return staged, nil
}

func substituteRuntimeString(s string, material *CredentialMaterial, proxyURL string) (string, error) {
	out := s
	for _, token := range []string{credPlaceholderUser, credPlaceholderDomain, credPlaceholderPassword, credPlaceholderNTHash} {
		if !strings.Contains(out, token) {
			continue
		}
		if material == nil {
			return "", fmt.Errorf("%w: credential placeholders require credential material", ErrCredentialUnavailable)
		}
		var value, label string
		switch token {
		case credPlaceholderUser:
			value, label = material.User, "user"
		case credPlaceholderDomain:
			value, label = material.Domain, "domain"
		case credPlaceholderPassword:
			value, label = material.Password, "password"
		case credPlaceholderNTHash:
			value, label = material.NTHash, "nthash"
		}
		if value == "" {
			return "", fmt.Errorf("%w: credential material lacks %s required by runtime argv", ErrCredentialUnavailable, label)
		}
		out = strings.ReplaceAll(out, token, value)
	}
	if strings.Contains(out, proxyPlaceholderURL) {
		if strings.TrimSpace(proxyURL) == "" {
			return "", fmt.Errorf("%w: proxy URL placeholder is unavailable for this run", ErrCredentialUnavailable)
		}
		out = strings.ReplaceAll(out, proxyPlaceholderURL, proxyURL)
	}
	for _, token := range []string{
		credPlaceholderUser,
		credPlaceholderDomain,
		credPlaceholderPassword,
		credPlaceholderNTHash,
		proxyPlaceholderURL,
	} {
		if strings.Contains(out, token) {
			return "", fmt.Errorf("%w: unresolved runtime placeholder", ErrCredentialUnavailable)
		}
	}
	return out, nil
}

func substituteRuntimeArgv(argv []string, material *CredentialMaterial, proxyURL string) ([]string, error) {
	out := make([]string, len(argv))
	for i, arg := range argv {
		sub, err := substituteRuntimeString(arg, material, proxyURL)
		if err != nil {
			return nil, err
		}
		out[i] = sub
	}
	return out, nil
}

func substituteRuntimeEnv(env map[string]string, material *CredentialMaterial, proxyURL string) (map[string]string, error) {
	if env == nil {
		return nil, nil
	}
	out := make(map[string]string, len(env))
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sub, err := substituteRuntimeString(env[k], material, proxyURL)
		if err != nil {
			return nil, err
		}
		out[k] = sub
	}
	return out, nil
}

func substituteCredentialFileData(files map[string][]byte, material *CredentialMaterial, proxyURL string) (map[string][]byte, error) {
	if len(files) == 0 {
		return nil, nil
	}
	out := make(map[string][]byte, len(files))
	for path, data := range files {
		sub, err := substituteRuntimeString(string(data), material, proxyURL)
		if err != nil {
			return nil, err
		}
		out[path] = []byte(sub)
	}
	return out, nil
}

func credentialSecretValues(material CredentialMaterial) []string {
	var out []string
	for _, value := range []string{material.User, material.Domain, material.Password, material.NTHash} {
		if value != "" {
			out = append(out, value)
		}
	}
	keys := make([]string, 0, len(material.Files))
	for k := range material.Files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// Include every resolver file content (validated to <=1 MiB/file and
	// <=4 MiB total): large, NUL-containing and binary files must still be
	// redacted from outputs/artifacts.
	for _, k := range keys {
		if data := material.Files[k]; len(data) > 0 {
			out = append(out, string(data))
		}
	}
	return out
}

func proxySecretValues(proxyURL, proxySecret string) []string {
	var out []string
	if strings.TrimSpace(proxySecret) != "" {
		out = append(out, proxySecret)
	}
	if strings.TrimSpace(proxyURL) != "" {
		out = append(out, proxyURL)
		if parsed, err := url.Parse(proxyURL); err == nil && parsed.User != nil {
			if pw, ok := parsed.User.Password(); ok && pw != "" {
				out = append(out, pw)
			}
		}
	}
	return out
}

// secretVariants returns the raw secret plus, when escaping can change its
// representation, JSON/Go string-escaped interiors so secrets echoed inside
// JSON or quoted logs are also redacted.
func secretVariants(secret string) []string {
	if secret == "" {
		return nil
	}
	out := []string{secret}
	if !utf8.ValidString(secret) || !needsEscapedVariant(secret) {
		return out
	}
	if encoded, err := json.Marshal(secret); err == nil && len(encoded) >= 2 {
		out = append(out, string(encoded[1:len(encoded)-1]))
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(secret); err == nil {
		b := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
		if len(b) >= 2 && b[0] == '"' && b[len(b)-1] == '"' {
			out = append(out, string(b[1:len(b)-1]))
		}
	}
	if quoted := strconv.Quote(secret); len(quoted) >= 2 {
		out = append(out, quoted[1:len(quoted)-1])
	}
	return out
}

func needsEscapedVariant(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' || r == '<' || r == '>' || r == '&' || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

func containsCaseFold(haystack, needle string) bool {
	if needle == "" {
		return false
	}
	if strings.Contains(haystack, needle) {
		return true
	}
	lh := strings.ToLower(haystack)
	ln := strings.ToLower(needle)
	if lh == haystack && ln == needle {
		return false
	}
	return strings.Contains(lh, ln)
}

// markerCollidesWith reports whether marker contains a secret substring or a
// secret contains marker, case-insensitively. A safe marker must not collide
// in either direction so replacing secrets can never re-match the marker.
func markerCollidesWith(marker string, variants []string) bool {
	if marker == "" {
		return true
	}
	for _, v := range variants {
		if v == "" {
			continue
		}
		if containsCaseFold(marker, v) || containsCaseFold(v, marker) {
			return true
		}
	}
	return false
}

// chooseRedactionMarker prefers "<redacted>" but selects a collision-free
// marker when a secret is a substring of it (e.g. "red"/"acted"), equals it,
// or is short enough to collide. Structural markers are never chosen.
func chooseRedactionMarker(variants []string) string {
	candidates := []string{
		redactedMarker,
		"<hidden>",
		"<masked>",
		"<removed>",
		"<secret>",
		"‹redacted›",
		"••••••••",
	}
	for _, c := range candidates {
		if c == credentialRefToken {
			continue
		}
		if !markerCollidesWith(c, variants) {
			return c
		}
	}
	// Deterministic fallback composed only of non-letter runes absent from
	// every secret variant, so no secret can be a substring of the marker and
	// the marker cannot appear inside a secret.
	var chosen []rune
	for r := rune(0x2032); r <= 0x2FFFF && len(chosen) < 2; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			continue
		}
		s := string(r)
		if strings.ToLower(s) != s {
			continue
		}
		if s == "<" || s == ">" || s == "[" || s == "]" {
			continue
		}
		present := false
		for _, v := range variants {
			if strings.Contains(v, s) || strings.Contains(strings.ToLower(v), s) {
				present = true
				break
			}
		}
		if !present {
			chosen = append(chosen, r)
		}
	}
	if len(chosen) >= 2 {
		return string(chosen[0]) + strings.Repeat(string(chosen[1]), 2)
	}
	if len(chosen) == 1 {
		return strings.Repeat(string(chosen[0]), 3)
	}
	return "‹‹‹‹"
}

func (r *runRedactor) secretContainsMarker(marker string) bool {
	if r == nil || marker == "" {
		return false
	}
	for _, lit := range r.literals {
		if containsCaseFold(lit, marker) {
			return true
		}
	}
	return false
}

type protectedSpan struct {
	start int
	end   int
}

func mergeProtectedSpans(spans []protectedSpan) []protectedSpan {
	if len(spans) < 2 {
		return spans
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	merged := spans[:1]
	for _, sp := range spans[1:] {
		last := &merged[len(merged)-1]
		if sp.start <= last.end {
			if sp.end > last.end {
				last.end = sp.end
			}
			continue
		}
		merged = append(merged, sp)
	}
	return merged
}

// protectedSpans finds structural markers (credential_ref placeholder and
// redaction markers) plus JSON object keys. Secrets are never substituted
// inside these spans, preventing marker corruption and over-redaction of JSON
// keys (e.g. user="user" must not turn the "users" key into "<redacted>s").
func (r *runRedactor) protectedSpans(s string) []protectedSpan {
	var spans []protectedSpan
	marker := r.marker
	if marker == "" {
		marker = redactedMarker
	}
	markers := []string{credentialRefToken, marker}
	if marker != redactedMarker && !r.secretContainsMarker(redactedMarker) {
		markers = append(markers, redactedMarker)
	}
	if marker != builtInMarker && !r.secretContainsMarker(builtInMarker) {
		markers = append(markers, builtInMarker)
	}
	for _, m := range markers {
		if m == "" {
			continue
		}
		offset := 0
		for offset <= len(s)-len(m) {
			idx := strings.Index(s[offset:], m)
			if idx < 0 {
				break
			}
			start := offset + idx
			spans = append(spans, protectedSpan{start: start, end: start + len(m)})
			offset = start + len(m)
		}
	}
	// JSON string literal followed by ':' is an object key; preserve it.
	for i := 0; i < len(s); {
		if s[i] != '"' {
			i++
			continue
		}
		j := i + 1
		escaped := false
		closed := false
		for j < len(s) {
			c := s[j]
			if escaped {
				escaped = false
				j++
				continue
			}
			if c == '\\' {
				escaped = true
				j++
				continue
			}
			if c == '"' {
				closed = true
				break
			}
			j++
		}
		if !closed {
			break
		}
		k := j + 1
		for k < len(s) && (s[k] == ' ' || s[k] == '\t' || s[k] == '\n' || s[k] == '\r') {
			k++
		}
		if k < len(s) && s[k] == ':' {
			spans = append(spans, protectedSpan{start: i, end: j + 1})
		}
		i = j + 1
	}
	return mergeProtectedSpans(spans)
}

func (r *runRedactor) replaceSegment(segment, marker string) string {
	if segment == "" {
		return segment
	}
	out := segment
	// Literals are sorted longest-first; the marker is collision-free so a
	// replacement can never re-match a later secret.
	for _, lit := range r.literals {
		if strings.Contains(out, lit) {
			out = strings.ReplaceAll(out, lit, marker)
		}
	}
	for _, re := range r.patterns {
		out = re.ReplaceAllString(out, marker)
	}
	return out
}

// runRedactor replaces known resolved secrets (and escaped variants) with a
// collision-free marker and applies the built-in intel secret patterns to
// every persisted/output byte. Structural markers and JSON keys are protected
// from secret substitution.
type runRedactor struct {
	literals []string
	patterns []*regexp.Regexp
	marker   string
}

var _ keyRedactor = (*runRedactor)(nil)

func newRunRedactor(secrets ...string) *runRedactor {
	var variants []string
	seenVariant := map[string]bool{}
	var patternRaw []string
	seenPattern := map[string]bool{}
	for _, raw := range secrets {
		if raw == "" {
			continue
		}
		for _, v := range secretVariants(raw) {
			if v == "" || seenVariant[v] {
				continue
			}
			seenVariant[v] = true
			variants = append(variants, v)
		}
		if len(raw) <= maxCaseInsensitiveSecretBytes && utf8.ValidString(raw) && !strings.ContainsRune(raw, '\x00') {
			if !seenPattern[raw] {
				seenPattern[raw] = true
				patternRaw = append(patternRaw, raw)
			}
		}
	}
	sort.Slice(variants, func(i, j int) bool {
		if len(variants[i]) != len(variants[j]) {
			return len(variants[i]) > len(variants[j])
		}
		return variants[i] < variants[j]
	})
	sort.Slice(patternRaw, func(i, j int) bool {
		if len(patternRaw[i]) != len(patternRaw[j]) {
			return len(patternRaw[i]) > len(patternRaw[j])
		}
		return patternRaw[i] < patternRaw[j]
	})
	patterns := make([]*regexp.Regexp, 0, len(patternRaw))
	for _, raw := range patternRaw {
		patterns = append(patterns, regexp.MustCompile(`(?i)`+regexp.QuoteMeta(raw)))
	}
	return &runRedactor{
		literals: variants,
		patterns: patterns,
		marker:   chooseRedactionMarker(variants),
	}
}

func (r *runRedactor) RedactString(s string) string {
	if s == "" {
		return s
	}
	if r == nil || (len(r.literals) == 0 && len(r.patterns) == 0) {
		return intel.RedactSecrets(s, nil)
	}
	marker := r.marker
	if marker == "" {
		marker = redactedMarker
	}
	spans := r.protectedSpans(s)
	if len(spans) == 0 {
		return intel.RedactSecrets(r.replaceSegment(s, marker), nil)
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, sp := range spans {
		b.WriteString(r.replaceSegment(s[last:sp.start], marker))
		b.WriteString(s[sp.start:sp.end])
		last = sp.end
	}
	b.WriteString(r.replaceSegment(s[last:], marker))
	return intel.RedactSecrets(b.String(), nil)
}

// RedactKey redacts a standalone map/object key using the same protection as
// JSON object keys in RedactString: known secret literals and patterns are not
// substituted inside keys (preserving keys such as "users" for secret "user"),
// while built-in intel secret patterns still apply.
func (r *runRedactor) RedactKey(s string) string {
	if s == "" {
		return s
	}
	return intel.RedactSecrets(s, nil)
}

func (r *runRedactor) RedactBytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	return []byte(r.RedactString(string(b)))
}

func redactBytes(redactor intel.Redactor, b []byte) []byte {
	if redactor == nil || len(b) == 0 {
		return b
	}
	return redactor.RedactBytes(b)
}

func redactString(redactor intel.Redactor, s string) string {
	if redactor == nil || s == "" {
		return s
	}
	return redactor.RedactString(s)
}

type redactedError struct {
	msg      string
	cause    error
	original error
}

func (e *redactedError) Error() string {
	if e == nil {
		return ""
	}
	return e.msg
}

// Unwrap returns a sanitized cause; the original error chain may contain
// secret material and is never exposed through Unwrap.
func (e *redactedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// Is preserves errors.Is sentinel matching against the original chain without
// exposing its secret-bearing error text.
func (e *redactedError) Is(target error) bool {
	if e == nil || e.original == nil {
		return false
	}
	return errors.Is(e.original, target)
}

// As is intentionally not delegated to the original error: returning a typed
// value from the original chain could expose unredacted secret text. errors.As
// only inspects the sanitized cause.
func redactError(err error, redactor intel.Redactor) error {
	if err == nil || redactor == nil {
		return err
	}
	redacted := redactor.RedactString(err.Error())
	if redacted == err.Error() {
		return err
	}
	return &redactedError{
		msg:      redacted,
		cause:    errors.New(redacted),
		original: err,
	}
}
