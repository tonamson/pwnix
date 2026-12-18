package toolexec

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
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
	maxRedactorSecretBytes  = 4096

	redactedMarker     = "<redacted>"
	credentialRefToken = "<credential_ref>"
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
	for _, k := range keys {
		data := material.Files[k]
		if len(data) >= 2 && len(data) <= maxRedactorSecretBytes && utf8.Valid(data) && !strings.ContainsRune(string(data), '\x00') {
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

// runRedactor replaces known resolved secrets with "<redacted>" and applies
// the built-in intel secret patterns to every persisted/output byte.
type runRedactor struct {
	patterns []*regexp.Regexp
}

func newRunRedactor(secrets ...string) *runRedactor {
	seen := map[string]bool{}
	var unique []string
	for _, raw := range secrets {
		if len(raw) < 2 || seen[raw] {
			continue
		}
		if strings.Contains(raw, redactedMarker) || strings.Contains(raw, "[REDACTED]") || strings.Contains(redactedMarker, raw) {
			continue
		}
		seen[raw] = true
		unique = append(unique, raw)
	}
	sort.Slice(unique, func(i, j int) bool {
		if len(unique[i]) != len(unique[j]) {
			return len(unique[i]) > len(unique[j])
		}
		return unique[i] < unique[j]
	})
	patterns := make([]*regexp.Regexp, 0, len(unique))
	for _, secret := range unique {
		patterns = append(patterns, regexp.MustCompile(`(?i)`+regexp.QuoteMeta(secret)))
	}
	return &runRedactor{patterns: patterns}
}

func (r *runRedactor) RedactString(s string) string {
	if s == "" {
		return s
	}
	out := s
	if r != nil {
		for _, re := range r.patterns {
			out = re.ReplaceAllString(out, redactedMarker)
		}
	}
	return intel.RedactSecrets(out, nil)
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
	msg string
	err error
}

func (e *redactedError) Error() string {
	if e == nil {
		return ""
	}
	return e.msg
}

func (e *redactedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func redactError(err error, redactor intel.Redactor) error {
	if err == nil || redactor == nil {
		return err
	}
	return &redactedError{msg: redactor.RedactString(err.Error()), err: err}
}
