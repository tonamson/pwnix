package toolexec

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"rtresearch/internal/vault"
)

var credentialRefIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// validateCredentialRefID rejects empty, whitespace/control/NUL-bearing or
// path-like credential references before any approval or container work.
func validateCredentialRefID(ref string) error {
	if !credentialRefIDPattern.MatchString(ref) {
		return credentialUnavailable("credential_ref_invalid")
	}
	return nil
}

// CredentialPrepareInput carries the non-secret invocation context required to
// stage vault credential material for one tool execution. It is passed only
// after approval consumption and before container creation.
type CredentialPrepareInput struct {
	EngagementID              string
	RunID                     string
	NodeID                    string
	SessionID                 string
	InvocationID              string
	Purpose                   string
	CredentialRef             string
	KeyCredentialRef          string
	CertPasswordCredentialRef string
	BaseRedactor              *vault.Redactor
}

// CredentialPrepared is the runtime-only result of credential preparation.
// Files are absolute /work/.rt/... paths, Env contains non-secret pointers
// only, and Redactor is the invocation-scoped exact-secret redactor.
type CredentialPrepared struct {
	Material CredentialMaterial
	Files    map[string][]byte
	Env      map[string]string
	Redactor *vault.Redactor
}

// CredentialPreparer is implemented by the vault-backed U2 injector. The M6
// CredentialResolver path remains valid for fakes and legacy callers.
type CredentialPreparer interface {
	Prepare(ctx context.Context, in CredentialPrepareInput) (CredentialPrepared, error)
}

// ErrCredentialKindUnsupported marks a valid vault credential whose kind is
// not consumable by U2 tools. It is also treated as credential_unavailable.
var ErrCredentialKindUnsupported = errors.New("toolexec: credential kind unsupported")

// CredentialUnavailableError carries a stable non-secret reason code for
// events and tests. It never includes credential material.
type CredentialUnavailableError struct {
	Reason string
}

func (e *CredentialUnavailableError) Error() string {
	if e == nil || e.Reason == "" {
		return ErrCredentialUnavailable.Error()
	}
	return ErrCredentialUnavailable.Error() + ": " + e.Reason
}

func (e *CredentialUnavailableError) Unwrap() error { return ErrCredentialUnavailable }

func credentialUnavailable(reason string) error {
	return &CredentialUnavailableError{Reason: reason}
}

func credentialUnavailableReason(err error) string {
	var target *CredentialUnavailableError
	if errors.As(err, &target) && target.Reason != "" {
		return target.Reason
	}
	if errors.Is(err, ErrCredentialKindUnsupported) {
		return "credential_kind_unsupported"
	}
	return "credential_resolution_failed"
}

// checkCredentialRequirements fails closed when runtime argv requires material
// the resolved credential kind cannot provide. Hash-only and password-only
// identities intentionally cannot satisfy each other's placeholder.
func checkCredentialRequirements(material CredentialMaterial, argv []string) error {
	if argvUsesPlaceholder(argv, credPlaceholderPassword) && material.Password == "" {
		if material.NTHash != "" {
			return credentialUnavailable("password_required_for_hash_only")
		}
		return credentialUnavailable("password_required")
	}
	if argvUsesPlaceholder(argv, credPlaceholderNTHash) && material.NTHash == "" {
		if material.Password != "" {
			return credentialUnavailable("nthash_required_for_password_only")
		}
		return credentialUnavailable("nthash_required")
	}
	if argvUsesPlaceholder(argv, credPlaceholderUser) && material.User == "" {
		return credentialUnavailable("user_required")
	}
	if argvUsesPlaceholder(argv, credPlaceholderDomain) && material.Domain == "" {
		return credentialUnavailable("domain_required")
	}
	return nil
}

var credentialStagingBasenames = map[string]bool{
	"cred.json": true,
	"ccache":    true,
	"keytab":    true,
	"cert.pfx":  true,
}

// validateCredentialStagingFiles enforces the U2 staging contract: prepared
// credential files live directly under /work/.rt/ with an allowlisted basename.
func validateCredentialStagingFiles(files map[string][]byte) error {
	if len(files) == 0 {
		return nil
	}
	if err := validateCredentialFiles(files); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if strings.Contains(name, "..") {
			return fmt.Errorf("%w: credential file must not contain path traversal", ErrCredentialUnavailable)
		}
		if !strings.HasPrefix(name, "/work/.rt/") {
			return fmt.Errorf("%w: credential file must be under /work/.rt", ErrCredentialUnavailable)
		}
		base := strings.TrimPrefix(name, "/work/.rt/")
		if !credentialStagingBasenames[base] {
			return fmt.Errorf("%w: credential file basename is not allowlisted", ErrCredentialUnavailable)
		}
	}
	return nil
}

// layeredRedactor applies the invocation redactor first (collision-safe
// markers and JSON-key protection) and the vault exact-secret redactor second,
// so both intra-run secrets and previously registered vault secrets are
// removed from every persisted byte.
type layeredRedactor struct {
	first  credRedactor
	second credRedactor
}

type credRedactor interface {
	RedactString(string) string
	RedactBytes([]byte) []byte
}

func chainRedactors(first, second credRedactor) credRedactor {
	switch {
	case first == nil:
		return second
	case second == nil:
		return first
	default:
		return &layeredRedactor{first: first, second: second}
	}
}

func (r *layeredRedactor) RedactString(s string) string {
	if r == nil {
		return s
	}
	return r.second.RedactString(r.first.RedactString(s))
}

func (r *layeredRedactor) RedactBytes(b []byte) []byte {
	if r == nil {
		return b
	}
	return r.second.RedactBytes(r.first.RedactBytes(b))
}

func cloneByteMap(in map[string][]byte) map[string][]byte {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]byte, len(in))
	for k, v := range in {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
