// Package credinject resolves encrypted vault credentials into runtime-only
// material for M6 tool execution. It never persists plaintext: callers receive
// ephemeral files, non-secret environment pointers and an invocation-scoped
// redactor.
package credinject

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"rtresearch/internal/domain"
	"rtresearch/internal/toolexec"
)

// PrepareInput and Prepared are aliases of the toolexec contract so the
// executor can consume the injector through CredentialPreparer without an
// import cycle.
type PrepareInput = toolexec.CredentialPrepareInput
type Prepared = toolexec.CredentialPrepared

const (
	credJSONPath = "/work/.rt/cred.json"
	ccachePath   = "/work/.rt/ccache"
	keytabPath   = "/work/.rt/keytab"
	certPath     = "/work/.rt/cert.pfx"

	maxCredentialFileBytes  = 1 << 20
	maxCredentialTotalBytes = 4 << 20
)

type credentialFileJSON struct {
	Kind         string `json:"kind"`
	User         string `json:"user,omitempty"`
	Domain       string `json:"domain,omitempty"`
	Password     string `json:"password,omitempty"`
	NTHash       string `json:"nthash,omitempty"`
	CertPassword string `json:"cert_password,omitempty"`
}

type unsupportedKindError struct {
	kind domain.CredentialKind
}

func (e *unsupportedKindError) Error() string {
	return fmt.Sprintf("%s: %s", toolexec.ErrCredentialKindUnsupported, e.kind)
}

func (e *unsupportedKindError) Unwrap() error { return toolexec.ErrCredentialKindUnsupported }

func (e *unsupportedKindError) Is(target error) bool {
	return target == toolexec.ErrCredentialKindUnsupported ||
		target == toolexec.ErrCredentialUnavailable
}

func unavailable(reason string) error {
	return &toolexec.CredentialUnavailableError{Reason: reason}
}

func cloneBytes(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	return append([]byte(nil), in...)
}

// credentialMaterialFor maps a U1 credential kind and its decrypted secret to
// the M6 CredentialMaterial shape. Kinds that U2 tools cannot consume fail
// closed with ErrCredentialKindUnsupported.
func credentialMaterialFor(cred domain.Credential, secret []byte) (toolexec.CredentialMaterial, error) {
	if len(secret) == 0 {
		return toolexec.CredentialMaterial{}, unavailable("credential_secret_empty")
	}
	material := toolexec.CredentialMaterial{
		User:   strings.TrimSpace(cred.Principal),
		Domain: strings.TrimSpace(cred.Domain),
	}
	switch cred.Kind {
	case domain.CredentialPassword:
		password, err := credentialPassword(secret)
		if err != nil {
			return toolexec.CredentialMaterial{}, err
		}
		material.Password = password
	case domain.CredentialNTLMHash:
		hash := strings.TrimSpace(string(secret))
		if hash == "" || !utf8.ValidString(hash) || strings.ContainsRune(hash, '\x00') {
			return toolexec.CredentialMaterial{}, unavailable("credential_malformed_hash")
		}
		material.NTHash = hash
	case domain.CredentialKerberosTGT, domain.CredentialKerberosTGS, domain.CredentialCCache:
		material.Files = map[string][]byte{"ccache": cloneBytes(secret)}
	case domain.CredentialKeytab:
		material.Files = map[string][]byte{"keytab": cloneBytes(secret)}
	case domain.CredentialCertificate:
		material.Files = map[string][]byte{"cert.pfx": cloneBytes(secret)}
	default:
		return toolexec.CredentialMaterial{}, &unsupportedKindError{kind: cred.Kind}
	}
	return material, nil
}

func credentialPassword(secret []byte) (string, error) {
	if !utf8.Valid(secret) || strings.ContainsRune(string(secret), '\x00') {
		return "", unavailable("credential_malformed_password")
	}
	password := string(secret)
	if password == "" {
		return "", unavailable("credential_secret_empty")
	}
	return password, nil
}

func buildCredentialJSON(material toolexec.CredentialMaterial, kind domain.CredentialKind, certPassword string) ([]byte, error) {
	payload := credentialFileJSON{
		Kind:         string(kind),
		User:         material.User,
		Domain:       material.Domain,
		Password:     material.Password,
		NTHash:       material.NTHash,
		CertPassword: certPassword,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, unavailable("credential_json_encode_failed")
	}
	return data, nil
}

func validateStagedFiles(files map[string][]byte) error {
	var total int64
	for name, data := range files {
		if int64(len(data)) > maxCredentialFileBytes {
			return unavailable("credential_file_too_large")
		}
		total += int64(len(data))
		if total > maxCredentialTotalBytes {
			return unavailable("credential_files_too_large")
		}
		if !strings.HasPrefix(name, "/work/.rt/") {
			return unavailable("credential_file_path_invalid")
		}
	}
	return nil
}

func normalizeCredentialRef(ref string) error {
	if ref == "" || strings.TrimSpace(ref) != ref {
		return unavailable("credential_ref_invalid")
	}
	if len(ref) > 128 {
		return unavailable("credential_ref_invalid")
	}
	for _, r := range ref {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == ':':
		default:
			return unavailable("credential_ref_invalid")
		}
	}
	return nil
}

func credentialExpired(cred domain.Credential, now time.Time) bool {
	return !cred.ValidUntil.IsZero() && now.After(cred.ValidUntil)
}

func mergeCredentialMaterial(dst *toolexec.CredentialMaterial, src toolexec.CredentialMaterial) error {
	if src.Password != "" {
		if dst.Password != "" && dst.Password != src.Password {
			return unavailable("credential_material_conflict")
		}
		dst.Password = src.Password
	}
	if src.NTHash != "" {
		if dst.NTHash != "" && dst.NTHash != src.NTHash {
			return unavailable("credential_material_conflict")
		}
		dst.NTHash = src.NTHash
	}
	for name, data := range src.Files {
		if existing, ok := dst.Files[name]; ok && !bytes.Equal(existing, data) {
			return unavailable("credential_material_conflict")
		}
		if dst.Files == nil {
			dst.Files = map[string][]byte{}
		}
		dst.Files[name] = cloneBytes(data)
	}
	return nil
}
