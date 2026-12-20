package campaign

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Lab specification validation and limits (V3 Task 7).
//
// Lab specs are persisted in campaign_labs.spec_json. The source path is
// always interpreted relative to the allowlisted lab source root inside the
// isolated lab workload; source archives are extracted on the control plane as
// untrusted data and are never executed on the host.
const (
	LabKindSourceBuild    = "source_build"
	LabKindReplicaService = "replica_service"
	LabKindOwnerManual    = "owner_manual"

	// LabSourceRoot is the only absolute path prefix accepted for SourcePath.
	// Relative SourcePath values are resolved beneath it.
	LabSourceRoot = "/work/src"

	// DefaultLabSourceMaxBytes is the default expanded source archive limit
	// (64 MiB). PWNIX_LAB_SOURCE_MAX_BYTES overrides it at process startup.
	DefaultLabSourceMaxBytes int64 = 64 << 20
	// MaxLabSourceMaxBytes is the documented upper bound for
	// PWNIX_LAB_SOURCE_MAX_BYTES and direct extraction limits (1 GiB). Values above
	// this are rejected by config load and clamped by extraction helpers.
	MaxLabSourceMaxBytes int64 = 1 << 30
	// DefaultLabSourceMaxEntries bounds archive entries (5000).
	DefaultLabSourceMaxEntries = 5000
	// DefaultLabSourceMaxDepth bounds path depth (32 segments).
	DefaultLabSourceMaxDepth = 32
	// EnvLabSourceMaxBytes configures the expanded source byte limit.
	EnvLabSourceMaxBytes = "PWNIX_LAB_SOURCE_MAX_BYTES"

	labMaxServiceNameLen = 128
	labMaxUsernameLen    = 128
	labMaxCredentialLen  = 128
	labMaxNotesBytes     = 4096
	labMaxSeedAccounts   = 16
)

// LabSpec is the declarative definition of an isolated replay lab stored on
// campaign_labs.spec_json. Notes, service names and paths are canonical
// English operator-supplied data; secrets are referenced only by credential
// ref (vault credential IDs), never embedded inline.
type LabSpec struct {
	SourceArtifactID      string        `json:"source_artifact_id"`
	Kind                  string        `json:"kind"`
	ServiceName           string        `json:"service_name"`
	Port                  int           `json:"port"`
	SourcePath            string        `json:"source_path,omitempty"`
	SeedAccounts          []SeedAccount `json:"seed_accounts,omitempty"`
	VictimBrowserRequired bool          `json:"victim_browser_required,omitempty"`
	Notes                 string        `json:"notes,omitempty"`
}

// SeedAccount references one owner-supplied lab account. CredentialRef is a
// vault credential ID scoped to the engagement; plaintext credentials never
// appear in LabSpec.
type SeedAccount struct {
	Role          string `json:"role"`
	Username      string `json:"username"`
	CredentialRef string `json:"credential_ref"`
}

// ValidLabKind reports whether kind is one of the supported lab kinds.
func ValidLabKind(kind string) bool {
	switch kind {
	case LabKindSourceBuild, LabKindReplicaService, LabKindOwnerManual:
		return true
	}
	return false
}

// ParseLabSpec strictly decodes and validates a persisted lab spec JSON
// object. Unknown fields and trailing data fail closed.
func ParseLabSpec(raw string) (LabSpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return LabSpec{}, errors.New("lab spec is required")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var spec LabSpec
	if err := dec.Decode(&spec); err != nil {
		return LabSpec{}, fmt.Errorf("lab spec is invalid: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return LabSpec{}, errors.New("lab spec contains trailing JSON data")
		}
		return LabSpec{}, fmt.Errorf("lab spec contains trailing data: %w", err)
	}
	if err := ValidateLabSpec(spec); err != nil {
		return LabSpec{}, err
	}
	return spec, nil
}

// ValidateLabSpec validates a lab specification fail-closed.
func ValidateLabSpec(spec LabSpec) error {
	if !ValidLabKind(spec.Kind) {
		return fmt.Errorf("lab spec kind must be one of %s, %s, or %s", LabKindSourceBuild, LabKindReplicaService, LabKindOwnerManual)
	}
	if err := validateLabText("source_artifact_id", spec.SourceArtifactID, 128, true); err != nil {
		return err
	}
	if spec.Kind == LabKindSourceBuild && strings.TrimSpace(spec.SourceArtifactID) == "" {
		return errors.New("lab spec source_artifact_id is required for source_build kind")
	}
	if err := validateLabServiceName(spec.ServiceName); err != nil {
		return err
	}
	if spec.Port < 1 || spec.Port > 65535 {
		return fmt.Errorf("lab spec port must be between 1 and 65535, got %d", spec.Port)
	}
	if err := validateLabSourcePath(spec.SourcePath); err != nil {
		return err
	}
	if len(spec.SeedAccounts) > labMaxSeedAccounts {
		return fmt.Errorf("lab spec seed_accounts exceeds %d entries", labMaxSeedAccounts)
	}
	seenUsers := make(map[string]struct{}, len(spec.SeedAccounts))
	for i, seed := range spec.SeedAccounts {
		if seed.Role != "admin" && seed.Role != "user" {
			return fmt.Errorf("lab spec seed_accounts[%d].role must be admin or user", i)
		}
		if err := validateLabText(fmt.Sprintf("seed_accounts[%d].username", i), seed.Username, labMaxUsernameLen, false); err != nil {
			return err
		}
		if strings.ContainsAny(seed.Username, " \t\r\n") {
			return fmt.Errorf("lab spec seed_accounts[%d].username must not contain whitespace", i)
		}
		if err := validateLabCredentialRef(fmt.Sprintf("seed_accounts[%d].credential_ref", i), seed.CredentialRef); err != nil {
			return err
		}
		key := strings.ToLower(seed.Username)
		if _, dup := seenUsers[key]; dup {
			return fmt.Errorf("lab spec seed_accounts contains duplicate username %q", seed.Username)
		}
		seenUsers[key] = struct{}{}
	}
	if len(spec.Notes) > labMaxNotesBytes {
		return fmt.Errorf("lab spec notes exceeds %d bytes", labMaxNotesBytes)
	}
	if !utf8.ValidString(spec.Notes) {
		return errors.New("lab spec notes is not valid UTF-8")
	}
	for _, r := range spec.Notes {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return errors.New("lab spec notes contains a control character")
		}
	}
	return nil
}

func validateLabText(field, value string, maxBytes int, allowEmpty bool) error {
	if !utf8.ValidString(value) {
		return fmt.Errorf("lab spec %s is not valid UTF-8", field)
	}
	if strings.TrimSpace(value) == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("lab spec %s is required", field)
	}
	if len(value) > maxBytes {
		return fmt.Errorf("lab spec %s exceeds %d bytes", field, maxBytes)
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("lab spec %s must not have surrounding whitespace", field)
	}
	for _, r := range value {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return fmt.Errorf("lab spec %s contains a control character", field)
		}
	}
	return nil
}

func validateLabServiceName(name string) error {
	if err := validateLabText("service_name", name, labMaxServiceNameLen, false); err != nil {
		return err
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
			if i == 0 {
				return errors.New("lab spec service_name must start with a letter or digit")
			}
		default:
			return errors.New("lab spec service_name contains an invalid character")
		}
	}
	return nil
}

func validateLabCredentialRef(field, ref string) error {
	if err := validateLabText(field, ref, labMaxCredentialLen, false); err != nil {
		return err
	}
	if strings.ContainsAny(ref, " \t\r\n/\\") {
		return fmt.Errorf("lab spec %s contains invalid characters", field)
	}
	return nil
}

func validateLabSourcePath(raw string) error {
	if raw == "" {
		return nil
	}
	if !utf8.ValidString(raw) {
		return errors.New("lab spec source_path is not valid UTF-8")
	}
	if strings.ContainsRune(raw, '\x00') || strings.Contains(raw, "\\") {
		return errors.New("lab spec source_path contains invalid path characters")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return errors.New("lab spec source_path contains a control character")
		}
	}
	if strings.HasPrefix(raw, "/") {
		clean := path.Clean(raw)
		if clean != raw {
			return errors.New("lab spec source_path must be a clean path")
		}
		if clean == LabSourceRoot || strings.HasPrefix(clean, LabSourceRoot+"/") {
			return nil
		}
		return fmt.Errorf("lab spec source_path must be under allowed root %s", LabSourceRoot)
	}
	clean := path.Clean(raw)
	if clean != raw || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return errors.New("lab spec source_path contains an unsafe path")
	}
	for _, segment := range strings.Split(clean, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return errors.New("lab spec source_path contains an unsafe path segment")
		}
	}
	return nil
}

// EffectiveLabSourceMaxBytes returns configured when positive, otherwise the
// PWNIX_LAB_SOURCE_MAX_BYTES environment override when it parses as a positive
// integer, otherwise DefaultLabSourceMaxBytes.
func EffectiveLabSourceMaxBytes(configured int64) int64 {
	if configured > 0 {
		if configured > MaxLabSourceMaxBytes {
			return MaxLabSourceMaxBytes
		}
		return configured
	}
	if raw := strings.TrimSpace(os.Getenv(EnvLabSourceMaxBytes)); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			if v > MaxLabSourceMaxBytes {
				return MaxLabSourceMaxBytes
			}
			return v
		}
	}
	return DefaultLabSourceMaxBytes
}

// MarshalLabSpec encodes a validated lab spec into canonical compact JSON.
func MarshalLabSpec(spec LabSpec) (string, error) {
	if err := ValidateLabSpec(spec); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(spec); err != nil {
		return "", fmt.Errorf("lab spec encode: %w", err)
	}
	return strings.TrimSpace(buf.String()), nil
}
