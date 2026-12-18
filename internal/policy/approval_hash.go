package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// ApprovalHashDomainSeparator is prepended to every shared approval hash
// preimage: "rt-approval-v1\x00" + kind + "\x00" + canonicalJSON(payload).
const ApprovalHashDomainSeparator = "rt-approval-v1\x00"

// ApprovalHashFields is the shared canonical approval binding for V2 approval
// workflows (tool/session/cloud/service/poc/research/report/batch/phase
// actions). Callers also pass the kind explicitly to CanonicalApprovalHash so
// the same payload cannot be replayed across approval kinds.
type ApprovalHashFields struct {
	Kind                  string
	EngagementID          string
	ActionClass           string
	Risk                  string
	EffectivePolicyJSON   string
	ValidatedArgsJSON     string
	ImageDigest           string
	NetworkMode           string
	L3PolicyJSON          string
	CredentialScopeJSON   string
	ServiceActionRefsJSON string
	Extra                 map[string]any
}

// CanonicalApprovalHash returns the hex SHA-256 of
// "rt-approval-v1\x00" + kind + "\x00" + canonicalJSON(payload).
// canonicalJSON uses deterministic JSON encoding (sorted object/map keys,
// declaration order for struct fields, no insignificant whitespace, no HTML
// escaping). Empty/whitespace or NUL-containing kinds and nil/typed-nil or
// unmarshalable payloads are rejected.
func CanonicalApprovalHash(kind string, payload any) (string, error) {
	if strings.TrimSpace(kind) == "" {
		return "", errors.New("canonical approval hash: kind is required")
	}
	if kind != strings.TrimSpace(kind) {
		return "", errors.New("canonical approval hash: kind must not have surrounding whitespace")
	}
	if strings.ContainsRune(kind, '\x00') {
		return "", errors.New("canonical approval hash: kind must not contain NUL")
	}
	if payload == nil {
		return "", errors.New("canonical approval hash: payload is required")
	}
	v := reflect.ValueOf(payload)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		if v.IsNil() {
			return "", errors.New("canonical approval hash: payload is nil")
		}
	}
	canonical, err := canonicalApprovalJSON(payload)
	if err != nil {
		return "", fmt.Errorf("canonical approval hash: canonical JSON: %w", err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(ApprovalHashDomainSeparator))
	_, _ = h.Write([]byte(kind))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// CanonicalApprovalJSON encodes payload as deterministic canonical JSON using
// the shared canonicalization implementation (sorted object/map keys, no
// insignificant whitespace, no HTML escaping). Raw JSON payloads are decoded
// and re-encoded so textual formatting never affects a hash.
func CanonicalApprovalJSON(payload any) ([]byte, error) {
	if payload == nil {
		return nil, errors.New("canonical approval JSON: payload is required")
	}
	v := reflect.ValueOf(payload)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		if v.IsNil() {
			return nil, errors.New("canonical approval JSON: payload is nil")
		}
	}
	return canonicalApprovalJSON(payload)
}

func canonicalApprovalJSON(payload any) ([]byte, error) {
	// A raw JSON payload is decoded and re-encoded so object key order and
	// whitespace do not affect the hash.
	if raw, ok := payload.(json.RawMessage); ok {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			return nil, errors.New("empty raw JSON payload")
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var value any
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		var extra any
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			if err == nil {
				err = errors.New("unexpected trailing JSON content")
			}
			return nil, err
		}
		return encodeNoHTML(value)
	}
	return encodeNoHTML(payload)
}

func encodeNoHTML(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
