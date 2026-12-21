package poc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	DefaultMaxOutputBytes int64 = 256 * 1024
	maxExpectedMarkerLen        = 200
)

var (
	ErrInvalidExpectedCheck = errors.New("poc: invalid expected check")
	ErrOutputTooLarge       = errors.New("poc: output exceeds size limit")
)

type ExpectedCheck struct {
	Kind        string `json:"kind"`
	Value       string `json:"value"`
	StatusCode  int    `json:"status_code,omitempty"`
	JSONPath    string `json:"json_path,omitempty"`
	Description string `json:"description"`
}

func ValidateExpectedCheck(ec ExpectedCheck) error {
	if strings.TrimSpace(ec.Description) != "" && len(ec.Description) > 500 {
		return fmt.Errorf("%w: description exceeds 500 bytes", ErrInvalidExpectedCheck)
	}
	switch ec.Kind {
	case "marker":
		if ec.Value == "" || len(ec.Value) > maxExpectedMarkerLen {
			return fmt.Errorf("%w: marker value is required and must be <= %d bytes", ErrInvalidExpectedCheck, maxExpectedMarkerLen)
		}
		if strings.ContainsAny(ec.Value, "\x00") || !utf8.ValidString(ec.Value) {
			return fmt.Errorf("%w: marker value is invalid", ErrInvalidExpectedCheck)
		}
		if ec.StatusCode != 0 || ec.JSONPath != "" {
			return fmt.Errorf("%w: marker check must not set status_code or json_path", ErrInvalidExpectedCheck)
		}
	case "status":
		if ec.StatusCode != 0 || ec.JSONPath != "" {
			return fmt.Errorf("%w: status check must not set status_code or json_path", ErrInvalidExpectedCheck)
		}
		if ec.Value == "" || len(ec.Value) > 3 {
			return fmt.Errorf("%w: status value must be a decimal exit code 0..255", ErrInvalidExpectedCheck)
		}
		for _, r := range ec.Value {
			if r < '0' || r > '9' {
				return fmt.Errorf("%w: status value must be decimal digits", ErrInvalidExpectedCheck)
			}
		}
		n, err := strconv.Atoi(ec.Value)
		if err != nil || n < 0 || n > 255 {
			return fmt.Errorf("%w: status value must be 0..255", ErrInvalidExpectedCheck)
		}
	case "http_status":
		if ec.StatusCode < 100 || ec.StatusCode > 599 || ec.Value != "" || ec.JSONPath != "" {
			return fmt.Errorf("%w: http_status requires status_code 100..599 and empty value/json_path", ErrInvalidExpectedCheck)
		}
	case "json_path":
		if ec.StatusCode != 0 {
			return fmt.Errorf("%w: json_path must not set status_code", ErrInvalidExpectedCheck)
		}
		if err := validateJSONPath(ec.JSONPath); err != nil {
			return err
		}
		if len(ec.Value) > 200 || !utf8.ValidString(ec.Value) || strings.ContainsRune(ec.Value, '\x00') {
			return fmt.Errorf("%w: json_path value is invalid", ErrInvalidExpectedCheck)
		}
	default:
		return fmt.Errorf("%w: unsupported kind %q", ErrInvalidExpectedCheck, ec.Kind)
	}
	return nil
}

func validateJSONPath(p string) error {
	if !strings.HasPrefix(p, "$.") {
		return fmt.Errorf("%w: json_path must start with $.", ErrInvalidExpectedCheck)
	}
	parts := strings.Split(p[2:], ".")
	if len(parts) == 0 || len(parts) > 8 {
		return fmt.Errorf("%w: json_path must have 1..8 segments", ErrInvalidExpectedCheck)
	}
	for _, seg := range parts {
		if seg == "" {
			return fmt.Errorf("%w: json_path contains an empty segment", ErrInvalidExpectedCheck)
		}
		for _, r := range seg {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
				return fmt.Errorf("%w: json_path segment contains an invalid character", ErrInvalidExpectedCheck)
			}
		}
	}
	return nil
}

type SecurityCheckInput struct {
	ExpectedCheck      ExpectedCheck
	Stdout             []byte
	Stderr             []byte
	ExitCode           int
	HTTPStatus         int
	ContainerCleaned   bool
	CleanStateVerified bool
	ScopeVerified      bool
	MaxOutputBytes     int64
}

type SecurityCheckResult struct {
	Passed            bool     `json:"passed"`
	ExpectedMatched   bool     `json:"expected_matched"`
	StatusMatched     bool     `json:"status_matched"`
	JSONPathMatched   bool     `json:"json_path_matched"`
	HTTPStatusMatched bool     `json:"http_status_matched"`
	SafetyPassed      bool     `json:"safety_passed"`
	Reasons           []string `json:"reasons"`
}

// SecurityCheck evaluates the single expected check AND all safety invariants.
// Reasons contain only fixed codes, never output content.
func SecurityCheck(ctx context.Context, in SecurityCheckInput) (SecurityCheckResult, error) {
	res := SecurityCheckResult{Reasons: []string{}}
	if ctx == nil {
		res.Reasons = append(res.Reasons, "invalid_input")
		return res, errors.New("poc: context is required")
	}
	if err := ctx.Err(); err != nil {
		res.Reasons = append(res.Reasons, "invalid_input")
		return res, err
	}
	if err := ValidateExpectedCheck(in.ExpectedCheck); err != nil {
		res.Reasons = append(res.Reasons, "invalid_input")
		return res, err
	}
	limit := in.MaxOutputBytes
	if limit <= 0 {
		limit = DefaultMaxOutputBytes
	}
	if limit > DefaultMaxOutputBytes {
		limit = DefaultMaxOutputBytes
	}
	if int64(len(in.Stdout)) > limit || int64(len(in.Stderr)) > limit {
		res.Reasons = append(res.Reasons, "output_too_large")
		return res, ErrOutputTooLarge
	}
	if in.ExitCode < 0 {
		res.Reasons = append(res.Reasons, "invalid_input")
		return res, fmt.Errorf("%w: exit code must be non-negative", ErrInvalidExpectedCheck)
	}
	switch in.ExpectedCheck.Kind {
	case "marker":
		combined := append(append([]byte{}, in.Stdout...), in.Stderr...)
		res.ExpectedMatched = bytes.Contains(combined, []byte(in.ExpectedCheck.Value))
		if !res.ExpectedMatched {
			res.Reasons = append(res.Reasons, "expected_mismatch")
		}
	case "status":
		want, _ := strconv.Atoi(in.ExpectedCheck.Value)
		res.StatusMatched = in.ExitCode == want
		res.ExpectedMatched = res.StatusMatched
		if !res.ExpectedMatched {
			res.Reasons = append(res.Reasons, "expected_mismatch")
		}
	case "http_status":
		res.HTTPStatusMatched = in.HTTPStatus != 0 && in.HTTPStatus == in.ExpectedCheck.StatusCode
		res.ExpectedMatched = res.HTTPStatusMatched
		if !res.ExpectedMatched {
			res.Reasons = append(res.Reasons, "expected_mismatch")
		}
	case "json_path":
		matched, reason := matchJSONPath(in.Stdout, in.ExpectedCheck.JSONPath, in.ExpectedCheck.Value)
		res.JSONPathMatched = matched
		res.ExpectedMatched = matched
		if !matched {
			res.Reasons = append(res.Reasons, reason)
		}
	}
	if !in.ContainerCleaned || !in.CleanStateVerified {
		if !in.ContainerCleaned {
			res.Reasons = append(res.Reasons, "cleanup_not_verified")
		}
		if !in.CleanStateVerified {
			res.Reasons = append(res.Reasons, "clean_state_not_verified")
		}
	}
	if !in.ScopeVerified {
		res.Reasons = append(res.Reasons, "scope_not_verified")
	}
	res.SafetyPassed = in.ContainerCleaned && in.CleanStateVerified && in.ScopeVerified
	res.Passed = res.ExpectedMatched && res.SafetyPassed
	if res.Passed {
		res.Reasons = []string{}
	}
	return res, nil
}

func matchJSONPath(stdout []byte, path, want string) (bool, string) {
	dec := json.NewDecoder(bytes.NewReader(stdout))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return false, "json_path_missing"
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return false, "json_path_missing"
	}
	parts := strings.Split(path[2:], ".")
	cur := v
	for _, seg := range parts {
		obj, ok := cur.(map[string]any)
		if !ok {
			return false, "json_path_missing"
		}
		next, ok := obj[seg]
		if !ok {
			return false, "json_path_missing"
		}
		cur = next
	}
	switch t := cur.(type) {
	case string:
		if t == want {
			return true, ""
		}
		return false, "expected_mismatch"
	case json.Number:
		if t.String() == want {
			return true, ""
		}
		return false, "expected_mismatch"
	case bool:
		if strconv.FormatBool(t) == want {
			return true, ""
		}
		return false, "expected_mismatch"
	default:
		return false, "json_path_missing"
	}
}
