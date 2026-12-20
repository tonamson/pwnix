// Package platform owns the canonical V4 platform error codes and capability
// contract shared by domain, store, adapters and API layers.
package platform

import (
	"errors"
	"fmt"
	"strings"
)

// Canonical V4 error codes from the V4 addendum specification section 16.
const (
	CodeREAProviderUnavailable        = "rea_provider_unavailable"
	CodeREAVersionUnverified          = "rea_version_unverified"
	CodeREANodeUnsupported            = "rea_node_unsupported"
	CodeREAEvidenceTooLarge           = "rea_evidence_too_large"
	CodeREAIntegrityMismatch          = "rea_integrity_mismatch"
	CodeAppArtifactInvalid            = "app_artifact_invalid"
	CodeAppArtifactTooLarge           = "app_artifact_too_large"
	CodeAppArtifactUnsupported        = "app_artifact_unsupported"
	CodeCapabilitySkip                = "capability_skip"
	CodeCapabilityProbeFailed         = "capability_probe_failed"
	CodeAndroidDeviceUnavailable      = "android_device_unavailable"
	CodeAndroidEmulatorUnavailable    = "android_emulator_unavailable"
	CodeDeviceNotAuthorized           = "device_not_authorized"
	CodeFridaUnavailable              = "frida_unavailable"
	CodeFridaScriptDenied             = "frida_script_denied"
	CodeMITMProxyUnavailable          = "mitm_proxy_unavailable"
	CodeMITMCaptureUntrusted          = "mitm_capture_untrusted"
	CodeUIAutomationUnavailable       = "ui_automation_unavailable"
	CodeDesktopLabUnavailable         = "desktop_lab_unavailable"
	CodeQEMUUnavailable               = "qemu_unavailable"
	CodeWineUnavailable               = "wine_unavailable"
	CodeIOSDeviceUnavailable          = "ios_device_unavailable"
	CodeIAPFixtureUnavailable         = "iap_fixture_unavailable"
	CodeLabReplayUnavailable          = "lab_replay_unavailable"
	CodeProviderLicenseUnverified     = "provider_license_unverified"
	CodeUnsupportedTargetKind         = "unsupported_target_kind"
	CodeTargetEvidenceScopeDenied     = "target_evidence_scope_denied"
	CodeTargetEvidenceTooLarge        = "target_evidence_too_large"
	CodeTargetEvidenceMissing         = "target_evidence_missing"
	CodeTargetEvidenceUnauthorized    = "target_evidence_unauthorized"
	CodeTargetEvidenceRedactionFailed = "target_evidence_redaction_failed"
	CodeTargetEvidencePurgeRefused    = "target_evidence_purge_refused"
	CodeOperatorSecretDetected        = "operator_secret_detected"
	CodeEvidenceProofRequired         = "evidence_proof_required"
	CodePromptInjectionBlocked        = "prompt_injection_blocked"
	CodeLivePromotionDenied           = "live_promotion_denied"
	CodeScopeDenied                   = "scope_denied"
	CodeApprovalRequired              = "approval_required"
	CodeRateCapExceeded               = "rate_cap_exceeded"
)

var canonicalErrorCodes = []string{
	CodeREAProviderUnavailable,
	CodeREAVersionUnverified,
	CodeREANodeUnsupported,
	CodeREAEvidenceTooLarge,
	CodeREAIntegrityMismatch,
	CodeAppArtifactInvalid,
	CodeAppArtifactTooLarge,
	CodeAppArtifactUnsupported,
	CodeCapabilitySkip,
	CodeCapabilityProbeFailed,
	CodeAndroidDeviceUnavailable,
	CodeAndroidEmulatorUnavailable,
	CodeDeviceNotAuthorized,
	CodeFridaUnavailable,
	CodeFridaScriptDenied,
	CodeMITMProxyUnavailable,
	CodeMITMCaptureUntrusted,
	CodeUIAutomationUnavailable,
	CodeDesktopLabUnavailable,
	CodeQEMUUnavailable,
	CodeWineUnavailable,
	CodeIOSDeviceUnavailable,
	CodeIAPFixtureUnavailable,
	CodeLabReplayUnavailable,
	CodeProviderLicenseUnverified,
	CodeUnsupportedTargetKind,
	CodeTargetEvidenceScopeDenied,
	CodeTargetEvidenceTooLarge,
	CodeTargetEvidenceMissing,
	CodeTargetEvidenceUnauthorized,
	CodeTargetEvidenceRedactionFailed,
	CodeTargetEvidencePurgeRefused,
	CodeOperatorSecretDetected,
	CodeEvidenceProofRequired,
	CodePromptInjectionBlocked,
	CodeLivePromotionDenied,
	CodeScopeDenied,
	CodeApprovalRequired,
	CodeRateCapExceeded,
}

var canonicalErrorCodeSet = func() map[string]bool {
	set := make(map[string]bool, len(canonicalErrorCodes))
	for _, code := range canonicalErrorCodes {
		set[code] = true
	}
	return set
}()

// ErrorCodes returns a copy of the canonical error-code list in spec order.
func ErrorCodes() []string {
	out := make([]string, len(canonicalErrorCodes))
	copy(out, canonicalErrorCodes)
	return out
}

// ValidErrorCode reports whether code is one of the canonical V4 error codes.
func ValidErrorCode(code string) bool { return canonicalErrorCodeSet[code] }

// Error is a typed platform failure carrying a stable canonical code and a
// human-readable detail. It never includes raw target evidence or operator
// secret values.
type Error struct {
	Code   string
	Detail string
	Cause  error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	detail := strings.TrimSpace(e.Detail)
	if detail == "" && e.Cause != nil {
		detail = e.Cause.Error()
	}
	if detail == "" {
		return e.Code
	}
	return e.Code + ": " + detail
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// ErrorCode implements the coded-error interface consumed by Code.
func (e *Error) ErrorCode() string {
	if e == nil {
		return ""
	}
	return e.Code
}

// NewError constructs a typed platform error with a canonical code.
func NewError(code, detail string) error {
	return &Error{Code: code, Detail: detail}
}

// Errorf constructs a typed platform error with a formatted detail.
func Errorf(code, format string, args ...any) error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// Wrap wraps cause with a canonical platform code.
func Wrap(code string, cause error, detail string) error {
	if cause == nil && detail == "" {
		return &Error{Code: code}
	}
	return &Error{Code: code, Detail: detail, Cause: cause}
}

type codedError interface {
	ErrorCode() string
}

// Code extracts the canonical platform error code from err, including wrapped
// typed errors and other errors implementing ErrorCode() string. It returns ""
// for nil or uncoded errors.
func Code(err error) string {
	if err == nil {
		return ""
	}
	var platformErr *Error
	if errors.As(err, &platformErr) {
		return platformErr.Code
	}
	var coded codedError
	if errors.As(err, &coded) {
		return coded.ErrorCode()
	}
	return ""
}

// IsCode reports whether err carries the given canonical code.
func IsCode(err error, code string) bool {
	return code != "" && Code(err) == code
}
