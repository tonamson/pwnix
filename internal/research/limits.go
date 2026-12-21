// Package research implements V2 U5 zero-day research services. Task 2 owns
// source ingestion: authorized local archive extraction and allowlisted repo
// cloning into sanitized, secret-redacted, bounded source artifacts.
package research

import (
	"errors"
)

const (
	// DefaultMaxArchiveBytes is the default uploaded archive cap (64 MiB).
	DefaultMaxArchiveBytes int64 = 64 << 20
	// DefaultMaxExtractedBytes is the default total extracted bytes cap (128 MiB).
	DefaultMaxExtractedBytes int64 = 128 << 20
	// DefaultMaxFileBytes is the default per-file extracted bytes cap (2 MiB).
	DefaultMaxFileBytes int64 = 2 << 20
	// DefaultMaxFiles is the default maximum number of regular files.
	DefaultMaxFiles = 5000
	// DefaultMaxPathLen is the default maximum normalized path length in runes.
	DefaultMaxPathLen = 512
	// DefaultMaxLineRunes is the default maximum sanitized line length in runes.
	DefaultMaxLineRunes = 400
	// DefaultMaxArchiveEntries is the default maximum archive entry count.
	DefaultMaxArchiveEntries = 10000
	// DefaultMaxCompressionRatio is the default maximum expansion ratio.
	DefaultMaxCompressionRatio = 100
	// MaxUploadOverheadBytes is reserved for multipart upload framing beyond
	// the raw archive bytes (handled by the HTTP layer).
	MaxUploadOverheadBytes int64 = 1 << 20
	// MaxLicenseRunes caps the trimmed license attestation text.
	MaxLicenseRunes = 256
	// MaxAuthorizationNoteRunes caps the trimmed authorization note text.
	MaxAuthorizationNoteRunes = 2000
)

// Limits holds the bounded extraction limits for source ingestion. Zero or
// negative fields fall back to DefaultLimits values via normalizedLimits.
type Limits struct {
	MaxArchiveBytes     int64
	MaxExtractedBytes   int64
	MaxFileBytes        int64
	MaxFiles            int
	MaxPathLen          int
	MaxLineRunes        int
	MaxArchiveEntries   int
	MaxCompressionRatio int
}

// DefaultLimits returns the documented default ingestion limits.
func DefaultLimits() Limits {
	return Limits{
		MaxArchiveBytes:     DefaultMaxArchiveBytes,
		MaxExtractedBytes:   DefaultMaxExtractedBytes,
		MaxFileBytes:        DefaultMaxFileBytes,
		MaxFiles:            DefaultMaxFiles,
		MaxPathLen:          DefaultMaxPathLen,
		MaxLineRunes:        DefaultMaxLineRunes,
		MaxArchiveEntries:   DefaultMaxArchiveEntries,
		MaxCompressionRatio: DefaultMaxCompressionRatio,
	}
}

func (l Limits) normalized() Limits {
	d := DefaultLimits()
	if l.MaxArchiveBytes <= 0 {
		l.MaxArchiveBytes = d.MaxArchiveBytes
	}
	if l.MaxExtractedBytes <= 0 {
		l.MaxExtractedBytes = d.MaxExtractedBytes
	}
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = d.MaxFileBytes
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = d.MaxFiles
	}
	if l.MaxPathLen <= 0 {
		l.MaxPathLen = d.MaxPathLen
	}
	if l.MaxLineRunes <= 0 {
		l.MaxLineRunes = d.MaxLineRunes
	}
	if l.MaxArchiveEntries <= 0 {
		l.MaxArchiveEntries = d.MaxArchiveEntries
	}
	if l.MaxCompressionRatio <= 0 {
		l.MaxCompressionRatio = d.MaxCompressionRatio
	}
	return l
}

var (
	// ErrEngagementNotAuthorized reports a missing, inactive, expired or
	// otherwise unauthorized engagement (or missing authorization note).
	ErrEngagementNotAuthorized = errors.New("research: engagement not authorized")
	// ErrLicenseRequired reports a missing/oversized license attestation.
	ErrLicenseRequired = errors.New("research: license attestation required")
	// ErrArchiveTooLarge reports an archive or extracted content exceeding caps.
	ErrArchiveTooLarge = errors.New("research: archive exceeds size limits")
	// ErrArchiveRejected reports an invalid or unsafe archive/input.
	ErrArchiveRejected = errors.New("research: archive rejected")
	// ErrClonerUnavailable reports a nil cloner or sanitized clone failure.
	ErrClonerUnavailable = errors.New("research: repository cloner unavailable")
	// ErrRepoNotAllowed reports a repo URL outside the fail-closed allowlist.
	ErrRepoNotAllowed = errors.New("research: repository URL not allowed")

	errSourceIngestFailed = errors.New("research: source ingestion failed")
)

// reasonError carries only a typed sentinel and a stable reason code. Raw
// paths, archive bytes, clone errors and secret values are never included in
// the error string or event payload.
type reasonError struct {
	sentinel error
	reason   string
}

func (e *reasonError) Error() string {
	if e == nil {
		return ""
	}
	return e.sentinel.Error() + ": " + e.reason
}

func (e *reasonError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.sentinel
}

func (e *reasonError) Reason() string {
	if e == nil {
		return ""
	}
	return e.reason
}

func newReasonError(sentinel error, reason string) error {
	return &reasonError{sentinel: sentinel, reason: reason}
}

func reasonOf(err error) string {
	if err == nil {
		return ""
	}
	var re interface{ Reason() string }
	if errors.As(err, &re) {
		if r := re.Reason(); r != "" {
			return r
		}
	}
	switch {
	case errors.Is(err, ErrLicenseRequired):
		return "license_required"
	case errors.Is(err, ErrEngagementNotAuthorized):
		return "engagement_not_authorized"
	case errors.Is(err, ErrArchiveTooLarge):
		return "archive_too_large"
	case errors.Is(err, ErrArchiveRejected):
		return "archive_rejected"
	case errors.Is(err, ErrRepoNotAllowed):
		return "repo_not_allowed"
	case errors.Is(err, ErrClonerUnavailable):
		return "cloner_unavailable"
	default:
		return "ingest_failed"
	}
}
