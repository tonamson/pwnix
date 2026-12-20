package evidence

import (
	"errors"
	"fmt"
	"time"
)

// Authorized target evidence retention policy (V5 spec section 5.5).
//
// Default retention is 90 days and the hard maximum is 365 days. A per-capture
// override above the default requires operator approval; callers that cannot
// prove operator approval fail closed (Service.Capture passes
// operatorApproved=false, so RetentionDays > 90 is rejected until a future
// operator-approved API path supplies the approval).
const (
	DefaultRetentionDays = defaultRetentionDays
	MaxRetentionDays     = maxRetentionDays
)

// ErrRetentionOverrideNotApproved is returned when a caller requests retention
// beyond the default without an operator approval.
var ErrRetentionOverrideNotApproved = errors.New("evidence: retention beyond the default requires operator approval")

// DefaultRetentionUntil returns now (UTC) plus the default 90-day retention.
func DefaultRetentionUntil(now time.Time) time.Time {
	return now.UTC().AddDate(0, 0, DefaultRetentionDays)
}

// ComputeRetentionUntil validates an optional per-capture retention override.
// days == 0 selects the default 90-day retention. Overrides must be 1..365,
// and values above 90 require operatorApproved=true.
func ComputeRetentionUntil(now time.Time, days int, operatorApproved bool) (time.Time, error) {
	if days == 0 {
		return DefaultRetentionUntil(now), nil
	}
	if days < 1 || days > MaxRetentionDays {
		return time.Time{}, fmt.Errorf("evidence: retention days %d must be between 1 and %d", days, MaxRetentionDays)
	}
	if days > DefaultRetentionDays && !operatorApproved {
		return time.Time{}, fmt.Errorf("%w: %d days exceeds default %d", ErrRetentionOverrideNotApproved, days, DefaultRetentionDays)
	}
	return now.UTC().AddDate(0, 0, days), nil
}

// RetentionExpired reports whether retention_until has passed at now. A zero
// retention timestamp means unbounded (not expired).
func RetentionExpired(retentionUntil, now time.Time) bool {
	if retentionUntil.IsZero() {
		return false
	}
	return !now.UTC().Before(retentionUntil.UTC())
}
