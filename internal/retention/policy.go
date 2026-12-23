package retention

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// U6 retention audit event kinds and report/summary constants. No paths or
// secrets are ever included in these payloads.
const (
	EventRetentionCompleted       = "retention_completed"
	EventRetentionSettingsUpdated = "retention_settings_updated"
	EventRetentionRunRequested    = "retention_run_requested"

	defaultMaxCandidates = 1000
)

// ValidatePolicy validates a retention policy with the domain bounds.
func ValidatePolicy(policy domain.RetentionPolicy) error {
	return policy.Validate()
}

// LoadPolicy reads the stored retention policy, returning documented defaults
// when no setting exists. A malformed stored policy fails closed.
func LoadPolicy(ctx context.Context, st *store.Store) (domain.RetentionPolicy, error) {
	if st == nil {
		return domain.RetentionPolicy{}, errors.New("retention: store is not configured")
	}
	rec, err := st.GetRetentionPolicy(ctx)
	if err != nil {
		return domain.RetentionPolicy{}, err
	}
	if err := rec.Policy.Validate(); err != nil {
		return domain.RetentionPolicy{}, err
	}
	return rec.Policy, nil
}

// DecodeLastRun parses a stored retention_last_run JSON summary. Empty or
// invalid values return nil so callers can expose JSON null instead of leaking
// malformed stored content.
func DecodeLastRun(raw string) *Report {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var report Report
	if err := jsonUnmarshalStrictReport(trimmed, &report); err != nil {
		return nil
	}
	return &report
}

func jsonUnmarshalStrictReport(raw string, out *Report) error {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

// cutoffs and days helpers. Retention days are exact 24-hour periods from the
// service clock so dry-run and apply use one deterministic cutoff.
func daysBefore(now time.Time, days int) time.Time {
	return now.UTC().Add(-time.Duration(days) * 24 * time.Hour)
}

func effectiveNow(now func() time.Time) time.Time {
	if now == nil {
		return time.Now().UTC()
	}
	t := now().UTC()
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t
}
