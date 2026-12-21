package poc

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestStoreScopeValidatorFailClosed(t *testing.T) {
	f := newPOCFixture(t, "print('PWNED')")
	v := &StoreScopeValidator{Store: f.st, Now: func() time.Time { return f.now }}
	// No rules -> deny.
	require.ErrorIs(t, v.Validate(f.ctx, f.engID, "https://example.test/x"), ErrScopeDenied)
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{ID: "r1", EngagementID: f.engID, Type: domain.ScopeDomain, Value: "example.test", CreatedAt: f.now}))
	require.NoError(t, v.Validate(f.ctx, f.engID, "https://example.test/x"))
	require.ErrorIs(t, v.Validate(f.ctx, f.engID, "https://other.test/x"), ErrScopeDenied)
	require.ErrorIs(t, v.Validate(f.ctx, f.engID, "file:///etc/passwd"), ErrScopeDenied)
	require.ErrorIs(t, v.Validate(f.ctx, "missing-eng", "https://example.test/x"), ErrEngagementUnauthorized)
	// Expired authorization window denies.
	_, err := f.st.DB().ExecContext(f.ctx, `UPDATE engagements SET valid_to=? WHERE id=?`, f.now.Add(-time.Minute).Format("2006-01-02T15:04:05.000000000Z"), f.engID)
	require.NoError(t, err)
	require.ErrorIs(t, v.Validate(context.Background(), f.engID, "https://example.test/x"), ErrEngagementUnauthorized)
	// Nil validator/store fail closed.
	require.ErrorIs(t, (&StoreScopeValidator{}).Validate(f.ctx, f.engID, "https://example.test/x"), ErrScopeUnavailable)
}
