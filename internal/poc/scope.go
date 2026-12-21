package poc

import (
	"context"
	"errors"
	"strings"
	"time"

	"pwnix/internal/scope"
	"pwnix/internal/store"
)

type ScopeValidator interface {
	Validate(ctx context.Context, engagementID, targetRef string) error
}

type StoreScopeValidator struct {
	Store *store.Store
	Now   func() time.Time
}

func (v *StoreScopeValidator) nowUTC() time.Time {
	if v != nil && v.Now != nil {
		return v.Now().UTC()
	}
	return time.Now().UTC()
}

func (v *StoreScopeValidator) Validate(ctx context.Context, engagementID, targetRef string) error {
	if v == nil || v.Store == nil {
		return ErrScopeUnavailable
	}
	if ctx == nil {
		return errors.New("poc: context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return ErrEngagementUnauthorized
	}
	eng, err := v.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrEngagementUnauthorized
		}
		return err
	}
	if !eng.Authorized(v.nowUTC()) {
		return ErrEngagementUnauthorized
	}
	rules, err := v.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return ErrScopeDenied
	}
	if len(rules) == 0 {
		return ErrScopeDenied
	}
	matcher, err := scope.Compile(rules)
	if err != nil {
		return ErrScopeDenied
	}
	targetRef = strings.TrimSpace(targetRef)
	if _, err := scope.ParseTarget(targetRef); err != nil {
		return ErrScopeDenied
	}
	res := matcher.CheckURL(targetRef)
	if !res.Allowed || res.Excluded || res.PortDenied {
		return ErrScopeDenied
	}
	return nil
}
