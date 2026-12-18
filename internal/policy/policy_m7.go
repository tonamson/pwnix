package policy

import (
	"rtresearch/internal/domain"
)

// EffectiveCloudRate validates and returns the effective cloud egress budget.
// An entirely zero rate policy normalizes to the documented defaults
// 60 requests/minute, burst 10, max concurrent 2; partial or out-of-range
// values fail closed.
func EffectiveCloudRate(settings domain.CloudSettings) (domain.CloudRatePolicy, error) {
	rate := settings.RateLimit
	if rate.IsZero() {
		return domain.DefaultCloudRatePolicy(), nil
	}
	if err := rate.Validate(); err != nil {
		return domain.CloudRatePolicy{}, err
	}
	return rate, nil
}
