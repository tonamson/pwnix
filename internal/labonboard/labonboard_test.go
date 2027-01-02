package labonboard

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

type fakeStore struct {
	rules  []domain.ScopeRule
	assets []domain.Asset
}

func (f *fakeStore) ListScopeRules(ctx context.Context, engagementID string) ([]domain.ScopeRule, error) {
	return f.rules, nil
}

func (f *fakeStore) ListAssetsByEngagement(ctx context.Context, engagementID string) ([]domain.Asset, error) {
	return f.assets, nil
}

func (f *fakeStore) CreateAsset(ctx context.Context, a domain.Asset) error {
	f.assets = append(f.assets, a)
	return nil
}

func testDeps(lookup LookupIPFunc) Deps {
	n := 0
	return Deps{
		LookupIP: lookup,
		NewID: func() string {
			n++
			return "asset-" + time.Duration(n).String()
		},
		Now: func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
	}
}

func labEng() domain.Engagement {
	return domain.Engagement{ID: "eng-1", Name: "lab", Environment: domain.EnvironmentLab}
}

func urlRule(value string) domain.ScopeRule {
	return domain.ScopeRule{ID: "r-" + value, EngagementID: "eng-1", Type: domain.ScopeURL, Value: value}
}

func lookupStatic(ips ...string) LookupIPFunc {
	return func(ctx context.Context, host string) ([]net.IP, error) {
		out := make([]net.IP, 0, len(ips))
		for _, s := range ips {
			out = append(out, net.ParseIP(s))
		}
		return out, nil
	}
}

func TestEnsureLabTargetsVerifiedCreatesHostnameAsset(t *testing.T) {
	st := &fakeStore{rules: []domain.ScopeRule{urlRule("http://lab:3000")}}
	err := EnsureLabTargetsVerified(context.Background(), st, testDeps(lookupStatic("172.31.240.10")), labEng())
	require.NoError(t, err)
	require.Len(t, st.assets, 1)
	a := st.assets[0]
	require.Equal(t, domain.AssetHost, a.Kind)
	require.Equal(t, "lab", a.Hostname)
	require.Equal(t, "172.31.240.10", a.IP)
	require.Equal(t, "verified", a.Status)
	require.Empty(t, a.SegmentID)
}

func TestEnsureLabSkipsPublicResolvingTarget(t *testing.T) {
	st := &fakeStore{rules: []domain.ScopeRule{urlRule("http://example.com")}}
	err := EnsureLabTargetsVerified(context.Background(), st, testDeps(lookupStatic("93.184.216.34")), labEng())
	require.NoError(t, err)
	require.Empty(t, st.assets, "a lab-declared target that resolves public must not be auto-verified")
}

func TestEnsureLabNonLabNoop(t *testing.T) {
	st := &fakeStore{rules: []domain.ScopeRule{urlRule("http://lab:3000")}}
	eng := labEng()
	eng.Environment = domain.EnvironmentProduction
	err := EnsureLabTargetsVerified(context.Background(), st, testDeps(lookupStatic("172.31.240.10")), eng)
	require.NoError(t, err)
	require.Empty(t, st.assets)
}

func TestEnsureLabIdempotent(t *testing.T) {
	st := &fakeStore{
		rules:  []domain.ScopeRule{urlRule("http://lab:3000")},
		assets: []domain.Asset{{ID: "existing", EngagementID: "eng-1", Kind: domain.AssetHost, Name: "lab", Hostname: "lab", Status: "verified"}},
	}
	err := EnsureLabTargetsVerified(context.Background(), st, testDeps(lookupStatic("172.31.240.10")), labEng())
	require.NoError(t, err)
	require.Len(t, st.assets, 1, "an already-verified host must not be duplicated")
}

func TestEnsureLabUnresolvableCreatesHostnameOnly(t *testing.T) {
	st := &fakeStore{rules: []domain.ScopeRule{urlRule("http://lab:3000")}}
	lookup := func(ctx context.Context, host string) ([]net.IP, error) {
		return nil, errors.New("no such host")
	}
	err := EnsureLabTargetsVerified(context.Background(), st, testDeps(lookup), labEng())
	require.NoError(t, err)
	require.Len(t, st.assets, 1)
	require.Equal(t, "lab", st.assets[0].Hostname)
	require.Empty(t, st.assets[0].IP)
}
