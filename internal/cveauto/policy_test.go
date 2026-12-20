package cveauto

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestSourcePolicyRegistry(t *testing.T) {
	require.Equal(t, "cveorg", SourceCVEOrg)
	require.Equal(t, "nvd", SourceNVD)
	require.Equal(t, "ghsa", SourceGHSA)
	require.Equal(t, "kev", SourceKEV)
	require.Equal(t, "epss", SourceEPSS)
	require.Equal(t, "vendor", SourceVendor)
	require.Equal(t, "cve_evidence_v1", EvidencePolicyVersion)
	require.Equal(t, 20, MaxEvidencePerCVE)
	require.Equal(t, 8, MaxVendorEvidence)
	require.Equal(t, 16*1024, MaxEvidenceTextBytes)
	require.Equal(t, 64*1024, MaxEvidenceBundleBytes)
	require.Equal(t, 24*1024, MaxEvidenceMetadataBytes)
	require.EqualValues(t, 2<<20, MaxEvidenceRawBytes)
	require.Equal(t, 168*time.Hour, DefaultEvidenceTTL)

	for _, key := range []string{SourceCVEOrg, SourceNVD, SourceGHSA, SourceKEV, SourceEPSS, SourceVendor} {
		p, ok := SourcePolicyFor(key)
		require.True(t, ok, "missing policy %s", key)
		require.Equal(t, key, p.Key)
		require.NotEmpty(t, p.Adapter)
		require.Greater(t, p.MaxPerCVE, 0)
		require.NotEmpty(t, p.TextMediaTypes)
		require.False(t, p.AllowExploitURLs, "exploit URLs must never be auto-fetched")
		require.Equal(t, DefaultEvidenceTTL, p.TTL)
	}
	cveorg, _ := SourcePolicyFor(SourceCVEOrg)
	nvd, _ := SourcePolicyFor(SourceNVD)
	ghsa, _ := SourcePolicyFor(SourceGHSA)
	kev, _ := SourcePolicyFor(SourceKEV)
	epss, _ := SourcePolicyFor(SourceEPSS)
	vendor, _ := SourcePolicyFor(SourceVendor)
	require.True(t, cveorg.Primary)
	require.True(t, nvd.Primary)
	require.False(t, ghsa.Primary)
	require.False(t, kev.Primary)
	require.False(t, epss.Primary)
	require.False(t, vendor.Primary)
	require.Equal(t, MaxVendorEvidence, vendor.MaxPerCVE)
	_, ok := SourcePolicyFor("osv")
	require.False(t, ok, "OSV is excluded in v1")
	policies := SourcePolicies()
	require.Len(t, policies, 6)
	for _, p := range policies {
		require.NotEqual(t, "osv", p.Key)
	}
}

func TestNormalizeFetchURL(t *testing.T) {
	valid, hash, err := NormalizeFetchURL("HTTPS://Vendor.Example:443/advisory?token=supersecret&id=42&api_key=k123&session_id=s9#frag")
	require.NoError(t, err)
	require.Equal(t, "https://vendor.example/advisory?id=42", valid)
	require.NotContains(t, valid, "supersecret")
	require.NotContains(t, valid, "token")
	require.NotContains(t, valid, "k123")
	require.NotContains(t, valid, "session_id")
	require.NotContains(t, valid, "frag")
	sum := sha256.Sum256([]byte(valid))
	require.Equal(t, hex.EncodeToString(sum[:]), hash)
	require.Len(t, hash, 64)

	// Different sensitive query values normalize to the same display URL/hash.
	valid2, hash2, err := NormalizeFetchURL("https://vendor.example/advisory?id=42&token=other")
	require.NoError(t, err)
	require.Equal(t, valid, valid2)
	require.Equal(t, hash, hash2)

	valid3, hash3, err := NormalizeFetchURL("https://VENDOR.example./advisory?id=42")
	require.NoError(t, err)
	require.Equal(t, "https://vendor.example/advisory?id=42", valid3)
	require.Equal(t, hash, hash3)

	tooLong := "https://vendor.example/" + strings.Repeat("a", 2000)
	_, _, err = NormalizeFetchURL(tooLong)
	require.Error(t, err)

	reject := []string{
		"",
		" http://vendor.example/a",
		"http://vendor.example/a",
		"https://user:pass@vendor.example/a",
		"https://vendor.example:8443/a",
		"https://vendor.example:0/a",
		"https://vendor.example:99999/a",
		"https://127.0.0.1/a",
		"https://169.254.169.254/latest/meta-data",
		"https://[::1]/a",
		"https:///missing-host",
		"ftp://vendor.example/a",
		"javascript:alert(1)",
		"https://vendor.example/a\nb",
		"https://bad!host/a",
	}
	for _, raw := range reject {
		_, _, err := NormalizeFetchURL(raw)
		require.Error(t, err, "expected reject for %q", raw)
	}
}

func TestHostLimiterRegistryIndependenceAndEnforcement(t *testing.T) {
	ctx := context.Background()
	clk := &testClock{t: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	reg := NewHostLimiterRegistry(clk.Now)

	la, err := reg.limiterFor("host-a.example")
	require.NoError(t, err)
	lb, err := reg.limiterFor("host-b.example")
	require.NoError(t, err)
	require.NotSame(t, la, lb, "each host must own an independent limiter")
	_, rpm, burst, conc := la.EffectiveRule("host-a.example")
	require.Equal(t, 60, rpm)
	require.Equal(t, 2, burst)
	require.Equal(t, 1, conc)

	// Burst 2 on host A is independent from host B.
	for i := 0; i < 2; i++ {
		rel, err := reg.Acquire(ctx, "run-1", "Host-A.Example.")
		require.NoError(t, err)
		rel()
		relB, err := reg.Acquire(ctx, "run-1", "host-b.example")
		require.NoError(t, err)
		relB()
	}

	// Third request on host A waits for refill; short context cancellation
	// proves the limiter is enforced rather than sharing B's fresh bucket.
	shortCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	_, err = reg.Acquire(shortCtx, "run-1", "host-a.example")
	require.Error(t, err)

	// Refill at 60 rpm: one second yields one token.
	clk.Advance(time.Second)
	rel, err := reg.Acquire(ctx, "run-1", "host-a.example")
	require.NoError(t, err)
	rel()

	// max concurrent 1 on a fresh host; another host is unaffected.
	relFirst, err := reg.Acquire(ctx, "run-1", "conc.example")
	require.NoError(t, err)
	defer relFirst()
	shortCtx2, cancel2 := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel2()
	_, err = reg.Acquire(shortCtx2, "run-1", "conc.example")
	require.Error(t, err)
	relOther, err := reg.Acquire(ctx, "run-1", "other.example")
	require.NoError(t, err)
	relOther()

	_, err = reg.Acquire(ctx, "run-1", "")
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrEvidenceInvalid) || strings.Contains(err.Error(), "host"))
}
