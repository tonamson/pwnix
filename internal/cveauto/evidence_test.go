package cveauto

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/kb"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakeAdapter struct {
	mu          sync.Mutex
	calls       map[string]int
	epssArgs    [][]string
	cveListArgs [][]string
	nvdQueries  []intel.NVDQuery
	ghsaQueries []intel.GHSAQuery

	cveListFn func(ctx context.Context, ids []string) ([]intel.CVERecord, error)
	nvdFn     func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error)
	ghsaFn    func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error)
	kevFn     func(ctx context.Context) ([]intel.KEVEntry, error)
	epssFn    func(ctx context.Context, ids []string) ([]intel.EPSSEntry, error)
	osvFn     func(ctx context.Context, ecosystem, pkg, version string) ([]intel.CVERecord, error)
}

func newFakeAdapter() *fakeAdapter {
	return &fakeAdapter{calls: map[string]int{}}
}

func (f *fakeAdapter) bump(name string) {
	f.mu.Lock()
	f.calls[name]++
	f.mu.Unlock()
}

func (f *fakeAdapter) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[name]
}

func (f *fakeAdapter) setCVEListFn(fn func(context.Context, []string) ([]intel.CVERecord, error)) {
	f.mu.Lock()
	f.cveListFn = fn
	f.mu.Unlock()
}

func (f *fakeAdapter) setNVDFn(fn func(context.Context, intel.NVDQuery, string) ([]intel.CVERecord, int, error)) {
	f.mu.Lock()
	f.nvdFn = fn
	f.mu.Unlock()
}

func (f *fakeAdapter) setGHSAFn(fn func(context.Context, intel.GHSAQuery, string) ([]intel.CVERecord, error)) {
	f.mu.Lock()
	f.ghsaFn = fn
	f.mu.Unlock()
}

func (f *fakeAdapter) setKEVFn(fn func(context.Context) ([]intel.KEVEntry, error)) {
	f.mu.Lock()
	f.kevFn = fn
	f.mu.Unlock()
}

func (f *fakeAdapter) setEPSSFn(fn func(context.Context, []string) ([]intel.EPSSEntry, error)) {
	f.mu.Lock()
	f.epssFn = fn
	f.mu.Unlock()
}

func (f *fakeAdapter) SearchNVD(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
	f.bump("SearchNVD")
	f.mu.Lock()
	f.nvdQueries = append(f.nvdQueries, q)
	fn := f.nvdFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, q, apiKey)
	}
	rec := intel.CVERecord{CVEID: strings.ToUpper(q.CVEID), ID: strings.ToUpper(q.CVEID), Description: "NVD description for " + q.CVEID, Source: "nvd", LicenseNote: "NVD public domain"}
	return []intel.CVERecord{rec}, 1, nil
}

func (f *fakeAdapter) GetNVDBatch(ctx context.Context, cveIDs []string, apiKey string) ([]intel.CVERecord, error) {
	f.bump("GetNVDBatch")
	return nil, nil
}

func (f *fakeAdapter) GetCVEs(ctx context.Context, cveIDs []string) ([]intel.CVERecord, error) {
	f.bump("GetCVEs")
	f.mu.Lock()
	f.cveListArgs = append(f.cveListArgs, append([]string(nil), cveIDs...))
	fn := f.cveListFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cveIDs)
	}
	out := make([]intel.CVERecord, 0, len(cveIDs))
	for _, id := range cveIDs {
		out = append(out, intel.CVERecord{CVEID: strings.ToUpper(id), ID: strings.ToUpper(id), Description: "CVE List description for " + id, Source: "cvelistv5", LicenseNote: "CVE List terms"})
	}
	return out, nil
}

func (f *fakeAdapter) QueryOSV(ctx context.Context, ecosystem, packageName, version string) ([]intel.CVERecord, error) {
	f.bump("QueryOSV")
	f.mu.Lock()
	fn := f.osvFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, ecosystem, packageName, version)
	}
	return nil, nil
}

func (f *fakeAdapter) SearchGHSA(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error) {
	f.bump("SearchGHSA")
	f.mu.Lock()
	f.ghsaQueries = append(f.ghsaQueries, q)
	fn := f.ghsaFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, q, token)
	}
	return []intel.CVERecord{}, nil
}

func (f *fakeAdapter) FetchKEV(ctx context.Context) ([]intel.KEVEntry, error) {
	f.bump("FetchKEV")
	f.mu.Lock()
	fn := f.kevFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return []intel.KEVEntry{}, nil
}

func (f *fakeAdapter) FetchEPSSBatch(ctx context.Context, cveIDs []string) ([]intel.EPSSEntry, error) {
	f.bump("FetchEPSSBatch")
	f.mu.Lock()
	f.epssArgs = append(f.epssArgs, append([]string(nil), cveIDs...))
	fn := f.epssFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cveIDs)
	}
	return []intel.EPSSEntry{}, nil
}

func (f *fakeAdapter) SearchExploitDB(ctx context.Context, q intel.ExploitDBQuery) ([]intel.ExploitRef, error) {
	f.bump("SearchExploitDB")
	return nil, nil
}

type fakeResolver struct {
	mu    sync.Mutex
	ips   map[string][]net.IPAddr
	calls map[string]int
}

func (r *fakeResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.calls == nil {
		r.calls = map[string]int{}
	}
	r.calls[host]++
	if addrs, ok := r.ips[host]; ok {
		return addrs, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (r *fakeResolver) callCount(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

type cveAutoTestEnv struct {
	t          *testing.T
	ctx        context.Context
	st         *store.Store
	arts       *artifacts.Store
	kbSvc      *kb.Service
	intelSvc   *intel.Service
	client     *intel.Client
	adapter    *fakeAdapter
	fetcher    *Fetcher
	allowHosts []string

	clockMu sync.Mutex
	now     time.Time
}

func newCveAutoTestEnv(t *testing.T) *cveAutoTestEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	env := &cveAutoTestEnv{
		t:          t,
		ctx:        ctx,
		st:         st,
		now:        time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC),
		allowHosts: []string{"vendor.example", "vendor2.example"},
	}
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: env.nowFn}
	env.arts = arts
	env.kbSvc = kb.NewService(st, arts, env.nowFn)
	env.client = &intel.Client{Now: env.nowFn}
	env.intelSvc = intel.NewService(st, nil, env.client, env.nowFn)
	env.adapter = newFakeAdapter()
	env.intelSvc.Providers = map[domain.IntelProviderKind]intel.Adapter{
		domain.IntelProviderKind("cvelistv5"): env.adapter,
		domain.IntelProviderNVD:               env.adapter,
		domain.IntelProviderGitHub:            env.adapter,
		domain.IntelProviderKEV:               env.adapter,
		domain.IntelProviderEPSS:              env.adapter,
		domain.IntelProviderOSV:               env.adapter,
	}
	env.fetcher = &Fetcher{
		Intel:             env.intelSvc,
		Client:            env.client,
		Store:             st,
		KB:                env.kbSvc,
		Artifacts:         arts,
		Redactor:          vault.NewRedactor(),
		Now:               env.nowFn,
		HostLimiters:      NewHostLimiterRegistry(env.nowFn),
		Allowlist:         func(context.Context) ([]string, error) { return append([]string(nil), env.allowHosts...), nil },
		AllowHTTPTestOnly: false,
	}
	return env
}

func (e *cveAutoTestEnv) nowFn() time.Time {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	return e.now
}

func (e *cveAutoTestEnv) advance(d time.Duration) {
	e.clockMu.Lock()
	e.now = e.now.Add(d)
	e.clockMu.Unlock()
}

func (e *cveAutoTestEnv) seedCVE(cveID string) {
	e.t.Helper()
	now := e.nowFn()
	_, err := e.st.UpsertKBCVE(e.ctx, domain.KBCVE{
		ID:                    "kb_" + cveID,
		CVEID:                 cveID,
		Title:                 "Title " + cveID,
		Summary:               "Summary " + cveID,
		Description:           "Description " + cveID,
		Severity:              "HIGH",
		CVSSScore:             7.5,
		Status:                domain.KBStatusReady,
		Confidence:            0.9,
		ContentHash:           "h_" + cveID,
		PublishedAt:           now.Add(-48 * time.Hour),
		UpdatedAt:             now.Add(-time.Hour),
		LastCheckedAt:         now,
		CreatedAt:             now.Add(-48 * time.Hour),
		TagsJSON:              `["rce"]`,
		PrerequisitesJSON:     `[]`,
		ExploitationStepsJSON: `[]`,
		ReferencesJSON:        `[]`,
		SourcePrimary:         "nvd",
	})
	require.NoError(e.t, err)
}

func (e *cveAutoTestEnv) enableLoopbackVendor() {
	e.t.Helper()
	e.client.AllowHTTP = true
	e.client.AllowPrivateHosts = []string{"127.0.0.1", "::1", "localhost"}
	e.allowHosts = appendUniqueStrings(e.allowHosts, "127.0.0.1", "::1", "localhost")
	e.fetcher.AllowHTTPTestOnly = true
}

func (e *cveAutoTestEnv) setNVDReferences(refs ...string) {
	e.t.Helper()
	e.adapter.setNVDFn(func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		rec := intel.CVERecord{
			CVEID:       strings.ToUpper(q.CVEID),
			ID:          strings.ToUpper(q.CVEID),
			Description: "NVD description for " + q.CVEID,
			Source:      "nvd",
			LicenseNote: "NVD public domain",
			References:  append([]string(nil), refs...),
		}
		return []intel.CVERecord{rec}, 1, nil
	})
}

func appendUniqueStrings(in []string, add ...string) []string {
	seen := map[string]bool{}
	for _, v := range in {
		seen[v] = true
	}
	for _, v := range add {
		if !seen[v] {
			seen[v] = true
			in = append(in, v)
		}
	}
	return in
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func warningMatches(ws []domain.AutoWarning, code domain.AutoWarningCode, source string) bool {
	for _, w := range ws {
		if w.Code == code && (source == "" || w.SourceKey == source) {
			return true
		}
	}
	return false
}

func evidenceBySource(ev []domain.AutoEvidence) map[string][]domain.AutoEvidence {
	out := map[string][]domain.AutoEvidence{}
	for _, e := range ev {
		out[e.SourceKey] = append(out[e.SourceKey], e)
	}
	return out
}

func decodeWarnings(t *testing.T, raw string) []domain.AutoWarning {
	t.Helper()
	var ws []domain.AutoWarning
	require.NoError(t, json.Unmarshal([]byte(raw), &ws))
	for _, w := range ws {
		require.NoError(t, w.Validate())
	}
	return ws
}

func TestCollectBasicStructuredSourcesAndRawHash(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cveID := "CVE-2026-4242"
	env.seedCVE(cveID)

	secret := "tokensecret12345"
	cveRec := intel.CVERecord{
		CVEID:       cveID,
		ID:          cveID,
		Description: "CVE.org record for " + cveID,
		Source:      "cvelistv5",
		LicenseNote: "CVE license",
	}
	nvdRec := intel.CVERecord{
		CVEID:       cveID,
		ID:          cveID,
		Description: "NVD advisory token=" + secret,
		CVSSScore:   8.1,
		Severity:    "HIGH",
		Source:      "nvd",
		LicenseNote: "NVD public domain",
	}
	env.adapter.setCVEListFn(func(ctx context.Context, ids []string) ([]intel.CVERecord, error) {
		return []intel.CVERecord{cveRec}, nil
	})
	env.adapter.setNVDFn(func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{nvdRec}, 1, nil
	})
	env.adapter.setGHSAFn(func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error) {
		return []intel.CVERecord{{
			CVEID:       cveID,
			ID:          "GHSA-aaaa-bbbb-cccc",
			Description: "GHSA advisory for " + cveID,
			Source:      "github_advisory",
			LicenseNote: "CC BY 4.0",
		}}, nil
	})
	env.adapter.setKEVFn(func(ctx context.Context) ([]intel.KEVEntry, error) {
		return []intel.KEVEntry{{CVEID: cveID, Vendor: "vendor", Product: "product", DateAdded: "2026-12-01", Name: "KEV entry"}}, nil
	})
	env.adapter.setEPSSFn(func(ctx context.Context, ids []string) ([]intel.EPSSEntry, error) {
		return nil, errors.New("epss unavailable")
	})

	bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{Trigger: domain.DistillTriggerManual})
	require.NoError(t, err)
	require.Equal(t, cveID, bundle.CVEID)
	require.NotEmpty(t, bundle.CVEData)
	require.NotEmpty(t, bundle.ManifestHash)
	require.Equal(t, bundle.CollectedAt, env.nowFn())
	require.Greater(t, bundle.FetchedCount, 0)
	require.Equal(t, 0, bundle.CachedCount)
	require.Equal(t, 0, bundle.StaleCount)
	require.Equal(t, 0, env.adapter.count("QueryOSV"), "OSV excluded v1")
	require.Equal(t, 0, env.adapter.count("GetNVDBatch"))
	require.Equal(t, 0, env.adapter.count("SearchExploitDB"))
	require.Greater(t, env.adapter.count("GetCVEs"), 0, "cveorg must use Service.FetchCVEs")
	require.Greater(t, env.adapter.count("SearchNVD"), 0, "nvd must use Service.NVDWindow")
	require.Greater(t, env.adapter.count("SearchGHSA"), 0, "ghsa must use Service.GHSAAdvisories")
	require.Greater(t, env.adapter.count("FetchKEV"), 0, "kev must use Service.KEVCatalog")
	require.Greater(t, env.adapter.count("FetchEPSSBatch"), 0, "epss must use Service.EPSSBatch")
	require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningSourceUnavailable, SourceEPSS), "EPSS failure warning: %+v", bundle.Warnings)

	rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	require.Equal(t, len(rows), bundle.FetchedCount)
	bySrc := evidenceBySource(rows)
	require.Len(t, bySrc[SourceCVEOrg], 1)
	require.Len(t, bySrc[SourceNVD], 1)
	require.Len(t, bySrc[SourceGHSA], 1)
	require.Len(t, bySrc[SourceKEV], 1)

	// No raw response body persisted from structured sources; intel_cache holds
	// normalized structured payloads.
	var cacheRows int
	require.NoError(t, env.st.DB().QueryRow(`SELECT COUNT(*) FROM intel_cache`).Scan(&cacheRows))
	require.Greater(t, cacheRows, 0)

	// structured raw_sha256 = sha256(canonical normalized record JSON before
	// sanitization); text_sha256 = artifact content hash of sanitized text.
	canonicalNVD, err := json.Marshal([]intel.CVERecord{nvdRec})
	require.NoError(t, err)
	nvdRow := bySrc[SourceNVD][0]
	require.Equal(t, sha256HexString(string(canonicalNVD)), nvdRow.RawSHA256)
	art, err := env.st.GetArtifact(env.ctx, nvdRow.ArtifactID)
	require.NoError(t, err)
	require.Equal(t, art.SHA256, nvdRow.TextSHA256)
	require.Equal(t, domain.ArtifactUntrusted, art.Trust)
	require.Equal(t, "cve_auto:"+cveID+":nvd:"+nvdRow.URLHash, art.Provenance)
	artData, _, err := env.arts.Read(env.ctx, nvdRow.ArtifactID, 0)
	require.NoError(t, err)
	require.NotContains(t, string(artData), secret)
	require.Contains(t, string(artData), "[REDACTED]")
	require.Equal(t, len(artData), nvdRow.TextBytes)
	require.NotEqual(t, nvdRow.RawSHA256, nvdRow.TextSHA256, "redaction changes sanitized text hash")
	require.True(t, nvdRow.Truncated == false)
	require.False(t, nvdRow.Stale)
	require.Equal(t, 200, nvdRow.HTTPStatus)

	// Manifest matches selected evidence rows sorted canonically.
	kbHash := sha256HexString(bundle.CVEData)
	expectedManifest, err := ComputeEvidenceManifestHash(cveID, kbHash, rows, "", "")
	require.NoError(t, err)
	require.Equal(t, expectedManifest, bundle.ManifestHash)

	// Evidence bundle items carry artifact metadata and redacted text.
	require.Len(t, bundle.Evidence, len(rows))
	require.Len(t, bundle.EvidenceIDs, len(rows))
	for _, item := range bundle.Evidence {
		require.NotEmpty(t, item.ArtifactID)
		require.NotEmpty(t, item.SHA256)
		require.NotEmpty(t, item.RawSHA256)
		require.NotContains(t, item.Text, secret)
		require.Contains(t, bundle.EvidenceIDs, item.ID)
	}
	for _, row := range rows {
		_ = decodeWarnings(t, row.WarningsJSON)
		require.NoError(t, row.Validate())
	}
}

func TestStructuredSourceIsolationAndPrimaryFailure(t *testing.T) {
	t.Run("EPSS failure does not abort primary collection", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-5001"
		env.seedCVE(cveID)
		env.adapter.setEPSSFn(func(ctx context.Context, ids []string) ([]intel.EPSSEntry, error) {
			return nil, errors.New("epss down")
		})
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningSourceUnavailable, SourceEPSS))
		require.Equal(t, 1, env.adapter.count("FetchEPSSBatch"), "optional failure must not spin")
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		bySrc := evidenceBySource(rows)
		require.NotEmpty(t, bySrc[SourceCVEOrg])
		require.NotEmpty(t, bySrc[SourceNVD])
	})

	t.Run("KEV 403 and GHSA rate limit are isolated warnings", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-5002"
		env.seedCVE(cveID)
		env.adapter.setKEVFn(func(ctx context.Context) ([]intel.KEVEntry, error) {
			return nil, &intel.HTTPError{StatusCode: http.StatusForbidden, URL: "https://www.cisa.gov/kev"}
		})
		env.adapter.setGHSAFn(func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error) {
			return nil, &intel.HTTPError{StatusCode: http.StatusTooManyRequests, RetryAfter: time.Hour, URL: "https://api.github.com/advisories"}
		})
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningHTTPStatus, SourceKEV), "%+v", bundle.Warnings)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningRateLimited, SourceGHSA), "%+v", bundle.Warnings)
		require.Equal(t, 1, env.adapter.count("FetchKEV"))
		require.Equal(t, 1, env.adapter.count("SearchGHSA"))
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		bySrc := evidenceBySource(rows)
		require.NotEmpty(t, bySrc[SourceCVEOrg])
		require.NotEmpty(t, bySrc[SourceNVD])
		require.Empty(t, bySrc[SourceKEV])
		require.Empty(t, bySrc[SourceGHSA])
	})

	t.Run("disabled optional source warning", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-5003"
		env.seedCVE(cveID)
		env.adapter.setGHSAFn(func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error) {
			return nil, fmt.Errorf("%w: github", intel.ErrSourceDisabled)
		})
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningSourceDisabled, SourceGHSA))
	})

	t.Run("primary sources unavailable fails closed without model or evidence", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-5004"
		env.seedCVE(cveID)
		env.adapter.setCVEListFn(func(ctx context.Context, ids []string) ([]intel.CVERecord, error) {
			return nil, errors.New("cve list down")
		})
		env.adapter.setNVDFn(func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
			return nil, 0, &intel.HTTPError{StatusCode: http.StatusForbidden}
		})
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.Error(t, err)
		require.ErrorIs(t, err, ErrPrimarySourceUnavailable)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningSourceUnavailable, SourceCVEOrg))
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningHTTPStatus, SourceNVD))
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		require.Empty(t, rows)
		require.Equal(t, 0, env.adapter.count("FetchEPSSBatch"), "optional sources not fetched when no fresh primary")
		require.Equal(t, 0, env.adapter.count("FetchKEV"))
	})
}

func TestNilRedactorFailsClosed(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cveID := "CVE-2026-5100"
	env.seedCVE(cveID)
	env.fetcher.Redactor = nil
	_, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrEvidenceInvalid)
	require.Equal(t, 0, env.adapter.count("GetCVEs"))
	require.Equal(t, 0, env.adapter.count("SearchNVD"))
	rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	require.Empty(t, rows)

	_, err = env.fetcher.CollectBatch(env.ctx, []string{cveID}, FetchOptions{})
	require.Error(t, err)
	require.Equal(t, 0, env.adapter.count("GetCVEs"))
}

func TestVendorSSRFAllowlistAndRedirectGuards(t *testing.T) {
	t.Run("private and metadata resolutions are blocked before any request", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			host string
			ip   string
		}{
			{"loopback", "vendor.example", "127.0.0.1"},
			{"metadata", "metadata.example", "169.254.169.254"},
			{"rfc1918", "vendor2.example", "10.0.0.8"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := newCveAutoTestEnv(t)
				cveID := "CVE-2026-5201"
				env.seedCVE(cveID)
				env.allowHosts = appendUniqueStrings(env.allowHosts, tc.host)
				env.setNVDReferences("https://" + tc.host + "/advisory")
				res := &fakeResolver{ips: map[string][]net.IPAddr{tc.host: {{IP: net.ParseIP(tc.ip)}}}}
				env.client.Resolver = res
				bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
				require.NoError(t, err)
				require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningBlocked, SourceVendor), "%+v", bundle.Warnings)
				require.Equal(t, 1, res.callCount(tc.host))
				rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
				require.NoError(t, err)
				require.Empty(t, evidenceBySource(rows)[SourceVendor])
			})
		}
	})

	t.Run("allowlist rejection does not resolve or fetch", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-5202"
		env.seedCVE(cveID)
		env.setNVDReferences("https://unlisted.example/advisory")
		res := &fakeResolver{ips: map[string][]net.IPAddr{"unlisted.example": {{IP: net.ParseIP("93.184.216.34")}}}}
		env.client.Resolver = res
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningSkippedUnallowlisted, SourceVendor))
		require.Equal(t, 0, res.callCount("unlisted.example"))
	})

	t.Run("redirect to metadata/private host is blocked", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-5203"
		env.seedCVE(cveID)
		env.enableLoopbackVendor()
		env.allowHosts = appendUniqueStrings(env.allowHosts, "metadata.example")
		var metadataHits int
		metadataSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			metadataHits++
			_, _ = w.Write([]byte("secret metadata"))
		}))
		defer metadataSrv.Close()
		metadataURL, err := url.Parse(metadataSrv.URL)
		require.NoError(t, err)
		metadataURL.Host = net.JoinHostPort("metadata.example", metadataURL.Port())
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, metadataURL.String()+"/latest/meta-data", http.StatusFound)
		}))
		defer front.Close()
		env.setNVDReferences(front.URL + "/start")
		res := &fakeResolver{ips: map[string][]net.IPAddr{"metadata.example": {{IP: net.ParseIP("169.254.169.254")}}}}
		env.client.Resolver = res
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningBlocked, SourceVendor), "%+v", bundle.Warnings)
		require.Equal(t, 0, metadataHits)
	})

	t.Run("DNS resolution happens once and dial uses validated IP", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-5204"
		env.seedCVE(cveID)
		env.enableLoopbackVendor()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><head><title>Local Advisory</title></head><body>Advisory text</body></html>"))
		}))
		defer srv.Close()
		u, err := url.Parse(srv.URL)
		require.NoError(t, err)
		target := "http://" + net.JoinHostPort("localhost", u.Port()) + "/advisory"
		res := &fakeResolver{ips: map[string][]net.IPAddr{"localhost": {{IP: net.ParseIP("127.0.0.1")}}}}
		env.client.Resolver = res
		env.setNVDReferences(target)
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.Equal(t, 1, res.callCount("localhost"), "resolver must only be called before dialing validated IP")
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		require.Len(t, evidenceBySource(rows)[SourceVendor], 1)
		require.False(t, warningMatches(bundle.Warnings, domain.AutoWarningBlocked, SourceVendor))
	})
}

func TestVendorLoopbackHatchAndProductionDefaults(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cveID := "CVE-2026-5301"
	env.seedCVE(cveID)

	secretHeader := "vendor-header-secret-123456"
	secretQuery := "querysecret999"
	var hits int
	var gotQuery string
	var rawBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Vendor-Secret", secretHeader)
		rawBody = []byte("<html><head><title>Vendor Advisory</title></head><body><script>evil()</script><p>Vulnerability details token=bodysecret123456 query=" + r.URL.RawQuery + " and text.</p></body></html>")
		_, _ = w.Write(rawBody)
	}))
	defer srv.Close()
	fullURL := srv.URL + "/advisory?token=" + secretQuery + "&id=7&api_key=keysecret777&session_id=sesssecret555"
	env.setNVDReferences(fullURL)

	// Production default: hatch false rejects loopback http/random-port URL.
	bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
	require.NoError(t, err)
	require.Equal(t, 0, hits)
	require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningBlocked, SourceVendor), "%+v", bundle.Warnings)

	// Even with test client flags, hatch false keeps production URL rules.
	env.client.AllowHTTP = true
	env.client.AllowPrivateHosts = []string{"127.0.0.1"}
	env.allowHosts = appendUniqueStrings(env.allowHosts, "127.0.0.1")
	_, err = env.fetcher.Collect(env.ctx, cveID, FetchOptions{Force: true})
	require.NoError(t, err)
	require.Equal(t, 0, hits)

	// Test hatch reaches the random loopback port.
	env.fetcher.AllowHTTPTestOnly = true
	bundle, err = env.fetcher.Collect(env.ctx, cveID, FetchOptions{Force: true})
	require.NoError(t, err)
	require.Equal(t, 1, hits)
	require.Equal(t, "token="+secretQuery+"&id=7&api_key=keysecret777&session_id=sesssecret555", gotQuery)
	require.False(t, warningMatches(bundle.Warnings, domain.AutoWarningBlocked, SourceVendor), "%+v", bundle.Warnings)

	rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	vendorRows := evidenceBySource(rows)[SourceVendor]
	require.Len(t, vendorRows, 1)
	row := vendorRows[0]
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	displayHost := "http://" + net.JoinHostPort("127.0.0.1", u.Port()) + "/advisory?id=7"
	require.Equal(t, displayHost, row.URL)
	require.Equal(t, sha256HexString(row.URL), row.URLHash)
	require.Equal(t, "Vendor Advisory", row.Title)
	require.Equal(t, "text/html; charset=utf-8", row.MediaType)
	require.Equal(t, sha256HexString(string(rawBody)), row.RawSHA256)
	require.NotEqual(t, row.RawSHA256, row.TextSHA256)

	// Raw vendor body/headers never stored; extracted text redacted.
	art, err := env.st.GetArtifact(env.ctx, row.ArtifactID)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactUntrusted, art.Trust)
	require.Equal(t, "cve_auto:"+cveID+":vendor:"+row.URLHash, art.Provenance)
	artData, _, err := env.arts.Read(env.ctx, row.ArtifactID, 0)
	require.NoError(t, err)
	text := string(artData)
	require.Contains(t, text, "Vulnerability details")
	require.NotContains(t, text, "<script>")
	require.NotContains(t, text, "evil()")
	require.NotContains(t, text, "bodysecret123456")
	require.Contains(t, text, "[REDACTED]")
	require.NotContains(t, text, secretHeader)
	require.NotContains(t, text, string(rawBody))
	require.Equal(t, sha256HexString(text), row.TextSHA256)
	require.Equal(t, len(artData), row.TextBytes)
	for _, secret := range []string{secretQuery, "keysecret777", "sesssecret555", secretHeader} {
		require.NotContains(t, row.URL, secret)
		require.NotContains(t, row.ProvenanceJSON, secret)
		require.NotContains(t, row.WarningsJSON, secret)
		require.NotContains(t, bundle.CVEData, secret)
	}
	for _, item := range bundle.Evidence {
		require.NotContains(t, item.URL, secretQuery)
		require.NotContains(t, item.URL, "keysecret777")
		require.NotContains(t, item.URL, "sesssecret555")
		for _, secret := range []string{secretQuery, "keysecret777", "sesssecret555"} {
			require.NotContains(t, item.Text, secret)
		}
	}

	// Production vendor client copy enables AllowedPorts{443} and never
	// mutates the caller's client.
	prod := env.fetcher.vendorClient(normalizedFetch{})
	require.Equal(t, []int{443}, prod.AllowedPorts)
	require.Equal(t, MaxEvidenceRawBytes, prod.MaxBytes)
	require.Equal(t, 3, prod.MaxRedirects)
	require.Nil(t, env.client.AllowedPorts, "original client must not be mutated")
	halt := env.fetcher.vendorClient(normalizedFetch{loopbackHatch: true})
	require.Nil(t, halt.AllowedPorts)

	// Non-loopback hosts cannot use the hatch even with AllowHTTP test client.
	env2 := newCveAutoTestEnv(t)
	cve2 := "CVE-2026-5302"
	env2.seedCVE(cve2)
	env2.allowHosts = appendUniqueStrings(env2.allowHosts, "vendor.example")
	env2.client.AllowHTTP = true
	env2.client.AllowPrivateHosts = []string{"vendor.example"}
	env2.fetcher.AllowHTTPTestOnly = true
	var nonLoopHits int
	nonLoop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonLoopHits++
		_, _ = w.Write([]byte("should not be reached"))
	}))
	defer nonLoop.Close()
	vu, err := url.Parse(nonLoop.URL)
	require.NoError(t, err)
	ref := "http://" + net.JoinHostPort("vendor.example", vu.Port()) + "/advisory"
	env2.setNVDReferences(ref)
	env2.client.Resolver = &fakeResolver{ips: map[string][]net.IPAddr{"vendor.example": {{IP: net.ParseIP("127.0.0.1")}}}}
	bundle2, err := env2.fetcher.Collect(env2.ctx, cve2, FetchOptions{})
	require.NoError(t, err)
	require.Equal(t, 0, nonLoopHits, "non-loopback host must not use the loopback hatch")
	require.True(t, warningMatches(bundle2.Warnings, domain.AutoWarningBlocked, SourceVendor), "%+v", bundle2.Warnings)
}

func TestVendorMediaRejectsCapsTruncationAndDedupe(t *testing.T) {
	newVendorEnv := func(t *testing.T, body []byte, headers map[string]string) (*cveAutoTestEnv, string, *int) {
		t.Helper()
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-5401"
		env.seedCVE(cveID)
		env.enableLoopbackVendor()
		var hits int
		var mu sync.Mutex
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits++
			mu.Unlock()
			for k, v := range headers {
				w.Header().Set(k, v)
			}
			_, _ = w.Write(body)
		}))
		t.Cleanup(srv.Close)
		env.setNVDReferences(srv.URL + "/advisory")
		return env, cveID, &hits
	}

	t.Run("magic bytes reject archive pdf and binary", func(t *testing.T) {
		cases := map[string][]byte{
			"zip":          append([]byte("PK\x03\x04"), bytes.Repeat([]byte("a"), 64)...),
			"pdf":          []byte("%PDF-1.7\n1 0 obj\n"),
			"elf":          append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte{0}, 64)...),
			"macho":        append([]byte{0xfe, 0xed, 0xfa, 0xce}, bytes.Repeat([]byte{0}, 64)...),
			"gzip":         append([]byte{0x1f, 0x8b, 0x08, 0x00}, bytes.Repeat([]byte{0}, 64)...),
			"png":          append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{0}, 64)...),
			"binary-nul":   []byte{0x00, 0x01, 0x02, 0xff, 0xfe, 0x80, 0x7f},
			"binary-sniff": bytes.Repeat([]byte{0xff, 0xfe, 0x80, 0x81}, 32),
		}
		for name, body := range cases {
			t.Run(name, func(t *testing.T) {
				env, cveID, hits := newVendorEnv(t, body, map[string]string{"Content-Type": "text/html"})
				bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
				require.NoError(t, err)
				require.Equal(t, 1, *hits)
				require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningSkippedUnsupportedMediaType, SourceVendor), "%+v", bundle.Warnings)
				rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
				require.NoError(t, err)
				require.Empty(t, evidenceBySource(rows)[SourceVendor])
			})
		}
	})

	t.Run("16KiB text truncation with warning", func(t *testing.T) {
		body := []byte("<html><head><title>Long Advisory</title></head><body>" + strings.Repeat("A", 20000) + "</body></html>")
		env, cveID, _ := newVendorEnv(t, body, map[string]string{"Content-Type": "text/html"})
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningTruncated, SourceVendor), "%+v", bundle.Warnings)
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		vendor := evidenceBySource(rows)[SourceVendor]
		require.Len(t, vendor, 1)
		require.True(t, vendor[0].Truncated)
		require.Equal(t, MaxEvidenceTextBytes, vendor[0].TextBytes)
		require.True(t, warningMatches(decodeWarnings(t, vendor[0].WarningsJSON), domain.AutoWarningTruncated, SourceVendor))
		artData, _, err := env.arts.Read(env.ctx, vendor[0].ArtifactID, 0)
		require.NoError(t, err)
		require.Len(t, artData, MaxEvidenceTextBytes)
		require.Greater(t, bundle.TruncatedCount, 0)
		found := false
		for _, item := range bundle.Evidence {
			if item.SourceKey == SourceVendor {
				found = true
				require.True(t, item.Truncated)
				require.Len(t, item.Text, MaxEvidenceTextBytes)
			}
		}
		require.True(t, found)
	})

	t.Run("oversize raw body rejected", func(t *testing.T) {
		env, cveID, hits := newVendorEnv(t, []byte(strings.Repeat("B", 600)), map[string]string{"Content-Type": "text/html"})
		env.fetcher.MaxRawBytes = 128
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.Equal(t, 1, *hits)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningTooLarge, SourceVendor), "%+v", bundle.Warnings)
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		require.Empty(t, evidenceBySource(rows)[SourceVendor])
	})

	t.Run("compressed response is bounded", func(t *testing.T) {
		var compressed bytes.Buffer
		zw := gzip.NewWriter(&compressed)
		_, err := zw.Write(bytes.Repeat([]byte("A"), 3<<20))
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		env, cveID, _ := newVendorEnv(t, compressed.Bytes(), map[string]string{"Content-Type": "text/html", "Content-Encoding": "gzip"})
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningSourceUnavailable, SourceVendor) ||
			warningMatches(bundle.Warnings, domain.AutoWarningTooLarge, SourceVendor), "%+v", bundle.Warnings)
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		require.Empty(t, evidenceBySource(rows)[SourceVendor])
	})

	t.Run("timeout maps to timeout warning", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-5402"
		env.seedCVE(cveID)
		env.enableLoopbackVendor()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(300 * time.Millisecond):
			}
			_, _ = w.Write([]byte("<html><body>late</body></html>"))
		}))
		defer srv.Close()
		env.client.HTTP = &http.Client{Timeout: 30 * time.Millisecond}
		env.setNVDReferences(srv.URL + "/slow")
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningTimeout, SourceVendor), "%+v", bundle.Warnings)
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		require.Empty(t, evidenceBySource(rows)[SourceVendor])
	})

	t.Run("duplicate URL deduped and vendor cap enforced", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-5403"
		env.seedCVE(cveID)
		env.enableLoopbackVendor()
		var mu sync.Mutex
		hits := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits++
			mu.Unlock()
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("Advisory text for " + r.URL.Path))
		}))
		defer srv.Close()
		env.setNVDReferences(srv.URL+"/a", srv.URL+"/a")
		_, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.Equal(t, 1, hits)
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		require.Len(t, evidenceBySource(rows)[SourceVendor], 1)

		env2 := newCveAutoTestEnv(t)
		cve2 := "CVE-2026-5404"
		env2.seedCVE(cve2)
		env2.enableLoopbackVendor()
		env2.fetcher.MaxVendor = 2
		var mu2 sync.Mutex
		hits2 := 0
		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu2.Lock()
			hits2++
			mu2.Unlock()
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("Advisory text for " + r.URL.Path))
		}))
		defer srv2.Close()
		refs := []string{}
		for i := 0; i < 5; i++ {
			refs = append(refs, fmt.Sprintf("%s/a%d", srv2.URL, i))
		}
		env2.setNVDReferences(refs...)
		bundle2, err := env2.fetcher.Collect(env2.ctx, cve2, FetchOptions{})
		require.NoError(t, err)
		require.LessOrEqual(t, hits2, 2)
		rows2, err := env2.st.ListAutoEvidenceByCVE(env2.ctx, cve2)
		require.NoError(t, err)
		require.LessOrEqual(t, len(evidenceBySource(rows2)[SourceVendor]), 2)
		_ = bundle2
	})
}

func TestVendorSkipWarnings(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cveID := "CVE-2026-5501"
	env.seedCVE(cveID)
	env.allowHosts = appendUniqueStrings(env.allowHosts, "vendor.example")
	refs := []string{
		"https://exploit-db.com/exploits/123",
		"https://vendor.example/advisory.pdf",
		"http://vendor.example/advisory",
		"https://user:pass@vendor.example/advisory",
		"https://vendor.example:8443/advisory",
		"https://unlisted.example/advisory",
		"ftp://vendor.example/advisory",
	}
	env.setNVDReferences(refs...)
	res := &fakeResolver{ips: map[string][]net.IPAddr{
		"vendor.example":   {{IP: net.ParseIP("127.0.0.1")}},
		"unlisted.example": {{IP: net.ParseIP("127.0.0.1")}},
	}}
	env.client.Resolver = res
	bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
	require.NoError(t, err)
	require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningSkippedExploitReference, SourceVendor), "%+v", bundle.Warnings)
	require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningSkippedUnsupportedMediaType, SourceVendor), "%+v", bundle.Warnings)
	require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningBlocked, SourceVendor), "%+v", bundle.Warnings)
	require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningSkippedUnallowlisted, SourceVendor), "%+v", bundle.Warnings)
	require.Equal(t, 0, res.callCount("vendor.example"))
	require.Equal(t, 0, res.callCount("unlisted.example"))
	rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	require.Empty(t, evidenceBySource(rows)[SourceVendor])
}

func TestCacheFreshForceStaleFallbackAndContentChange(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cveID := "CVE-2026-5601"
	env.seedCVE(cveID)
	env.enableLoopbackVendor()
	var mu sync.Mutex
	hits := 0
	body := []byte("<html><head><title>Cache Advisory</title></head><body>first version</body></html>")
	failVendor := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		fail := failVendor
		b := append([]byte(nil), body...)
		mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	env.setNVDReferences(srv.URL + "/advisory")

	bundle1, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	require.Len(t, evidenceBySource(rows)[SourceVendor], 1)
	vendorID := evidenceBySource(rows)[SourceVendor][0].ID
	vendorArt := evidenceBySource(rows)[SourceVendor][0].ArtifactID
	oldArtRec, err := env.st.GetArtifact(env.ctx, vendorArt)
	require.NoError(t, err)
	require.Greater(t, bundle1.FetchedCount, 0)
	hitsAfterFirst := hits
	callsAfterFirst := env.adapter.count("GetCVEs")
	nvdCallsAfterFirst := env.adapter.count("SearchNVD")

	// Fresh cache: no network at all.
	bundle2, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.Equal(t, hitsAfterFirst, hits)
	require.Equal(t, callsAfterFirst, env.adapter.count("GetCVEs"))
	require.Equal(t, nvdCallsAfterFirst, env.adapter.count("SearchNVD"))
	require.Greater(t, bundle2.CachedCount, 0)
	require.Equal(t, 0, bundle2.FetchedCount)
	require.Equal(t, bundle1.ManifestHash, bundle2.ManifestHash)

	// Content change with Force immediately bypasses a still-fresh cached row
	// (TTL hour, no clock advance past expiry), invalidates the manifest and
	// preserves evidence ID.
	mu.Lock()
	body = []byte("<html><head><title>Cache Advisory</title></head><body>second version</body></html>")
	mu.Unlock()
	env.fetcher.HostLimiters = NewHostLimiterRegistry(env.nowFn)
	require.True(t, env.nowFn().Before(evidenceBySource(rows)[SourceVendor][0].ExpiresAt), "vendor cache row is still fresh before Force")
	bundle3, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{TTL: time.Hour, Force: true})
	require.NoError(t, err)
	require.Equal(t, hitsAfterFirst+1, hits)
	rows3, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	vendor3 := evidenceBySource(rows3)[SourceVendor]
	require.Len(t, vendor3, 1)
	require.Equal(t, vendorID, vendor3[0].ID, "upsert preserves evidence ID")
	require.NotEqual(t, vendorArt, vendor3[0].ArtifactID, "changed content creates new artifact")
	require.Equal(t, 0, bundle3.CachedCount, "Force must refetch instead of using fresh cache")
	require.Greater(t, bundle3.FetchedCount, 0)
	require.NotEqual(t, bundle1.ManifestHash, bundle3.ManifestHash)
	_, err = env.st.GetArtifact(env.ctx, vendorArt)
	require.ErrorIs(t, err, store.ErrNotFound, "replaced artifact metadata must be cleaned up")
	require.NoFileExists(t, oldArtRec.Path, "replaced unreferenced artifact file must be removed")
	_, err = env.st.GetArtifact(env.ctx, vendor3[0].ArtifactID)
	require.NoError(t, err)

	// Force with unchanged content reuses the same artifact metadata row.
	env.fetcher.HostLimiters = NewHostLimiterRegistry(env.nowFn)
	bundleUnchanged, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{TTL: time.Hour, Force: true})
	require.NoError(t, err)
	require.Equal(t, hitsAfterFirst+2, hits)
	_ = bundleUnchanged
	rowsUnchanged, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	vendorUnchanged := evidenceBySource(rowsUnchanged)[SourceVendor]
	require.Len(t, vendorUnchanged, 1)
	require.Equal(t, vendor3[0].ArtifactID, vendorUnchanged[0].ArtifactID, "unchanged content must preserve artifact metadata")
	_, err = env.st.GetArtifact(env.ctx, vendorUnchanged[0].ArtifactID)
	require.NoError(t, err)

	// Expired cache + fetch failures falls back to stale entry with warning.
	env.advance(2 * time.Hour)
	mu.Lock()
	failVendor = true
	mu.Unlock()
	env.adapter.setNVDFn(func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return nil, 0, errors.New("nvd unavailable")
	})
	beforeCVEOrg := env.adapter.count("GetCVEs")
	bundle4, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.Greater(t, env.adapter.count("GetCVEs"), beforeCVEOrg, "expired entries refetch")
	require.Greater(t, bundle4.StaleCount, 0)
	require.True(t, warningMatches(bundle4.Warnings, domain.AutoWarningStaleCacheFallback, SourceNVD), "%+v", bundle4.Warnings)
	require.True(t, warningMatches(bundle4.Warnings, domain.AutoWarningStaleCacheFallback, SourceVendor), "%+v", bundle4.Warnings)
	rows4, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	bySrc4 := evidenceBySource(rows4)
	require.Len(t, bySrc4[SourceNVD], 1)
	require.True(t, bySrc4[SourceNVD][0].Stale)
	require.Equal(t, vendorID, bySrc4[SourceVendor][0].ID)
	require.True(t, bySrc4[SourceVendor][0].Stale)
	require.False(t, bySrc4[SourceCVEOrg][0].Stale, "cveorg fresh primary satisfies collection")
	for _, item := range bundle4.Evidence {
		if item.SourceKey == SourceNVD || item.SourceKey == SourceVendor {
			require.True(t, item.Stale)
		}
	}

	// If all primaries fail and only stale cache exists, primary is not fresh.
	env.advance(2 * time.Hour)
	env.adapter.setCVEListFn(func(ctx context.Context, ids []string) ([]intel.CVERecord, error) {
		return nil, errors.New("cveorg unavailable")
	})
	_, err = env.fetcher.Collect(env.ctx, cveID, FetchOptions{TTL: time.Hour})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPrimarySourceUnavailable)
}

func TestPurgeExpiredEvidenceAndArtifactCleanup(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cve1 := "CVE-2026-5701"
	cve2 := "CVE-2026-5702"
	env.seedCVE(cve1)
	env.seedCVE(cve2)
	env.enableLoopbackVendor()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("shared advisory body"))
	}))
	defer srv.Close()
	env.setNVDReferences(srv.URL + "/advisory")

	_, err := env.fetcher.Collect(env.ctx, cve1, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	_, err = env.fetcher.Collect(env.ctx, cve2, FetchOptions{TTL: 2 * time.Hour})
	require.NoError(t, err)

	rows1, err := env.st.ListAutoEvidenceByCVE(env.ctx, cve1)
	require.NoError(t, err)
	rows2, err := env.st.ListAutoEvidenceByCVE(env.ctx, cve2)
	require.NoError(t, err)
	v1 := evidenceBySource(rows1)[SourceVendor]
	v2 := evidenceBySource(rows2)[SourceVendor]
	require.Len(t, v1, 1)
	require.Len(t, v2, 1)
	art1, err := env.st.GetArtifact(env.ctx, v1[0].ArtifactID)
	require.NoError(t, err)
	art2, err := env.st.GetArtifact(env.ctx, v2[0].ArtifactID)
	require.NoError(t, err)
	require.Equal(t, art1.SHA256, art2.SHA256)
	require.NotEqual(t, art1.ID, art2.ID)
	require.FileExists(t, art1.Path)

	env.advance(90 * time.Minute)
	deleted, err := env.fetcher.PurgeExpiredEvidence(env.ctx, env.nowFn(), 100)
	require.NoError(t, err)
	require.Equal(t, len(rows1), deleted)
	left1, err := env.st.ListAutoEvidenceByCVE(env.ctx, cve1)
	require.NoError(t, err)
	require.Empty(t, left1)
	_, err = env.st.GetArtifact(env.ctx, v1[0].ArtifactID)
	require.ErrorIs(t, err, store.ErrNotFound)
	// Shared physical content remains while cve2 metadata row references it.
	require.FileExists(t, art2.Path)

	env.advance(2 * time.Hour)
	deleted, err = env.fetcher.PurgeExpiredEvidence(env.ctx, env.nowFn(), 100)
	require.NoError(t, err)
	require.Equal(t, len(rows2), deleted)
	_, err = env.st.GetArtifact(env.ctx, v2[0].ArtifactID)
	require.ErrorIs(t, err, store.ErrNotFound)
	require.NoFileExists(t, art2.Path)
}

func TestPurgeRetainsKBReferencedArtifactMetadata(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cveID := "CVE-2026-5703"
	env.seedCVE(cveID)
	env.enableLoopbackVendor()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("kb owned advisory"))
	}))
	defer srv.Close()
	env.setNVDReferences(srv.URL + "/advisory")
	_, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	vendor := evidenceBySource(rows)[SourceVendor]
	require.Len(t, vendor, 1)
	_, err = env.st.UpsertKBSource(env.ctx, domain.KBSource{
		ID:         "src_kb_owned",
		CVEID:      cveID,
		Kind:       "advisory",
		URL:        vendor[0].URL,
		Title:      "KB owned",
		FetchedAt:  env.nowFn(),
		ArtifactID: vendor[0].ArtifactID,
		SHA256:     vendor[0].TextSHA256,
		Trust:      domain.ArtifactUntrusted,
	})
	require.NoError(t, err)
	env.advance(2 * time.Hour)
	_, err = env.fetcher.PurgeExpiredEvidence(env.ctx, env.nowFn(), 100)
	require.NoError(t, err)
	_, err = env.st.GetArtifact(env.ctx, vendor[0].ArtifactID)
	require.NoError(t, err, "KB-referenced artifact metadata must be retained")
}

func TestComputeEvidenceManifestHashDeterministic(t *testing.T) {
	now := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	ev := func(source, urlHash, raw, text string, trunc bool) domain.AutoEvidence {
		return domain.AutoEvidence{
			ID:           "ev_" + source,
			CVEID:        "CVE-2026-5801",
			SourceKey:    source,
			URL:          "https://vendor.example/" + source,
			URLHash:      urlHash,
			RawSHA256:    raw,
			TextSHA256:   text,
			Truncated:    trunc,
			WarningsJSON: `[{"code":"truncated","source_key":"vendor"}]`,
			FetchedAt:    now,
			ExpiresAt:    now.Add(time.Hour),
		}
	}
	a := ev(SourceCVEOrg, strings.Repeat("a", 64), strings.Repeat("1", 64), strings.Repeat("2", 64), false)
	b := ev(SourceNVD, strings.Repeat("b", 64), strings.Repeat("3", 64), strings.Repeat("4", 64), true)
	kbHash := strings.Repeat("c", 64)
	h1, err := ComputeEvidenceManifestHash("CVE-2026-5801", kbHash, []domain.AutoEvidence{a, b}, "tech1", "probe1")
	require.NoError(t, err)
	h2, err := ComputeEvidenceManifestHash("CVE-2026-5801", kbHash, []domain.AutoEvidence{b, a}, "tech1", "probe1")
	require.NoError(t, err)
	require.Equal(t, h1, h2)

	b2 := b
	b2.WarningsJSON = `[]`
	b2.FetchedAt = now.Add(-5 * time.Hour)
	b2.ExpiresAt = now.Add(5 * time.Hour)
	b2.Stale = true
	h3, err := ComputeEvidenceManifestHash("CVE-2026-5801", kbHash, []domain.AutoEvidence{b2, a}, "tech1", "probe1")
	require.NoError(t, err)
	require.Equal(t, h1, h3, "warnings/timestamps/stale are excluded")

	b3 := b
	b3.TextSHA256 = strings.Repeat("5", 64)
	h4, err := ComputeEvidenceManifestHash("CVE-2026-5801", kbHash, []domain.AutoEvidence{a, b3}, "tech1", "probe1")
	require.NoError(t, err)
	require.NotEqual(t, h1, h4)
	h5, err := ComputeEvidenceManifestHash("CVE-2026-5801", kbHash, []domain.AutoEvidence{a, b}, "tech2", "probe1")
	require.NoError(t, err)
	require.NotEqual(t, h1, h5)
	h6, err := ComputeEvidenceManifestHash("CVE-2026-5801", kbHash, []domain.AutoEvidence{a, b}, "tech1", "probe2")
	require.NoError(t, err)
	require.NotEqual(t, h1, h6)
	h7, err := ComputeEvidenceManifestHash("CVE-2026-5801", strings.Repeat("d", 64), []domain.AutoEvidence{a, b}, "tech1", "probe1")
	require.NoError(t, err)
	require.NotEqual(t, h1, h7)
	h8, err := ComputeEvidenceManifestHash("CVE-2026-5801", kbHash, []domain.AutoEvidence{a, b}, "tech1", "probe1")
	require.NoError(t, err)
	require.Equal(t, h1, h8)
	_, err = ComputeEvidenceManifestHash("", kbHash, nil, "", "")
	require.Error(t, err)
}

func TestCollectBatchPrefetchAndNoDuplicateNetwork(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cves := []string{"CVE-2026-6001", "CVE-2026-6002", "CVE-2026-6003"}
	for _, cve := range cves {
		env.seedCVE(cve)
	}
	res, err := env.fetcher.CollectBatch(env.ctx, cves, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.ElementsMatch(t, cves, res.Ready)
	require.Empty(t, res.Blocked)
	require.Empty(t, res.Deferred)
	require.Equal(t, 1, env.adapter.count("FetchEPSSBatch"))
	require.Equal(t, 1, env.adapter.count("FetchKEV"))
	env.adapter.mu.Lock()
	require.Len(t, env.adapter.epssArgs, 1)
	require.Len(t, env.adapter.epssArgs[0], 3)
	env.adapter.mu.Unlock()
	require.Equal(t, 3, env.adapter.count("GetCVEs"))
	require.Equal(t, 3, env.adapter.count("SearchNVD"))
	require.Equal(t, 3, env.adapter.count("SearchGHSA"))
	require.Equal(t, 0, env.adapter.count("QueryOSV"))

	var runs, verifications int
	require.NoError(t, env.st.DB().QueryRow(`SELECT COUNT(*) FROM cve_research_runs`).Scan(&runs))
	require.NoError(t, env.st.DB().QueryRow(`SELECT COUNT(*) FROM cve_verifications`).Scan(&verifications))
	require.Zero(t, runs)
	require.Zero(t, verifications)

	// Prefetch wrote evidence rows and artifacts; later Collect hits fresh cache.
	rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cves[0])
	require.NoError(t, err)
	require.NotEmpty(t, rows)
	getCVEs := env.adapter.count("GetCVEs")
	nvdCalls := env.adapter.count("SearchNVD")
	ghsaCalls := env.adapter.count("SearchGHSA")
	kevCalls := env.adapter.count("FetchKEV")
	epssCalls := env.adapter.count("FetchEPSSBatch")
	bundle, err := env.fetcher.Collect(env.ctx, cves[0], FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.Greater(t, bundle.CachedCount, 0)
	require.Equal(t, 0, bundle.FetchedCount)
	require.Equal(t, getCVEs, env.adapter.count("GetCVEs"))
	require.Equal(t, nvdCalls, env.adapter.count("SearchNVD"))
	require.Equal(t, ghsaCalls, env.adapter.count("SearchGHSA"))
	require.Equal(t, kevCalls, env.adapter.count("FetchKEV"))
	require.Equal(t, epssCalls, env.adapter.count("FetchEPSSBatch"))

	res2, err := env.fetcher.CollectBatch(env.ctx, cves, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.ElementsMatch(t, cves, res2.Ready)
	require.Equal(t, getCVEs, env.adapter.count("GetCVEs"))
	require.Equal(t, nvdCalls, env.adapter.count("SearchNVD"))
	require.Equal(t, ghsaCalls, env.adapter.count("SearchGHSA"))
	require.Equal(t, kevCalls, env.adapter.count("FetchKEV"))
	require.Equal(t, epssCalls, env.adapter.count("FetchEPSSBatch"))
}

func TestCollectBatchCapsAt50AndDefersOnNVDQuota(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cves := make([]string, 0, 55)
	for i := 0; i < 55; i++ {
		id := fmt.Sprintf("CVE-2026-%04d", 7000+i)
		cves = append(cves, id)
		env.seedCVE(id)
	}
	res, err := env.fetcher.CollectBatch(env.ctx, cves, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.Equal(t, 1, env.adapter.count("FetchEPSSBatch"))
	require.Equal(t, 1, env.adapter.count("FetchKEV"))
	env.adapter.mu.Lock()
	require.Len(t, env.adapter.epssArgs, 1)
	require.Len(t, env.adapter.epssArgs[0], 50, "batch cap is 50")
	require.Equal(t, cves[0], env.adapter.epssArgs[0][0])
	require.Equal(t, cves[49], env.adapter.epssArgs[0][49])
	env.adapter.mu.Unlock()
	// NVD quota (5 per 30s without key) exhausts after 5 CVEs; remaining input
	// CVEs within the 50 cap are deferred rather than failed.
	require.Len(t, res.Ready, 5)
	require.Equal(t, cves[:5], res.Ready)
	require.Empty(t, res.Blocked)
	require.NotEmpty(t, res.Deferred)
	for _, d := range res.Deferred {
		require.Equal(t, domain.AutoWarningSourceQuotaDeferred, d.ReasonCode)
		require.Greater(t, d.RetryAfter, time.Duration(0))
	}
	require.NotContains(t, cves[50:], res.Ready)
	for _, d := range res.Deferred {
		require.NotContains(t, cves[50:], d.CVEID)
	}
}

func TestCollectBatchIsolationAndWarnings(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cve1 := "CVE-2026-7101"
	cve2 := "CVE-2026-7102"
	env.seedCVE(cve1)
	env.seedCVE(cve2)
	env.adapter.setCVEListFn(func(ctx context.Context, ids []string) ([]intel.CVERecord, error) {
		if len(ids) == 1 && strings.EqualFold(ids[0], cve2) {
			return nil, errors.New("cve list failure for one CVE")
		}
		out := make([]intel.CVERecord, 0, len(ids))
		for _, id := range ids {
			out = append(out, intel.CVERecord{CVEID: id, ID: id, Description: "cve " + id, Source: "cvelistv5"})
		}
		return out, nil
	})
	env.adapter.setEPSSFn(func(ctx context.Context, ids []string) ([]intel.EPSSEntry, error) {
		return nil, &intel.HTTPError{StatusCode: http.StatusTooManyRequests, RetryAfter: time.Hour}
	})
	env.adapter.setKEVFn(func(ctx context.Context) ([]intel.KEVEntry, error) {
		return nil, &intel.HTTPError{StatusCode: http.StatusForbidden}
	})
	env.adapter.setGHSAFn(func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error) {
		return nil, errors.New("ghsa failure")
	})
	res, err := env.fetcher.CollectBatch(env.ctx, []string{cve1, cve2}, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.ElementsMatch(t, []string{cve1, cve2}, res.Ready, "NVD primary keeps both CVEs ready")
	require.Empty(t, res.Blocked)
	require.Empty(t, res.Deferred)
	require.True(t, warningMatches(res.Warnings, domain.AutoWarningRateLimited, SourceEPSS), "%+v", res.Warnings)
	require.True(t, warningMatches(res.Warnings, domain.AutoWarningHTTPStatus, SourceKEV), "%+v", res.Warnings)
	require.True(t, warningMatches(res.Warnings, domain.AutoWarningSourceUnavailable, SourceGHSA), "%+v", res.Warnings)
	require.Equal(t, 1, env.adapter.count("FetchEPSSBatch"))
	require.Equal(t, 1, env.adapter.count("FetchKEV"))

	// Both primaries failed for one CVE: it is blocked while the other is ready.
	env2 := newCveAutoTestEnv(t)
	c1 := "CVE-2026-7201"
	c2 := "CVE-2026-7202"
	env2.seedCVE(c1)
	env2.seedCVE(c2)
	env2.adapter.setCVEListFn(func(ctx context.Context, ids []string) ([]intel.CVERecord, error) {
		return nil, errors.New("cve list down")
	})
	env2.adapter.setNVDFn(func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		if strings.EqualFold(q.CVEID, c2) {
			return nil, 0, errors.New("nvd down")
		}
		return []intel.CVERecord{{CVEID: c1, ID: c1, Description: "nvd ok", Source: "nvd"}}, 1, nil
	})
	res2, err := env2.fetcher.CollectBatch(env2.ctx, []string{c1, c2}, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.Equal(t, []string{c1}, res2.Ready)
	require.Equal(t, []string{c2}, res2.Blocked)
	require.Empty(t, res2.Deferred)
}

func TestBatchAndSingleShareNoVendorBodyPersistence(t *testing.T) {
	// Ensure structured-only Collect never stores raw HTTP bytes and that
	// artifacts are content-addressed sanitized text only.
	env := newCveAutoTestEnv(t)
	cveID := "CVE-2026-7301"
	env.seedCVE(cveID)
	_, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
	require.NoError(t, err)
	rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	require.NotEmpty(t, rows)
	for _, row := range rows {
		data, rec, err := env.arts.Read(env.ctx, row.ArtifactID, 0)
		require.NoError(t, err)
		require.Equal(t, row.TextSHA256, rec.SHA256)
		require.Equal(t, len(data), row.TextBytes)
		require.NotContains(t, string(data), "<html")
	}
	// No vendor evidence row exists without references.
	require.Empty(t, evidenceBySource(rows)[SourceVendor])
	// Artifact directory contains only content-addressed files, no raw headers.
	entries, err := os.ReadDir(env.arts.Dir)
	require.NoError(t, err)
	require.NotEmpty(t, entries)
	for _, ent := range entries {
		data, err := os.ReadFile(filepath.Join(env.arts.Dir, ent.Name()))
		require.NoError(t, err)
		require.True(t, json.Valid(data) || len(data) > 0)
		require.NotContains(t, string(data), "<html")
	}
}

func TestFetchTimeoutReturnsContextError(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cveID := "CVE-2026-7401"
	env.seedCVE(cveID)
	ctx, cancel := context.WithCancel(env.ctx)
	cancel()
	_, err := env.fetcher.Collect(ctx, cveID, FetchOptions{})
	require.Error(t, err)
	require.True(t, errors.Is(err, context.Canceled) || errors.Is(err, ErrPrimarySourceUnavailable))
}

func TestEvidenceCapsMaxBundleAndMaxSources(t *testing.T) {
	t.Run("default source cap and override clamp", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		require.Equal(t, MaxEvidencePerCVE, env.fetcher.maxSources())
		env.fetcher.MaxSources = 100
		require.Equal(t, MaxEvidencePerCVE, env.fetcher.maxSources())
		env.fetcher.MaxBundleBytes = 1 << 20
		require.Equal(t, MaxEvidenceBundleBytes, env.fetcher.maxBundleBytes())
	})

	t.Run("64KiB bundle cap truncates evidence view and warns", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-7601"
		env.seedCVE(cveID)
		long := func(ch string) string { return strings.Repeat(ch, 17*1024) }
		env.adapter.setCVEListFn(func(ctx context.Context, ids []string) ([]intel.CVERecord, error) {
			return []intel.CVERecord{{CVEID: cveID, ID: cveID, Description: long("C"), Source: "cvelistv5"}}, nil
		})
		env.adapter.setNVDFn(func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
			return []intel.CVERecord{{CVEID: cveID, ID: cveID, Description: long("N"), Source: "nvd"}}, 1, nil
		})
		env.adapter.setGHSAFn(func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error) {
			return []intel.CVERecord{{CVEID: cveID, ID: "GHSA-aaaa-bbbb-cccc", Description: long("G"), Source: "github_advisory"}}, nil
		})
		env.adapter.setKEVFn(func(ctx context.Context) ([]intel.KEVEntry, error) {
			return []intel.KEVEntry{{CVEID: cveID, Vendor: "v", Product: "p", Notes: long("K")}}, nil
		})
		env.adapter.setEPSSFn(func(ctx context.Context, ids []string) ([]intel.EPSSEntry, error) {
			return []intel.EPSSEntry{{CVEID: cveID, EPSS: 0.5, Percentile: 0.9, Date: long("E")}}, nil
		})
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		require.Len(t, rows, 5)
		for _, row := range rows {
			require.True(t, row.Truncated)
			require.Equal(t, MaxEvidenceTextBytes, row.TextBytes)
		}
		require.Len(t, bundle.Evidence, 5)
		total := 0
		for _, item := range bundle.Evidence {
			total += len(item.Text)
			require.LessOrEqual(t, len(item.Text), MaxEvidenceTextBytes)
		}
		require.Equal(t, MaxEvidenceBundleBytes, total)
		foundBundleWarning := false
		for _, w := range bundle.Warnings {
			if w.Code == domain.AutoWarningTruncated && w.SourceKey == "" && strings.Contains(w.Detail, "bundle") {
				foundBundleWarning = true
			}
		}
		require.True(t, foundBundleWarning, "expected bundle truncation warning: %+v", bundle.Warnings)
		last := bundle.Evidence[len(bundle.Evidence)-1]
		require.True(t, last.Truncated)
		require.Empty(t, last.Text)
	})

	t.Run("source cap limits persisted evidence", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-7602"
		env.seedCVE(cveID)
		env.fetcher.MaxSources = 2
		env.adapter.setGHSAFn(func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error) {
			return []intel.CVERecord{{CVEID: cveID, ID: "GHSA-aaaa-bbbb-cccc", Description: "ghsa", Source: "github_advisory"}}, nil
		})
		env.adapter.setKEVFn(func(ctx context.Context) ([]intel.KEVEntry, error) {
			return []intel.KEVEntry{{CVEID: cveID, Vendor: "v", Product: "p"}}, nil
		})
		env.adapter.setEPSSFn(func(ctx context.Context, ids []string) ([]intel.EPSSEntry, error) {
			return []intel.EPSSEntry{{CVEID: cveID, EPSS: 0.4, Percentile: 0.7}}, nil
		})
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.Len(t, bundle.Evidence, 2)
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		require.Len(t, rows, 2)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningTooLarge, ""), "%+v", bundle.Warnings)
	})
}

func TestVendorStatusWarningsNoRetry(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		wantCode domain.AutoWarningCode
	}{
		{"403 forbidden", http.StatusForbidden, domain.AutoWarningHTTPStatus},
		{"429 rate limited", http.StatusTooManyRequests, domain.AutoWarningRateLimited},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCveAutoTestEnv(t)
			cveID := "CVE-2026-7651"
			env.seedCVE(cveID)
			env.enableLoopbackVendor()
			secret := "statusssecret98765"
			var hits int
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits++
				if tc.status == http.StatusTooManyRequests {
					w.Header().Set("Retry-After", "60")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte("<html>denied token=" + secret + "</html>"))
			}))
			defer srv.Close()
			env.setNVDReferences(srv.URL + "/advisory?token=" + secret + "&id=1")
			bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
			require.NoError(t, err)
			require.Equal(t, 1, hits, "vendor non-2xx must not be retried in a tight loop")
			require.True(t, warningMatches(bundle.Warnings, tc.wantCode, SourceVendor), "%+v", bundle.Warnings)
			rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
			require.NoError(t, err)
			require.Empty(t, evidenceBySource(rows)[SourceVendor])
			warnJSON, err := json.Marshal(bundle.Warnings)
			require.NoError(t, err)
			require.NotContains(t, string(warnJSON), secret)
			for _, row := range rows {
				require.NotContains(t, row.URL, secret)
				require.NotContains(t, row.WarningsJSON, secret)
				require.NotContains(t, row.ProvenanceJSON, secret)
			}
		})
	}
}

func TestVendorWarningDetailsRedactQuerySecrets(t *testing.T) {
	t.Run("blocked redirect warnings hide query secrets", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-7701"
		env.seedCVE(cveID)
		env.enableLoopbackVendor()
		env.allowHosts = appendUniqueStrings(env.allowHosts, "metadata.example")
		frontSecret := "frontsecret123"
		redirToken := "redirtokensecret456"
		redirKey := "redirkeysecret789"
		var frontHits int
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			frontHits++
			http.Redirect(w, r, "http://metadata.example/latest/meta-data?token="+redirToken+"&api_key="+redirKey, http.StatusFound)
		}))
		defer front.Close()
		env.setNVDReferences(front.URL + "/start?token=" + frontSecret + "&id=1")
		res := &fakeResolver{ips: map[string][]net.IPAddr{"metadata.example": {{IP: net.ParseIP("169.254.169.254")}}}}
		env.client.Resolver = res
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.Equal(t, 1, frontHits)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningBlocked, SourceVendor), "%+v", bundle.Warnings)
		warnJSON, err := json.Marshal(bundle.Warnings)
		require.NoError(t, err)
		for _, secret := range []string{frontSecret, redirToken, redirKey} {
			require.NotContains(t, string(warnJSON), secret)
		}
		for _, w := range bundle.Warnings {
			for _, secret := range []string{frontSecret, redirToken, redirKey} {
				require.NotContains(t, w.Detail, secret)
			}
		}
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		for _, row := range rows {
			require.NotContains(t, row.URL, frontSecret)
			require.NotContains(t, row.URL, redirToken)
			require.NotContains(t, row.URL, redirKey)
			require.NotContains(t, row.WarningsJSON, frontSecret)
			require.NotContains(t, row.WarningsJSON, redirToken)
			require.NotContains(t, row.WarningsJSON, redirKey)
			require.NotContains(t, row.ProvenanceJSON, frontSecret)
			require.NotContains(t, row.ProvenanceJSON, redirToken)
			require.NotContains(t, row.ProvenanceJSON, redirKey)
		}
	})

	t.Run("blocked non-https/userinfo/port references hide query secrets", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-7702"
		env.seedCVE(cveID)
		env.allowHosts = appendUniqueStrings(env.allowHosts, "vendor.example")
		secrets := []string{"blockedsecret111", "usersecret222", "portsecret333"}
		env.setNVDReferences(
			"http://vendor.example/a?token="+secrets[0],
			"https://user:pass@vendor.example/b?token="+secrets[1],
			"https://vendor.example:8443/c?token="+secrets[2],
		)
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		require.True(t, warningMatches(bundle.Warnings, domain.AutoWarningBlocked, SourceVendor))
		warnJSON, err := json.Marshal(bundle.Warnings)
		require.NoError(t, err)
		for _, secret := range secrets {
			require.NotContains(t, string(warnJSON), secret)
		}
		for _, w := range bundle.Warnings {
			for _, secret := range secrets {
				require.NotContains(t, w.Detail, secret)
			}
		}
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		for _, row := range rows {
			for _, secret := range secrets {
				require.NotContains(t, row.URL, secret)
				require.NotContains(t, row.WarningsJSON, secret)
				require.NotContains(t, row.ProvenanceJSON, secret)
			}
		}
	})

	t.Run("truncated vendor row warning hides query secrets", func(t *testing.T) {
		env := newCveAutoTestEnv(t)
		cveID := "CVE-2026-7703"
		env.seedCVE(cveID)
		env.enableLoopbackVendor()
		secret := "rowquerysecret444"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><head><title>Advisory</title></head><body>" + strings.Repeat("A", 20000) + "</body></html>"))
		}))
		defer srv.Close()
		env.setNVDReferences(srv.URL + "/advisory?token=" + secret + "&id=9")
		bundle, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{})
		require.NoError(t, err)
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
		require.NoError(t, err)
		vendor := evidenceBySource(rows)[SourceVendor]
		require.Len(t, vendor, 1)
		require.True(t, vendor[0].Truncated)
		require.NotContains(t, vendor[0].URL, secret)
		require.NotContains(t, vendor[0].WarningsJSON, secret)
		require.NotContains(t, vendor[0].ProvenanceJSON, secret)
		require.True(t, warningMatches(decodeWarnings(t, vendor[0].WarningsJSON), domain.AutoWarningTruncated, SourceVendor))
		warnJSON, err := json.Marshal(bundle.Warnings)
		require.NoError(t, err)
		require.NotContains(t, string(warnJSON), secret)
		artData, _, err := env.arts.Read(env.ctx, vendor[0].ArtifactID, 0)
		require.NoError(t, err)
		require.NotContains(t, string(artData), secret)
	})
}

func TestCollectBatchMissingKBIsolated(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cve1 := "CVE-2026-7801"
	cve2 := "CVE-2026-7802"
	missing := "CVE-2026-7899"
	env.seedCVE(cve1)
	env.seedCVE(cve2)
	res, err := env.fetcher.CollectBatch(env.ctx, []string{cve1, missing, cve2}, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.ElementsMatch(t, []string{cve1, cve2}, res.Ready)
	require.Equal(t, []string{missing}, res.Blocked)
	require.Empty(t, res.Deferred)
	require.True(t, warningMatches(res.Warnings, domain.AutoWarningBlocked, ""), "%+v", res.Warnings)
	env.adapter.mu.Lock()
	for _, batch := range env.adapter.cveListArgs {
		require.NotContains(t, batch, missing)
	}
	for _, batch := range env.adapter.epssArgs {
		require.NotContains(t, batch, missing)
	}
	env.adapter.mu.Unlock()
	for _, id := range []string{cve1, cve2} {
		rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, id)
		require.NoError(t, err)
		require.NotEmpty(t, rows)
	}
	rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, missing)
	require.NoError(t, err)
	require.Empty(t, rows)
}

func TestCollectRecoversCompleteMarkerAfterOptionalFailure(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cveID := "CVE-2026-7901"
	env.seedCVE(cveID)
	ghsaCalls := 0
	env.adapter.setGHSAFn(func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error) {
		ghsaCalls++
		if ghsaCalls == 1 {
			return nil, errors.New("transient ghsa failure")
		}
		return []intel.CVERecord{}, nil
	})
	bundle1, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.True(t, warningMatches(bundle1.Warnings, domain.AutoWarningSourceUnavailable, SourceGHSA))
	rows1, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	require.Len(t, rows1, 2)
	for _, row := range rows1 {
		require.False(t, parseProvenance(row.ProvenanceJSON).CollectionComplete, "partial optional failure must not mark complete")
	}
	require.Equal(t, 1, env.adapter.count("GetCVEs"))
	require.Equal(t, 1, env.adapter.count("SearchNVD"))
	require.Equal(t, 1, env.adapter.count("SearchGHSA"))

	// Second collection reuses fresh primary cache, retries the failed
	// optional source and restores the complete marker.
	bundle2, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.False(t, warningMatches(bundle2.Warnings, domain.AutoWarningSourceUnavailable, SourceGHSA))
	require.Equal(t, 1, env.adapter.count("GetCVEs"))
	require.Equal(t, 1, env.adapter.count("SearchNVD"))
	require.Equal(t, 2, env.adapter.count("SearchGHSA"))
	rows2, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	completeCount := 0
	for _, row := range rows2 {
		if parseProvenance(row.ProvenanceJSON).CollectionComplete {
			completeCount++
		}
	}
	require.Equal(t, 2, completeCount, "cached primary rows must regain complete marker")
	require.Len(t, rows2, 2)

	// Clear the intel service cache so any service call would reach the fake
	// adapter; a third Collect must skip all structured sources via marker.
	_, err = env.st.DB().Exec(`DELETE FROM intel_cache`)
	require.NoError(t, err)
	countsBefore := map[string]int{
		"GetCVEs":        env.adapter.count("GetCVEs"),
		"SearchNVD":      env.adapter.count("SearchNVD"),
		"SearchGHSA":     env.adapter.count("SearchGHSA"),
		"FetchKEV":       env.adapter.count("FetchKEV"),
		"FetchEPSSBatch": env.adapter.count("FetchEPSSBatch"),
	}
	bundle3, err := env.fetcher.Collect(env.ctx, cveID, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.Greater(t, bundle3.CachedCount, 0)
	require.Equal(t, 0, bundle3.FetchedCount)
	for name, before := range countsBefore {
		require.Equal(t, before, env.adapter.count(name), "source %s must not be re-called after marker recovery", name)
	}
}

func TestCollectBatchStaleFallbackKeepsErrorWarning(t *testing.T) {
	env := newCveAutoTestEnv(t)
	cveID := "CVE-2026-8001"
	env.seedCVE(cveID)
	res1, err := env.fetcher.CollectBatch(env.ctx, []string{cveID}, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.Equal(t, []string{cveID}, res1.Ready)
	env.advance(2 * time.Hour)
	_, err = env.st.DB().Exec(`DELETE FROM intel_cache`)
	require.NoError(t, err)
	env.adapter.setCVEListFn(func(ctx context.Context, ids []string) ([]intel.CVERecord, error) {
		return nil, errors.New("cveorg down after expiry")
	})
	res2, err := env.fetcher.CollectBatch(env.ctx, []string{cveID}, FetchOptions{TTL: time.Hour})
	require.NoError(t, err)
	require.Equal(t, []string{cveID}, res2.Ready)
	require.True(t, warningMatches(res2.Warnings, domain.AutoWarningSourceUnavailable, SourceCVEOrg), "%+v", res2.Warnings)
	require.True(t, warningMatches(res2.Warnings, domain.AutoWarningStaleCacheFallback, SourceCVEOrg), "%+v", res2.Warnings)
	rows, err := env.st.ListAutoEvidenceByCVE(env.ctx, cveID)
	require.NoError(t, err)
	cveOrgRows := evidenceBySource(rows)[SourceCVEOrg]
	require.Len(t, cveOrgRows, 1)
	require.True(t, cveOrgRows[0].Stale)
	rowWarnings := decodeWarnings(t, cveOrgRows[0].WarningsJSON)
	require.True(t, warningMatches(rowWarnings, domain.AutoWarningSourceUnavailable, SourceCVEOrg), "%+v", rowWarnings)
	require.True(t, warningMatches(rowWarnings, domain.AutoWarningStaleCacheFallback, SourceCVEOrg), "%+v", rowWarnings)
}
