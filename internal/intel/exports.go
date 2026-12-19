package intel

import (
	"context"
	"time"
)

// NVDWindowResult is the exported result of Service.NVDWindow. It mirrors the
// bounded pagination result used by CVESearch/CVEFresh so the curator pipeline
// can reuse cached, quota-aware, stale-fallback NVD window queries.
type NVDWindowResult struct {
	Records   []CVERecord
	Total     int
	Stale     bool
	Truncated bool
	Warnings  []string
}

// NVDWindow runs one bounded cached NVD query (including pagination) using the
// service's cache, per-source quota, stale fallback and key redaction. It is
// used by the curator pipeline for published/last-modified cursor windows.
func (s *Service) NVDWindow(ctx context.Context, q NVDQuery) (NVDWindowResult, error) {
	res, err := s.nvdSearchAll(ctx, q)
	if err != nil {
		return NVDWindowResult{}, err
	}
	return NVDWindowResult{
		Records:   res.Records,
		Total:     res.Total,
		Stale:     res.Stale,
		Truncated: res.Truncated,
		Warnings:  append([]string(nil), res.Warnings...),
	}, nil
}

// KEVCatalog fetches the full CISA KEV catalog through the cached source path.
func (s *Service) KEVCatalog(ctx context.Context) ([]KEVEntry, bool, error) {
	entries, stale, err := s.kevCatalog(ctx)
	if err != nil {
		return nil, false, err
	}
	return entries, stale, nil
}

// EPSSBatch fetches FIRST EPSS scores for up to 100 unique CVE IDs through the
// cached source path.
func (s *Service) EPSSBatch(ctx context.Context, cveIDs []string) ([]EPSSEntry, bool, error) {
	entries, stale, err := s.epssBatch(ctx, cveIDs)
	if err != nil {
		return nil, false, err
	}
	return entries, stale, nil
}

// GHSAAdvisories searches GitHub advisories through the cached source path.
func (s *Service) GHSAAdvisories(ctx context.Context, q GHSAQuery) ([]CVERecord, bool, error) {
	recs, stale, err := s.ghsaSearch(ctx, q)
	if err != nil {
		return nil, false, err
	}
	return recs, stale, nil
}

// GHSAAdvisoriesPage searches one GitHub advisories page through the cached
// source path and returns the opaque next-page cursor (empty at the end).
func (s *Service) GHSAAdvisoriesPage(ctx context.Context, q GHSAQuery) ([]CVERecord, string, bool, error) {
	return s.ghsaSearchPage(ctx, q)
}

// QueryOSV queries OSV.dev through the cached source path.
func (s *Service) QueryOSV(ctx context.Context, ecosystem, packageName, version string) ([]CVERecord, bool, error) {
	recs, stale, err := s.osvQuery(ctx, ecosystem, packageName, version)
	if err != nil {
		return nil, false, err
	}
	return recs, stale, nil
}

// FetchCVEs fetches CVE List V5 records for the supplied CVE IDs through the
// cached source path (deduplicated, quota-aware).
func (s *Service) FetchCVEs(ctx context.Context, cveIDs []string) ([]CVERecord, bool, error) {
	recs, stale, err := s.cveListGet(ctx, cveIDs)
	if err != nil {
		return nil, false, err
	}
	return recs, stale, nil
}

// ExploitDBSearch searches the configured Exploit-DB dataset through the
// cached source path.
func (s *Service) ExploitDBSearch(ctx context.Context, q ExploitDBQuery) ([]ExploitRef, bool, error) {
	refs, stale, err := s.exploitDBSearch(ctx, q)
	if err != nil {
		return nil, false, err
	}
	return refs, stale, nil
}

// ExtractReadableText extracts a title and plain readable text from raw HTML
// or plain text bytes. Scripts, styles, noscript blocks, comments and tags are
// stripped and HTML entities are decoded. The function does not execute or
// interpret scripts and treats input as untrusted data.
func ExtractReadableText(raw []byte) (title, text string) {
	return extractTitleAndText(raw)
}

// WindowSince resolves an incremental discovery window start: when watermark
// is zero the initial backfill window (now - backfillDays) is used. A
// non-positive backfillDays defaults to 30 days; the window start is never
// after now.
func WindowSince(now, watermark time.Time, backfillDays int) (since time.Time, initial bool) {
	if backfillDays <= 0 {
		backfillDays = 30
	}
	if watermark.IsZero() {
		return now.UTC().Add(-time.Duration(backfillDays) * 24 * time.Hour), true
	}
	since = watermark.UTC()
	if since.After(now.UTC()) {
		since = now.UTC()
	}
	return since, false
}
