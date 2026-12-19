package intel

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Citation identifies where a record came from and its license note. Web
// research citations populate FetchedAt and SHA256 (of the fetched content or
// result URL).
type Citation struct {
	Source      string    `json:"source"`
	URL         string    `json:"url,omitempty"`
	RefID       string    `json:"ref_id,omitempty"`
	LicenseNote string    `json:"license_note,omitempty"`
	FetchedAt   time.Time `json:"fetched_at,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
}

// TechRequest is the input to Service.TechToCVE.
type TechRequest struct {
	Technologies      []TechSpec `json:"technologies"`
	IncludeRecentDays int        `json:"include_recent_days,omitempty"`
	Limit             int        `json:"limit,omitempty"`
}

// CVECandidate is a matched CVE candidate with explicit confidence and
// evidence. Candidates are never auto-verified findings.
type CVECandidate struct {
	CVE         CVERecord  `json:"cve"`
	CVEID       string     `json:"cve_id"`
	Status      string     `json:"status"`
	Confidence  string     `json:"confidence"`
	MatchReason string     `json:"match_reason"`
	MatchedTech []string   `json:"matched_tech,omitempty"`
	EPSS        *EPSSEntry `json:"epss,omitempty"`
	KEV         *KEVEntry  `json:"kev,omitempty"`
	Sources     []string   `json:"sources,omitempty"`
	Citations   []Citation `json:"citations,omitempty"`
}

// TechResult is the output of Service.TechToCVE.
type TechResult struct {
	Candidates     []CVECandidate `json:"candidates"`
	Total          int            `json:"total"`
	SourcesQueried []string       `json:"sources_queried"`
	Stale          bool           `json:"stale"`
	Warnings       []string       `json:"warnings,omitempty"`
	Citations      []Citation     `json:"citations,omitempty"`
	QueriedAt      time.Time      `json:"queried_at"`
}

// SearchRequest is the input to Service.CVESearch.
type SearchRequest struct {
	Query       string `json:"query,omitempty"`
	Product     string `json:"product,omitempty"`
	Vendor      string `json:"vendor,omitempty"`
	CPE         string `json:"cpe,omitempty"`
	SeverityMin string `json:"severity_min,omitempty"`
	Limit       int    `json:"limit,omitempty"`
}

// SearchResult is the output of Service.CVESearch.
type SearchResult struct {
	CVEs      []CVERecord `json:"cves"`
	Total     int         `json:"total"`
	Stale     bool        `json:"stale"`
	Sources   []string    `json:"sources"`
	Warnings  []string    `json:"warnings,omitempty"`
	Citations []Citation  `json:"citations,omitempty"`
	QueriedAt time.Time   `json:"queried_at"`
}

// FreshRequest is the input to Service.CVEFresh.
type FreshRequest struct {
	SinceDays         int        `json:"since_days,omitempty"`
	Products          []string   `json:"products,omitempty"`
	Keywords          []string   `json:"keywords,omitempty"`
	SeverityMin       string     `json:"severity_min,omitempty"`
	KEVOnly           bool       `json:"kev_only,omitempty"`
	MatchObservedTech bool       `json:"match_observed_tech,omitempty"`
	ObservedTech      []TechSpec `json:"observed_tech,omitempty"`
	Limit             int        `json:"limit,omitempty"`
}

// FreshCandidate is one fresh/updated CVE candidate with its match reason.
type FreshCandidate struct {
	CVE         CVERecord  `json:"cve"`
	CVEID       string     `json:"cve_id"`
	Status      string     `json:"status"`
	Confidence  string     `json:"confidence"`
	MatchReason string     `json:"match_reason"`
	MatchedTech []string   `json:"matched_tech,omitempty"`
	KEV         *KEVEntry  `json:"kev,omitempty"`
	Sources     []string   `json:"sources,omitempty"`
	Citations   []Citation `json:"citations,omitempty"`
}

// FreshResult is the output of Service.CVEFresh.
type FreshResult struct {
	Candidates     []FreshCandidate `json:"candidates"`
	Total          int              `json:"total"`
	Since          string           `json:"since"`
	Stale          bool             `json:"stale"`
	SourcesQueried []string         `json:"sources_queried"`
	Warnings       []string         `json:"warnings,omitempty"`
	Citations      []Citation       `json:"citations,omitempty"`
	QueriedAt      time.Time        `json:"queried_at"`
}

// EnrichedCVE is one enriched CVE entry.
type EnrichedCVE struct {
	CVE       CVERecord    `json:"cve"`
	CVEID     string       `json:"cve_id"`
	EPSS      *EPSSEntry   `json:"epss,omitempty"`
	KEV       *KEVEntry    `json:"kev,omitempty"`
	Exploits  []ExploitRef `json:"exploits,omitempty"`
	Sources   []string     `json:"sources,omitempty"`
	Citations []Citation   `json:"citations,omitempty"`
	Stale     bool         `json:"stale"`
}

// EnrichResult is the output of Service.CVEEnrich.
type EnrichResult struct {
	Entries        []EnrichedCVE `json:"entries"`
	Stale          bool          `json:"stale"`
	SourcesQueried []string      `json:"sources_queried"`
	Warnings       []string      `json:"warnings,omitempty"`
	Citations      []Citation    `json:"citations,omitempty"`
	QueriedAt      time.Time     `json:"queried_at"`
}

// AdvisoryRequest is the input to Service.AdvisorySearch.
type AdvisoryRequest struct {
	Ecosystem string `json:"ecosystem,omitempty"`
	Package   string `json:"package,omitempty"`
	Version   string `json:"version,omitempty"`
	Query     string `json:"query,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

// AdvisoryResult is the output of Service.AdvisorySearch. Advisories are
// normalized CVE/advisory records merged and deduplicated by id/cve_id.
type AdvisoryResult struct {
	Advisories []CVERecord `json:"advisories"`
	Total      int         `json:"total"`
	Stale      bool        `json:"stale"`
	Sources    []string    `json:"sources"`
	Warnings   []string    `json:"warnings,omitempty"`
	Citations  []Citation  `json:"citations,omitempty"`
	QueriedAt  time.Time   `json:"queried_at"`
}

const (
	defaultFreshDays = 7
)

// ---------------------------------------------------------------------------
// Cached source wrappers
// ---------------------------------------------------------------------------

type nvdSearchPayload struct {
	Records []CVERecord `json:"records"`
	Total   int         `json:"total"`
}

func nvdQueryCacheKey(q NVDQuery) string {
	type keyStruct struct {
		CVEID              string `json:"cve_id,omitempty"`
		Keyword            string `json:"keyword,omitempty"`
		CPEName            string `json:"cpe_name,omitempty"`
		VirtualMatchString string `json:"virtual_match,omitempty"`
		PubStart           string `json:"pub_start,omitempty"`
		PubEnd             string `json:"pub_end,omitempty"`
		LastModStart       string `json:"mod_start,omitempty"`
		LastModEnd         string `json:"mod_end,omitempty"`
		ResultsPerPage     int    `json:"results_per_page,omitempty"`
		StartIndex         int    `json:"start_index,omitempty"`
		ExactTimeBounds    bool   `json:"exact_time_bounds,omitempty"`
	}
	formatBound := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		if q.ExactTimeBounds {
			// Exact millisecond-precision bounds matching the upstream request
			// timestamp; used by incremental window discovery so cursors never
			// advance past an interval the cached query did not cover.
			return t.UTC().Format(nvdTimestampFmt)
		}
		// Tradeoff: round date bounds to the hour so fresh queries share cache
		// entries (and TTL) across calls within the same hour. This can delay
		// newly published CVEs by at most one cache bucket, bounded by TTL.
		return t.UTC().Truncate(time.Hour).Format(time.RFC3339)
	}
	// Keywords are case-folded and whitespace-normalized so equivalent NVD
	// keyword searches share one cache entry.
	keyword := strings.ToLower(strings.Join(strings.Fields(q.Keyword), " "))
	return hashKey("v1:nvd:search", keyStruct{
		CVEID:              strings.ToUpper(strings.TrimSpace(q.CVEID)),
		Keyword:            keyword,
		CPEName:            strings.TrimSpace(q.CPEName),
		VirtualMatchString: strings.TrimSpace(q.VirtualMatchString),
		PubStart:           formatBound(q.PubStartDate),
		PubEnd:             formatBound(q.PubEndDate),
		LastModStart:       formatBound(q.LastModStartDate),
		LastModEnd:         formatBound(q.LastModEndDate),
		ResultsPerPage:     q.ResultsPerPage,
		StartIndex:         q.StartIndex,
		ExactTimeBounds:    q.ExactTimeBounds,
	})
}

func (s *Service) nvdSearch(ctx context.Context, q NVDQuery) ([]CVERecord, int, bool, error) {
	ps, err := s.prepareSource(ctx, sourceNVD)
	if err != nil {
		return nil, 0, false, err
	}
	key := nvdQueryCacheKey(q)
	val, stale, err := cachedJSON(s, ctx, sourceNVD, key, 0, func(ctx context.Context) (nvdSearchPayload, error) {
		apiKey, err := ps.apiKey(s.Sealer)
		if err != nil {
			return nvdSearchPayload{}, err
		}
		return callSourceValue(s, ctx, ps, apiKey, func(ctx context.Context) (nvdSearchPayload, error) {
			recs, total, err := ps.adapter.SearchNVD(ctx, q, apiKey)
			if err != nil {
				return nvdSearchPayload{}, err
			}
			return nvdSearchPayload{Records: recs, Total: total}, nil
		})
	})
	if err != nil {
		return nil, 0, false, err
	}
	return val.Records, val.Total, stale, nil
}

func sortedUniqueIDs(ids []string) []string {
	out := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, raw := range ids {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

type nvdSearchAllResult struct {
	Records   []CVERecord
	Total     int
	Stale     bool
	Truncated bool
	Warnings  []string
}

// nvdSearchAll paginates an NVD query with StartIndex until the reported total
// is covered or the bounded page cap is hit. Truncation or mid-pagination
// failures are surfaced as warnings instead of silently dropping records.
func (s *Service) nvdSearchAll(ctx context.Context, base NVDQuery) (nvdSearchAllResult, error) {
	pageSize := s.nvdPageSizeValue()
	maxPages := s.nvdMaxPagesValue()
	if maxPages <= 0 {
		maxPages = 1
	}
	var out nvdSearchAllResult
	start := base.StartIndex
	if start < 0 {
		start = 0
	}
	done := false
	for page := 0; page < maxPages; page++ {
		if err := ctx.Err(); err != nil {
			if page == 0 {
				return nvdSearchAllResult{}, err
			}
			out.Truncated = true
			out.Warnings = append(out.Warnings, fmt.Sprintf("nvd pagination stopped after %d records: %v", len(out.Records), err))
			return out, nil
		}
		q := base
		q.ResultsPerPage = pageSize
		q.StartIndex = start
		recs, total, stale, err := s.nvdSearch(ctx, q)
		if stale {
			out.Stale = true
		}
		if err != nil {
			if page == 0 {
				return nvdSearchAllResult{}, err
			}
			out.Truncated = true
			out.Warnings = append(out.Warnings, fmt.Sprintf("nvd pagination stopped after %d records: %v", len(out.Records), err))
			return out, nil
		}
		if total > out.Total {
			out.Total = total
		}
		out.Records = append(out.Records, recs...)
		start += len(recs)
		if len(recs) == 0 {
			done = true
			break
		}
		if out.Total > 0 && start >= out.Total {
			done = true
			break
		}
		if out.Total <= 0 && len(recs) < pageSize {
			done = true
			break
		}
	}
	if !done {
		out.Truncated = true
		if out.Total > len(out.Records) {
			out.Warnings = append(out.Warnings, fmt.Sprintf("nvd results truncated: returned %d of %d records (page size %d, max pages %d)", len(out.Records), out.Total, pageSize, maxPages))
		} else {
			out.Warnings = append(out.Warnings, fmt.Sprintf("nvd results truncated after %d records (page size %d, max pages %d)", len(out.Records), pageSize, maxPages))
		}
	}
	return out, nil
}

// nvdBatch fetches each unique CVE ID through the quota-aware cached NVD
// search path so every upstream per-ID request consumes one quota unit (NVD
// has no multi-CVE batch endpoint). Results are deduplicated by CVE ID.
func (s *Service) nvdBatch(ctx context.Context, ids []string) ([]CVERecord, bool, error) {
	norm := sortedUniqueIDs(ids)
	out := make([]CVERecord, 0, len(norm))
	stale := false
	emitted := map[string]bool{}
	for _, id := range norm {
		if err := ctx.Err(); err != nil {
			return nil, stale, err
		}
		recs, _, st, err := s.nvdSearch(ctx, NVDQuery{CVEID: id, ResultsPerPage: 20})
		if err != nil {
			return nil, stale, err
		}
		if st {
			stale = true
		}
		for _, rec := range recs {
			key := cveRecordKey(rec)
			if key == "" || emitted[key] {
				continue
			}
			if key != id {
				continue
			}
			emitted[key] = true
			out = append(out, rec)
		}
	}
	return out, stale, nil
}

type cveListPayload struct {
	Records []CVERecord `json:"records"`
}

func (s *Service) cveListGet(ctx context.Context, ids []string) ([]CVERecord, bool, error) {
	ps, err := s.prepareSource(ctx, sourceCVEList)
	if err != nil {
		return nil, false, err
	}
	norm := sortedUniqueIDs(ids)
	key := hashKey("v1:cvelist:get", norm)
	val, stale, err := cachedJSON(s, ctx, sourceCVEList, key, 0, func(ctx context.Context) (cveListPayload, error) {
		return callSourceValue(s, ctx, ps, "", func(ctx context.Context) (cveListPayload, error) {
			recs, err := ps.adapter.GetCVEs(ctx, norm)
			if err != nil {
				return cveListPayload{}, err
			}
			return cveListPayload{Records: recs}, nil
		})
	})
	if err != nil {
		return nil, false, err
	}
	return val.Records, stale, nil
}

type osvPayload struct {
	Records []CVERecord `json:"records"`
}

func (s *Service) osvQuery(ctx context.Context, ecosystem, packageName, version string) ([]CVERecord, bool, error) {
	ps, err := s.prepareSource(ctx, sourceOSV)
	if err != nil {
		return nil, false, err
	}
	type keyStruct struct {
		Ecosystem string `json:"ecosystem"`
		Package   string `json:"package"`
		Version   string `json:"version,omitempty"`
	}
	key := hashKey("v1:osv:query", keyStruct{
		Ecosystem: strings.TrimSpace(ecosystem),
		Package:   strings.TrimSpace(packageName),
		Version:   strings.TrimSpace(version),
	})
	val, stale, err := cachedJSON(s, ctx, sourceOSV, key, 0, func(ctx context.Context) (osvPayload, error) {
		return callSourceValue(s, ctx, ps, "", func(ctx context.Context) (osvPayload, error) {
			recs, err := ps.adapter.QueryOSV(ctx, strings.TrimSpace(ecosystem), strings.TrimSpace(packageName), strings.TrimSpace(version))
			if err != nil {
				return osvPayload{}, err
			}
			return osvPayload{Records: recs}, nil
		})
	})
	if err != nil {
		return nil, false, err
	}
	return val.Records, stale, nil
}

type ghsaPagePayload struct {
	Records    []CVERecord `json:"records"`
	NextCursor string      `json:"next_cursor,omitempty"`
}

// ghsaSearchPage runs one cached, quota-aware GitHub advisories page. Cursor
// pagination is used when the adapter supports GHSACursorAdapter; otherwise
// the legacy single-page SearchGHSA path is used and no cursor is returned.
func (s *Service) ghsaSearchPage(ctx context.Context, q GHSAQuery) ([]CVERecord, string, bool, error) {
	ps, err := s.prepareSource(ctx, sourceGitHub)
	if err != nil {
		return nil, "", false, err
	}
	after, err := normalizeGHSACursor(q.After)
	if err != nil {
		return nil, "", false, err
	}
	type keyStruct struct {
		Ecosystem    string `json:"ecosystem,omitempty"`
		Affects      string `json:"affects,omitempty"`
		Severity     string `json:"severity,omitempty"`
		CVEID        string `json:"cve_id,omitempty"`
		Type         string `json:"type,omitempty"`
		PerPage      int    `json:"per_page,omitempty"`
		After        string `json:"after,omitempty"`
		UpdatedSince string `json:"updated_since,omitempty"`
	}
	// Match the exact upstream "updated" query value so sub-second window
	// differences on the same date share one cache entry. The v2 prefix keeps
	// pre-cursor page caches (which all held the same first page) from being
	// reused.
	updatedSince := ghsaUpdatedParam(q.UpdatedSince)
	key := hashKey("v2:github:advisories", keyStruct{
		Ecosystem:    strings.TrimSpace(q.Ecosystem),
		Affects:      strings.TrimSpace(q.Affects),
		Severity:     strings.TrimSpace(q.Severity),
		CVEID:        strings.ToUpper(strings.TrimSpace(q.CVEID)),
		Type:         strings.TrimSpace(q.Type),
		PerPage:      q.PerPage,
		After:        after,
		UpdatedSince: updatedSince,
	})
	val, stale, err := cachedJSON(s, ctx, sourceGitHub, key, 0, func(ctx context.Context) (ghsaPagePayload, error) {
		token, err := ps.apiKey(s.Sealer)
		if err != nil {
			return ghsaPagePayload{}, err
		}
		return callSourceValue(s, ctx, ps, token, func(ctx context.Context) (ghsaPagePayload, error) {
			if adapter, ok := ps.adapter.(GHSACursorAdapter); ok {
				recs, next, err := adapter.SearchGHSACursor(ctx, q, token)
				if err != nil {
					return ghsaPagePayload{}, err
				}
				// A malformed or oversized upstream cursor must surface as a
				// continuation failure rather than silently ending pagination
				// (which would advance the watermark past unseen pages).
				if next, err = normalizeGHSACursor(next); err != nil {
					return ghsaPagePayload{}, err
				}
				return ghsaPagePayload{Records: recs, NextCursor: next}, nil
			}
			if after != "" {
				return ghsaPagePayload{}, errors.New("intel: github advisories cursor pagination unsupported by adapter")
			}
			recs, err := ps.adapter.SearchGHSA(ctx, q, token)
			if err != nil {
				return ghsaPagePayload{}, err
			}
			return ghsaPagePayload{Records: recs}, nil
		})
	})
	if err != nil {
		return nil, "", false, err
	}
	return val.Records, val.NextCursor, stale, nil
}

func (s *Service) ghsaSearch(ctx context.Context, q GHSAQuery) ([]CVERecord, bool, error) {
	recs, _, stale, err := s.ghsaSearchPage(ctx, q)
	if err != nil {
		return nil, false, err
	}
	return recs, stale, nil
}

type kevPayload struct {
	Entries []KEVEntry `json:"entries"`
}

func (s *Service) kevCatalog(ctx context.Context) ([]KEVEntry, bool, error) {
	ps, err := s.prepareSource(ctx, sourceKEV)
	if err != nil {
		return nil, false, err
	}
	key := hashKey("v1:kev:catalog", "all")
	val, stale, err := cachedJSON(s, ctx, sourceKEV, key, 0, func(ctx context.Context) (kevPayload, error) {
		return callSourceValue(s, ctx, ps, "", func(ctx context.Context) (kevPayload, error) {
			entries, err := ps.adapter.FetchKEV(ctx)
			if err != nil {
				return kevPayload{}, err
			}
			return kevPayload{Entries: entries}, nil
		})
	})
	if err != nil {
		return nil, false, err
	}
	return val.Entries, stale, nil
}

type epssPayload struct {
	Entries []EPSSEntry `json:"entries"`
}

func (s *Service) epssBatch(ctx context.Context, ids []string) ([]EPSSEntry, bool, error) {
	norm := sortedUniqueIDs(ids)
	if len(norm) == 0 {
		return []EPSSEntry{}, false, nil
	}
	ps, err := s.prepareSource(ctx, sourceEPSS)
	if err != nil {
		return nil, false, err
	}
	key := hashKey("v1:epss:batch", norm)
	val, stale, err := cachedJSON(s, ctx, sourceEPSS, key, 0, func(ctx context.Context) (epssPayload, error) {
		return callSourceValue(s, ctx, ps, "", func(ctx context.Context) (epssPayload, error) {
			entries, err := ps.adapter.FetchEPSSBatch(ctx, norm)
			if err != nil {
				return epssPayload{}, err
			}
			return epssPayload{Entries: entries}, nil
		})
	})
	if err != nil {
		return nil, false, err
	}
	return val.Entries, stale, nil
}

type exploitDBPayload struct {
	Refs []ExploitRef `json:"refs"`
}

func (s *Service) exploitDBSearch(ctx context.Context, q ExploitDBQuery) ([]ExploitRef, bool, error) {
	ps, err := s.prepareSource(ctx, sourceExploitDB)
	if err != nil {
		return nil, false, err
	}
	type keyStruct struct {
		Query string `json:"query,omitempty"`
		CVEID string `json:"cve_id,omitempty"`
		Limit int    `json:"limit,omitempty"`
	}
	key := hashKey("v1:exploitdb:search", keyStruct{
		Query: strings.TrimSpace(q.Query),
		CVEID: strings.ToUpper(strings.TrimSpace(q.CVEID)),
		Limit: q.Limit,
	})
	val, stale, err := cachedJSON(s, ctx, sourceExploitDB, key, 0, func(ctx context.Context) (exploitDBPayload, error) {
		return callSourceValue(s, ctx, ps, "", func(ctx context.Context) (exploitDBPayload, error) {
			refs, err := ps.adapter.SearchExploitDB(ctx, q)
			if err != nil {
				return exploitDBPayload{}, err
			}
			return exploitDBPayload{Refs: refs}, nil
		})
	})
	if err != nil {
		return nil, false, err
	}
	return val.Refs, stale, nil
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

var knownSourceOrder = []string{
	sourceNVD, sourceCVEList, sourceOSV, sourceGitHub, sourceKEV, sourceEPSS, sourceExploitDB,
}

func orderedSources(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for _, src := range knownSourceOrder {
		if set[src] {
			out = append(out, src)
		}
	}
	return out
}

func clampLimit(limit, def, max int) int {
	if limit <= 0 {
		limit = def
	}
	if limit > max {
		limit = max
	}
	return limit
}

func techLabel(tech TechSpec) string {
	return strings.TrimSpace(tech.Name)
}

func nonEmptyStrings(vals ...string) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func appendUniqueString(list []string, v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return list
	}
	for _, existing := range list {
		if existing == v {
			return list
		}
	}
	return append(list, v)
}

func confidenceRank(c string) int {
	switch strings.ToLower(c) {
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	case ConfidenceLow:
		return 1
	}
	return 0
}

func bumpConfidence(current *string, candidate string) {
	if candidate == "" {
		return
	}
	if confidenceRank(candidate) > confidenceRank(*current) {
		*current = strings.ToLower(candidate)
	}
}

func cveRecordKey(rec CVERecord) string {
	if id := strings.ToUpper(strings.TrimSpace(rec.CVEID)); id != "" {
		return id
	}
	return strings.ToUpper(strings.TrimSpace(rec.ID))
}

func citationForRecord(rec CVERecord) Citation {
	src := strings.TrimSpace(rec.Source)
	if src == "" {
		src = sourceNVD
	}
	refID := cveRecordKey(rec)
	url := ""
	switch src {
	case sourceNVD:
		if refID != "" && cveIDRe.MatchString(refID) {
			url = "https://nvd.nist.gov/vuln/detail/" + refID
		}
	case sourceCVEList:
		if refID != "" && cveIDRe.MatchString(refID) {
			url = "https://www.cve.org/CVERecord?id=" + refID
		}
	case sourceOSV:
		id := strings.TrimSpace(rec.ID)
		if id == "" {
			id = refID
		}
		if id != "" {
			url = "https://osv.dev/vulnerability/" + id
		}
	case sourceGitHub:
		id := strings.TrimSpace(rec.ID)
		if id != "" {
			url = "https://github.com/advisories/" + id
		}
	case sourceKEV:
		url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
	case sourceEPSS:
		url = "https://www.first.org/epss/"
	}
	return Citation{Source: src, URL: url, RefID: refID, LicenseNote: rec.LicenseNote}
}

func dedupeCitations(in []Citation) []Citation {
	if len(in) == 0 {
		return nil
	}
	out := make([]Citation, 0, len(in))
	seen := map[string]bool{}
	for _, c := range in {
		k := c.Source + "\x00" + c.URL + "\x00" + c.RefID
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, c)
	}
	return out
}

func appendAffectedProducts(base, extra []AffectedProduct) []AffectedProduct {
	out := append([]AffectedProduct{}, base...)
	for _, item := range extra {
		found := false
		for i := range out {
			if out[i].Vendor == item.Vendor && out[i].Product == item.Product &&
				out[i].Package == item.Package && out[i].Ecosystem == item.Ecosystem {
				out[i].Versions = dedupeStrings(append(out[i].Versions, item.Versions...))
				out[i].CPEs = dedupeStrings(append(out[i].CPEs, item.CPEs...))
				found = true
				break
			}
		}
		if !found {
			item.Versions = dedupeStrings(item.Versions)
			item.CPEs = dedupeStrings(item.CPEs)
			out = append(out, item)
		}
	}
	return out
}

// mergeCVERecord combines two normalized records for the same CVE, keeping
// base fields and filling gaps from extra.
func mergeCVERecord(base, extra CVERecord) CVERecord {
	out := base
	if out.CVEID == "" {
		out.CVEID = extra.CVEID
	}
	if out.ID == "" {
		out.ID = extra.ID
	}
	if out.Description == "" {
		out.Description = extra.Description
	}
	if extra.CVSSScore > out.CVSSScore {
		out.CVSSScore = extra.CVSSScore
		if extra.CVSSVector != "" {
			out.CVSSVector = extra.CVSSVector
		}
		if extra.CVSSVersion != "" {
			out.CVSSVersion = extra.CVSSVersion
		}
	}
	if out.CVSSVector == "" {
		out.CVSSVector = extra.CVSSVector
	}
	if out.CVSSVersion == "" {
		out.CVSSVersion = extra.CVSSVersion
	}
	if severityStringRank(extra.Severity) > severityStringRank(out.Severity) {
		out.Severity = extra.Severity
	}
	if out.Severity == "" {
		out.Severity = extra.Severity
	}
	if out.Published.IsZero() {
		out.Published = extra.Published
	} else if !extra.Published.IsZero() && extra.Published.Before(out.Published) {
		out.Published = extra.Published
	}
	if out.Updated.IsZero() {
		out.Updated = extra.Updated
	} else if extra.Updated.After(out.Updated) {
		out.Updated = extra.Updated
	}
	out.CPEs = dedupeStrings(append(append([]string{}, out.CPEs...), extra.CPEs...))
	out.AffectedProducts = appendAffectedProducts(out.AffectedProducts, extra.AffectedProducts)
	out.References = dedupeStrings(append(append([]string{}, out.References...), extra.References...))
	out.ExploitRefs = dedupeStrings(append(append([]string{}, out.ExploitRefs...), extra.ExploitRefs...))
	out.Aliases = dedupeStrings(append(append([]string{}, out.Aliases...), extra.Aliases...))
	if out.Source == "" {
		out.Source = extra.Source
	}
	if out.LicenseNote == "" {
		out.LicenseNote = extra.LicenseNote
	}
	return out
}

func severityStringRank(s string) int {
	switch normalizeSeverity(s) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	}
	return 0
}

func severityNameForRecord(rec CVERecord) string {
	s := normalizeSeverity(rec.Severity)
	if s != "" {
		return s
	}
	if rec.CVSSScore > 0 {
		return severityFromScore(rec.CVSSScore)
	}
	return ""
}

func severityRankForRecord(rec CVERecord) int {
	switch severityNameForRecord(rec) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	}
	return 0
}

func parseSeverityMin(s string) (int, error) {
	v := strings.ToUpper(strings.TrimSpace(s))
	if v == "" {
		return 0, nil
	}
	switch v {
	case "LOW":
		return 1, nil
	case "MEDIUM", "MODERATE":
		return 2, nil
	case "HIGH":
		return 3, nil
	case "CRITICAL":
		return 4, nil
	}
	return 0, fmt.Errorf("intel: invalid severity_min %q (expected low, medium, high, or critical)", s)
}

// ---------------------------------------------------------------------------
// TechToCVE
// ---------------------------------------------------------------------------

type techCandAgg struct {
	cve         CVERecord
	confidence  string
	reasons     []string
	matchedTech []string
	sources     []string
	epss        *EPSSEntry
	kev         *KEVEntry
}

// TechToCVE maps observed technologies to CVE candidates using NVD keyword
// searches (plus an optional recent-window query), CPE/version range matching,
// and best-effort EPSS/KEV enrichment. Results are candidates with explicit
// confidence, never auto-verified findings.
func (s *Service) TechToCVE(ctx context.Context, req TechRequest) (TechResult, error) {
	res := TechResult{
		Candidates:     []CVECandidate{},
		SourcesQueried: []string{},
		QueriedAt:      s.now().UTC(),
	}
	if len(req.Technologies) == 0 {
		return TechResult{}, errors.New("intel: tech_to_cve requires at least one technology")
	}
	if len(req.Technologies) > 20 {
		return TechResult{}, errors.New("intel: tech_to_cve supports at most 20 technologies")
	}
	limit := clampLimit(req.Limit, 25, 100)
	recentDays := req.IncludeRecentDays
	if recentDays > 30 {
		recentDays = 30
	}
	techs := make([]TechSpec, 0, len(req.Technologies))
	for _, t := range req.Technologies {
		t.Name = strings.TrimSpace(t.Name)
		t.Vendor = strings.TrimSpace(t.Vendor)
		t.Version = strings.TrimSpace(t.Version)
		if t.Name == "" {
			return TechResult{}, errors.New("intel: technology name is required")
		}
		techs = append(techs, t)
	}

	aggs := map[string]*techCandAgg{}
	sourceSet := map[string]bool{}
	stale := false
	queried := false
	succeeded := false
	var firstErr error
	now := s.now().UTC()

	for _, tech := range techs {
		keyword := strings.Join(nonEmptyStrings(tech.Vendor, tech.Name), " ")
		queries := []NVDQuery{{Keyword: keyword, ResultsPerPage: 100}}
		if recentDays > 0 {
			queries = append(queries, NVDQuery{
				Keyword:        keyword,
				PubStartDate:   now.Add(-time.Duration(recentDays) * 24 * time.Hour),
				PubEndDate:     now,
				ResultsPerPage: 100,
			})
		}
		for _, q := range queries {
			queried = true
			recs, _, st, err := s.nvdSearch(ctx, q)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				if !errors.Is(err, ErrSourceDisabled) {
					res.Warnings = append(res.Warnings, fmt.Sprintf("nvd query for %s failed: %v", tech.Name, err))
				}
				continue
			}
			succeeded = true
			sourceSet[sourceNVD] = true
			if st {
				stale = true
			}
			for _, rec := range recs {
				ok, conf, reason := MatchTech(tech, rec)
				if !ok {
					continue
				}
				if rec.Source == "" {
					rec.Source = sourceNVD
				}
				if rec.CVEID == "" {
					rec.CVEID = strings.ToUpper(strings.TrimSpace(rec.ID))
				}
				key := cveRecordKey(rec)
				if key == "" {
					continue
				}
				a := aggs[key]
				if a == nil {
					a = &techCandAgg{cve: rec}
					aggs[key] = a
				} else {
					a.cve = mergeCVERecord(a.cve, rec)
				}
				bumpConfidence(&a.confidence, conf)
				a.reasons = appendUniqueString(a.reasons, reason)
				a.matchedTech = appendUniqueString(a.matchedTech, techLabel(tech))
				a.sources = appendUniqueString(a.sources, firstNonEmpty(rec.Source, sourceNVD))
			}
		}
	}
	if queried && !succeeded && firstErr != nil {
		return TechResult{}, firstErr
	}

	list := make([]*techCandAgg, 0, len(aggs))
	for _, a := range aggs {
		list = append(list, a)
	}

	// Best-effort EPSS and KEV enrichment for matched candidates.
	if len(list) > 0 {
		ids := make([]string, 0, len(list))
		for _, a := range list {
			if id := cveRecordKey(a.cve); id != "" {
				ids = append(ids, id)
			}
		}
		if entries, st, err := s.epssBatch(ctx, ids); err == nil {
			sourceSet[sourceEPSS] = true
			if st {
				stale = true
			}
			epssMap := make(map[string]EPSSEntry, len(entries))
			for _, e := range entries {
				epssMap[strings.ToUpper(strings.TrimSpace(e.CVEID))] = e
			}
			for _, a := range list {
				if e, ok := epssMap[cveRecordKey(a.cve)]; ok {
					cp := e
					a.epss = &cp
				}
			}
		} else if !errors.Is(err, ErrSourceDisabled) {
			res.Warnings = append(res.Warnings, "epss unavailable: "+err.Error())
		}
		if entries, st, err := s.kevCatalog(ctx); err == nil {
			sourceSet[sourceKEV] = true
			if st {
				stale = true
			}
			kevMap := make(map[string]KEVEntry, len(entries))
			for _, k := range entries {
				kevMap[strings.ToUpper(strings.TrimSpace(k.CVEID))] = k
			}
			for _, a := range list {
				if k, ok := kevMap[cveRecordKey(a.cve)]; ok {
					cp := k
					a.kev = &cp
					a.sources = appendUniqueString(a.sources, sourceKEV)
				}
			}
		} else if !errors.Is(err, ErrSourceDisabled) {
			res.Warnings = append(res.Warnings, "kev unavailable: "+err.Error())
		}
	}

	sort.SliceStable(list, func(i, j int) bool {
		ri, rj := confidenceRank(list[i].confidence), confidenceRank(list[j].confidence)
		if ri != rj {
			return ri > rj
		}
		if list[i].cve.CVSSScore != list[j].cve.CVSSScore {
			return list[i].cve.CVSSScore > list[j].cve.CVSSScore
		}
		if !list[i].cve.Published.Equal(list[j].cve.Published) {
			return list[i].cve.Published.After(list[j].cve.Published)
		}
		return cveRecordKey(list[i].cve) < cveRecordKey(list[j].cve)
	})
	res.Total = len(list)
	if len(list) > limit {
		list = list[:limit]
	}

	var citations []Citation
	for _, a := range list {
		cid := cveRecordKey(a.cve)
		cits := []Citation{citationForRecord(a.cve)}
		citations = append(citations, cits...)
		conf := a.confidence
		if conf == "" {
			conf = ConfidenceLow
		}
		if a.sources == nil {
			a.sources = []string{sourceNVD}
		}
		res.Candidates = append(res.Candidates, CVECandidate{
			CVE:         a.cve,
			CVEID:       cid,
			Status:      CandidateStatus,
			Confidence:  conf,
			MatchReason: strings.Join(a.reasons, "; "),
			MatchedTech: a.matchedTech,
			EPSS:        a.epss,
			KEV:         a.kev,
			Sources:     a.sources,
			Citations:   cits,
		})
	}
	res.Citations = dedupeCitations(citations)
	res.SourcesQueried = orderedSources(sourceSet)
	res.Stale = stale
	return res, nil
}

// ---------------------------------------------------------------------------
// CVESearch
// ---------------------------------------------------------------------------

func buildNVDCPEField(raw string) (cpeName, virtualMatch string, err error) {
	c := strings.TrimSpace(raw)
	if c == "" {
		return "", "", nil
	}
	lower := strings.ToLower(c)
	if !strings.HasPrefix(lower, "cpe:2.3:") && !strings.HasPrefix(lower, "cpe:/") {
		return "", "", errors.New("intel: invalid CPE value (expected cpe:2.3:... or cpe:/...)")
	}
	if strings.HasPrefix(lower, "cpe:2.3:") {
		parts := splitCPEEscaped(c)
		if len(parts) == 13 {
			ver := strings.TrimSpace(parts[5])
			if ver != "" && ver != "*" && ver != "-" {
				return c, "", nil
			}
			return "", c, nil
		}
	}
	return "", c, nil
}

// CVESearch searches NVD by keyword/vendor/product/CPE with severity filtering,
// merges and dedupes results, and fills exact-ID queries with CVE List data
// when available.
func (s *Service) CVESearch(ctx context.Context, req SearchRequest) (SearchResult, error) {
	res := SearchResult{
		CVEs:      []CVERecord{},
		Sources:   []string{},
		QueriedAt: s.now().UTC(),
	}
	query := strings.TrimSpace(req.Query)
	product := strings.TrimSpace(req.Product)
	vendor := strings.TrimSpace(req.Vendor)
	cpe := strings.TrimSpace(req.CPE)
	if query == "" && product == "" && vendor == "" && cpe == "" {
		return SearchResult{}, errors.New("intel: cve_search requires query, product, vendor, or cpe")
	}
	minRank, err := parseSeverityMin(req.SeverityMin)
	if err != nil {
		return SearchResult{}, err
	}
	limit := clampLimit(req.Limit, 20, 100)

	cpeName, virtualMatch, err := buildNVDCPEField(cpe)
	if err != nil {
		return SearchResult{}, err
	}
	keyword := strings.Join(nonEmptyStrings(query, vendor, product), " ")
	q := NVDQuery{
		Keyword:            keyword,
		CPEName:            cpeName,
		VirtualMatchString: virtualMatch,
	}
	discovered, err := s.nvdSearchAll(ctx, q)
	if err != nil {
		return SearchResult{}, err
	}
	recs := discovered.Records
	stale := discovered.Stale
	sourceSet := map[string]bool{sourceNVD: true}
	warnings := append([]string{}, discovered.Warnings...)

	byKey := map[string]CVERecord{}
	order := make([]string, 0, len(recs))
	for _, rec := range recs {
		key := cveRecordKey(rec)
		if key == "" {
			continue
		}
		if _, ok := byKey[key]; !ok {
			order = append(order, key)
			byKey[key] = rec
		} else {
			byKey[key] = mergeCVERecord(byKey[key], rec)
		}
	}

	// Exact CVE ID queries get a best-effort CVE List merge.
	upQuery := strings.ToUpper(query)
	if query != "" && cveIDRe.MatchString(upQuery) {
		extra, st, lerr := s.cveListGet(ctx, []string{upQuery})
		if lerr == nil {
			sourceSet[sourceCVEList] = true
			if st {
				stale = true
			}
			for _, rec := range extra {
				key := cveRecordKey(rec)
				if key == "" {
					continue
				}
				if existing, ok := byKey[key]; ok {
					byKey[key] = mergeCVERecord(existing, rec)
				} else {
					order = append(order, key)
					byKey[key] = rec
				}
			}
		} else if !errors.Is(lerr, ErrSourceDisabled) {
			warnings = append(warnings, "cvelistv5 unavailable: "+lerr.Error())
		}
	}

	filtered := make([]CVERecord, 0, len(order))
	for _, key := range order {
		rec := byKey[key]
		if rec.Source == "" {
			rec.Source = sourceNVD
		}
		if minRank > 0 && severityRankForRecord(rec) < minRank {
			continue
		}
		filtered = append(filtered, rec)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		if filtered[i].CVSSScore != filtered[j].CVSSScore {
			return filtered[i].CVSSScore > filtered[j].CVSSScore
		}
		if !filtered[i].Published.Equal(filtered[j].Published) {
			return filtered[i].Published.After(filtered[j].Published)
		}
		return cveRecordKey(filtered[i]) < cveRecordKey(filtered[j])
	})
	res.Total = len(filtered)
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	var citations []Citation
	for _, rec := range filtered {
		citations = append(citations, citationForRecord(rec))
	}
	res.CVEs = filtered
	res.Citations = dedupeCitations(citations)
	res.Sources = orderedSources(sourceSet)
	res.Stale = stale
	res.Warnings = warnings
	return res, nil
}

// ---------------------------------------------------------------------------
// CVEFresh
// ---------------------------------------------------------------------------

type freshCandAgg struct {
	cve         CVERecord
	confidence  string
	reasons     []string
	matchedTech []string
	sources     []string
	kev         *KEVEntry
}

func kevAddedDay(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	layouts := []string{"2006-01-02", time.RFC3339, "2006-01-02T15:04:05Z"}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format("2006-01-02")
		}
	}
	if len(s) >= 10 {
		if _, err := time.Parse("2006-01-02", s[:10]); err == nil {
			return s[:10]
		}
	}
	return ""
}

func parseDayTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{"2006-01-02", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func keywordMatchesRecord(rec CVERecord, kw string) bool {
	k := strings.ToLower(strings.TrimSpace(kw))
	if k == "" {
		return false
	}
	parts := []string{rec.CVEID, rec.ID, rec.Description}
	parts = append(parts, rec.CPEs...)
	parts = append(parts, rec.Aliases...)
	for _, ap := range rec.AffectedProducts {
		parts = append(parts, ap.Vendor, ap.Product, ap.Package, ap.Ecosystem)
		parts = append(parts, ap.Versions...)
		parts = append(parts, ap.CPEs...)
	}
	return strings.Contains(strings.ToLower(strings.Join(parts, " ")), k)
}

// matchProductFilter matches a product filter term against a record's affected
// products/CPEs (structured match -> medium) or description (low).
func matchProductFilter(rec CVERecord, product string) (string, string, bool) {
	term := strings.TrimSpace(product)
	if term == "" {
		return "", "", false
	}
	ok, conf, _ := MatchTech(TechSpec{Name: term}, rec)
	if !ok {
		return "", "", false
	}
	// MatchTech with no version returns medium for product matches and low for
	// description-only mentions; keep that distinction.
	return term, conf, true
}

// CVEFresh returns CVEs published or updated within the clamped window
// (1..30 days, default from settings or 7), plus CISA KEV additions in the
// window, deduplicated by cve_id and filtered/annotated with match reasons.
func (s *Service) CVEFresh(ctx context.Context, req FreshRequest) (FreshResult, error) {
	res := FreshResult{
		Candidates:     []FreshCandidate{},
		SourcesQueried: []string{},
		QueriedAt:      s.now().UTC(),
	}
	days := req.SinceDays
	if days == 0 {
		days = defaultFreshDays
		if s.Store != nil {
			if st, err := s.Store.GetIntelSettings(ctx); err == nil && st.FreshSinceDays > 0 {
				days = st.FreshSinceDays
			}
		}
	}
	if days < 1 {
		days = 1
	}
	if days > 30 {
		days = 30
	}
	minRank, err := parseSeverityMin(req.SeverityMin)
	if err != nil {
		return FreshResult{}, err
	}
	limit := clampLimit(req.Limit, 50, 100)
	now := s.now().UTC()
	since := now.Add(-time.Duration(days) * 24 * time.Hour)
	sinceDay := since.Format("2006-01-02")
	nowDay := now.Format("2006-01-02")
	res.Since = since.Format(time.RFC3339)

	sourceSet := map[string]bool{}
	stale := false
	var warnings []string
	byID := map[string]*freshCandAgg{}

	mergeInto := func(rec CVERecord) *freshCandAgg {
		if rec.Source == "" {
			rec.Source = sourceNVD
		}
		if rec.LicenseNote == "" && rec.Source == sourceNVD {
			rec.LicenseNote = licenseNVD
		}
		key := cveRecordKey(rec)
		if key == "" {
			return nil
		}
		a := byID[key]
		if a == nil {
			a = &freshCandAgg{cve: rec}
			byID[key] = a
		} else {
			a.cve = mergeCVERecord(a.cve, rec)
		}
		a.sources = appendUniqueString(a.sources, rec.Source)
		return a
	}

	// NVD published and last-modified windows (paginated with a bounded cap).
	qPub := NVDQuery{PubStartDate: since, PubEndDate: now}
	qMod := NVDQuery{LastModStartDate: since, LastModEndDate: now}
	pubRes, pubErr := s.nvdSearchAll(ctx, qPub)
	modRes, modErr := s.nvdSearchAll(ctx, qMod)
	if pubErr != nil && modErr != nil {
		return FreshResult{}, pubErr
	}
	if pubErr != nil {
		if errors.Is(pubErr, ErrSourceDisabled) {
			return FreshResult{}, pubErr
		}
		warnings = append(warnings, "nvd published window unavailable: "+pubErr.Error())
	} else {
		sourceSet[sourceNVD] = true
		if pubRes.Stale {
			stale = true
		}
		warnings = append(warnings, pubRes.Warnings...)
		for _, rec := range pubRes.Records {
			mergeInto(rec)
		}
	}
	if modErr != nil {
		if errors.Is(modErr, ErrSourceDisabled) {
			return FreshResult{}, modErr
		}
		warnings = append(warnings, "nvd modified window unavailable: "+modErr.Error())
	} else {
		sourceSet[sourceNVD] = true
		if modRes.Stale {
			stale = true
		}
		warnings = append(warnings, modRes.Warnings...)
		for _, rec := range modRes.Records {
			mergeInto(rec)
		}
	}

	// KEV additions and catalog attached to candidates.
	kevByID := map[string]KEVEntry{}
	kevEntries, kevStale, kevErr := s.kevCatalog(ctx)
	if kevErr == nil {
		sourceSet[sourceKEV] = true
		if kevStale {
			stale = true
		}
		for _, k := range kevEntries {
			id := strings.ToUpper(strings.TrimSpace(k.CVEID))
			if id == "" {
				continue
			}
			kevByID[id] = k
			addedDay := kevAddedDay(k.DateAdded)
			if addedDay == "" || addedDay < sinceDay || addedDay > nowDay {
				continue
			}
			kcopy := k
			a := byID[id]
			if a == nil {
				var affected []AffectedProduct
				if strings.TrimSpace(k.Vendor) != "" || strings.TrimSpace(k.Product) != "" {
					affected = []AffectedProduct{{
						Vendor:  strings.TrimSpace(k.Vendor),
						Product: strings.TrimSpace(k.Product),
					}}
				}
				rec := CVERecord{
					CVEID:            id,
					ID:               id,
					Description:      firstNonEmpty(k.Description, k.Name),
					AffectedProducts: affected,
					Source:           sourceKEV,
					LicenseNote:      licenseKEV,
				}
				if t, ok := parseDayTime(k.DateAdded); ok {
					rec.Published = t
				}
				a = &freshCandAgg{cve: rec}
				byID[id] = a
			}
			a.kev = &kcopy
			a.sources = appendUniqueString(a.sources, sourceKEV)
			a.reasons = appendUniqueString(a.reasons, fmt.Sprintf("CISA KEV added %s", k.DateAdded))
			bumpConfidence(&a.confidence, ConfidenceMedium)
		}
		for id, a := range byID {
			if k, ok := kevByID[id]; ok && a.kev == nil {
				kcopy := k
				a.kev = &kcopy
				a.sources = appendUniqueString(a.sources, sourceKEV)
				a.reasons = appendUniqueString(a.reasons, "listed in CISA KEV")
				bumpConfidence(&a.confidence, ConfidenceMedium)
			}
		}
	} else if errors.Is(kevErr, ErrSourceDisabled) {
		if req.KEVOnly {
			return FreshResult{}, kevErr
		}
	} else {
		if req.KEVOnly {
			return FreshResult{}, kevErr
		}
		warnings = append(warnings, "kev unavailable: "+kevErr.Error())
	}

	filtered := make([]*freshCandAgg, 0, len(byID))
	for _, a := range byID {
		rec := a.cve
		if minRank > 0 && severityRankForRecord(rec) < minRank {
			continue
		}
		if req.KEVOnly && a.kev == nil {
			continue
		}
		hadFilter := false
		if req.MatchObservedTech && len(req.ObservedTech) > 0 {
			hadFilter = true
			matchedAny := false
			bestConf := ""
			var reasons, matchedTech []string
			for _, tech := range req.ObservedTech {
				if strings.TrimSpace(tech.Name) == "" {
					continue
				}
				ok, conf, reason := MatchTech(tech, rec)
				if !ok {
					continue
				}
				matchedAny = true
				reasons = appendUniqueString(reasons, reason)
				matchedTech = appendUniqueString(matchedTech, techLabel(tech))
				if confidenceRank(conf) > confidenceRank(bestConf) {
					bestConf = conf
				}
			}
			if !matchedAny {
				continue
			}
			for _, r := range reasons {
				a.reasons = appendUniqueString(a.reasons, r)
			}
			for _, t := range matchedTech {
				a.matchedTech = appendUniqueString(a.matchedTech, t)
			}
			bumpConfidence(&a.confidence, bestConf)
		}
		if len(req.Products) > 0 {
			hadFilter = true
			matchedAny := false
			for _, product := range req.Products {
				if _, conf, ok := matchProductFilter(rec, product); ok {
					matchedAny = true
					a.reasons = appendUniqueString(a.reasons, fmt.Sprintf("matched product %q", strings.TrimSpace(product)))
					bumpConfidence(&a.confidence, conf)
					break
				}
			}
			if !matchedAny {
				continue
			}
		}
		if len(req.Keywords) > 0 {
			hadFilter = true
			matchedAny := false
			for _, kw := range req.Keywords {
				if keywordMatchesRecord(rec, kw) {
					matchedAny = true
					a.reasons = appendUniqueString(a.reasons, fmt.Sprintf("matched keyword %q", strings.TrimSpace(kw)))
					bumpConfidence(&a.confidence, ConfidenceLow)
					break
				}
			}
			if !matchedAny {
				continue
			}
		}
		if !hadFilter {
			a.reasons = appendUniqueString(a.reasons, fmt.Sprintf("published or updated in last %d days", days))
			bumpConfidence(&a.confidence, ConfidenceLow)
		}
		if a.confidence == "" {
			a.confidence = ConfidenceLow
		}
		if len(a.reasons) == 0 {
			a.reasons = appendUniqueString(a.reasons, "matched recent CVE filter")
		}
		if len(a.sources) == 0 {
			a.sources = []string{sourceNVD}
		}
		filtered = append(filtered, a)
	}

	sort.SliceStable(filtered, func(i, j int) bool {
		ri, rj := confidenceRank(filtered[i].confidence), confidenceRank(filtered[j].confidence)
		if ri != rj {
			return ri > rj
		}
		pi, pj := filtered[i].cve.Published, filtered[j].cve.Published
		if !pi.Equal(pj) {
			return pi.After(pj)
		}
		if filtered[i].cve.CVSSScore != filtered[j].cve.CVSSScore {
			return filtered[i].cve.CVSSScore > filtered[j].cve.CVSSScore
		}
		return cveRecordKey(filtered[i].cve) < cveRecordKey(filtered[j].cve)
	})
	res.Total = len(filtered)
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}

	var citations []Citation
	for _, a := range filtered {
		cid := cveRecordKey(a.cve)
		cits := []Citation{citationForRecord(a.cve)}
		if a.kev != nil {
			cits = append(cits, Citation{
				Source:      sourceKEV,
				URL:         "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
				RefID:       cid,
				LicenseNote: licenseKEV,
			})
		}
		citations = append(citations, cits...)
		res.Candidates = append(res.Candidates, FreshCandidate{
			CVE:         a.cve,
			CVEID:       cid,
			Status:      CandidateStatus,
			Confidence:  a.confidence,
			MatchReason: strings.Join(a.reasons, "; "),
			MatchedTech: a.matchedTech,
			KEV:         a.kev,
			Sources:     a.sources,
			Citations:   cits,
		})
	}
	res.Citations = dedupeCitations(citations)
	res.SourcesQueried = orderedSources(sourceSet)
	res.Stale = stale
	res.Warnings = warnings
	return res, nil
}

// ---------------------------------------------------------------------------
// CVEEnrich
// ---------------------------------------------------------------------------

// CVEEnrich batch-enriches up to 100 CVE IDs from NVD and FIRST EPSS (required)
// plus CISA KEV and Exploit-DB references (best effort with warnings). Optional
// source failures do not abort the result.
func (s *Service) CVEEnrich(ctx context.Context, cveIDs []string) (EnrichResult, error) {
	res := EnrichResult{
		Entries:        []EnrichedCVE{},
		SourcesQueried: []string{},
		QueriedAt:      s.now().UTC(),
	}
	if len(cveIDs) == 0 {
		return EnrichResult{}, errors.New("intel: cve_enrich requires at least one CVE id")
	}
	if len(cveIDs) > maxCVEEnrichIDs {
		return EnrichResult{}, fmt.Errorf("intel: cve_enrich supports at most %d CVE IDs", maxCVEEnrichIDs)
	}
	ids := make([]string, 0, len(cveIDs))
	seen := map[string]bool{}
	for _, raw := range cveIDs {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if !cveIDRe.MatchString(id) {
			return EnrichResult{}, fmt.Errorf("intel: invalid CVE id %q", raw)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return EnrichResult{}, errors.New("intel: cve_enrich requires at least one CVE id")
	}

	sourceSet := map[string]bool{}
	var warnings []string
	stale := false

	nvdRecs, nvdStale, err := s.nvdBatch(ctx, ids)
	if err != nil {
		return EnrichResult{}, err
	}
	sourceSet[sourceNVD] = true
	if nvdStale {
		stale = true
	}
	nvdMap := make(map[string]CVERecord, len(nvdRecs))
	for _, rec := range nvdRecs {
		key := cveRecordKey(rec)
		if key == "" {
			continue
		}
		if existing, ok := nvdMap[key]; ok {
			nvdMap[key] = mergeCVERecord(existing, rec)
		} else {
			nvdMap[key] = rec
		}
	}

	epssEntries, epssStale, err := s.epssBatch(ctx, ids)
	if err != nil {
		return EnrichResult{}, err
	}
	sourceSet[sourceEPSS] = true
	if epssStale {
		stale = true
	}
	epssMap := make(map[string]EPSSEntry, len(epssEntries))
	for _, e := range epssEntries {
		id := strings.ToUpper(strings.TrimSpace(e.CVEID))
		if id != "" {
			epssMap[id] = e
		}
	}

	kevMap := map[string]KEVEntry{}
	kevStale := false
	if entries, st, kerr := s.kevCatalog(ctx); kerr == nil {
		sourceSet[sourceKEV] = true
		kevStale = st
		if st {
			stale = true
		}
		for _, k := range entries {
			id := strings.ToUpper(strings.TrimSpace(k.CVEID))
			if id != "" {
				kevMap[id] = k
			}
		}
	} else if !errors.Is(kerr, ErrSourceDisabled) {
		warnings = append(warnings, "kev unavailable: "+kerr.Error())
	}

	exploitRefs := map[string][]ExploitRef{}
	exploitStale := map[string]bool{}
	for _, id := range ids {
		refs, st, eerr := s.exploitDBSearch(ctx, ExploitDBQuery{CVEID: id, Limit: 50})
		if eerr != nil {
			if errors.Is(eerr, ErrSourceDisabled) {
				break
			}
			warnings = append(warnings, fmt.Sprintf("exploitdb for %s unavailable: %v", id, eerr.Error()))
			continue
		}
		sourceSet[sourceExploitDB] = true
		if st {
			exploitStale[id] = true
			stale = true
		}
		if len(refs) > 0 {
			exploitRefs[id] = refs
		}
	}

	var allCitations []Citation
	for _, id := range ids {
		rec, ok := nvdMap[id]
		if !ok {
			rec = CVERecord{CVEID: id, ID: id}
			warnings = append(warnings, fmt.Sprintf("nvd: no record returned for %s", id))
		}
		if rec.Source == "" {
			rec.Source = sourceNVD
		}
		if rec.LicenseNote == "" && rec.Source == sourceNVD {
			rec.LicenseNote = licenseNVD
		}
		entry := EnrichedCVE{CVE: rec, CVEID: id}
		if e, ok := epssMap[id]; ok {
			cp := e
			entry.EPSS = &cp
		}
		if k, ok := kevMap[id]; ok {
			cp := k
			entry.KEV = &cp
		}

		var exploits []ExploitRef
		seenExploit := map[string]bool{}
		addExploit := func(ref ExploitRef) {
			key := strings.TrimSpace(ref.URL)
			if key == "" {
				key = "id:" + strings.TrimSpace(ref.ID)
			}
			if key == "id:" || seenExploit[key] {
				return
			}
			seenExploit[key] = true
			exploits = append(exploits, ref)
		}
		for _, ref := range exploitRefs[id] {
			addExploit(ref)
		}
		for _, u := range rec.ExploitRefs {
			addExploit(ExploitRef{
				URL:         u,
				CVEID:       id,
				Source:      rec.Source,
				LicenseNote: rec.LicenseNote,
			})
		}
		entry.Exploits = exploits

		entry.Sources = []string{sourceNVD}
		if entry.EPSS != nil {
			entry.Sources = appendUniqueString(entry.Sources, sourceEPSS)
		}
		if entry.KEV != nil {
			entry.Sources = appendUniqueString(entry.Sources, sourceKEV)
		}
		if len(exploitRefs[id]) > 0 {
			entry.Sources = appendUniqueString(entry.Sources, sourceExploitDB)
		}
		cits := []Citation{citationForRecord(rec)}
		if entry.EPSS != nil {
			cits = append(cits, Citation{Source: sourceEPSS, URL: "https://www.first.org/epss/", RefID: id, LicenseNote: licenseEPSS})
		}
		if entry.KEV != nil {
			cits = append(cits, Citation{Source: sourceKEV, URL: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", RefID: id, LicenseNote: licenseKEV})
		}
		for _, ref := range exploits {
			if ref.Source != sourceExploitDB || ref.URL == "" {
				continue
			}
			cits = append(cits, Citation{Source: sourceExploitDB, URL: ref.URL, RefID: ref.ID, LicenseNote: ref.LicenseNote})
		}
		entry.Citations = dedupeCitations(cits)
		allCitations = append(allCitations, entry.Citations...)
		entry.Stale = nvdStale || (epssStale && entry.EPSS != nil) || (kevStale && entry.KEV != nil) || exploitStale[id]
		res.Entries = append(res.Entries, entry)
	}
	res.Stale = stale
	res.SourcesQueried = orderedSources(sourceSet)
	res.Warnings = warnings
	res.Citations = dedupeCitations(allCitations)
	return res, nil
}

// ---------------------------------------------------------------------------
// AdvisorySearch
// ---------------------------------------------------------------------------

// filterAdvisoriesByVersion filters GitHub Advisory records locally against
// their affected version ranges when a version was supplied (GitHub's search
// API has no version parameter). Records without ranges are kept with a
// warning; records with only ambiguous/malformed ranges are kept as candidates.
func filterAdvisoriesByVersion(recs []CVERecord, version parsedVersion) (kept []CVERecord, unversioned, ambiguous int) {
	for _, rec := range recs {
		if len(rec.AffectedProducts) == 0 {
			unversioned++
			kept = append(kept, rec)
			continue
		}
		anyConstraint := false
		matched := false
		malformed := false
		for _, ap := range rec.AffectedProducts {
			for _, raw := range ap.Versions {
				raw = strings.TrimSpace(raw)
				if raw == "" {
					continue
				}
				anyConstraint = true
				c, err := parseConstraint(raw)
				if err != nil {
					malformed = true
					continue
				}
				if c.matches(version) {
					matched = true
				}
			}
		}
		if matched {
			kept = append(kept, rec)
			continue
		}
		if !anyConstraint {
			unversioned++
			kept = append(kept, rec)
			continue
		}
		if malformed {
			ambiguous++
			kept = append(kept, rec)
		}
	}
	return kept, unversioned, ambiguous
}

// AdvisorySearch queries OSV.dev (when ecosystem+package are provided) and the
// GitHub Advisory Database, merging and deduplicating results by CVE ID (or
// advisory ID when no CVE is assigned). Version filtering is performed by OSV
// upstream and locally for GHSA affected version ranges.
func (s *Service) AdvisorySearch(ctx context.Context, req AdvisoryRequest) (AdvisoryResult, error) {
	res := AdvisoryResult{
		Advisories: []CVERecord{},
		Sources:    []string{},
		QueriedAt:  s.now().UTC(),
	}
	ecosystem := strings.TrimSpace(req.Ecosystem)
	pkg := strings.TrimSpace(req.Package)
	version := strings.TrimSpace(req.Version)
	query := strings.TrimSpace(req.Query)
	if ecosystem == "" && pkg == "" && query == "" {
		return AdvisoryResult{}, errors.New("intel: advisory_search requires ecosystem, package, or query")
	}
	useOSV := ecosystem != "" && pkg != ""
	if version != "" && !useOSV {
		return AdvisoryResult{}, errors.New("intel: advisory_search version requires ecosystem and package")
	}
	var versionParsed parsedVersion
	if version != "" {
		pv, err := parseVersion(version)
		if err != nil {
			return AdvisoryResult{}, fmt.Errorf("intel: invalid advisory version %q", version)
		}
		versionParsed = pv
	}
	limit := clampLimit(req.Limit, 20, 100)

	ghsaQ := GHSAQuery{
		Ecosystem: ecosystem,
		PerPage:   defaultPerPageMax,
	}
	upQuery := strings.ToUpper(query)
	if query != "" && cveIDRe.MatchString(upQuery) {
		ghsaQ.CVEID = upQuery
		ghsaQ.Affects = pkg
	} else {
		ghsaQ.Affects = firstNonEmpty(pkg, query)
	}

	sourceSet := map[string]bool{}
	stale := false
	var warnings []string
	var records []CVERecord
	successes := 0
	var firstErr error

	if useOSV {
		recs, st, err := s.osvQuery(ctx, ecosystem, pkg, version)
		if err != nil {
			if errors.Is(err, ErrSourceDisabled) {
				return AdvisoryResult{}, err
			}
			if firstErr == nil {
				firstErr = err
			}
			warnings = append(warnings, "osv unavailable: "+err.Error())
		} else {
			successes++
			sourceSet[sourceOSV] = true
			if st {
				stale = true
			}
			records = append(records, recs...)
		}
	}

	ghsaRecs, ghsaStale, gerr := s.ghsaSearch(ctx, ghsaQ)
	if gerr != nil {
		if errors.Is(gerr, ErrSourceDisabled) {
			return AdvisoryResult{}, gerr
		}
		if firstErr == nil {
			firstErr = gerr
		}
		warnings = append(warnings, "github_advisory unavailable: "+gerr.Error())
	} else {
		successes++
		sourceSet[sourceGitHub] = true
		if ghsaStale {
			stale = true
		}
		if version != "" {
			var unversioned, ambiguous int
			ghsaRecs, unversioned, ambiguous = filterAdvisoriesByVersion(ghsaRecs, versionParsed)
			if unversioned > 0 {
				warnings = append(warnings, fmt.Sprintf("%d github_advisory record(s) lacked affected version ranges; version filter not applied", unversioned))
			}
			if ambiguous > 0 {
				warnings = append(warnings, fmt.Sprintf("%d github_advisory record(s) had ambiguous version ranges and were kept as candidates", ambiguous))
			}
		}
		records = append(records, ghsaRecs...)
	}
	if successes == 0 && firstErr != nil {
		return AdvisoryResult{}, firstErr
	}

	byKey := map[string]CVERecord{}
	order := make([]string, 0, len(records))
	for _, rec := range records {
		key := cveRecordKey(rec)
		if key == "" {
			continue
		}
		if existing, ok := byKey[key]; ok {
			merged := mergeCVERecord(existing, rec)
			if rec.ID != "" && rec.ID != merged.ID {
				merged.Aliases = dedupeStrings(append(merged.Aliases, rec.ID))
			}
			byKey[key] = merged
		} else {
			byKey[key] = rec
			order = append(order, key)
		}
	}

	list := make([]CVERecord, 0, len(order))
	for _, key := range order {
		rec := byKey[key]
		if rec.Source == "" {
			rec.Source = sourceGitHub
		}
		list = append(list, rec)
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].CVSSScore != list[j].CVSSScore {
			return list[i].CVSSScore > list[j].CVSSScore
		}
		if !list[i].Published.Equal(list[j].Published) {
			return list[i].Published.After(list[j].Published)
		}
		return cveRecordKey(list[i]) < cveRecordKey(list[j])
	})
	res.Total = len(list)
	if len(list) > limit {
		list = list[:limit]
	}
	var citations []Citation
	for _, rec := range list {
		citations = append(citations, citationForRecord(rec))
	}
	res.Advisories = list
	res.Citations = dedupeCitations(citations)
	res.Sources = orderedSources(sourceSet)
	res.Stale = stale
	res.Warnings = warnings
	return res, nil
}
