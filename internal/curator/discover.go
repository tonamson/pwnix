package curator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
	"rtresearch/internal/store"
)

// Canonical discovery cursor/source names persisted in kb_cursors.
const (
	SourceNVDPublished = "nvd_published"
	SourceNVDModified  = "nvd_modified"
	SourceCVEList      = "cve_list"
	SourceOSV          = "osv"
	SourceGHSA         = "ghsa"
	SourceKEV          = "kev"
)

var (
	cveIDPattern   = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	kevDateLayouts = []string{"2006-01-02", time.RFC3339, "2006-01-02T15:04:05Z"}
)

type discoveryResult struct {
	Candidates  []*discoveryCandidate
	ByID        map[string]*discoveryCandidate
	Sources     map[string]*discoverySource
	SourceOrder []string
	KEVByID     map[string]intel.KEVEntry
}

type discoverySource struct {
	Name            string
	Since           time.Time
	WindowEnd       time.Time
	InitialBackfill bool
	OK              bool
	Disabled        bool
	Truncated       bool
	Err             string
	Cursor          SourceCursorState
	CursorExists    bool
	CandidateIDs    map[string]bool
}

type discoveryCandidate struct {
	CVEID    string
	Record   intel.CVERecord
	Sources  map[string]bool
	KEV      *intel.KEVEntry
	Stale    bool
	Warnings []string
}

type enrichmentData struct {
	epss     map[string]intel.EPSSEntry
	kev      map[string]intel.KEVEntry
	stale    bool
	warnings []string
}

func (s *pipelineRun) discover(ctx context.Context, maxItems int) (*discoveryResult, *controlOutcome, error) {
	now := s.now()
	disc := &discoveryResult{
		ByID:    map[string]*discoveryCandidate{},
		Sources: map[string]*discoverySource{},
		KEVByID: map[string]intel.KEVEntry{},
	}
	enabled, err := parseEnabledDiscoverySources(s.settings.EnabledSourcesJSON)
	if err != nil {
		return nil, nil, fmt.Errorf("curator: invalid enabled_sources_json: %w", err)
	}
	backfill := s.settings.InitialBackfillDays
	if backfill <= 0 {
		backfill = defaultBackfillDays
	}
	order := []string{SourceNVDPublished, SourceNVDModified, SourceKEV, SourceGHSA, SourceOSV, SourceCVEList}
	for _, name := range order {
		if !discoverySourceEnabled(enabled, name) {
			continue
		}
		src := &discoverySource{
			Name:         name,
			WindowEnd:    now,
			CandidateIDs: map[string]bool{},
		}
		cur, cerr := s.p.Store.GetKBCursor(ctx, name)
		if cerr != nil && !errors.Is(cerr, store.ErrNotFound) {
			return nil, nil, &storeError{err: fmt.Errorf("curator: load cursor %s: %w", name, cerr)}
		}
		state := SourceCursorState{}
		if cur != nil {
			src.CursorExists = true
			if strings.TrimSpace(cur.CursorJSON) != "" {
				_ = json.Unmarshal([]byte(cur.CursorJSON), &state)
			}
			if state.Watermark.IsZero() {
				state.Watermark = parseCursorWatermark(cur.CursorJSON)
			}
			if state.LastCheckedAt.IsZero() {
				state.LastCheckedAt = cur.UpdatedAt
			}
		}
		since, initial := intel.WindowSince(now, state.Watermark, backfill)
		src.Since = since
		src.InitialBackfill = initial
		src.Cursor = state
		disc.Sources[name] = src
		disc.SourceOrder = append(disc.SourceOrder, name)

		var out *controlOutcome
		var qerr error
		switch name {
		case SourceNVDPublished:
			out, qerr = s.discoverNVD(ctx, disc, src, true, maxItems)
		case SourceNVDModified:
			out, qerr = s.discoverNVD(ctx, disc, src, false, maxItems)
		case SourceKEV:
			out, qerr = s.discoverKEV(ctx, disc, src)
		case SourceGHSA:
			out, qerr = s.discoverGHSA(ctx, disc, src, maxItems)
		case SourceOSV:
			out, qerr = s.discoverOSV(ctx, disc, src, maxItems)
		case SourceCVEList:
			out, qerr = s.discoverCVEList(ctx, disc, src, maxItems)
		}
		if qerr != nil {
			return disc, nil, qerr
		}
		if out != nil {
			return disc, out, nil
		}
	}
	sortDiscoveredCandidates(disc)
	for _, src := range disc.Sources {
		if src.OK {
			s.counters.Sources++
		}
	}
	return disc, nil, nil
}

func parseCursorWatermark(raw string) time.Time {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return time.Time{}
	}
	for _, key := range []string{"watermark", "since", "window_end", "last_success_at", "last_checked_at"} {
		if v, ok := obj[key]; ok {
			if s, ok := v.(string); ok {
				if t, ok := parseTimeString(s); ok {
					return t
				}
			}
		}
	}
	return time.Time{}
}

func parseTimeString(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func parseEnabledDiscoverySources(raw string) (map[string]bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" || trimmed == "null" {
		return nil, nil
	}
	var list []string
	if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
		return nil, errors.New("invalid enabled_sources_json")
	}
	if len(list) == 0 {
		return nil, nil
	}
	out := map[string]bool{}
	for _, item := range list {
		switch strings.ToLower(strings.TrimSpace(item)) {
		case "nvd":
			out[SourceNVDPublished] = true
			out[SourceNVDModified] = true
		case "nvd_published", "nvd-published", "nvd_pub":
			out[SourceNVDPublished] = true
		case "nvd_modified", "nvd-modified", "nvd_lastmod", "nvd_mod":
			out[SourceNVDModified] = true
		case "cve_list", "cve-list", "cvelist", "cvelistv5", "cve", "cve.org", "cveorg":
			out[SourceCVEList] = true
		case "osv":
			out[SourceOSV] = true
		case "ghsa", "github", "github_advisory", "github-advisory", "github_advisory_database", "github-advisories":
			out[SourceGHSA] = true
		case "kev", "cisa_kev", "cisa-kev":
			out[SourceKEV] = true
		}
	}
	return out, nil
}

func discoverySourceEnabled(enabled map[string]bool, source string) bool {
	if enabled == nil {
		return true
	}
	return enabled[source]
}

func (s *pipelineRun) discoverySourceError(src *discoverySource, err error) *controlOutcome {
	if out := s.quotaOutcome(err); out != nil {
		return out
	}
	if errors.Is(err, intel.ErrSourceDisabled) {
		src.Disabled = true
		src.Err = ""
		return nil
	}
	msg := sanitizeMessage(err.Error(), 240)
	src.Err = msg
	s.counters.SourceErrors++
	s.addWarning("source %s failed: %s", src.Name, msg)
	return nil
}

func (s *pipelineRun) mergeDiscovered(disc *discoveryResult, src *discoverySource, rec intel.CVERecord) *discoveryCandidate {
	id := canonicalCVEID(rec)
	if id == "" {
		return nil
	}
	if rec.CVEID == "" {
		rec.CVEID = id
	}
	if rec.ID == "" {
		rec.ID = id
	}
	if rec.Source == "" {
		switch src.Name {
		case SourceNVDPublished, SourceNVDModified:
			rec.Source = "nvd"
		case SourceGHSA:
			rec.Source = "github_advisory"
		case SourceCVEList:
			rec.Source = "cvelistv5"
		case SourceKEV:
			rec.Source = "kev"
		case SourceOSV:
			rec.Source = "osv"
		}
	}
	if rec.LicenseNote == "" {
		rec.LicenseNote = defaultLicenseForSource(src.Name)
	}
	cand := disc.ByID[id]
	if cand == nil {
		cand = &discoveryCandidate{CVEID: id, Record: rec, Sources: map[string]bool{}}
		disc.ByID[id] = cand
		disc.Candidates = append(disc.Candidates, cand)
		s.counters.Discovered++
	} else {
		cand.Record = mergeCVERecords(cand.Record, rec)
	}
	if cand.Record.CVEID == "" {
		cand.Record.CVEID = id
	}
	cand.Sources[src.Name] = true
	src.CandidateIDs[id] = true
	// Attach KEV metadata from catalog for candidates discovered by other sources.
	if k, ok := disc.KEVByID[id]; ok && cand.KEV == nil {
		kcopy := k
		cand.KEV = &kcopy
	}
	return cand
}

func defaultLicenseForSource(source string) string {
	switch source {
	case SourceNVDPublished, SourceNVDModified:
		return "NVD CVE data is public domain (NIST NVD); attribution recommended"
	case SourceCVEList:
		return "CVE List V5 records are provided by the CVE Program/MITRE; see cve.org terms"
	case SourceOSV:
		return "OSV.dev data; each record derives from its upstream advisory database license"
	case SourceGHSA:
		return "GitHub Advisory Database is licensed CC BY 4.0"
	case SourceKEV:
		return "CISA Known Exploited Vulnerabilities catalog is U.S. government public domain"
	}
	return ""
}

func canonicalCVEID(rec intel.CVERecord) string {
	id := strings.ToUpper(strings.TrimSpace(rec.CVEID))
	if id == "" {
		id = strings.ToUpper(strings.TrimSpace(rec.ID))
	}
	if !cveIDPattern.MatchString(id) {
		return ""
	}
	return id
}

func (s *pipelineRun) discoverNVD(ctx context.Context, disc *discoveryResult, src *discoverySource, published bool, maxItems int) (*controlOutcome, error) {
	q := intel.NVDQuery{}
	if published {
		q.PubStartDate = src.Since
		q.PubEndDate = src.WindowEnd
	} else {
		q.LastModStartDate = src.Since
		q.LastModEndDate = src.WindowEnd
	}
	res, err := s.p.Intel.NVDWindow(ctx, q)
	if err != nil {
		if out := s.discoverySourceError(src, err); out != nil {
			return out, nil
		}
		return nil, nil
	}
	src.OK = true
	src.Truncated = res.Truncated
	if res.Stale {
		s.counters.Stale++
		s.addWarning("source %s returned stale data", src.Name)
	}
	for _, w := range res.Warnings {
		s.addWarning("source %s: %s", src.Name, w)
	}
	for _, rec := range res.Records {
		if published {
			if !rec.Published.IsZero() && rec.Published.Before(src.Since) {
				continue
			}
			if !rec.Published.IsZero() && rec.Published.After(src.WindowEnd.Add(24*time.Hour)) {
				continue
			}
		} else {
			if !rec.Updated.IsZero() && rec.Updated.Before(src.Since) {
				continue
			}
			if rec.Updated.IsZero() && !rec.Published.IsZero() && rec.Published.Before(src.Since) {
				continue
			}
			if !rec.Updated.IsZero() && rec.Updated.After(src.WindowEnd.Add(24*time.Hour)) {
				continue
			}
		}
		s.mergeDiscovered(disc, src, rec)
	}
	return nil, nil
}

func (s *pipelineRun) discoverKEV(ctx context.Context, disc *discoveryResult, src *discoverySource) (*controlOutcome, error) {
	entries, stale, err := s.p.Intel.KEVCatalog(ctx)
	if err != nil {
		if out := s.discoverySourceError(src, err); out != nil {
			return out, nil
		}
		return nil, nil
	}
	src.OK = true
	if stale {
		s.counters.Stale++
		s.addWarning("source %s returned stale data", src.Name)
	}
	sinceDay := src.Since.UTC().Format("2006-01-02")
	endDay := src.WindowEnd.UTC().Format("2006-01-02")
	for _, k := range entries {
		id := strings.ToUpper(strings.TrimSpace(k.CVEID))
		if id == "" {
			continue
		}
		k.CVEID = id
		disc.KEVByID[id] = k
		addedDay := kevDateDay(k.DateAdded)
		if addedDay != "" && (addedDay < sinceDay || addedDay > endDay) {
			continue
		}
		var affected []intel.AffectedProduct
		if strings.TrimSpace(k.Vendor) != "" || strings.TrimSpace(k.Product) != "" {
			affected = []intel.AffectedProduct{{Vendor: strings.TrimSpace(k.Vendor), Product: strings.TrimSpace(k.Product)}}
		}
		rec := intel.CVERecord{
			CVEID:            id,
			ID:               id,
			Description:      firstNonEmptyString(k.Description, k.Name),
			AffectedProducts: affected,
			Source:           "kev",
			LicenseNote:      defaultLicenseForSource(SourceKEV),
		}
		cand := s.mergeDiscovered(disc, src, rec)
		if cand != nil {
			kcopy := k
			cand.KEV = &kcopy
		}
	}
	return nil, nil
}

func kevDateDay(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	for _, layout := range kevDateLayouts {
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

func (s *pipelineRun) discoverGHSA(ctx context.Context, disc *discoveryResult, src *discoverySource, maxItems int) (*controlOutcome, error) {
	recs, stale, err := s.p.Intel.GHSAAdvisories(ctx, intel.GHSAQuery{PerPage: 100, UpdatedSince: src.Since})
	if err != nil {
		if out := s.discoverySourceError(src, err); out != nil {
			return out, nil
		}
		return nil, nil
	}
	src.OK = true
	if stale {
		s.counters.Stale++
		s.addWarning("source %s returned stale data", src.Name)
	}
	for _, rec := range recs {
		if !rec.Updated.IsZero() && rec.Updated.Before(src.Since) {
			continue
		}
		if rec.Updated.IsZero() && !rec.Published.IsZero() && rec.Published.Before(src.Since) {
			continue
		}
		s.mergeDiscovered(disc, src, rec)
	}
	return nil, nil
}

func (s *pipelineRun) discoverOSV(ctx context.Context, disc *discoveryResult, src *discoverySource, maxItems int) (*controlOutcome, error) {
	if len(s.p.OSVPackages) == 0 {
		src.OK = true
		return nil, nil
	}
	for _, pkg := range s.p.OSVPackages {
		recs, stale, err := s.p.Intel.QueryOSV(ctx, pkg.Ecosystem, pkg.Name, pkg.Version)
		if err != nil {
			if out := s.discoverySourceError(src, err); out != nil {
				return out, nil
			}
			return nil, nil
		}
		if stale {
			s.counters.Stale++
			s.addWarning("source %s returned stale data", src.Name)
		}
		for _, rec := range recs {
			s.mergeDiscovered(disc, src, rec)
		}
	}
	src.OK = true
	return nil, nil
}

func (s *pipelineRun) discoverCVEList(ctx context.Context, disc *discoveryResult, src *discoverySource, maxItems int) (*controlOutcome, error) {
	ids := make([]string, 0, len(disc.Candidates))
	for _, cand := range disc.Candidates {
		if len(ids) >= maxItems {
			break
		}
		ids = append(ids, cand.CVEID)
	}
	if len(ids) == 0 {
		src.OK = true
		return nil, nil
	}
	recs, stale, err := s.p.Intel.FetchCVEs(ctx, ids)
	if err != nil {
		if out := s.discoverySourceError(src, err); out != nil {
			return out, nil
		}
		return nil, nil
	}
	src.OK = true
	if stale {
		s.counters.Stale++
		s.addWarning("source %s returned stale data", src.Name)
	}
	for _, rec := range recs {
		if canonicalCVEID(rec) == "" {
			continue
		}
		s.mergeDiscovered(disc, src, rec)
	}
	return nil, nil
}

func (s *pipelineRun) prefetchEnrichment(ctx context.Context, disc *discoveryResult, maxItems int) (*enrichmentData, *controlOutcome, error) {
	enrich := &enrichmentData{
		epss: map[string]intel.EPSSEntry{},
		kev:  map[string]intel.KEVEntry{},
	}
	if disc == nil {
		return enrich, nil, nil
	}
	for id, k := range disc.KEVByID {
		enrich.kev[id] = k
	}
	ids := make([]string, 0, maxItems)
	for i, cand := range disc.Candidates {
		if i >= maxItems {
			break
		}
		ids = append(ids, cand.CVEID)
		if cand.KEV != nil {
			enrich.kev[cand.CVEID] = *cand.KEV
		}
	}
	// KEV catalog is needed for enrichment even when KEV discovery is disabled.
	if len(enrich.kev) == 0 {
		entries, stale, err := s.p.Intel.KEVCatalog(ctx)
		if err != nil {
			if out := s.quotaOutcome(err); out != nil {
				return nil, out, nil
			}
			if !errors.Is(err, intel.ErrSourceDisabled) {
				s.addWarning("kev enrichment unavailable: %s", err.Error())
			}
		} else {
			if stale {
				s.counters.Stale++
				s.addWarning("kev enrichment returned stale data")
			}
			for _, k := range entries {
				id := strings.ToUpper(strings.TrimSpace(k.CVEID))
				if id != "" {
					enrich.kev[id] = k
				}
			}
		}
	}
	// EPSS batches are capped at 100 IDs per request.
	for start := 0; start < len(ids); start += 100 {
		end := start + 100
		if end > len(ids) {
			end = len(ids)
		}
		entries, stale, err := s.p.Intel.EPSSBatch(ctx, ids[start:end])
		if err != nil {
			if out := s.quotaOutcome(err); out != nil {
				return nil, out, nil
			}
			if !errors.Is(err, intel.ErrSourceDisabled) {
				s.addWarning("epss enrichment unavailable: %s", err.Error())
			}
			break
		}
		if stale {
			s.counters.Stale++
			s.addWarning("epss enrichment returned stale data")
		}
		for _, e := range entries {
			id := strings.ToUpper(strings.TrimSpace(e.CVEID))
			if id != "" {
				enrich.epss[id] = e
			}
		}
	}
	return enrich, nil, nil
}

func (s *pipelineRun) initCursorSummary() {
	if s.disc == nil {
		return
	}
	for _, name := range s.disc.SourceOrder {
		src := s.disc.Sources[name]
		if src == nil {
			continue
		}
		state := src.Cursor
		state.WindowStart = src.Since
		state.WindowEnd = src.WindowEnd
		state.InitialBackfill = src.InitialBackfill
		state.Pending = len(src.CandidateIDs)
		switch {
		case src.OK && src.Truncated:
			state.LastStatus = "truncated"
		case src.OK:
			state.LastStatus = "pending_commit"
		case src.Disabled:
			state.LastStatus = "disabled"
		default:
			state.LastStatus = "error"
			state.LastError = src.Err
		}
		s.cursors[name] = state
	}
}

func (s *pipelineRun) updateCursorSummaryPending(processed map[string]bool) {
	if s.disc == nil {
		return
	}
	for _, name := range s.disc.SourceOrder {
		src := s.disc.Sources[name]
		if src == nil {
			continue
		}
		state := s.cursors[name]
		pending := 0
		for id := range src.CandidateIDs {
			if !processed[id] {
				pending++
			}
		}
		if src.OK && !src.Truncated && pending == 0 {
			state.LastStatus = "ready_to_commit"
		} else if src.OK && !src.Truncated && pending > 0 {
			state.LastStatus = "partial"
			state.Pending = pending
		}
		s.cursors[name] = state
	}
}

func (s *pipelineRun) commitCursors(ctx context.Context, processed map[string]bool) error {
	if s.disc == nil {
		return nil
	}
	now := s.now()
	for _, name := range s.disc.SourceOrder {
		src := s.disc.Sources[name]
		if src == nil {
			continue
		}
		state := src.Cursor
		state.WindowStart = src.Since
		state.WindowEnd = src.WindowEnd
		state.InitialBackfill = src.InitialBackfill
		if !src.OK {
			if src.Disabled {
				state.LastStatus = "disabled"
			} else {
				state.LastStatus = "error"
				state.LastError = src.Err
			}
			s.cursors[name] = state
			continue
		}
		pending := 0
		for id := range src.CandidateIDs {
			if !processed[id] {
				pending++
			}
		}
		if pending > 0 || src.Truncated {
			state.Pending = pending
			if src.Truncated {
				state.LastStatus = "truncated"
			} else {
				state.LastStatus = "partial"
			}
			state.LastError = ""
			s.cursors[name] = state
			continue
		}
		newState := SourceCursorState{
			Watermark:       src.WindowEnd,
			LastCheckedAt:   now,
			WindowStart:     src.Since,
			WindowEnd:       src.WindowEnd,
			InitialBackfill: src.InitialBackfill,
			LastStatus:      "ok",
			Pending:         0,
		}
		raw, _ := json.Marshal(newState)
		if err := s.p.Store.UpsertKBCursor(ctx, domain.KBCursor{
			Source:     name,
			CursorJSON: string(raw),
			UpdatedAt:  now,
		}); err != nil {
			return &storeError{err: fmt.Errorf("curator: checkpoint cursor %s: %w", name, err)}
		}
		s.cursors[name] = newState
	}
	return nil
}

func sortDiscoveredCandidates(disc *discoveryResult) {
	sort.SliceStable(disc.Candidates, func(i, j int) bool {
		a, b := disc.Candidates[i], disc.Candidates[j]
		ap, bp := a.Record.Published, b.Record.Published
		if !ap.Equal(bp) {
			if ap.IsZero() {
				return false
			}
			if bp.IsZero() {
				return true
			}
			return ap.After(bp)
		}
		if a.Record.CVSSScore != b.Record.CVSSScore {
			return a.Record.CVSSScore > b.Record.CVSSScore
		}
		return a.CVEID < b.CVEID
	})
}

// mergeCVERecords combines normalized intel records for the same CVE, filling
// gaps and unioning references/products/CPEs.
func mergeCVERecords(base, extra intel.CVERecord) intel.CVERecord {
	out := base
	if out.CVEID == "" {
		out.CVEID = extra.CVEID
	}
	if out.ID == "" {
		out.ID = extra.ID
	}
	if len(extra.ID) > 0 && out.ID != extra.ID && strings.HasPrefix(extra.ID, "GHSA-") {
		out.Aliases = dedupeStrings(append(out.Aliases, extra.ID))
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
	if severityRank(extra.Severity) > severityRank(out.Severity) {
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
	out.AffectedProducts = mergeAffectedProducts(out.AffectedProducts, extra.AffectedProducts)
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

func mergeAffectedProducts(base, extra []intel.AffectedProduct) []intel.AffectedProduct {
	out := append([]intel.AffectedProduct{}, base...)
	for _, item := range extra {
		found := false
		for i := range out {
			if strings.EqualFold(out[i].Vendor, item.Vendor) && strings.EqualFold(out[i].Product, item.Product) &&
				strings.EqualFold(out[i].Package, item.Package) && strings.EqualFold(out[i].Ecosystem, item.Ecosystem) {
				out[i].Versions = dedupeStrings(append(out[i].Versions, item.Versions...))
				out[i].CPEs = dedupeStrings(append(out[i].CPEs, item.CPEs...))
				found = true
				break
			}
		}
		if !found {
			cp := item
			cp.Versions = dedupeStrings(cp.Versions)
			cp.CPEs = dedupeStrings(cp.CPEs)
			out = append(out, cp)
		}
	}
	return out
}

func severityRank(s string) int {
	switch normalizeSeverityName(s) {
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

// sourceCandidate is one writeup or PoC URL candidate for a CVE.
type sourceCandidate struct {
	URL           string
	Kind          string // "writeup" or "poc"
	Origin        string
	Title         string
	RepoURL       string
	FileURL       string
	Language      string
	LicenseNote   string
	InlineContent []byte
}

func collectWriteupPOCCandidates(rec intel.CVERecord, exploits []intel.ExploitRef) []sourceCandidate {
	out := make([]sourceCandidate, 0, len(rec.References)+len(exploits)+2)
	index := map[string]int{}
	add := func(c sourceCandidate) {
		u, err := parseHTTPURL(c.URL)
		if err != nil {
			return
		}
		c.URL = normalizeURL(u)
		if c.Kind == "" {
			if isPoCURL(u) {
				c.Kind = "poc"
			} else {
				c.Kind = "writeup"
			}
		}
		if c.LicenseNote == "" {
			c.LicenseNote = defaultCandidateLicense(rec.LicenseNote, c.Kind)
		}
		if idx, ok := index[c.URL]; ok {
			old := out[idx]
			if old.Kind != "poc" && c.Kind == "poc" {
				old.Kind = "poc"
				old.Origin = c.Origin
				if c.LicenseNote != "" {
					old.LicenseNote = c.LicenseNote
				}
			}
			if old.Title == "" {
				old.Title = c.Title
			}
			if old.RepoURL == "" {
				old.RepoURL = c.RepoURL
			}
			if old.FileURL == "" {
				old.FileURL = c.FileURL
			}
			if old.Language == "" {
				old.Language = c.Language
			}
			if len(old.InlineContent) == 0 {
				old.InlineContent = c.InlineContent
			}
			out[idx] = old
			return
		}
		index[c.URL] = len(out)
		out = append(out, c)
	}

	for _, raw := range rec.References {
		u, err := parseHTTPURL(raw)
		if err != nil {
			continue
		}
		kind := "writeup"
		if isPoCURL(u) {
			kind = "poc"
		}
		add(sourceCandidate{
			URL:         u.String(),
			Kind:        kind,
			Origin:      "reference",
			LicenseNote: rec.LicenseNote,
		})
	}
	for _, raw := range rec.ExploitRefs {
		u, err := parseHTTPURL(raw)
		if err != nil {
			continue
		}
		add(sourceCandidate{
			URL:         u.String(),
			Kind:        "poc",
			Origin:      "reference",
			LicenseNote: firstNonEmptyString(rec.LicenseNote, "Exploit reference; license per source site"),
		})
	}
	for _, ref := range exploits {
		u, err := parseHTTPURL(ref.URL)
		if err != nil {
			continue
		}
		license := firstNonEmptyString(ref.LicenseNote, rec.LicenseNote, "Exploit reference; license per source site")
		add(sourceCandidate{
			URL:         u.String(),
			Kind:        "poc",
			Origin:      firstNonEmptyString(ref.Source, "exploitdb"),
			Title:       ref.Title,
			RepoURL:     u.String(),
			FileURL:     u.String(),
			Language:    candidateLanguageFromPlatform(ref.Platform, u.String()),
			LicenseNote: license,
		})
	}
	return out
}

func defaultCandidateLicense(recLicense, kind string) string {
	if strings.TrimSpace(recLicense) != "" {
		return recLicense
	}
	if kind == "poc" {
		return "PoC reference content; license per source repository/site"
	}
	return "Reference/writeup content; license per source site"
}

func mergeSourceCandidates(a, b []sourceCandidate) []sourceCandidate {
	out := append([]sourceCandidate{}, a...)
	idx := map[string]int{}
	for i, c := range out {
		idx[normalizeURLKey(c.URL)] = i
	}
	for _, c := range b {
		u, err := parseHTTPURL(c.URL)
		if err != nil {
			continue
		}
		c.URL = normalizeURL(u)
		key := normalizeURLKey(c.URL)
		if i, ok := idx[key]; ok {
			old := out[i]
			if old.Kind != "poc" && c.Kind == "poc" {
				old.Kind = "poc"
				old.Origin = c.Origin
			}
			if old.Title == "" {
				old.Title = c.Title
			}
			if old.LicenseNote == "" {
				old.LicenseNote = c.LicenseNote
			}
			if old.RepoURL == "" {
				old.RepoURL = c.RepoURL
			}
			if old.FileURL == "" {
				old.FileURL = c.FileURL
			}
			if old.Language == "" {
				old.Language = c.Language
			}
			if len(old.InlineContent) == 0 {
				old.InlineContent = c.InlineContent
			}
			out[i] = old
			continue
		}
		idx[key] = len(out)
		out = append(out, c)
	}
	return out
}

func isPoCURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	path := strings.ToLower(u.Path)
	full := host + path
	if strings.Contains(host, "exploit-db.com") || strings.Contains(path, "/exploits/") {
		return true
	}
	if strings.Contains(full, "poc-in-github") {
		return true
	}
	if strings.Contains(full, "trickest/cve") {
		return false
	}
	for _, ext := range []string{".py", ".sh", ".bash", ".go", ".rb", ".pl", ".js", ".ts", ".php", ".java", ".c", ".cc", ".cpp", ".cs", ".ps1"} {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	segments := strings.FieldsFunc(path, func(r rune) bool {
		return r == '/' || r == '-' || r == '_' || r == '.'
	})
	for _, seg := range segments {
		switch seg {
		case "poc", "pocs", "exploit", "exploits", "proof", "concept":
			if seg == "proof" || seg == "concept" {
				if strings.Contains(path, "proof-of-concept") || strings.Contains(path, "proof_of_concept") {
					return true
				}
				continue
			}
			return true
		}
	}
	return false
}

func parseHTTPURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty url")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, errors.New("unsupported scheme")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("missing host")
	}
	if u.User != nil {
		return nil, errors.New("userinfo not allowed")
	}
	if u.Opaque != "" {
		return nil, errors.New("opaque url not allowed")
	}
	return u, nil
}

func normalizeURL(u *url.URL) string {
	cp := *u
	cp.Scheme = strings.ToLower(cp.Scheme)
	cp.Host = strings.ToLower(cp.Host)
	cp.Fragment = ""
	return cp.String()
}

func normalizeURLKey(raw string) string {
	u, err := parseHTTPURL(raw)
	if err != nil {
		return strings.TrimSpace(raw)
	}
	return normalizeURL(u)
}

func candidateLanguageFromPlatform(platform, rawURL string) string {
	lang := strings.ToLower(strings.TrimSpace(platform))
	switch lang {
	case "python", "bash", "ruby", "perl", "php", "java", "javascript", "go", "c", "csharp":
		return lang
	}
	return detectLanguageFromURL(rawURL)
}

func detectLanguageFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	path := strings.ToLower(u.Path)
	switch {
	case strings.HasSuffix(path, ".py"):
		return "python"
	case strings.HasSuffix(path, ".sh"), strings.HasSuffix(path, ".bash"):
		return "bash"
	case strings.HasSuffix(path, ".rb"):
		return "ruby"
	case strings.HasSuffix(path, ".pl"):
		return "perl"
	case strings.HasSuffix(path, ".go"):
		return "go"
	case strings.HasSuffix(path, ".js"), strings.HasSuffix(path, ".ts"):
		return "javascript"
	case strings.HasSuffix(path, ".php"):
		return "php"
	case strings.HasSuffix(path, ".java"):
		return "java"
	case strings.HasSuffix(path, ".md"):
		return "markdown"
	case strings.HasSuffix(path, ".txt"):
		return "text"
	}
	return ""
}

// ---------------------------------------------------------------------------
// GitHub API PoC/writeup discovery (optional; requires configured GitHub token)
// ---------------------------------------------------------------------------

type gitHubDiscoveryConfig struct {
	BaseURL string
	Token   string
}

func (p *Pipeline) githubDiscoveryConfig(ctx context.Context) (*gitHubDiscoveryConfig, string) {
	if p.Store == nil {
		return nil, ""
	}
	providers, err := p.Store.ListIntelProviders(ctx)
	if err != nil {
		return nil, "github discovery: load intel providers failed"
	}
	var prov *domain.IntelProvider
	for i := range providers {
		if providers[i].Kind == domain.IntelProviderGitHub && providers[i].Enabled {
			cp := providers[i]
			prov = &cp
			break
		}
	}
	if prov == nil || len(prov.APIKeyEncrypted) == 0 {
		return nil, ""
	}
	sealer := p.Sealer
	if sealer == nil && p.Intel != nil {
		sealer = p.Intel.Sealer
	}
	if sealer == nil {
		return nil, "github discovery skipped: sealer not configured to decrypt API token"
	}
	plain, err := sealer.Open(prov.APIKeyEncrypted)
	if err != nil {
		return nil, "github discovery skipped: API token decryption failed"
	}
	token := strings.TrimSpace(string(plain))
	if token == "" {
		return nil, ""
	}
	base := strings.TrimSpace(prov.BaseURL)
	if base == "" {
		base = intel.DefaultGitHubBaseURL
	}
	base = strings.TrimRight(base, "/")
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, "github discovery skipped: invalid provider base URL"
	}
	return &gitHubDiscoveryConfig{BaseURL: base, Token: token}, ""
}

func (p *Pipeline) discoverGitHubCandidates(ctx context.Context, cveID string, now time.Time) ([]sourceCandidate, []string, error) {
	cfg, warn := p.githubDiscoveryConfig(ctx)
	if warn != "" {
		return nil, []string{warn}, nil
	}
	if cfg == nil {
		return nil, nil, nil
	}
	client := p.httpClient()
	if client == nil {
		return nil, []string{"github discovery skipped: HTTP client not configured"}, nil
	}
	baseURL, err := url.Parse(cfg.BaseURL)
	if err != nil {
		return nil, []string{"github discovery skipped: invalid base URL"}, nil
	}
	allowHosts := []string{baseURL.Hostname()}
	opts := intel.RequestOptions{
		APIKey:       cfg.Token,
		APIKeyHeader: "Authorization",
		APIKeyPrefix: "Bearer ",
		Headers: map[string]string{
			"Accept":               "application/vnd.github+json",
			"X-GitHub-Api-Version": "2022-11-28",
		},
	}
	var out []sourceCandidate
	var warnings []string

	// Repository search for CVE-specific PoC/writeup repos.
	searchURL := cfg.BaseURL + "/search/repositories?q=" + url.QueryEscape(cveID)
	var searchResp struct {
		Items []struct {
			FullName    string `json:"full_name"`
			HTMLURL     string `json:"html_url"`
			Description string `json:"description"`
			License     *struct {
				SPDXID string `json:"spdx_id"`
			} `json:"license"`
		} `json:"items"`
	}
	if err := client.DoJSON(ctx, http.MethodGet, searchURL, allowHosts, nil, opts, &searchResp); err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if !isGitHubNotFound(err) {
			warnings = append(warnings, "github repository search: "+sanitizeMessage(err.Error(), 200))
		}
	} else {
		for _, item := range searchResp.Items {
			if _, perr := parseHTTPURL(item.HTMLURL); perr != nil {
				continue
			}
			license := "Repository license: see repository"
			if item.License != nil && strings.TrimSpace(item.License.SPDXID) != "" && !strings.EqualFold(item.License.SPDXID, "NOASSERTION") {
				license = "Repository license: " + strings.TrimSpace(item.License.SPDXID)
			}
			kind := "writeup"
			hay := strings.ToLower(item.FullName + " " + item.Description)
			if strings.Contains(hay, "poc") || strings.Contains(hay, "exploit") || strings.Contains(hay, "proof-of-concept") {
				kind = "poc"
			}
			out = append(out, sourceCandidate{
				URL:         item.HTMLURL,
				Kind:        kind,
				Origin:      "github_api",
				Title:       strings.TrimSpace(item.FullName),
				LicenseNote: license,
			})
		}
	}

	year := ""
	if len(cveID) >= 8 {
		year = cveID[4:8]
	}
	if year == "" {
		year = fmt.Sprintf("%04d", now.UTC().Year())
	}

	// trickest/cve markdown writeup file.
	type contentsResp struct {
		HTMLURL     string `json:"html_url"`
		DownloadURL string `json:"download_url"`
		Content     string `json:"content"`
		Encoding    string `json:"encoding"`
	}
	trickestURL := fmt.Sprintf("%s/repos/trickest/cve/contents/%s/%s.md", cfg.BaseURL, year, cveID)
	var tr contentsResp
	if err := client.DoJSON(ctx, http.MethodGet, trickestURL, allowHosts, nil, opts, &tr); err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if !isGitHubNotFound(err) {
			warnings = append(warnings, "github trickest/cve lookup: "+sanitizeMessage(err.Error(), 200))
		}
	} else {
		target := strings.TrimSpace(tr.DownloadURL)
		if target == "" {
			target = strings.TrimSpace(tr.HTMLURL)
		}
		if target == "" {
			target = fmt.Sprintf("https://github.com/trickest/cve/blob/main/%s/%s.md", year, cveID)
		}
		var inline []byte
		if strings.EqualFold(strings.TrimSpace(tr.Encoding), "base64") && strings.TrimSpace(tr.Content) != "" {
			if decoded, derr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(tr.Content), "")); derr == nil {
				inline = decoded
			}
		}
		if _, perr := parseHTTPURL(target); perr == nil {
			out = append(out, sourceCandidate{
				URL:           target,
				Kind:          "writeup",
				Origin:        "trickest_cve",
				Title:         "trickest/cve " + cveID,
				LicenseNote:   "Repository license: see trickest/cve",
				InlineContent: inline,
			})
		}
	}

	// nomi-sec/PoC-in-GitHub JSON list of PoC references.
	pocURL := fmt.Sprintf("%s/repos/nomi-sec/PoC-in-GitHub/contents/%s/%s.json", cfg.BaseURL, year, cveID)
	var pr contentsResp
	if err := client.DoJSON(ctx, http.MethodGet, pocURL, allowHosts, nil, opts, &pr); err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if !isGitHubNotFound(err) {
			warnings = append(warnings, "github poc-in-github lookup: "+sanitizeMessage(err.Error(), 200))
		}
	} else {
		var decoded []byte
		if strings.EqualFold(strings.TrimSpace(pr.Encoding), "base64") && strings.TrimSpace(pr.Content) != "" {
			decoded, _ = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(pr.Content), ""))
		}
		foundURLs := extractPoCURLsFromGitHubJSON(decoded)
		for _, u := range foundURLs {
			out = append(out, sourceCandidate{
				URL:         u,
				Kind:        "poc",
				Origin:      "poc_in_github",
				RepoURL:     u,
				FileURL:     u,
				Language:    detectLanguageFromURL(u),
				LicenseNote: "Repository license: see PoC-in-GitHub source repository",
			})
		}
		if len(foundURLs) == 0 {
			target := strings.TrimSpace(pr.DownloadURL)
			if target == "" {
				target = strings.TrimSpace(pr.HTMLURL)
			}
			if target != "" {
				if _, perr := parseHTTPURL(target); perr == nil {
					out = append(out, sourceCandidate{
						URL:         target,
						Kind:        "poc",
						Origin:      "poc_in_github",
						RepoURL:     target,
						FileURL:     target,
						LicenseNote: "Repository license: see PoC-in-GitHub source repository",
					})
				}
			}
		}
	}
	return out, warnings, nil
}

func isGitHubNotFound(err error) bool {
	var he *intel.HTTPError
	if errors.As(err, &he) {
		return he.StatusCode == http.StatusNotFound
	}
	return false
}

// extractPoCURLsFromGitHubJSON extracts http(s) URLs from a PoC-in-GitHub JSON
// document (array of objects such as {"html_url": "..."} or strings).
func extractPoCURLsFromGitHubJSON(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			u, err := parseHTTPURL(t)
			if err != nil {
				return
			}
			if strings.Contains(strings.ToLower(u.Hostname()), "github.com") || strings.HasSuffix(strings.ToLower(u.Path), ".py") || strings.Contains(strings.ToLower(u.Path), "poc") || strings.Contains(strings.ToLower(u.Path), "exploit") {
				norm := normalizeURL(u)
				if !seen[norm] {
					seen[norm] = true
					out = append(out, norm)
				}
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		case map[string]any:
			for _, key := range []string{"html_url", "url", "repo_url", "repository_url", "link", "file_url"} {
				if val, ok := t[key]; ok {
					walk(val)
				}
			}
		}
	}
	walk(value)
	return out
}

// normalizeAllowEntry normalizes a research allowlist entry (hostname or URL)
// for use in intel.Client allowlists.
func normalizeAllowEntry(raw string) string {
	entry := strings.TrimSpace(strings.ToLower(raw))
	if entry == "" {
		return ""
	}
	if strings.Contains(entry, "://") {
		if u, err := url.Parse(entry); err == nil && u.Hostname() != "" {
			entry = u.Hostname()
		}
	}
	entry = strings.TrimPrefix(entry, "*.")
	if i := strings.IndexAny(entry, "/?#"); i >= 0 {
		entry = entry[:i]
	}
	if host, port, err := net.SplitHostPort(entry); err == nil {
		if _, perr := strconv.Atoi(port); perr == nil {
			entry = host
		}
	}
	entry = strings.TrimPrefix(strings.TrimPrefix(entry, "["), "]")
	entry = strings.Trim(entry, ".")
	return entry
}
