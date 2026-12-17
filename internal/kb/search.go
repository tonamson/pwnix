package kb

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
	"rtresearch/internal/store"
)

// SearchQuery is the kb_search request. Filters mirror the spec's nested
// filters object; zero values are ignored.
type SearchQuery struct {
	Query      string
	CVEID      string
	Vendor     string
	Product    string
	CPE        string
	CVSSMin    float64
	EPSSMin    float64
	KEV        bool
	KEVOnly    bool
	HasPOC     bool
	HasWriteup bool
	VulnClass  string
	Severity   string
	Since      *time.Time
	SinceDays  int
	Until      *time.Time
	Status     domain.KBStatus
	Sort       string // relevance|recent|cvss (default relevance)
	Limit      int
	Offset     int
}

// Hit is the compact KB entry view embedded in search/recent/related results.
type Hit struct {
	CVEID         string          `json:"cve_id"`
	Title         string          `json:"title,omitempty"`
	Summary       string          `json:"summary,omitempty"`
	Severity      string          `json:"severity,omitempty"`
	CVSSScore     float64         `json:"cvss_score"`
	KEV           bool            `json:"kev"`
	EPSS          float64         `json:"epss"`
	PublishedAt   time.Time       `json:"published_at,omitempty"`
	UpdatedAt     time.Time       `json:"updated_at,omitempty"`
	Status        domain.KBStatus `json:"status,omitempty"`
	Confidence    float64         `json:"confidence"`
	HasPOC        bool            `json:"has_poc"`
	HasWriteup    bool            `json:"has_writeup"`
	Vendors       []string        `json:"vendors,omitempty"`
	Products      []string        `json:"products,omitempty"`
	Tags          []string        `json:"tags,omitempty"`
	VulnClass     string          `json:"vuln_class,omitempty"`
	SourcePrimary string          `json:"source_primary,omitempty"`
	Score         float64         `json:"score"`
	LastCheckedAt time.Time       `json:"last_checked_at,omitempty"`
	Stale         bool            `json:"stale"`
	FreshnessNote string          `json:"freshness_note,omitempty"`
	Citations     []Citation      `json:"citations,omitempty"`
}

// SearchResult is the compact result of kb_search.
type SearchResult struct {
	Items               []Hit     `json:"items"`
	Total               int       `json:"total"`
	Limit               int       `json:"limit"`
	Offset              int       `json:"offset"`
	Sort                string    `json:"sort"`
	HasMore             bool      `json:"has_more"`
	Stale               bool      `json:"stale"`
	LastCheckedAt       time.Time `json:"last_checked_at,omitempty"`
	FreshnessNote       string    `json:"freshness_note"`
	FallbackRecommended bool      `json:"fallback_recommended"`
	Untrusted           bool      `json:"untrusted"`
	Trust               string    `json:"trust"`
}

// Search runs KB ranked search with structured filters, deterministic
// sorting and pagination, returning compact untrusted entries with score,
// citations/provenance and freshness notes.
func (s *Service) Search(ctx context.Context, q SearchQuery) (SearchResult, error) {
	var zero SearchResult
	if err := s.requireStore(); err != nil {
		return zero, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := s.now()
	limit, offset := normalizeLimitOffset(q.Limit, q.Offset, DefaultSearchLimit, MaxSearchLimit)
	sortMode := strings.ToLower(strings.TrimSpace(q.Sort))
	if sortMode == "" {
		sortMode = "relevance"
	}
	switch sortMode {
	case "relevance", "recent", "cvss":
	default:
		return zero, fmt.Errorf("%w: invalid sort %q (allowed: relevance|recent|cvss)", ErrInvalidArgument, q.Sort)
	}
	if q.Status != "" && !q.Status.Valid() {
		return zero, fmt.Errorf("%w: invalid status %q", ErrInvalidArgument, q.Status)
	}
	if q.CVSSMin < 0 || q.CVSSMin > 10 {
		return zero, fmt.Errorf("%w: cvss_min must be within 0..10", ErrInvalidArgument)
	}
	if q.EPSSMin < 0 || q.EPSSMin > 1 {
		return zero, fmt.Errorf("%w: epss_min must be within 0..1", ErrInvalidArgument)
	}
	if q.SinceDays < 0 || q.SinceDays > 3650 {
		return zero, fmt.Errorf("%w: since_days must be within 0..3650", ErrInvalidArgument)
	}
	if len([]rune(q.Query)) > maxQueryRunes {
		return zero, fmt.Errorf("%w: query is too long (max %d characters)", ErrInvalidArgument, maxQueryRunes)
	}

	since := q.Since
	if since == nil && q.SinceDays > 0 {
		t := now.Add(-time.Duration(q.SinceDays) * 24 * time.Hour)
		since = &t
	}
	var until *time.Time
	if q.Until != nil && !q.Until.IsZero() {
		u := q.Until.UTC()
		until = &u
	}

	storeQ := store.SearchQuery{
		Query:      q.Query,
		Vendor:     strings.TrimSpace(q.Vendor),
		Product:    strings.TrimSpace(q.Product),
		CVSSMin:    q.CVSSMin,
		EPSSMin:    q.EPSSMin,
		KEVOnly:    q.KEV || q.KEVOnly,
		HasPOC:     q.HasPOC,
		HasWriteup: q.HasWriteup,
		Since:      since,
		Status:     q.Status,
		Now:        now,
	}
	all, err := s.searchStoreAll(ctx, storeQ)
	if err != nil {
		return zero, err
	}
	filtered := make([]store.KBSearchHit, 0, len(all))
	for _, h := range all {
		if !matchesSearchFilters(q, h, until) {
			continue
		}
		filtered = append(filtered, h)
	}
	switch sortMode {
	case "recent":
		sort.SliceStable(filtered, func(i, j int) bool {
			if !filtered[i].CVE.UpdatedAt.Equal(filtered[j].CVE.UpdatedAt) {
				return filtered[i].CVE.UpdatedAt.After(filtered[j].CVE.UpdatedAt)
			}
			return filtered[i].CVE.CVEID < filtered[j].CVE.CVEID
		})
	case "cvss":
		sort.SliceStable(filtered, func(i, j int) bool {
			if filtered[i].CVE.CVSSScore != filtered[j].CVE.CVSSScore {
				return filtered[i].CVE.CVSSScore > filtered[j].CVE.CVSSScore
			}
			if !filtered[i].CVE.UpdatedAt.Equal(filtered[j].CVE.UpdatedAt) {
				return filtered[i].CVE.UpdatedAt.After(filtered[j].CVE.UpdatedAt)
			}
			return filtered[i].CVE.CVEID < filtered[j].CVE.CVEID
		})
	}

	total := len(filtered)
	page := []store.KBSearchHit{}
	if offset < total {
		end := offset + limit
		if end > total {
			end = total
		}
		page = filtered[offset:end]
	}
	items := make([]Hit, 0, len(page))
	for _, h := range page {
		hit, herr := s.buildHit(ctx, h)
		if herr != nil {
			return zero, herr
		}
		items = append(items, hit)
	}
	stale, lastChecked := summarizeFreshnessFromHits(items)
	note, fallback := aggregateFreshnessNote(items, len(items), stale, lastChecked, "KB search")
	return SearchResult{
		Items:               items,
		Total:               total,
		Limit:               limit,
		Offset:              offset,
		Sort:                sortMode,
		HasMore:             offset+len(items) < total,
		Stale:               stale,
		LastCheckedAt:       lastChecked,
		FreshnessNote:       note,
		FallbackRecommended: fallback,
		Untrusted:           true,
		Trust:               domain.ArtifactUntrusted,
	}, nil
}

func normalizeLimitOffset(limit, offset, def, max int) (int, int) {
	if limit <= 0 {
		limit = def
	}
	if limit > max {
		limit = max
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

func (s *Service) searchStoreAll(ctx context.Context, q store.SearchQuery) ([]store.KBSearchHit, error) {
	const pageSize = 100
	all := []store.KBSearchHit{}
	offset := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		q.Limit = pageSize
		q.Offset = offset
		res, err := s.Store.SearchKB(ctx, q)
		if err != nil {
			return nil, err
		}
		all = append(all, res.Items...)
		offset += len(res.Items)
		if len(res.Items) == 0 || offset >= res.Total {
			break
		}
	}
	return all, nil
}

func matchesSearchFilters(q SearchQuery, h store.KBSearchHit, until *time.Time) bool {
	if strings.TrimSpace(q.CVEID) != "" {
		filter := normalizeCVEID(q.CVEID)
		if !strings.Contains(strings.ToUpper(h.CVE.CVEID), filter) {
			return false
		}
	}
	if strings.TrimSpace(q.VulnClass) != "" {
		if !strings.Contains(strings.ToLower(h.CVE.VulnClass), strings.ToLower(strings.TrimSpace(q.VulnClass))) {
			return false
		}
	}
	if strings.TrimSpace(q.Severity) != "" {
		if !strings.EqualFold(strings.TrimSpace(h.CVE.Severity), strings.TrimSpace(q.Severity)) {
			return false
		}
	}
	if until != nil && h.CVE.UpdatedAt.After(*until) {
		return false
	}
	if strings.TrimSpace(q.CPE) != "" {
		products := h.MatchedProducts
		if !cpeMatchesProducts(products, q.CPE) {
			return false
		}
	}
	return true
}

func cpeMatchesProducts(products []domain.KBProduct, cpe string) bool {
	q := strings.ToLower(strings.TrimSpace(cpe))
	if q == "" {
		return true
	}
	for _, p := range products {
		for _, entry := range decodeStringList(p.CPEEntriesJSON) {
			e := strings.ToLower(strings.TrimSpace(entry))
			if e == "" {
				continue
			}
			if strings.Contains(e, q) || strings.Contains(q, e) {
				return true
			}
		}
		// Fall back to vendor/product tokens when the CPE query is partial.
		vp := strings.ToLower(strings.TrimSpace(p.Vendor + " " + p.Product))
		tokens := cpeQueryTokens(q)
		if len(tokens) > 0 && vp != "" {
			all := true
			for _, tok := range tokens {
				if !strings.Contains(vp, tok) {
					all = false
					break
				}
			}
			if all {
				return true
			}
		}
	}
	return false
}

func cpeQueryTokens(cpe string) []string {
	parts := strings.Split(cpe, ":")
	// For cpe:2.3:a:vendor:product:version:... keep vendor/product/version only.
	var selected []string
	if strings.HasPrefix(cpe, "cpe:2.3:") {
		if len(parts) < 5 {
			return nil
		}
		end := 6
		if len(parts) < end {
			end = len(parts)
		}
		selected = parts[3:end]
	} else if strings.HasPrefix(cpe, "cpe:/") {
		if len(parts) < 3 {
			return nil
		}
		end := 5
		if len(parts) < end {
			end = len(parts)
		}
		selected = parts[2:end]
	} else {
		return nil
	}
	out := make([]string, 0, len(selected))
	for _, p := range selected {
		p = strings.TrimSpace(strings.TrimPrefix(p, "/"))
		if p == "" || p == "*" || p == "-" {
			continue
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Service) buildHit(ctx context.Context, h store.KBSearchHit) (Hit, error) {
	c := h.CVE
	fresh := s.CheckFreshness(c)
	products := h.MatchedProducts
	if len(products) == 0 {
		var err error
		products, err = s.Store.ListKBProducts(ctx, c.CVEID)
		if err != nil {
			return Hit{}, err
		}
	}
	sources, err := s.Store.ListKBSources(ctx, c.CVEID)
	if err != nil {
		return Hit{}, err
	}
	vendors := make([]string, 0, maxCompactProducts)
	productNames := make([]string, 0, maxCompactProducts)
	seenVendor := map[string]bool{}
	seenProduct := map[string]bool{}
	for _, p := range products {
		if len(productNames) >= maxCompactProducts {
			break
		}
		vendor := sanitizeInline(p.Vendor, 64)
		product := sanitizeInline(p.Product, 64)
		name := strings.TrimSpace(strings.Trim(vendor+"/"+product, "/"))
		if name == "" {
			continue
		}
		if vendor != "" && !seenVendor[vendor] && len(vendors) < maxCompactProducts {
			seenVendor[vendor] = true
			vendors = append(vendors, vendor)
		}
		if !seenProduct[strings.ToLower(name)] {
			seenProduct[strings.ToLower(name)] = true
			productNames = append(productNames, name)
		}
	}
	citations := make([]Citation, 0, maxCompactCitations)
	for _, src := range sources {
		if len(citations) >= maxCompactCitations {
			break
		}
		citations = append(citations, compactCitation(Citation{
			Source:      src.Kind,
			Kind:        src.Kind,
			URL:         src.URL,
			Title:       src.Title,
			RefID:       src.ID,
			FetchedAt:   src.FetchedAt,
			SHA256:      src.SHA256,
			ArtifactID:  src.ArtifactID,
			LicenseNote: src.LicenseNote,
			Trust:       src.Trust,
		}))
	}
	if len(citations) == 0 {
		for _, ref := range decodeStringList(c.ReferencesJSON) {
			if len(citations) >= maxCompactCitations {
				break
			}
			citations = append(citations, compactCitation(Citation{
				Source: "reference",
				Kind:   "reference",
				URL:    ref,
				Trust:  domain.ArtifactUntrusted,
			}))
		}
	}
	tags := sanitizeList(decodeStringList(c.TagsJSON), "", 32, maxCompactTags)
	summary := c.Summary
	if strings.TrimSpace(summary) == "" {
		summary = c.Description
	}
	return Hit{
		CVEID:         c.CVEID,
		Title:         sanitizeInline(c.Title, maxTitleRunes),
		Summary:       sanitizeInline(summary, maxSummaryRunes),
		Severity:      sanitizeInline(c.Severity, 32),
		CVSSScore:     c.CVSSScore,
		KEV:           c.CISAKEV,
		EPSS:          c.EPSSScore,
		PublishedAt:   c.PublishedAt,
		UpdatedAt:     c.UpdatedAt,
		Status:        c.Status,
		Confidence:    c.Confidence,
		HasPOC:        c.HasPOC,
		HasWriteup:    c.HasWriteup,
		Vendors:       vendors,
		Products:      productNames,
		Tags:          tags,
		VulnClass:     sanitizeInline(c.VulnClass, 128),
		SourcePrimary: sanitizeInline(c.SourcePrimary, 64),
		Score:         h.Score,
		LastCheckedAt: c.LastCheckedAt,
		Stale:         fresh.Stale,
		FreshnessNote: fresh.Note,
		Citations:     citations,
	}, nil
}

func summarizeFreshnessFromHits(items []Hit) (bool, time.Time) {
	stale := false
	var latest time.Time
	for _, it := range items {
		if it.Stale {
			stale = true
		}
		if it.LastCheckedAt.After(latest) {
			latest = it.LastCheckedAt
		}
	}
	return stale, latest
}

func aggregateFreshnessNote(items []Hit, total int, stale bool, latest time.Time, label string) (string, bool) {
	if total == 0 {
		return fmt.Sprintf("%s: no matching KB entries; fallback to online tools (cve_fresh/cve_search/web_search) recommended", label), true
	}
	checked := "unknown"
	if !latest.IsZero() {
		checked = latest.UTC().Format(time.RFC3339)
	}
	if stale {
		return fmt.Sprintf("%s: some entries are stale/pending or past TTL (newest last_checked_at=%s); fallback to online tools (cve_fresh/cve_search/web_search) recommended", label, checked), true
	}
	return fmt.Sprintf("%s: entries fresh (newest last_checked_at=%s); no online fallback needed", label, checked), false
}

// RecentQuery filters recently updated KB entries for kb_recent.
type RecentQuery struct {
	Since              *time.Time
	SinceDays          int
	Severity           string
	Product            string
	Vendor             string
	HasPOC             bool
	HasWriteup         bool
	Status             domain.KBStatus // default ready
	IncludeAllStatuses bool
	Limit              int
	Offset             int
}

// RecentResult is the compact result of kb_recent.
type RecentResult struct {
	Items               []Hit      `json:"items"`
	Total               int        `json:"total"`
	Limit               int        `json:"limit"`
	Offset              int        `json:"offset"`
	Since               *time.Time `json:"since,omitempty"`
	Status              string     `json:"status,omitempty"`
	Stale               bool       `json:"stale"`
	LastCheckedAt       time.Time  `json:"last_checked_at,omitempty"`
	FreshnessNote       string     `json:"freshness_note"`
	FallbackRecommended bool       `json:"fallback_recommended"`
	Untrusted           bool       `json:"untrusted"`
	Trust               string     `json:"trust"`
}

// Recent returns compact KB entries ordered deterministically by updated_at
// descending. By default only ready entries are included; set Status or
// IncludeAllStatuses to widen the set.
func (s *Service) Recent(ctx context.Context, q RecentQuery) (RecentResult, error) {
	var zero RecentResult
	if err := s.requireStore(); err != nil {
		return zero, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := s.now()
	limit, offset := normalizeLimitOffset(q.Limit, q.Offset, DefaultRecentLimit, MaxRecentLimit)
	if q.SinceDays < 0 || q.SinceDays > 3650 {
		return zero, fmt.Errorf("%w: since_days must be within 0..3650", ErrInvalidArgument)
	}
	status := q.Status
	if !q.IncludeAllStatuses && status == "" {
		status = domain.KBStatusReady
	}
	if status != "" && !status.Valid() {
		return zero, fmt.Errorf("%w: invalid status %q", ErrInvalidArgument, status)
	}
	since := q.Since
	if since == nil && q.SinceDays > 0 {
		t := now.Add(-time.Duration(q.SinceDays) * 24 * time.Hour)
		since = &t
	}
	storeQ := store.SearchQuery{
		Vendor:     strings.TrimSpace(q.Vendor),
		Product:    strings.TrimSpace(q.Product),
		HasPOC:     q.HasPOC,
		HasWriteup: q.HasWriteup,
		Since:      since,
		Status:     status,
		Now:        now,
	}
	all, err := s.searchStoreAll(ctx, storeQ)
	if err != nil {
		return zero, err
	}
	filtered := make([]store.KBSearchHit, 0, len(all))
	for _, h := range all {
		if strings.TrimSpace(q.Severity) != "" && !strings.EqualFold(strings.TrimSpace(h.CVE.Severity), strings.TrimSpace(q.Severity)) {
			continue
		}
		filtered = append(filtered, h)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		if !filtered[i].CVE.UpdatedAt.Equal(filtered[j].CVE.UpdatedAt) {
			return filtered[i].CVE.UpdatedAt.After(filtered[j].CVE.UpdatedAt)
		}
		return filtered[i].CVE.CVEID < filtered[j].CVE.CVEID
	})
	total := len(filtered)
	page := []store.KBSearchHit{}
	if offset < total {
		end := offset + limit
		if end > total {
			end = total
		}
		page = filtered[offset:end]
	}
	items := make([]Hit, 0, len(page))
	for _, h := range page {
		hit, herr := s.buildHit(ctx, h)
		if herr != nil {
			return zero, herr
		}
		items = append(items, hit)
	}
	stale, lastChecked := summarizeFreshnessFromHits(items)
	note, fallback := aggregateFreshnessNote(items, len(items), stale, lastChecked, "KB recent")
	statusText := ""
	if status != "" {
		statusText = string(status)
	} else if q.IncludeAllStatuses {
		statusText = "all"
	}
	return RecentResult{
		Items:               items,
		Total:               total,
		Limit:               limit,
		Offset:              offset,
		Since:               since,
		Status:              statusText,
		Stale:               stale,
		LastCheckedAt:       lastChecked,
		FreshnessNote:       note,
		FallbackRecommended: fallback,
		Untrusted:           true,
		Trust:               domain.ArtifactUntrusted,
	}, nil
}

// RelatedItem is a compact related entry with relation reasons.
type RelatedItem struct {
	Hit
	Reasons         []string `json:"reasons"`
	SharedProducts  []string `json:"shared_products,omitempty"`
	SharedTags      []string `json:"shared_tags,omitempty"`
	SharedVulnClass string   `json:"shared_vuln_class,omitempty"`
}

// RelatedResult is the result of kb_related.
type RelatedResult struct {
	CVEID               string        `json:"cve_id"`
	Items               []RelatedItem `json:"items"`
	Total               int           `json:"total"`
	Limit               int           `json:"limit"`
	Stale               bool          `json:"stale"`
	LastCheckedAt       time.Time     `json:"last_checked_at,omitempty"`
	FreshnessNote       string        `json:"freshness_note"`
	FallbackRecommended bool          `json:"fallback_recommended"`
	Citations           []Citation    `json:"citations,omitempty"`
	Untrusted           bool          `json:"untrusted"`
	Trust               string        `json:"trust"`
}

// Related finds other KB entries sharing affected vendor/product, vuln_class
// or tags with cveID. Results are deterministic and exclude the base entry.
func (s *Service) Related(ctx context.Context, cveID string, limit int) (RelatedResult, error) {
	var zero RelatedResult
	if err := s.requireStore(); err != nil {
		return zero, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	id := normalizeCVEID(cveID)
	if id == "" {
		return zero, fmt.Errorf("%w: cve_id is required", ErrInvalidArgument)
	}
	if limit <= 0 {
		limit = DefaultRelatedLimit
	}
	if limit > MaxRelatedLimit {
		limit = MaxRelatedLimit
	}
	base, err := s.Store.GetKBEntry(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		return zero, err
	}
	baseProducts, err := s.Store.ListKBProducts(ctx, base.CVE.CVEID)
	if err != nil {
		return zero, err
	}
	baseVendorProducts := map[string]bool{}
	baseVendors := map[string]bool{}
	for _, p := range baseProducts {
		v := strings.ToLower(strings.TrimSpace(p.Vendor))
		pr := strings.ToLower(strings.TrimSpace(p.Product))
		if v != "" {
			baseVendors[v] = true
		}
		if v != "" && pr != "" {
			baseVendorProducts[v+"\x00"+pr] = true
		}
	}
	baseTags := map[string]bool{}
	for _, tag := range decodeStringList(base.CVE.TagsJSON) {
		t := strings.ToLower(strings.TrimSpace(tag))
		if t != "" {
			baseTags[t] = true
		}
	}
	baseVulnClass := strings.ToLower(strings.TrimSpace(base.CVE.VulnClass))

	cves, err := s.listAllKBCVEs(ctx)
	if err != nil {
		return zero, err
	}
	type scored struct {
		hit     store.KBSearchHit
		score   float64
		reasons []string
		sharedP []string
		sharedT []string
		sharedV string
	}
	candidates := make([]scored, 0)
	for _, c := range cves {
		if c.CVEID == base.CVE.CVEID {
			continue
		}
		products, perr := s.Store.ListKBProducts(ctx, c.CVEID)
		if perr != nil {
			return zero, perr
		}
		var score float64
		var reasons []string
		sharedProducts := []string{}
		seenSharedP := map[string]bool{}
		sharedVendors := map[string]bool{}
		for _, p := range products {
			v := strings.ToLower(strings.TrimSpace(p.Vendor))
			pr := strings.ToLower(strings.TrimSpace(p.Product))
			label := strings.TrimSpace(strings.Trim(p.Vendor+"/"+p.Product, "/"))
			if v != "" && pr != "" && baseVendorProducts[v+"\x00"+pr] {
				score += 5
				if !seenSharedP[label] {
					seenSharedP[label] = true
					sharedProducts = append(sharedProducts, sanitizeInline(label, 120))
				}
				reasons = append(reasons, "shared_product:"+sanitizeInline(label, 120))
			} else if v != "" && baseVendors[v] && !sharedVendors[v] {
				score += 1
				sharedVendors[v] = true
				reasons = append(reasons, "shared_vendor:"+sanitizeInline(p.Vendor, 64))
			}
		}
		sharedTags := []string{}
		for _, tag := range decodeStringList(c.TagsJSON) {
			t := strings.ToLower(strings.TrimSpace(tag))
			if t != "" && baseTags[t] {
				score += 2
				sharedTags = append(sharedTags, sanitizeInline(tag, 32))
				reasons = append(reasons, "shared_tag:"+sanitizeInline(tag, 32))
			}
		}
		sharedVulnClass := ""
		vc := strings.ToLower(strings.TrimSpace(c.VulnClass))
		if baseVulnClass != "" && vc == baseVulnClass {
			score += 3
			sharedVulnClass = sanitizeInline(c.VulnClass, 128)
			reasons = append(reasons, "shared_vuln_class:"+sharedVulnClass)
		}
		if score <= 0 {
			continue
		}
		candidates = append(candidates, scored{
			hit:     store.KBSearchHit{CVE: c, Score: score, MatchedProducts: products},
			score:   score,
			reasons: dedupeStrings(reasons, 10),
			sharedP: dedupeStrings(sharedProducts, 10),
			sharedT: dedupeStrings(sharedTags, 10),
			sharedV: sharedVulnClass,
		})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		if !candidates[i].hit.CVE.UpdatedAt.Equal(candidates[j].hit.CVE.UpdatedAt) {
			return candidates[i].hit.CVE.UpdatedAt.After(candidates[j].hit.CVE.UpdatedAt)
		}
		return candidates[i].hit.CVE.CVEID < candidates[j].hit.CVE.CVEID
	})
	total := len(candidates)
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	items := make([]RelatedItem, 0, len(candidates))
	allCitations := []Citation{}
	for _, cand := range candidates {
		hit, herr := s.buildHit(ctx, cand.hit)
		if herr != nil {
			return zero, herr
		}
		items = append(items, RelatedItem{
			Hit:             hit,
			Reasons:         cand.reasons,
			SharedProducts:  cand.sharedP,
			SharedTags:      cand.sharedT,
			SharedVulnClass: cand.sharedV,
		})
		for _, cit := range hit.Citations {
			allCitations = appendCitation(allCitations, cit)
		}
	}
	stale, lastChecked := summarizeFreshnessFromHits(itemsHits(items))
	note, fallback := aggregateFreshnessNote(itemsHits(items), len(items), stale, lastChecked, "KB related")
	if len(allCitations) > 20 {
		allCitations = allCitations[:20]
	}
	return RelatedResult{
		CVEID:               base.CVE.CVEID,
		Items:               items,
		Total:               total,
		Limit:               limit,
		Stale:               stale,
		LastCheckedAt:       lastChecked,
		FreshnessNote:       note,
		FallbackRecommended: fallback,
		Citations:           allCitations,
		Untrusted:           true,
		Trust:               domain.ArtifactUntrusted,
	}, nil
}

func itemsHits(items []RelatedItem) []Hit {
	out := make([]Hit, len(items))
	for i := range items {
		out[i] = items[i].Hit
	}
	return out
}

func dedupeStrings(in []string, max int) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		if len(out) >= max {
			break
		}
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func (s *Service) listAllKBCVEs(ctx context.Context) ([]domain.KBCVE, error) {
	const pageSize = 100
	all := []domain.KBCVE{}
	offset := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		page, total, err := s.Store.ListKBCVEs(ctx, pageSize, offset)
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		offset += len(page)
		if len(page) == 0 || offset >= total {
			break
		}
	}
	return all, nil
}

// TechSpec is one observed technology used by kb_tech_lookup.
type TechSpec struct {
	Name    string `json:"name"`
	Vendor  string `json:"vendor,omitempty"`
	Version string `json:"version,omitempty"`
}

// MatchedProduct is the KB product that matched an observed technology.
type MatchedProduct struct {
	Vendor   string   `json:"vendor,omitempty"`
	Product  string   `json:"product,omitempty"`
	Versions []string `json:"versions,omitempty"`
	CPEs     []string `json:"cpes,omitempty"`
}

// TechMatch is one KB candidate matched against an observed technology. It is
// always a candidate, never a verified finding.
type TechMatch struct {
	CVEID           string          `json:"cve_id"`
	Title           string          `json:"title,omitempty"`
	Summary         string          `json:"summary,omitempty"`
	Severity        string          `json:"severity,omitempty"`
	CVSSScore       float64         `json:"cvss_score"`
	KEV             bool            `json:"kev"`
	EPSS            float64         `json:"epss"`
	Status          domain.KBStatus `json:"status,omitempty"`
	Confidence      string          `json:"confidence"`
	MatchReason     string          `json:"match_reason"`
	CandidateStatus string          `json:"candidate_status"`
	Verified        bool            `json:"verified"`
	MatchedTech     string          `json:"matched_tech,omitempty"`
	MatchedProduct  *MatchedProduct `json:"matched_product,omitempty"`
	HasPOC          bool            `json:"has_poc"`
	HasWriteup      bool            `json:"has_writeup"`
	LastCheckedAt   time.Time       `json:"last_checked_at,omitempty"`
	Stale           bool            `json:"stale"`
	FreshnessNote   string          `json:"freshness_note,omitempty"`
	Citations       []Citation      `json:"citations,omitempty"`
	Score           float64         `json:"score"`
}

// TechLookupResult is the output of kb_tech_lookup.
type TechLookupResult struct {
	Candidates          []TechMatch `json:"candidates"`
	Total               int         `json:"total"`
	LastCheckedAt       time.Time   `json:"last_checked_at,omitempty"`
	OldestLastCheckedAt time.Time   `json:"oldest_last_checked_at,omitempty"`
	FreshnessNote       string      `json:"freshness_note"`
	Stale               bool        `json:"stale"`
	FallbackRecommended bool        `json:"fallback_recommended"`
	CandidateNote       string      `json:"candidate_note"`
	QueriedAt           time.Time   `json:"queried_at"`
	Citations           []Citation  `json:"citations,omitempty"`
	Untrusted           bool        `json:"untrusted"`
	Trust               string      `json:"trust"`
	Warnings            []string    `json:"warnings,omitempty"`
}

// TechLookup matches observed technologies (name/vendor/version, case
// insensitive) against KB affected products, version ranges, wildcards and
// CPEs. The matching logic reuses internal/intel.MatchTech so KB candidates
// share the same confidence semantics as the intel tech_to_cve tool. Results
// are candidates only and include freshness/fallback notes.
func (s *Service) TechLookup(ctx context.Context, technologies []TechSpec) (TechLookupResult, error) {
	var zero TechLookupResult
	if err := s.requireStore(); err != nil {
		return zero, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if len(technologies) == 0 {
		return zero, fmt.Errorf("%w: at least one technology is required", ErrInvalidArgument)
	}
	if len(technologies) > 20 {
		return zero, fmt.Errorf("%w: at most 20 technologies are allowed", ErrInvalidArgument)
	}
	now := s.now()
	type candidateAcc struct {
		cve        domain.KBCVE
		products   []domain.KBProduct
		confidence string
		reason     string
		matched    []string
		product    *MatchedProduct
		score      float64
	}
	best := map[string]*candidateAcc{}
	warnings := []string{}

	cves, err := s.listAllKBCVEs(ctx)
	if err != nil {
		return zero, err
	}
	type kbRecord struct {
		cve      domain.KBCVE
		products []domain.KBProduct
		rec      intel.CVERecord
	}
	records := make([]kbRecord, 0, len(cves))
	for _, c := range cves {
		products, perr := s.Store.ListKBProducts(ctx, c.CVEID)
		if perr != nil {
			return zero, perr
		}
		rec := buildIntelRecord(c, products)
		records = append(records, kbRecord{cve: c, products: products, rec: rec})
	}

	for _, tech := range technologies {
		tech.Name = sanitizeInline(tech.Name, 256)
		tech.Vendor = sanitizeInline(tech.Vendor, 256)
		tech.Version = sanitizeInline(tech.Version, 128)
		if strings.TrimSpace(tech.Name) == "" {
			warnings = append(warnings, "technology name is required")
			continue
		}
		intelTech := intel.TechSpec{Name: tech.Name, Vendor: tech.Vendor, Version: tech.Version}
		for _, kbRec := range records {
			matched, confidence, reason := intel.MatchTech(intelTech, kbRec.rec)
			if !matched {
				continue
			}
			matchedProduct := findMatchedProduct(intelTech, kbRec.cve, kbRec.products)
			acc, exists := best[kbRec.cve.CVEID]
			if !exists {
				acc = &candidateAcc{
					cve:        kbRec.cve,
					products:   kbRec.products,
					confidence: confidence,
					reason:     reason,
					product:    matchedProduct,
					score:      techScore(kbRec.cve, confidence),
				}
				acc.matched = append(acc.matched, sanitizeInline(tech.Name, 128))
				best[kbRec.cve.CVEID] = acc
				continue
			}
			if confidenceRank(confidence) > confidenceRank(acc.confidence) {
				acc.confidence = confidence
				acc.reason = reason
				if matchedProduct != nil {
					acc.product = matchedProduct
				}
				acc.score = techScore(kbRec.cve, confidence)
			}
			acc.matched = appendUnique(acc.matched, sanitizeInline(tech.Name, 128), 5)
		}
	}

	accs := make([]*candidateAcc, 0, len(best))
	for _, acc := range best {
		accs = append(accs, acc)
	}
	sort.SliceStable(accs, func(i, j int) bool {
		ri, rj := confidenceRank(accs[i].confidence), confidenceRank(accs[j].confidence)
		if ri != rj {
			return ri > rj
		}
		if accs[i].cve.CISAKEV != accs[j].cve.CISAKEV {
			return accs[i].cve.CISAKEV
		}
		if accs[i].score != accs[j].score {
			return accs[i].score > accs[j].score
		}
		if accs[i].cve.CVSSScore != accs[j].cve.CVSSScore {
			return accs[i].cve.CVSSScore > accs[j].cve.CVSSScore
		}
		if !accs[i].cve.UpdatedAt.Equal(accs[j].cve.UpdatedAt) {
			return accs[i].cve.UpdatedAt.After(accs[j].cve.UpdatedAt)
		}
		return accs[i].cve.CVEID < accs[j].cve.CVEID
	})
	total := len(accs)
	if len(accs) > MaxTechCandidates {
		accs = accs[:MaxTechCandidates]
	}

	candidates := make([]TechMatch, 0, len(accs))
	allCitations := []Citation{}
	var newest, oldest time.Time
	anyStale := false
	for _, acc := range accs {
		fresh := s.CheckFreshness(acc.cve)
		if fresh.Stale {
			anyStale = true
		}
		if !acc.cve.LastCheckedAt.IsZero() {
			if newest.IsZero() || acc.cve.LastCheckedAt.After(newest) {
				newest = acc.cve.LastCheckedAt
			}
			if oldest.IsZero() || acc.cve.LastCheckedAt.Before(oldest) {
				oldest = acc.cve.LastCheckedAt
			}
		}
		cits, cerr := s.compactCitationsFor(ctx, acc.cve.CVEID)
		if cerr != nil {
			return zero, cerr
		}
		for _, cit := range cits {
			allCitations = appendCitation(allCitations, cit)
		}
		summary := acc.cve.Summary
		if strings.TrimSpace(summary) == "" {
			summary = acc.cve.Description
		}
		candidates = append(candidates, TechMatch{
			CVEID:           acc.cve.CVEID,
			Title:           sanitizeInline(acc.cve.Title, maxTitleRunes),
			Summary:         sanitizeInline(summary, maxSummaryRunes),
			Severity:        sanitizeInline(acc.cve.Severity, 32),
			CVSSScore:       acc.cve.CVSSScore,
			KEV:             acc.cve.CISAKEV,
			EPSS:            acc.cve.EPSSScore,
			Status:          acc.cve.Status,
			Confidence:      acc.confidence,
			MatchReason:     sanitizeInline(acc.reason, 400),
			CandidateStatus: intel.CandidateStatus,
			Verified:        false,
			MatchedTech:     strings.Join(acc.matched, ", "),
			MatchedProduct:  acc.product,
			HasPOC:          acc.cve.HasPOC,
			HasWriteup:      acc.cve.HasWriteup,
			LastCheckedAt:   acc.cve.LastCheckedAt,
			Stale:           fresh.Stale,
			FreshnessNote:   fresh.Note,
			Citations:       cits,
			Score:           acc.score,
		})
	}
	if len(allCitations) > 20 {
		allCitations = allCitations[:20]
	}
	note := ""
	fallback := false
	if len(candidates) == 0 {
		note = "KB freshness: no matching KB entries; fallback to online tools (cve_fresh/cve_search/web_search) recommended"
		fallback = true
	} else {
		newestText := "unknown"
		oldestText := "unknown"
		if !newest.IsZero() {
			newestText = newest.UTC().Format(time.RFC3339)
		}
		if !oldest.IsZero() {
			oldestText = oldest.UTC().Format(time.RFC3339)
		}
		if anyStale {
			note = fmt.Sprintf("KB freshness: one or more candidates are stale/pending or past TTL (last_checked_at newest=%s oldest=%s); fallback to online tools (cve_fresh/cve_search/web_search) recommended", newestText, oldestText)
			fallback = true
		} else {
			note = fmt.Sprintf("KB freshness: candidates fresh (last_checked_at newest=%s oldest=%s); no online fallback needed", newestText, oldestText)
		}
	}
	return TechLookupResult{
		Candidates:          candidates,
		Total:               total,
		LastCheckedAt:       newest,
		OldestLastCheckedAt: oldest,
		FreshnessNote:       note,
		Stale:               anyStale,
		FallbackRecommended: fallback,
		CandidateNote:       "KB matches are candidates, not verified findings; confirm version/evidence before reporting and use approved verification when needed.",
		QueriedAt:           now,
		Citations:           allCitations,
		Untrusted:           true,
		Trust:               domain.ArtifactUntrusted,
		Warnings:            dedupeStrings(warnings, 5),
	}, nil
}

func buildIntelRecord(c domain.KBCVE, products []domain.KBProduct) intel.CVERecord {
	desc := c.Description
	if strings.TrimSpace(desc) == "" {
		desc = c.Summary
	}
	rec := intel.CVERecord{CVEID: c.CVEID, Description: desc}
	for _, p := range products {
		ap := intel.AffectedProduct{
			Vendor:   p.Vendor,
			Product:  p.Product,
			Versions: decodeStringList(p.VersionsJSON),
			CPEs:     decodeStringList(p.CPEEntriesJSON),
		}
		rec.AffectedProducts = append(rec.AffectedProducts, ap)
		rec.CPEs = append(rec.CPEs, ap.CPEs...)
	}
	return rec
}

func findMatchedProduct(tech intel.TechSpec, c domain.KBCVE, products []domain.KBProduct) *MatchedProduct {
	bestRank := 0
	var best *MatchedProduct
	for _, p := range products {
		ap := intel.AffectedProduct{
			Vendor:   p.Vendor,
			Product:  p.Product,
			Versions: decodeStringList(p.VersionsJSON),
			CPEs:     decodeStringList(p.CPEEntriesJSON),
		}
		rec := intel.CVERecord{CVEID: c.CVEID, AffectedProducts: []intel.AffectedProduct{ap}, CPEs: ap.CPEs}
		matched, confidence, _ := intel.MatchTech(tech, rec)
		if !matched {
			continue
		}
		rank := confidenceRank(confidence)
		if rank > bestRank {
			bestRank = rank
			best = &MatchedProduct{
				Vendor:   sanitizeInline(p.Vendor, 128),
				Product:  sanitizeInline(p.Product, 128),
				Versions: sanitizeList(ap.Versions, "", 256, 20),
				CPEs:     sanitizeList(ap.CPEs, "", 256, 20),
			}
		}
	}
	return best
}

func confidenceRank(confidence string) int {
	switch strings.ToLower(strings.TrimSpace(confidence)) {
	case intel.ConfidenceHigh:
		return 3
	case intel.ConfidenceMedium:
		return 2
	case intel.ConfidenceLow:
		return 1
	default:
		return 0
	}
}

func techScore(c domain.KBCVE, confidence string) float64 {
	score := float64(confidenceRank(confidence)) * 2
	if c.CISAKEV {
		score += 2
	}
	score += c.EPSSScore
	score += c.CVSSScore / 10.0
	return score
}

func appendUnique(in []string, v string, max int) []string {
	if v == "" {
		return in
	}
	for _, existing := range in {
		if existing == v {
			return in
		}
	}
	if len(in) >= max {
		return in
	}
	return append(in, v)
}

func (s *Service) compactCitationsFor(ctx context.Context, cveID string) ([]Citation, error) {
	sources, err := s.Store.ListKBSources(ctx, cveID)
	if err != nil {
		return nil, err
	}
	cits := make([]Citation, 0, maxCompactCitations)
	for _, src := range sources {
		if len(cits) >= maxCompactCitations {
			break
		}
		cits = append(cits, compactCitation(Citation{
			Source:      src.Kind,
			Kind:        src.Kind,
			URL:         src.URL,
			Title:       src.Title,
			RefID:       src.ID,
			FetchedAt:   src.FetchedAt,
			SHA256:      src.SHA256,
			ArtifactID:  src.ArtifactID,
			LicenseNote: src.LicenseNote,
			Trust:       src.Trust,
		}))
	}
	return cits, nil
}
