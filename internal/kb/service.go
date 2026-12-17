// Package kb implements the local Knowledge Base service used by the
// `kb_*` internal tools. It wraps the SQLite KB store with compact model
// friendly views, freshness notes, provenance/citations and on-demand PoC code
// retrieval. All KB content is reference data and is always treated as
// untrusted; PoC code is returned as sanitized text only and is never executed.
package kb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

const (
	// DefaultStaleAfterDays is the freshness TTL for KB entries. Entries whose
	// last_checked_at is older than this (or whose status is stale/pending/
	// needs_review) are flagged stale with an online-fallback recommendation.
	DefaultStaleAfterDays = 30
	// MaxPOCBytes caps the sanitized PoC code text returned by POCGet (256 KiB).
	MaxPOCBytes = 256 * 1024

	// DefaultSearchLimit / MaxSearchLimit bound kb_search results (spec: ≤20).
	DefaultSearchLimit = 20
	MaxSearchLimit     = 20
	// DefaultRecentLimit / MaxRecentLimit bound kb_recent results.
	DefaultRecentLimit = 10
	MaxRecentLimit     = 20
	// DefaultRelatedLimit / MaxRelatedLimit bound kb_related results.
	DefaultRelatedLimit = 5
	MaxRelatedLimit     = 20
	// MaxTechCandidates bounds kb_tech_lookup candidates returned per call.
	MaxTechCandidates = 50

	maxSummaryRunes     = 240
	maxTitleRunes       = 160
	maxCompactProducts  = 4
	maxCompactTags      = 6
	maxCompactCitations = 3
	maxCompactURLRunes  = 300
	maxCompactLicense   = 80
	maxFullSources      = 20
	maxFullWriteups     = 10
	maxFullPOCs         = 20
	maxFullCitations    = 30
	maxQueryRunes       = 1000
	maxDescriptionBytes = 16 * 1024
	maxSummaryFullRunes = 4000
)

var (
	// ErrNotFound is returned when a CVE entry does not exist in the KB.
	ErrNotFound = fmt.Errorf("kb: entry: %w", store.ErrNotFound)
	// ErrPOCNotFound is returned when a PoC metadata row does not exist.
	ErrPOCNotFound = fmt.Errorf("kb: poc not found: %w", ErrNotFound)
	// ErrArtifactMissing is returned when a PoC metadata row exists but its
	// text artifact is missing or unreadable.
	ErrArtifactMissing = fmt.Errorf("kb: poc artifact missing or unreadable: %w", store.ErrNotFound)
	// ErrInvalidArgument is returned for malformed service-level arguments.
	ErrInvalidArgument = errors.New("kb: invalid argument")
)

// Service is the local KB query service. It never touches the network and
// never executes code.
type Service struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Now       func() time.Time

	// StaleAfterDays optionally overrides DefaultStaleAfterDays.
	StaleAfterDays int
	// POCMaxBytes optionally overrides MaxPOCBytes.
	POCMaxBytes int
}

// NewService builds a production KB service. now may be nil (defaults to
// time.Now).
func NewService(st *store.Store, arts *artifacts.Store, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{Store: st, Artifacts: arts, Now: now}
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) requireStore() error {
	if s == nil || s.Store == nil {
		return errors.New("kb: store is not configured")
	}
	return nil
}

func (s *Service) staleAfterDays() int {
	if s != nil && s.StaleAfterDays > 0 {
		return s.StaleAfterDays
	}
	return DefaultStaleAfterDays
}

func (s *Service) pocMaxBytes() int {
	if s != nil && s.POCMaxBytes > 0 {
		return s.POCMaxBytes
	}
	return MaxPOCBytes
}

// Freshness describes the freshness of one KB entry.
type Freshness struct {
	Stale               bool      `json:"stale"`
	Reason              string    `json:"reason,omitempty"`
	LastCheckedAt       time.Time `json:"last_checked_at,omitempty"`
	AgeDays             int       `json:"age_days"`
	StaleAfterDays      int       `json:"stale_after_days"`
	FallbackRecommended bool      `json:"fallback_recommended"`
	Note                string    `json:"note"`
}

// CheckFreshness computes the shared freshness flag/note for a KB entry.
// An entry is stale when its status is stale, needs_review or pending, when
// last_checked_at is unknown, or when last_checked_at (falling back to
// updated_at/created_at when last_checked_at is zero) is older than the TTL.
func (s *Service) CheckFreshness(c domain.KBCVE) Freshness {
	now := s.now()
	ttl := s.staleAfterDays()
	f := Freshness{
		LastCheckedAt:  c.LastCheckedAt,
		StaleAfterDays: ttl,
	}
	var reasons []string
	switch c.Status {
	case domain.KBStatusStale:
		f.Stale = true
		reasons = append(reasons, "status is stale")
	case domain.KBStatusNeedsReview:
		f.Stale = true
		reasons = append(reasons, "status is needs_review")
	case domain.KBStatusPending:
		f.Stale = true
		reasons = append(reasons, "status is pending")
	}

	ref := c.LastCheckedAt
	if ref.IsZero() {
		ref = c.UpdatedAt
		if ref.IsZero() {
			ref = c.CreatedAt
		}
	}
	if ref.IsZero() {
		f.Stale = true
		reasons = append(reasons, "last_checked_at is unknown")
	} else {
		age := now.Sub(ref)
		if age < 0 {
			age = 0
		}
		f.AgeDays = int(age / (24 * time.Hour))
		if age > time.Duration(ttl)*24*time.Hour {
			f.Stale = true
			reasons = append(reasons, fmt.Sprintf("last checked %d days ago (older than %d-day TTL)", f.AgeDays, ttl))
		}
	}
	if c.LastCheckedAt.IsZero() && !f.Stale {
		f.Stale = true
		reasons = append(reasons, "last_checked_at is unknown")
	}

	f.Reason = strings.Join(reasons, "; ")
	f.FallbackRecommended = f.Stale
	checkedText := "unknown"
	if !c.LastCheckedAt.IsZero() {
		checkedText = c.LastCheckedAt.UTC().Format(time.RFC3339)
	}
	if f.Stale {
		f.Note = fmt.Sprintf("KB freshness: stale (%s); last_checked_at=%s; fallback to online tools (cve_fresh/cve_search/web_search) recommended", f.Reason, checkedText)
	} else {
		f.Note = fmt.Sprintf("KB freshness: fresh (status=%s); last_checked_at=%s; age=%dd (TTL=%dd); no online fallback needed", c.Status, checkedText, f.AgeDays, ttl)
	}
	return f
}

// Citation identifies KB provenance for a source/reference.
type Citation struct {
	Source      string    `json:"source,omitempty"`
	Kind        string    `json:"kind,omitempty"`
	URL         string    `json:"url,omitempty"`
	Title       string    `json:"title,omitempty"`
	RefID       string    `json:"ref_id,omitempty"`
	FetchedAt   time.Time `json:"fetched_at,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
	ArtifactID  string    `json:"artifact_id,omitempty"`
	LicenseNote string    `json:"license_note,omitempty"`
	Trust       string    `json:"trust,omitempty"`
}

// Source is the full provenance view of a KB source.
type Source struct {
	ID          string    `json:"id"`
	CVEID       string    `json:"cve_id"`
	Kind        string    `json:"kind"`
	URL         string    `json:"url"`
	Title       string    `json:"title"`
	FetchedAt   time.Time `json:"fetched_at"`
	ArtifactID  string    `json:"artifact_id,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
	LicenseNote string    `json:"license_note,omitempty"`
	Trust       string    `json:"trust"`
}

// Product is an affected vendor/product with parsed version/CPE expressions.
type Product struct {
	ID       string   `json:"id,omitempty"`
	CVEID    string   `json:"cve_id,omitempty"`
	Vendor   string   `json:"vendor"`
	Product  string   `json:"product"`
	Versions []string `json:"versions"`
	CPEs     []string `json:"cpes"`
	Source   string   `json:"source,omitempty"`
}

// Writeup is a text-only writeup summary linked to a KB entry.
type Writeup struct {
	ID             string    `json:"id"`
	CVEID          string    `json:"cve_id"`
	SourceID       string    `json:"source_id,omitempty"`
	Title          string    `json:"title"`
	Summary        string    `json:"summary,omitempty"`
	Language       string    `json:"language,omitempty"`
	ExtractedSteps []string  `json:"extracted_steps"`
	ArtifactID     string    `json:"artifact_id,omitempty"`
	SHA256         string    `json:"sha256,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	SourceURL      string    `json:"source_url,omitempty"`
	LicenseNote    string    `json:"license_note,omitempty"`
	Trust          string    `json:"trust,omitempty"`
	Citation       *Citation `json:"citation,omitempty"`
}

// POCInfo is PoC metadata without code. Embedded fields mirror domain.KBPOC.
type POCInfo struct {
	domain.KBPOC
	Trust     string    `json:"trust"`
	Untrusted bool      `json:"untrusted"`
	TextOnly  bool      `json:"text_only"`
	SourceURL string    `json:"source_url,omitempty"`
	Citation  *Citation `json:"citation,omitempty"`
}

// Entry is the full KB view returned by kb_get.
type Entry struct {
	domain.KBCVE
	Tags                []string   `json:"tags"`
	Prerequisites       []string   `json:"prerequisites"`
	ExploitationSteps   []string   `json:"exploitation_steps"`
	References          []string   `json:"references"`
	Products            []Product  `json:"products"`
	Sources             []Source   `json:"sources"`
	Writeups            []Writeup  `json:"writeups"`
	POCs                []POCInfo  `json:"pocs"`
	Citations           []Citation `json:"citations"`
	Freshness           Freshness  `json:"freshness"`
	FreshnessNote       string     `json:"freshness_note"`
	Stale               bool       `json:"stale"`
	FallbackRecommended bool       `json:"fallback_recommended"`
	Untrusted           bool       `json:"untrusted"`
	Trust               string     `json:"trust"`
	KEV                 bool       `json:"kev"`
	EPSS                float64    `json:"epss"`
}

// Get returns the full KB entry (metadata, products, sources, writeups, PoC
// metadata, citations and freshness). PoC code is never included; use POCGet.
func (s *Service) Get(ctx context.Context, cveID string) (Entry, error) {
	var zero Entry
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
	ke, err := s.Store.GetKBEntry(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		return zero, err
	}
	return s.buildEntry(ke), nil
}

func (s *Service) buildEntry(ke *store.KBEntry) Entry {
	c := ke.CVE
	fresh := s.CheckFreshness(c)
	entry := Entry{
		KBCVE:               sanitizeKBCVE(c),
		Tags:                sanitizeList(decodeStringList(c.TagsJSON), "", 32, 64),
		Prerequisites:       sanitizeList(decodeStringList(c.PrerequisitesJSON), "", 1000, 30),
		ExploitationSteps:   sanitizeList(decodeStringList(c.ExploitationStepsJSON), "", 2000, 30),
		References:          sanitizeURLList(decodeStringList(c.ReferencesJSON), maxFullCitations),
		Products:            []Product{},
		Sources:             []Source{},
		Writeups:            []Writeup{},
		POCs:                []POCInfo{},
		Citations:           []Citation{},
		Freshness:           fresh,
		FreshnessNote:       fresh.Note,
		Stale:               fresh.Stale,
		FallbackRecommended: fresh.FallbackRecommended,
		Untrusted:           true,
		Trust:               domain.ArtifactUntrusted,
		KEV:                 c.CISAKEV,
		EPSS:                c.EPSSScore,
	}

	sourceByID := map[string]domain.KBSource{}
	for _, src := range ke.Sources {
		if len(entry.Sources) >= maxFullSources {
			break
		}
		s := Source{
			ID:          src.ID,
			CVEID:       src.CVEID,
			Kind:        sanitizeInline(src.Kind, 32),
			URL:         sanitizeURL(src.URL),
			Title:       sanitizeInline(src.Title, maxTitleRunes),
			FetchedAt:   src.FetchedAt,
			ArtifactID:  src.ArtifactID,
			SHA256:      sanitizeInline(src.SHA256, 64),
			LicenseNote: sanitizeInline(src.LicenseNote, maxCompactLicense),
			Trust:       src.Trust,
		}
		entry.Sources = append(entry.Sources, s)
		sourceByID[src.ID] = src
		entry.Citations = appendCitation(entry.Citations, Citation{
			Source:      s.Kind,
			Kind:        s.Kind,
			URL:         s.URL,
			Title:       s.Title,
			RefID:       s.ID,
			FetchedAt:   s.FetchedAt,
			SHA256:      s.SHA256,
			ArtifactID:  s.ArtifactID,
			LicenseNote: s.LicenseNote,
			Trust:       s.Trust,
		})
	}
	for _, ref := range entry.References {
		entry.Citations = appendCitation(entry.Citations, Citation{
			Source: "reference",
			Kind:   "reference",
			URL:    ref,
			Trust:  domain.ArtifactUntrusted,
		})
	}

	for _, p := range ke.Products {
		if len(entry.Products) >= 50 {
			break
		}
		entry.Products = append(entry.Products, Product{
			ID:       p.ID,
			CVEID:    p.CVEID,
			Vendor:   sanitizeInline(p.Vendor, 128),
			Product:  sanitizeInline(p.Product, 128),
			Versions: sanitizeList(decodeStringList(p.VersionsJSON), "", 256, 50),
			CPEs:     sanitizeList(decodeStringList(p.CPEEntriesJSON), "", 256, 50),
			Source:   sanitizeInline(p.Source, 32),
		})
	}

	for _, w := range ke.Writeups {
		if len(entry.Writeups) >= maxFullWriteups {
			break
		}
		wo := Writeup{
			ID:             w.ID,
			CVEID:          w.CVEID,
			SourceID:       w.SourceID,
			Title:          sanitizeInline(w.Title, maxTitleRunes),
			Summary:        sanitizeMultilineCapped(w.Summary, maxSummaryFullRunes),
			Language:       sanitizeInline(w.Language, 32),
			ExtractedSteps: sanitizeList(decodeStringList(w.ExtractedStepsJSON), "", 1000, 30),
			ArtifactID:     w.ArtifactID,
			SHA256:         sanitizeInline(w.SHA256, 64),
			CreatedAt:      w.CreatedAt,
			Trust:          domain.ArtifactUntrusted,
		}
		if src, ok := sourceByID[w.SourceID]; ok {
			wo.SourceURL = sanitizeURL(src.URL)
			wo.LicenseNote = sanitizeInline(src.LicenseNote, maxCompactLicense)
			wo.Trust = src.Trust
			cit := Citation{
				Source:      src.Kind,
				Kind:        src.Kind,
				URL:         wo.SourceURL,
				Title:       sanitizeInline(src.Title, maxTitleRunes),
				RefID:       src.ID,
				FetchedAt:   src.FetchedAt,
				SHA256:      wo.SHA256,
				ArtifactID:  wo.ArtifactID,
				LicenseNote: wo.LicenseNote,
				Trust:       src.Trust,
			}
			wo.Citation = &cit
			entry.Citations = appendCitation(entry.Citations, cit)
		}
		entry.Writeups = append(entry.Writeups, wo)
	}

	for _, p := range ke.POCs {
		if len(entry.POCs) >= maxFullPOCs {
			break
		}
		info := POCInfo{
			KBPOC:     sanitizeKBPOC(p),
			Trust:     domain.ArtifactUntrusted,
			Untrusted: true,
			TextOnly:  true,
		}
		cit := Citation{
			Source:      "poc",
			Kind:        "poc",
			URL:         sanitizeURL(firstNonEmpty(p.FileURL, p.RepoURL)),
			RefID:       p.ID,
			FetchedAt:   p.CreatedAt,
			SHA256:      sanitizeInline(p.SHA256, 64),
			ArtifactID:  p.ArtifactID,
			LicenseNote: sanitizeInline(p.LicenseNote, maxCompactLicense),
			Trust:       domain.ArtifactUntrusted,
		}
		if src, ok := sourceByID[p.SourceID]; ok {
			info.SourceURL = sanitizeURL(src.URL)
			if cit.URL == "" {
				cit.URL = info.SourceURL
			}
			if cit.LicenseNote == "" {
				cit.LicenseNote = sanitizeInline(src.LicenseNote, maxCompactLicense)
			}
			if cit.Kind == "poc" && src.Kind != "" {
				cit.Kind = src.Kind
			}
		}
		info.Citation = &cit
		entry.Citations = appendCitation(entry.Citations, cit)
		entry.POCs = append(entry.POCs, info)
	}
	if len(entry.Citations) > maxFullCitations {
		entry.Citations = entry.Citations[:maxFullCitations]
	}
	return entry
}

// POCResult is the on-demand sanitized PoC code view returned by kb_poc_get.
type POCResult struct {
	Metadata      POCInfo    `json:"metadata"`
	CodeText      string     `json:"code_text"`
	Truncated     bool       `json:"truncated"`
	Untrusted     bool       `json:"untrusted"`
	Trust         string     `json:"trust"`
	TextOnly      bool       `json:"text_only"`
	Sanitized     bool       `json:"sanitized"`
	Executed      bool       `json:"executed"`
	Size          int        `json:"size"`
	ReturnedBytes int        `json:"returned_bytes"`
	Citation      Citation   `json:"citation"`
	Citations     []Citation `json:"citations"`
}

// POCGet loads PoC metadata and its text-only artifact. The code text is
// sanitized (valid UTF-8, control characters removed except newline/tab),
// capped at MaxPOCBytes and marked untrusted. The code is never executed.
func (s *Service) POCGet(ctx context.Context, pocID string) (POCResult, error) {
	var zero POCResult
	if err := s.requireStore(); err != nil {
		return zero, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	id := strings.TrimSpace(pocID)
	if id == "" {
		return zero, fmt.Errorf("%w: poc_id is required", ErrInvalidArgument)
	}
	poc, err := s.Store.GetKBPOC(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: %s", ErrPOCNotFound, id)
		}
		return zero, err
	}
	if s.Artifacts == nil {
		return zero, fmt.Errorf("%w: poc %s", ErrArtifactMissing, id)
	}
	limit := s.pocMaxBytes()
	data, rec, rerr := s.Artifacts.Read(ctx, poc.ArtifactID, int64(limit)+1)
	if rerr != nil {
		return zero, fmt.Errorf("%w: poc %s", ErrArtifactMissing, id)
	}
	originalSize := len(data)
	truncated := false
	if rec != nil && rec.Size > 0 {
		originalSize = int(rec.Size)
	}
	if len(data) > limit {
		data = cutPrefixUTF8(data, limit)
		truncated = true
	}
	if rec != nil && rec.Size > int64(limit) {
		truncated = true
	}
	text := sanitizePOCText(data)
	if len(text) > limit {
		text = truncateBytesUTF8(text, limit)
		truncated = true
	}

	meta := sanitizeKBPOC(*poc)
	if meta.ArtifactID == "" && rec != nil {
		meta.ArtifactID = rec.ID
	}
	if meta.SHA256 == "" && rec != nil {
		meta.SHA256 = rec.SHA256
	}
	cit := Citation{
		Source:      "poc",
		Kind:        "poc",
		URL:         sanitizeURL(firstNonEmpty(meta.FileURL, meta.RepoURL)),
		RefID:       poc.ID,
		FetchedAt:   poc.CreatedAt,
		SHA256:      meta.SHA256,
		ArtifactID:  meta.ArtifactID,
		LicenseNote: sanitizeInline(poc.LicenseNote, maxCompactLicense),
		Trust:       domain.ArtifactUntrusted,
	}
	sourceURL := ""
	if poc.SourceID != "" {
		if sources, serr := s.Store.ListKBSources(ctx, poc.CVEID); serr == nil {
			for _, src := range sources {
				if src.ID != poc.SourceID {
					continue
				}
				sourceURL = sanitizeURL(src.URL)
				if cit.URL == "" {
					cit.URL = sourceURL
				}
				if cit.LicenseNote == "" {
					cit.LicenseNote = sanitizeInline(src.LicenseNote, maxCompactLicense)
				}
				if src.Kind != "" {
					cit.Kind = sanitizeInline(src.Kind, 32)
					cit.Source = cit.Kind
				}
				cit.Title = sanitizeInline(src.Title, maxTitleRunes)
				cit.FetchedAt = src.FetchedAt
				if cit.SHA256 == "" {
					cit.SHA256 = sanitizeInline(src.SHA256, 64)
				}
				break
			}
		}
	}
	info := POCInfo{
		KBPOC:     meta,
		Trust:     domain.ArtifactUntrusted,
		Untrusted: true,
		TextOnly:  true,
		SourceURL: sourceURL,
		Citation:  &cit,
	}
	return POCResult{
		Metadata:      info,
		CodeText:      text,
		Truncated:     truncated,
		Untrusted:     true,
		Trust:         domain.ArtifactUntrusted,
		TextOnly:      true,
		Sanitized:     true,
		Executed:      false,
		Size:          originalSize,
		ReturnedBytes: len(text),
		Citation:      cit,
		Citations:     []Citation{cit},
	}, nil
}

// sanitizeKBCVE returns a copy with untrusted text fields sanitized/capped.
func sanitizeKBCVE(c domain.KBCVE) domain.KBCVE {
	c.CVEID = normalizeCVEID(c.CVEID)
	c.Title = sanitizeInline(c.Title, maxTitleRunes)
	c.Summary = sanitizeMultilineCapped(c.Summary, maxSummaryRunes*4)
	c.Description = truncateBytesUTF8(sanitizePOCString(c.Description), maxDescriptionBytes)
	c.CVSSVector = sanitizeInline(c.CVSSVector, 128)
	c.Severity = sanitizeInline(c.Severity, 32)
	c.VulnClass = sanitizeInline(c.VulnClass, 128)
	c.POCSummary = sanitizeMultilineCapped(c.POCSummary, 2000)
	c.Detection = sanitizeMultilineCapped(c.Detection, 2000)
	c.Remediation = sanitizeMultilineCapped(c.Remediation, 2000)
	c.SourcePrimary = sanitizeInline(c.SourcePrimary, 64)
	return c
}

func sanitizeKBPOC(p domain.KBPOC) domain.KBPOC {
	p.CVEID = normalizeCVEID(p.CVEID)
	p.RepoURL = sanitizeURL(p.RepoURL)
	p.FileURL = sanitizeURL(p.FileURL)
	p.Language = sanitizeInline(p.Language, 32)
	p.LicenseNote = sanitizeInline(p.LicenseNote, maxCompactLicense)
	p.Summary = sanitizeMultilineCapped(p.Summary, 1000)
	p.SHA256 = sanitizeInline(p.SHA256, 64)
	return p
}

func normalizeCVEID(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func decodeStringList(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err == nil {
		return out
	}
	var generic any
	if err := json.Unmarshal([]byte(trimmed), &generic); err != nil {
		return nil
	}
	switch x := generic.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []string{x}
	case []any:
		out = make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func sanitizeList(in []string, _ string, maxLen, maxItems int) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, item := range in {
		if len(out) >= maxItems {
			break
		}
		v := sanitizeInline(item, maxLen)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func sanitizeURLList(in []string, maxItems int) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, item := range in {
		if len(out) >= maxItems {
			break
		}
		v := sanitizeURL(item)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func sanitizeURL(raw string) string {
	s := sanitizeInline(raw, 2048)
	if strings.HasPrefix(strings.ToLower(s), "javascript:") || strings.HasPrefix(strings.ToLower(s), "data:") {
		return ""
	}
	return s
}

func sanitizeInline(s string, maxRunes int) string {
	s = sanitizePOCString(s)
	s = strings.Join(strings.Fields(s), " ")
	if maxRunes > 0 {
		s = capRunes(s, maxRunes)
	}
	return s
}

func sanitizeMultilineCapped(s string, maxRunes int) string {
	s = sanitizePOCString(s)
	if maxRunes > 0 {
		s = capRunes(s, maxRunes)
	}
	return s
}

func capRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes == 1 {
		return "…"
	}
	return string(runes[:maxRunes-1]) + "…"
}

// sanitizePOCString converts to valid UTF-8, normalizes newlines and removes
// control characters except newline and tab.
func sanitizePOCString(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sanitizePOCText(data []byte) string {
	return sanitizePOCString(string(data))
}

// cutPrefixUTF8 returns at most max bytes of data on a UTF-8 rune boundary.
func cutPrefixUTF8(data []byte, max int) []byte {
	if max <= 0 || len(data) <= max {
		return data
	}
	end := max
	for end > 0 && !utf8.RuneStart(data[end]) {
		end--
	}
	return data[:end]
}

func truncateBytesUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func appendCitation(list []Citation, cit Citation) []Citation {
	if strings.TrimSpace(cit.URL) == "" && strings.TrimSpace(cit.Source) == "" && strings.TrimSpace(cit.ArtifactID) == "" {
		return list
	}
	for _, existing := range list {
		if existing.URL == cit.URL && existing.Kind == cit.Kind && existing.ArtifactID == cit.ArtifactID && existing.SHA256 == cit.SHA256 {
			return list
		}
	}
	if len(list) >= maxFullCitations {
		return list
	}
	return append(list, cit)
}

func compactCitation(c Citation) Citation {
	return Citation{
		Source:      sanitizeInline(c.Source, 32),
		Kind:        sanitizeInline(c.Kind, 32),
		URL:         capRunes(sanitizeURL(c.URL), maxCompactURLRunes),
		Title:       sanitizeInline(c.Title, 120),
		RefID:       sanitizeInline(c.RefID, 64),
		FetchedAt:   c.FetchedAt,
		SHA256:      sanitizeInline(c.SHA256, 64),
		ArtifactID:  sanitizeInline(c.ArtifactID, 64),
		LicenseNote: sanitizeInline(c.LicenseNote, maxCompactLicense),
		Trust:       sanitizeInline(c.Trust, 16),
	}
}
