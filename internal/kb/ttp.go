package kb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

// U2 KB pack read surface. TTP/detection/playbook content is reference data and
// always carries provenance, license and trust metadata. Text fields are
// sanitized (controls, format characters, HTML tags) and bounded; untrusted
// rows stay explicitly marked untrusted.

const (
	// DefaultPackResultLimit / MaxPackResultLimit bound the pack search APIs.
	DefaultPackResultLimit = 20
	MaxPackResultLimit     = 100
	// MaxPackQueryRunes bounds search free text.
	MaxPackQueryRunes = 256
)

var kbHTMLTagPattern = regexp.MustCompile(`(?is)<[^>]{0,512}>`)

// KBCitation is the provenance/citation block shared by KB pack results.
type KBCitation struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	Title       string `json:"title"`
	Source      string `json:"source,omitempty"`
	URL         string `json:"url,omitempty"`
	Version     string `json:"version,omitempty"`
	License     string `json:"license,omitempty"`
	LicenseNote string `json:"license_note,omitempty"`
	Trust       string `json:"trust"`
}

// TTPResult is one compact KB TTP row.
type TTPResult struct {
	ID            string            `json:"id"`
	TechniqueID   string            `json:"technique_id"`
	Tactic        string            `json:"tactic"`
	Platform      string            `json:"platform"`
	Name          string            `json:"name"`
	Description   string            `json:"description"`
	DetectionRefs []string          `json:"detection_refs"`
	PlaybookIDs   []string          `json:"playbook_ids"`
	Source        string            `json:"source,omitempty"`
	SourceURL     string            `json:"source_url,omitempty"`
	SourceVersion string            `json:"source_version,omitempty"`
	License       string            `json:"license,omitempty"`
	LicenseNote   string            `json:"license_note,omitempty"`
	Trust         string            `json:"trust"`
	Untrusted     bool              `json:"untrusted"`
	ContentHash   string            `json:"content_hash,omitempty"`
	Provenance    map[string]string `json:"provenance,omitempty"`
	Citation      KBCitation        `json:"citation"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
	// DetectionRules is populated by GetTTP only; searches stay compact.
	DetectionRules []DetectionRuleResult `json:"detection_rules,omitempty"`
}

// DetectionRuleResult is one compact detection/hunt rule.
type DetectionRuleResult struct {
	ID            string            `json:"id"`
	TechniqueID   string            `json:"technique_id"`
	Source        string            `json:"source"`
	Name          string            `json:"name"`
	Description   string            `json:"description"`
	Content       string            `json:"content"`
	Snippet       string            `json:"snippet"`
	SourceURL     string            `json:"source_url,omitempty"`
	SourceVersion string            `json:"source_version,omitempty"`
	License       string            `json:"license,omitempty"`
	LicenseNote   string            `json:"license_note,omitempty"`
	Trust         string            `json:"trust"`
	Untrusted     bool              `json:"untrusted"`
	ContentHash   string            `json:"content_hash,omitempty"`
	Provenance    map[string]string `json:"provenance,omitempty"`
	Citation      KBCitation        `json:"citation"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// PlaybookKBResult is compact playbook metadata (the executable spec is not
// exposed by the KB search API).
type PlaybookKBResult struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Version     string            `json:"version"`
	Profile     string            `json:"profile"`
	Description string            `json:"description"`
	License     string            `json:"license,omitempty"`
	LicenseNote string            `json:"license_note,omitempty"`
	Trust       string            `json:"trust"`
	Untrusted   bool              `json:"untrusted"`
	Enabled     bool              `json:"enabled"`
	ContentHash string            `json:"content_hash,omitempty"`
	Provenance  map[string]string `json:"provenance,omitempty"`
	Citation    KBCitation        `json:"citation"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// TTPListResult is the paginated TTP search response.
type TTPListResult struct {
	Items []TTPResult `json:"items"`
	Total int         `json:"total"`
	Limit int         `json:"limit"`
	Query string      `json:"query,omitempty"`
}

// DetectionRuleListResult is the paginated detection-rule search response.
type DetectionRuleListResult struct {
	Items []DetectionRuleResult `json:"items"`
	Total int                   `json:"total"`
	Limit int                   `json:"limit"`
	Query string                `json:"query,omitempty"`
}

// PlaybookKBListResult is the paginated playbook search response.
type PlaybookKBListResult struct {
	Items []PlaybookKBResult `json:"items"`
	Total int                `json:"total"`
	Limit int                `json:"limit"`
	Query string             `json:"query,omitempty"`
}

func normalizePackLimit(limit int) int {
	if limit <= 0 {
		return DefaultPackResultLimit
	}
	if limit > MaxPackResultLimit {
		return MaxPackResultLimit
	}
	return limit
}

func validatePackQuery(q string) error {
	if len([]rune(q)) > MaxPackQueryRunes {
		return fmt.Errorf("%w: query is too long (max %d characters)", ErrInvalidArgument, MaxPackQueryRunes)
	}
	return nil
}

// sanitizePackText removes control/format characters and HTML tags, then caps
// the untrusted text. It never returns raw markup.
func sanitizePackText(s string, maxRunes int) string {
	s = sanitizeMultilineCapped(s, 0)
	s = kbHTMLTagPattern.ReplaceAllString(s, " ")
	s = strings.NewReplacer("<", " ", ">", " ").Replace(s)
	s = strings.TrimSpace(s)
	if maxRunes > 0 {
		s = capRunes(s, maxRunes)
	}
	return s
}

func sanitizePackList(in []string, maxLen, maxItems int) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, item := range in {
		if len(out) >= maxItems {
			break
		}
		v := sanitizePackText(item, maxLen)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func sanitizePackProvenance(raw string) map[string]string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var generic map[string]any
	if err := json.Unmarshal([]byte(trimmed), &generic); err != nil {
		return nil
	}
	allowed := map[string]bool{
		"source": true, "source_url": true, "source_version": true,
		"fetched_at": true, "pack_id": true, "pack_version": true,
	}
	out := map[string]string{}
	for key, value := range generic {
		if !allowed[key] {
			continue
		}
		str, ok := value.(string)
		if !ok {
			continue
		}
		v := sanitizePackText(str, 512)
		if v == "" {
			continue
		}
		out[key] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func packCitation(kind, id, title, source, url, version, license, note, trust string) KBCitation {
	return KBCitation{
		Type:        kind,
		ID:          sanitizeID(id),
		Title:       sanitizePackText(title, 512),
		Source:      sanitizePackText(source, 128),
		URL:         sanitizeURL(url),
		Version:     sanitizePackText(version, 128),
		License:     sanitizePackText(license, 256),
		LicenseNote: sanitizePackText(note, 1024),
		Trust:       trust,
	}
}

func ttpResult(t domain.KB_TTP) TTPResult {
	trust := string(t.EffectiveTrust())
	refs := sanitizePackList(decodeStringList(t.DetectionRefsJSON), 128, 32)
	playbooks := sanitizePackList(decodeStringList(t.PlaybookIDsJSON), 128, 64)
	return TTPResult{
		ID:            sanitizeID(t.ID),
		TechniqueID:   sanitizeInline(t.TechniqueID, 32),
		Tactic:        sanitizePackText(t.Tactic, 128),
		Platform:      sanitizePackText(t.Platform, 64),
		Name:          sanitizePackText(t.Name, 512),
		Description:   sanitizePackText(t.Description, 4096),
		DetectionRefs: refs,
		PlaybookIDs:   playbooks,
		Source:        sanitizePackText(t.Source, 128),
		SourceURL:     sanitizeURL(t.SourceURL),
		SourceVersion: sanitizePackText(t.SourceVersion, 128),
		License:       sanitizePackText(t.License, 256),
		LicenseNote:   sanitizePackText(t.LicenseNote, 1024),
		Trust:         trust,
		Untrusted:     t.EffectiveTrust() != domain.PlaybookTrustVerified,
		ContentHash:   sanitizeInline(t.ContentHash, 64),
		Provenance:    sanitizePackProvenance(t.ProvenanceJSON),
		Citation: packCitation("ttp", t.ID, t.Name, t.Source, t.SourceURL,
			t.SourceVersion, t.License, t.LicenseNote, trust),
		CreatedAt: t.CreatedAt.UTC(),
		UpdatedAt: t.UpdatedAt.UTC(),
	}
}

func detectionRuleResult(d domain.DetectionRule) DetectionRuleResult {
	trust := string(d.EffectiveTrust())
	content := sanitizePackText(d.Content, 4096)
	description := sanitizePackText(d.Description, 4096)
	snippet := description
	if snippet == "" {
		snippet = content
	}
	snippet = sanitizePackText(snippet, 512)
	return DetectionRuleResult{
		ID:            sanitizeID(d.ID),
		TechniqueID:   sanitizeInline(d.TechniqueID, 32),
		Source:        sanitizePackText(d.Source, 128),
		Name:          sanitizePackText(d.Name, 512),
		Description:   description,
		Content:       content,
		Snippet:       snippet,
		SourceURL:     sanitizeURL(d.SourceURL),
		SourceVersion: sanitizePackText(d.SourceVersion, 128),
		License:       sanitizePackText(d.License, 256),
		LicenseNote:   sanitizePackText(d.LicenseNote, 1024),
		Trust:         trust,
		Untrusted:     d.EffectiveTrust() != domain.PlaybookTrustVerified,
		ContentHash:   sanitizeInline(d.ContentHash, 64),
		Provenance:    sanitizePackProvenance(d.ProvenanceJSON),
		Citation: packCitation("detection_rule", d.ID, d.Name, d.Source, d.SourceURL,
			d.SourceVersion, d.License, d.LicenseNote, trust),
		CreatedAt: d.CreatedAt.UTC(),
		UpdatedAt: d.UpdatedAt.UTC(),
	}
}

func playbookKBResult(p domain.Playbook) PlaybookKBResult {
	trust := string(p.Trust)
	provenance := sanitizePackProvenance(p.ProvenanceJSON)
	citationSource, citationURL := "", ""
	if provenance != nil {
		citationSource = provenance["source"]
		citationURL = provenance["source_url"]
	}
	return PlaybookKBResult{
		ID:          sanitizeID(p.ID),
		Name:        sanitizePackText(p.Name, 128),
		Version:     sanitizePackText(p.Version, 32),
		Profile:     sanitizePackText(string(p.Profile), 32),
		Description: sanitizePackText(p.Description, 4096),
		License:     sanitizePackText(p.License, 256),
		LicenseNote: sanitizePackText(p.LicenseNote, 1024),
		Trust:       trust,
		Untrusted:   p.Trust != domain.PlaybookTrustVerified,
		Enabled:     p.Enabled,
		ContentHash: sanitizeInline(p.ContentHash, 64),
		Provenance:  provenance,
		Citation: packCitation("playbook", p.ID, p.Name, citationSource, citationURL, p.Version,
			p.License, p.LicenseNote, trust),
		CreatedAt: p.CreatedAt.UTC(),
		UpdatedAt: p.UpdatedAt.UTC(),
	}
}

// SearchTTPs searches the KB TTP table with FTS5 and returns compact results.
func (s *Service) SearchTTPs(ctx context.Context, query string, limit int) (TTPListResult, error) {
	result := TTPListResult{Items: []TTPResult{}}
	if s == nil || s.Store == nil {
		return result, errors.New("kb: store is nil")
	}
	query = strings.TrimSpace(query)
	if err := validatePackQuery(query); err != nil {
		return result, err
	}
	limit = normalizePackLimit(limit)
	rows, err := s.Store.SearchTTPs(ctx, query, limit)
	if err != nil {
		return result, err
	}
	for _, row := range rows {
		result.Items = append(result.Items, ttpResult(row))
	}
	result.Total = len(result.Items)
	result.Limit = limit
	result.Query = sanitizePackText(query, MaxPackQueryRunes)
	return result, nil
}

// GetTTP returns one TTP plus its detection rules.
func (s *Service) GetTTP(ctx context.Context, id string) (TTPResult, error) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || len(trimmed) > 128 {
		return TTPResult{}, fmt.Errorf("%w: invalid ttp id", ErrInvalidArgument)
	}
	if s == nil || s.Store == nil {
		return TTPResult{}, errors.New("kb: store is nil")
	}
	row, err := s.Store.GetTTP(ctx, trimmed)
	if errors.Is(err, store.ErrNotFound) {
		return TTPResult{}, fmt.Errorf("%w: %s", ErrNotFound, trimmed)
	}
	if err != nil {
		return TTPResult{}, err
	}
	out := ttpResult(*row)
	rules, err := s.Store.ListDetectionRulesByTechnique(ctx, row.TechniqueID)
	if err != nil {
		return TTPResult{}, err
	}
	for _, rule := range rules {
		out.DetectionRules = append(out.DetectionRules, detectionRuleResult(rule))
	}
	return out, nil
}

// SearchDetectionRules searches detection/hunt rule content with FTS5.
func (s *Service) SearchDetectionRules(ctx context.Context, query string, limit int) (DetectionRuleListResult, error) {
	result := DetectionRuleListResult{Items: []DetectionRuleResult{}}
	if s == nil || s.Store == nil {
		return result, errors.New("kb: store is nil")
	}
	query = strings.TrimSpace(query)
	if err := validatePackQuery(query); err != nil {
		return result, err
	}
	limit = normalizePackLimit(limit)
	rows, err := s.Store.SearchDetectionRules(ctx, query, limit)
	if err != nil {
		return result, err
	}
	for _, row := range rows {
		result.Items = append(result.Items, detectionRuleResult(row))
	}
	result.Total = len(result.Items)
	result.Limit = limit
	result.Query = sanitizePackText(query, MaxPackQueryRunes)
	return result, nil
}

// SearchPlaybooks searches playbook metadata with FTS5.
func (s *Service) SearchPlaybooks(ctx context.Context, query string, limit int) (PlaybookKBListResult, error) {
	return s.SearchPlaybooksByProfile(ctx, query, "", limit)
}

// SearchPlaybooksByProfile pushes the profile filter into the store so the
// limit applies after filtering.
func (s *Service) SearchPlaybooksByProfile(ctx context.Context, query, profile string, limit int) (PlaybookKBListResult, error) {
	result := PlaybookKBListResult{Items: []PlaybookKBResult{}}
	if s == nil || s.Store == nil {
		return result, errors.New("kb: store is nil")
	}
	query = strings.TrimSpace(query)
	if err := validatePackQuery(query); err != nil {
		return result, err
	}
	profile = strings.TrimSpace(profile)
	if profile != "" && !domain.PlaybookProfile(profile).Valid() {
		return result, fmt.Errorf("%w: invalid profile", ErrInvalidArgument)
	}
	limit = normalizePackLimit(limit)
	rows, err := s.Store.SearchPlaybooksByProfile(ctx, query, profile, limit)
	if err != nil {
		return result, err
	}
	for _, row := range rows {
		result.Items = append(result.Items, playbookKBResult(row))
	}
	result.Total = len(result.Items)
	result.Limit = limit
	result.Query = sanitizePackText(query, MaxPackQueryRunes)
	return result, nil
}
