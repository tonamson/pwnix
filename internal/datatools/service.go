package datatools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"rtresearch/internal/intel"
	"rtresearch/internal/toolcatalog"
)

const (
	maxIndexEntries     = 512
	maxHeadingsPerEntry = 16
	maxSnippetsPerEntry = 16
	maxHeadingRunes     = 256
	maxSnippetRunes     = 2048
	maxOutputBytes      = 32 * 1024
)

// Citation identifies one curated untrusted payload source.
type Citation struct {
	Category     string `json:"category"`
	File         string `json:"file"`
	Title        string `json:"title"`
	SourceCommit string `json:"source_commit"`
	SHA256       string `json:"sha256"`
	License      string `json:"license"`
	Trust        string `json:"trust"`
}

// LookupResultItem is one bounded payload lookup hit.
type LookupResultItem struct {
	Category string   `json:"category"`
	File     string   `json:"file"`
	Title    string   `json:"title"`
	Snippet  string   `json:"snippet"`
	Citation Citation `json:"citation"`
}

// LookupResponse is the JSON document returned by payload_lookup.
type LookupResponse struct {
	Query     string             `json:"query"`
	Category  string             `json:"category,omitempty"`
	Limit     int                `json:"limit"`
	Total     int                `json:"total"`
	Truncated bool               `json:"truncated,omitempty"`
	Trust     string             `json:"trust"`
	Results   []LookupResultItem `json:"results"`
}

// payloadIndex mirrors the build-time generated payloads-index.json.
type payloadIndex struct {
	Version      int            `json:"version"`
	Source       string         `json:"source"`
	SourceCommit string         `json:"source_commit"`
	License      string         `json:"license"`
	Entries      []payloadEntry `json:"entries"`
}

type payloadEntry struct {
	Category     string   `json:"category"`
	Title        string   `json:"title"`
	Path         string   `json:"path"`
	SourcePath   string   `json:"source_path"`
	SHA256       string   `json:"sha256"`
	Bytes        int64    `json:"bytes"`
	Headings     []string `json:"headings"`
	Snippets     []string `json:"snippets"`
	SourceCommit string   `json:"source_commit"`
	License      string   `json:"license"`
}

// Service provides local, read-only payload lookup over the curated
// PayloadsAllTheThings index. It never executes payloads and never touches the
// network or sandbox; the index is loaded lazily through Reader and cached
// bounded by the catalog payloads-index MaxBytes.
type Service struct {
	Reader   DataFileReader
	Redactor intel.Redactor

	mu       sync.Mutex
	loaded   bool
	index    *payloadIndex
	inflight *indexLoad
}

// indexLoad tracks one in-flight lazy index load so concurrent Lookup calls
// wait for it without holding Service.mu across Reader I/O. Waiters still
// select on their own context so cancellation is never blocked by another
// caller's read.
type indexLoad struct {
	done  chan struct{}
	index *payloadIndex
	err   error
}

// NewService constructs a lazy payload lookup service over reader.
func NewService(reader DataFileReader) *Service {
	return &Service{Reader: reader}
}

func isHex40(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func safeIndexPath(p string) error {
	if p == "" || !strings.HasPrefix(p, "payloads/") || strings.HasPrefix(p, "/") ||
		strings.Contains(p, "\\") || strings.Contains(p, "..") || strings.ContainsRune(p, 0) {
		return fmt.Errorf("unsafe payload path %q", p)
	}
	if path.Clean(p) != p || strings.HasSuffix(p, "/") {
		return fmt.Errorf("payload path %q must be clean", p)
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return fmt.Errorf("payload path %q contains control characters", p)
		}
	}
	return nil
}

func validatePayloadIndex(index *payloadIndex) error {
	if index == nil {
		return errors.New("payload index is nil")
	}
	if index.Version != 1 {
		return fmt.Errorf("unsupported payload index version %d", index.Version)
	}
	if strings.TrimSpace(index.Source) == "" {
		return errors.New("payload index source is required")
	}
	if !isHex40(index.SourceCommit) {
		return errors.New("payload index source_commit must be 40 lowercase hex characters")
	}
	if index.License != "MIT" {
		return fmt.Errorf("payload index license must be MIT; got %q", index.License)
	}
	if len(index.Entries) == 0 {
		return errors.New("payload index has no entries")
	}
	if len(index.Entries) > maxIndexEntries {
		return fmt.Errorf("payload index exceeds %d entries", maxIndexEntries)
	}
	for i := range index.Entries {
		e := &index.Entries[i]
		if !toolcatalog.ValidDataCategory(e.Category) {
			return fmt.Errorf("payload index entry %d has invalid category %q", i, e.Category)
		}
		if err := safeIndexPath(e.Path); err != nil {
			return fmt.Errorf("payload index entry %d: %w", i, err)
		}
		if strings.TrimSpace(e.Title) == "" || utf8.RuneCountInString(e.Title) > maxTitleRunes {
			return fmt.Errorf("payload index entry %d has invalid title", i)
		}
		if !isHex64(e.SHA256) {
			return fmt.Errorf("payload index entry %d has invalid sha256", i)
		}
		if e.Bytes < 0 {
			return fmt.Errorf("payload index entry %d has invalid bytes", i)
		}
		if e.SourceCommit == "" {
			e.SourceCommit = index.SourceCommit
		}
		if !isHex40(e.SourceCommit) {
			return fmt.Errorf("payload index entry %d has invalid source_commit", i)
		}
		if e.License == "" {
			e.License = index.License
		}
		if e.License != "MIT" {
			return fmt.Errorf("payload index entry %d license must be MIT; got %q", i, e.License)
		}
		if len(e.Headings) > maxHeadingsPerEntry {
			return fmt.Errorf("payload index entry %d exceeds %d headings", i, maxHeadingsPerEntry)
		}
		for _, h := range e.Headings {
			if utf8.RuneCountInString(h) > maxHeadingRunes {
				return fmt.Errorf("payload index entry %d heading exceeds %d characters", i, maxHeadingRunes)
			}
		}
		if len(e.Snippets) > maxSnippetsPerEntry {
			return fmt.Errorf("payload index entry %d exceeds %d snippets", i, maxSnippetsPerEntry)
		}
		for _, sn := range e.Snippets {
			if utf8.RuneCountInString(sn) > maxSnippetRunes {
				return fmt.Errorf("payload index entry %d snippet exceeds %d characters", i, maxSnippetRunes)
			}
		}
	}
	return nil
}

func (s *Service) loadIndex(ctx context.Context) (*payloadIndex, error) {
	if s == nil {
		return nil, errors.New("datatools: payload lookup service is not configured")
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.mu.Lock()
		if s.loaded && s.index != nil {
			index := s.index
			s.mu.Unlock()
			return index, nil
		}
		if flight := s.inflight; flight != nil {
			s.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-flight.done:
			}
			if flight.err == nil {
				return flight.index, nil
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if errors.Is(flight.err, context.Canceled) || errors.Is(flight.err, context.DeadlineExceeded) {
				// The in-flight load belonged to a caller whose context
				// expired; retry with this caller's still-live context.
				continue
			}
			return nil, flight.err
		}
		reader := s.Reader
		if reader == nil {
			s.mu.Unlock()
			return nil, errors.New("datatools: payload lookup data reader is not configured")
		}
		ds, ok := toolcatalog.GetDataSet(PayloadIndexDatasetID)
		if !ok {
			s.mu.Unlock()
			return nil, errors.New("datatools: payloads-index dataset is not in the curated data catalog")
		}
		flight := &indexLoad{done: make(chan struct{})}
		s.inflight = flight
		s.mu.Unlock()

		index, err := loadPayloadIndex(ctx, reader, ds)

		s.mu.Lock()
		if err == nil {
			s.index = index
			s.loaded = true
		}
		if s.inflight == flight {
			s.inflight = nil
		}
		flight.index = index
		flight.err = err
		close(flight.done)
		s.mu.Unlock()
		return index, err
	}
}

func loadPayloadIndex(ctx context.Context, reader DataFileReader, ds toolcatalog.DataSet) (*payloadIndex, error) {
	data, err := reader.ReadDataFile(ctx, PayloadIndexDatasetID)
	if err != nil {
		return nil, fmt.Errorf("datatools: load dataset %q: %w", PayloadIndexDatasetID, err)
	}
	if len(data) == 0 {
		return nil, errors.New("datatools: payload index is empty")
	}
	if int64(len(data)) > ds.MaxBytes {
		return nil, fmt.Errorf("datatools: payload index exceeds max_bytes %d", ds.MaxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var index payloadIndex
	if err := dec.Decode(&index); err != nil {
		return nil, fmt.Errorf("datatools: decode payload index: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = errors.New("unexpected trailing JSON value")
		}
		return nil, fmt.Errorf("datatools: decode payload index: %w", err)
	}
	if err := validatePayloadIndex(&index); err != nil {
		return nil, fmt.Errorf("datatools: invalid payload index: %w", err)
	}
	return &index, nil
}

func (s *Service) sanitizeText(text string) string {
	out := intel.RedactSecrets(text, nil)
	if s != nil && s.Redactor != nil {
		out = s.Redactor.RedactString(out)
	}
	return out
}

func (s *Service) boundedSnippet(snippet, query string) string {
	cleaned := s.sanitizeText(snippet)
	if len(cleaned) <= MaxSnippetBytes {
		return cleaned
	}
	idx := strings.Index(strings.ToLower(cleaned), strings.ToLower(query))
	if idx >= 0 && idx < len(cleaned) {
		start := idx - MaxSnippetBytes/4
		if start < 0 {
			start = 0
		}
		for start > 0 && !utf8.RuneStart(cleaned[start]) {
			start--
		}
		end := start + MaxSnippetBytes
		if end > len(cleaned) {
			end = len(cleaned)
		}
		for end > start && end < len(cleaned) && !utf8.RuneStart(cleaned[end]) {
			end--
		}
		return cleaned[start:end]
	}
	return truncateUTF8Bytes(cleaned, MaxSnippetBytes)
}

type scoredMatch struct {
	item  LookupResultItem
	score int
	order int
}

// Lookup searches the curated payload index case-insensitively over titles,
// headings and snippets, applies the optional category filter and limit, and
// returns bounded snippets with untrusted MIT citations.
func (s *Service) Lookup(ctx context.Context, args PayloadLookupArgs) (LookupResponse, error) {
	normalized, err := normalizePayloadLookupArgs(args)
	if err != nil {
		return LookupResponse{}, err
	}
	if err := ctx.Err(); err != nil {
		return LookupResponse{}, err
	}
	index, err := s.loadIndex(ctx)
	if err != nil {
		return LookupResponse{}, err
	}
	queryLower := strings.ToLower(normalized.Query)
	matches := make([]scoredMatch, 0)
	for i := range index.Entries {
		e := &index.Entries[i]
		if normalized.Category != "" && e.Category != normalized.Category {
			continue
		}
		score := 0
		snippet := ""
		if strings.Contains(strings.ToLower(e.Title), queryLower) {
			score += 8
		}
		for _, heading := range e.Headings {
			if strings.Contains(strings.ToLower(heading), queryLower) {
				score += 4
				break
			}
		}
		for _, candidate := range e.Snippets {
			if strings.Contains(strings.ToLower(candidate), queryLower) {
				score += 2
				if snippet == "" {
					snippet = candidate
				}
			}
		}
		if score == 0 {
			continue
		}
		if snippet == "" {
			switch {
			case len(e.Snippets) > 0:
				snippet = e.Snippets[0]
			case len(e.Headings) > 0:
				snippet = e.Headings[0]
			default:
				snippet = e.Title
			}
		}
		title := truncateUTF8Runes(s.sanitizeText(e.Title), maxTitleRunes)
		cleanedSnippet := s.boundedSnippet(snippet, normalized.Query)
		citation := Citation{
			Category:     e.Category,
			File:         e.Path,
			Title:        title,
			SourceCommit: e.SourceCommit,
			SHA256:       e.SHA256,
			License:      e.License,
			Trust:        "untrusted",
		}
		matches = append(matches, scoredMatch{
			item: LookupResultItem{
				Category: e.Category,
				File:     e.Path,
				Title:    title,
				Snippet:  cleanedSnippet,
				Citation: citation,
			},
			score: score,
			order: i,
		})
	}
	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		return matches[i].order < matches[j].order
	})
	total := len(matches)
	limitCount := normalized.Limit
	if limitCount > len(matches) {
		limitCount = len(matches)
	}
	results := make([]LookupResultItem, 0, limitCount)
	for i := 0; i < limitCount; i++ {
		results = append(results, matches[i].item)
	}
	return LookupResponse{
		Query:     truncateUTF8Runes(s.sanitizeText(normalized.Query), MaxQueryRunes),
		Category:  normalized.Category,
		Limit:     normalized.Limit,
		Total:     total,
		Truncated: total > len(results),
		Trust:     "untrusted",
		Results:   results,
	}, nil
}

// LookupJSON returns the bounded JSON encoding of Lookup.
func (s *Service) LookupJSON(ctx context.Context, args PayloadLookupArgs) ([]byte, error) {
	resp, err := s.Lookup(ctx, args)
	if err != nil {
		return nil, err
	}
	encoded, err := marshalCanonicalJSON(resp)
	if err != nil {
		return nil, fmt.Errorf("datatools: encode payload lookup: %w", err)
	}
	if len(encoded) > maxOutputBytes {
		return nil, fmt.Errorf("datatools: payload lookup output exceeds %d bytes", maxOutputBytes)
	}
	return encoded, nil
}
