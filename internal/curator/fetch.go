package curator

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
)

// fetchedSource is a successfully fetched, text-extracted, untrusted source
// candidate with its persisted raw/text-only artifact metadata.
type fetchedSource struct {
	Candidate   sourceCandidate
	URL         string
	Host        string
	Kind        string
	Origin      string
	Title       string
	Text        string
	LicenseNote string
	RepoURL     string
	FileURL     string
	Language    string
	MediaType   string
	SHA256      string
	FetchedAt   time.Time
	Artifact    *domain.Artifact
}

func (p *Pipeline) httpClient() *intel.Client {
	if p.HTTP != nil {
		return p.HTTP
	}
	if p.Intel != nil && p.Intel.Client != nil {
		return p.Intel.Client
	}
	return nil
}

func (p *Pipeline) fetchClient() *intel.Client {
	base := p.httpClient()
	if base == nil {
		return nil
	}
	cl := *base
	maxBytes := cl.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultFetchMaxBytes
	}
	if p.FetchMaxBytes > 0 && p.FetchMaxBytes < maxBytes {
		maxBytes = p.FetchMaxBytes
	}
	cl.MaxBytes = maxBytes
	return &cl
}

func (p *Pipeline) researchAllowlist(ctx context.Context) ([]string, error) {
	if len(p.ResearchAllowlist) > 0 {
		out := make([]string, 0, len(p.ResearchAllowlist))
		seen := map[string]bool{}
		for _, raw := range p.ResearchAllowlist {
			entry := normalizeAllowEntry(raw)
			if entry == "" || seen[entry] {
				continue
			}
			seen[entry] = true
			out = append(out, entry)
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	return intel.LoadResearchAllowlist(ctx, p.Store)
}

// fetchCandidate safely retrieves one candidate URL, stores its content as an
// untrusted artifact, and extracts readable text. On a non-fatal skip it
// returns (nil, reason, nil); reason is a short sanitized machine-readable
// token (blocked, too_large, too_many_redirects, http_404, fetch_failed, ...).
// Fetched content is never executed.
func (p *Pipeline) fetchCandidate(ctx context.Context, runID string, cand sourceCandidate, now time.Time) (*fetchedSource, string, error) {
	u, err := parseHTTPURL(cand.URL)
	if err != nil {
		return nil, "invalid_url", nil
	}
	norm := normalizeURL(u)
	host := strings.ToLower(u.Hostname())
	allowHosts, aerr := p.researchAllowlist(ctx)
	if aerr != nil {
		return nil, "", fmt.Errorf("curator: load research allowlist: %w", aerr)
	}
	if !hostInAllowlist(host, allowHosts) {
		return nil, "blocked", nil
	}
	client := p.fetchClient()
	if client == nil {
		return nil, "http_client_unavailable", nil
	}
	var raw []byte
	if len(cand.InlineContent) > 0 {
		raw = append([]byte(nil), cand.InlineContent...)
		maxInline := client.MaxBytes
		if maxInline <= 0 {
			maxInline = defaultFetchMaxBytes
		}
		if int64(len(raw)) > maxInline {
			raw = raw[:maxInline]
		}
	} else {
		data, derr := client.DoRaw(ctx, http.MethodGet, norm, allowHosts, nil, intel.RequestOptions{
			Headers: map[string]string{
				"Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
			},
		})
		if derr != nil {
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			// DoRaw applies a per-request timeout; a slow or unreachable host
			// is a skip reason, never a fatal run error.
			return nil, fetchSkipReason(derr), nil
		}
		if len(data) == 0 {
			return nil, "empty_body", nil
		}
		raw = data
	}

	kind := cand.Kind
	if kind != "poc" {
		kind = "writeup"
	}
	mediaType := "text/plain; charset=utf-8"
	title := strings.TrimSpace(cand.Title)
	text := ""
	storeData := raw
	if kind == "poc" {
		sanitized := artifacts.SanitizeSnippet(raw, maxPOCTextRunes)
		storeData = []byte(sanitized)
		text = truncateRunes(sanitized, maxExtractedTextRunes)
		if title == "" {
			title = filenameFromURL(u)
		}
	} else {
		extractedTitle, extractedText := intel.ExtractReadableText(raw)
		if strings.TrimSpace(extractedTitle) != "" {
			title = strings.TrimSpace(extractedTitle)
		}
		text = truncateRunes(extractedText, maxExtractedTextRunes)
		if looksLikeHTMLText(raw) {
			mediaType = "text/html; charset=utf-8"
		}
	}
	title = truncateRunes(collapseSpaces(title), 200)

	fs := &fetchedSource{
		Candidate:   cand,
		URL:         norm,
		Host:        host,
		Kind:        kind,
		Origin:      cand.Origin,
		Title:       title,
		Text:        text,
		LicenseNote: strings.TrimSpace(cand.LicenseNote),
		RepoURL:     strings.TrimSpace(cand.RepoURL),
		FileURL:     strings.TrimSpace(cand.FileURL),
		Language:    strings.TrimSpace(cand.Language),
		FetchedAt:   now,
	}
	if fs.LicenseNote == "" {
		fs.LicenseNote = defaultCandidateLicense("", kind)
	}
	if fs.Language == "" {
		fs.Language = detectLanguageFromURL(norm)
	}
	if kind == "poc" {
		if fs.FileURL == "" {
			fs.FileURL = norm
		}
		if fs.RepoURL == "" {
			fs.RepoURL = deriveRepoURL(u)
		}
	}
	if p.Artifacts == nil {
		return nil, "", fmt.Errorf("curator: artifacts store is not configured")
	}
	art, perr := p.Artifacts.PutOrReuse(ctx, runID, "curator_fetch:"+host, domain.ArtifactUntrusted, mediaType, storeData)
	if perr != nil {
		return nil, "", &storeError{err: fmt.Errorf("curator: store fetched artifact: %w", perr)}
	}
	fs.Artifact = art
	fs.SHA256 = art.SHA256
	fs.MediaType = mediaType
	return fs, "", nil
}

func fetchSkipReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, intel.ErrBlocked):
		return "blocked"
	case errors.Is(err, intel.ErrBodyTooLarge):
		return "too_large"
	case errors.Is(err, intel.ErrTooManyRedirects):
		return "too_many_redirects"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var he *intel.HTTPError
	if errors.As(err, &he) {
		return fmt.Sprintf("http_%d", he.StatusCode)
	}
	return "fetch_failed"
}

func hostInAllowlist(host string, allow []string) bool {
	host = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	for _, raw := range allow {
		entry := normalizeAllowEntry(raw)
		if entry == "" {
			continue
		}
		if host == entry || strings.HasSuffix(host, "."+entry) {
			return true
		}
	}
	return false
}

func looksLikeHTMLText(raw []byte) bool {
	lower := strings.ToLower(string(raw))
	if len(lower) > 4096 {
		lower = lower[:4096]
	}
	for _, marker := range []string{"<!doctype", "<html", "<head", "<body", "<title", "<script", "<style", "<div", "<p ", "<article", "<meta"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func filenameFromURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	parts := strings.Split(strings.TrimRight(u.Path, "/"), "/")
	if len(parts) == 0 {
		return ""
	}
	name := parts[len(parts)-1]
	if name == "" {
		return u.Hostname()
	}
	return name
}

func deriveRepoURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "github.com" || strings.HasSuffix(host, ".github.com") {
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			return "https://github.com/" + parts[0] + "/" + parts[1]
		}
	}
	return normalizeURL(u)
}
