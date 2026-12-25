package intel

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/domain"
)

// probeTimeout bounds a provider connectivity probe so a stuck upstream cannot
// hold an operator HTTP request open indefinitely.
const probeTimeout = 10 * time.Second

var knownIntelSources = []string{
	sourceNVD,
	sourceCVEList,
	sourceOSV,
	sourceGitHub,
	sourceKEV,
	sourceEPSS,
	sourceExploitDB,
}

// KnownSources returns the canonical structured intel source toggles accepted
// in intel_settings.enabled_sources_json.
func KnownSources() []string {
	return append([]string(nil), knownIntelSources...)
}

// CanonicalSource normalizes a source toggle alias (for example "github" or
// "cve-list") to its canonical name and reports whether it is a known source.
func CanonicalSource(raw string) (string, bool) {
	canonical := normalizeSourceToggle(raw)
	for _, s := range knownIntelSources {
		if s == canonical {
			return s, true
		}
	}
	return "", false
}

// IsSearchProviderKind reports whether kind is a configured web search
// provider (Brave, Tavily, Serper or SearXNG).
func IsSearchProviderKind(kind domain.IntelProviderKind) bool {
	return isSearchProviderKind(kind)
}

// ProbeProvider performs a minimal, read-only connectivity check against the
// configured intel or search provider using the same safe HTTP client,
// allowlist, SSRF guard and key handling as normal intel calls. The returned
// error is sanitized: upstream bodies, response HTML and API keys are never
// included.
func ProbeProvider(ctx context.Context, client *Client, p domain.IntelProvider, apiKey string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if client == nil {
		client = &Client{}
	}
	if !p.Kind.Valid() {
		return errors.New("invalid intel provider kind")
	}
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	src := NewSources(client)
	if strings.TrimSpace(p.BaseURL) != "" {
		applyProviderBaseURL(src, p.Kind, strings.TrimSpace(p.BaseURL))
	}

	var err error
	switch p.Kind {
	case domain.IntelProviderNVD:
		_, _, err = src.SearchNVD(probeCtx, NVDQuery{CVEID: "CVE-2021-44228", ResultsPerPage: 1}, apiKey)
	case domain.IntelProviderOSV:
		_, err = src.QueryOSV(probeCtx, "npm", "lodash", "4.17.20")
	case domain.IntelProviderGitHub:
		_, err = src.SearchGHSA(probeCtx, GHSAQuery{PerPage: 1}, apiKey)
	case domain.IntelProviderKEV:
		_, err = src.FetchKEV(probeCtx)
	case domain.IntelProviderEPSS:
		_, err = src.FetchEPSSBatch(probeCtx, []string{"CVE-2021-44228"})
	case domain.IntelProviderExploitDB:
		_, err = src.SearchExploitDB(probeCtx, ExploitDBQuery{CVEID: "CVE-2021-44228", Limit: 1})
	case domain.IntelProviderCRTSh, domain.IntelProviderURLScan, domain.IntelProviderShodan,
		domain.IntelProviderCensys, domain.IntelProviderSecurityTrails:
		err = probeOSINT(probeCtx, client, p, apiKey)
	default:
		if isSearchProviderKind(p.Kind) {
			prov := p
			_, err = (&WebResearchService{Client: client}).executeSearch(probeCtx, &prov, apiKey, "cve", 1, 0)
		} else {
			return errors.New("unsupported intel provider kind")
		}
	}
	if err == nil {
		return nil
	}
	return sanitizeProbeError(err, apiKey)
}

func sanitizeProbeError(err error, apiKey string) error {
	if err == nil {
		return nil
	}
	var he *HTTPError
	if errors.As(err, &he) {
		return fmt.Errorf("provider returned HTTP %d", he.StatusCode)
	}
	known := []string{}
	if apiKey != "" {
		known = append(known, apiKey)
	}
	msg := RedactSecrets(strings.TrimSpace(err.Error()), known)
	msg = strings.Join(strings.Fields(strings.NewReplacer("\r", " ", "\n", " ").Replace(msg)), " ")
	if len(msg) > 240 {
		msg = msg[:240]
		for len(msg) > 0 && !utf8.ValidString(msg) {
			msg = msg[:len(msg)-1]
		}
	}
	if msg == "" {
		msg = "connection failed"
	}
	return errors.New(msg)
}
