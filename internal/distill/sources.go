package distill

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/kb"
	"rtresearch/internal/store"
)

// Source bundle caps from the distiller spec (§4.3). The bundle is assembled
// only from local KB rows and read-only persisted artifacts; it never fetches
// the network or executes PoC text.
const (
	distillMetadataBytes   = 24 * 1024
	distillSourceBytes     = 16 * 1024
	distillPOCBytes        = 8 * 1024
	distillSourceTotal     = 64 * 1024
	distillSourceCount     = 20
	distillReferenceCount  = 10
	distillCandidateLimit  = 200
	distillTechniqueLimit  = 500
	distillProbeToolLimit  = 200
	distillBundleTitleLen  = 500
	distillBundleTextLim   = 16 * 1024
	distillBundleURLRunes  = 2000
	distillDefaultLicense  = "Local KB sources; individual source license notes apply."
	distillMetadataOnlyGap = "No local KB sources were available; the document was compiled from CVE metadata only."
)

// SourceBundle is the canonical bounded input assembled for one CVE. Text is
// untrusted reference data and is never serialized into derived documents.
type SourceBundle struct {
	CVEID            string
	CVEData          string
	Sources          []agents.DistillerSource
	References       []string
	TechniqueCatalog []agents.DistillerTechnique
	ProbeTools       []string
	SourceHash       string
	LicenseNote      string
	Warnings         []string
}

type bundleProduct struct {
	Vendor   string   `json:"vendor"`
	Product  string   `json:"product"`
	Versions []string `json:"versions"`
	CPEs     []string `json:"cpes"`
	Source   string   `json:"source,omitempty"`
}

type bundleMetadata struct {
	CVEID             string          `json:"cve_id"`
	Title             string          `json:"title"`
	Summary           string          `json:"summary"`
	Description       string          `json:"description"`
	CVSSScore         float64         `json:"cvss_score"`
	CVSSVector        string          `json:"cvss_vector"`
	Severity          string          `json:"severity"`
	CISAKEV           bool            `json:"cisa_kev"`
	EPSSScore         float64         `json:"epss_score"`
	PublishedAt       string          `json:"published_at,omitempty"`
	VulnClass         string          `json:"vuln_class,omitempty"`
	KBContentHash     string          `json:"kb_content_hash,omitempty"`
	Products          []bundleProduct `json:"products"`
	Prerequisites     []string        `json:"prerequisites"`
	ExploitationSteps []string        `json:"exploitation_steps"`
	POCSummary        string          `json:"poc_summary,omitempty"`
	Detection         string          `json:"detection,omitempty"`
	Remediation       string          `json:"remediation,omitempty"`
	References        []string        `json:"references"`
	Tags              []string        `json:"tags"`
	SourcePrimary     string          `json:"source_primary,omitempty"`
	LicenseNote       string          `json:"license_note,omitempty"`
	Trust             string          `json:"trust"`
}

type hashSource struct {
	URL        string `json:"url"`
	Title      string `json:"title"`
	ArtifactID string `json:"artifact_id"`
	SHA256     string `json:"sha256"`
	Kind       string `json:"kind"`
}

type sourceHashPayload struct {
	CVEID                string          `json:"cve_id"`
	Metadata             json.RawMessage `json:"metadata"`
	Sources              []hashSource    `json:"sources"`
	TechniqueCatalogHash string          `json:"technique_catalog_hash"`
	ProbeToolsHash       string          `json:"probe_tools_hash"`
}

type sourceCandidate struct {
	URL        string
	Title      string
	Kind       string
	ArtifactID string
	SHA256     string
	Text       string
	POC        bool
}

func (s *Service) requireSourceDeps() error {
	if s == nil || s.Store == nil || s.KB == nil {
		return ErrDistillerUnavailable
	}
	return nil
}

// BuildSourceBundle reads one local KB CVE and assembles the bounded,
// deduplicated distiller input. Optional unreadable artifacts are omitted with
// a warning instead of failing the compile.
func (s *Service) BuildSourceBundle(ctx context.Context, cveID string) (SourceBundle, error) {
	var zero SourceBundle
	if err := s.requireSourceDeps(); err != nil {
		return zero, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	cveID = normalizeDistillCVE(cveID)
	if cveID == "" {
		return zero, fmt.Errorf("%w: cve_id is required", ErrDistillCVENotFound)
	}
	if _, err := s.KB.Get(ctx, cveID); err != nil {
		if errors.Is(err, kb.ErrNotFound) || errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: %w", ErrDistillCVENotFound, err)
		}
		return zero, err
	}
	raw, err := s.Store.GetKBEntry(ctx, cveID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: %w", ErrDistillCVENotFound, err)
		}
		return zero, err
	}

	warnings := make([]string, 0, 4)
	license := bundleLicense(raw)
	metadata := buildBundleMetadata(raw, license)
	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		return zero, fmt.Errorf("distill: encode CVE metadata: %w", err)
	}
	cveData, truncated := truncateBytesWithFlag(string(metadataJSON), distillMetadataBytes)
	if truncated {
		warnings = append(warnings, "CVE metadata truncated to 24 KiB")
	}

	candidates := buildSourceCandidates(raw)
	if len(candidates) > distillCandidateLimit {
		return zero, fmt.Errorf("%w: %d candidate sources exceeds %d", ErrDistillInputTooLarge, len(candidates), distillCandidateLimit)
	}
	sources, sourceWarnings, err := s.assembleSources(ctx, candidates)
	if err != nil {
		return zero, err
	}
	warnings = append(warnings, sourceWarnings...)

	references := bundleReferences(raw.CVE.ReferencesJSON)
	catalog, probeTools, err := s.bundleCatalogs(ctx)
	if err != nil {
		return zero, err
	}
	if len(sources) == 0 {
		warnings = append(warnings, "metadata-only compile: no local KB sources were available")
	}

	payload := sourceHashPayload{
		CVEID:                cveID,
		Metadata:             json.RawMessage(metadataJSON),
		Sources:              hashSources(sources),
		TechniqueCatalogHash: hashJSON(catalog),
		ProbeToolsHash:       hashJSON(probeTools),
	}
	hashRaw, err := json.Marshal(payload)
	if err != nil {
		return zero, fmt.Errorf("distill: encode source hash: %w", err)
	}
	sum := sha256.Sum256(hashRaw)
	return SourceBundle{
		CVEID:            cveID,
		CVEData:          cveData,
		Sources:          sources,
		References:       references,
		TechniqueCatalog: catalog,
		ProbeTools:       probeTools,
		SourceHash:       hex.EncodeToString(sum[:]),
		LicenseNote:      license,
		Warnings:         warnings,
	}, nil
}

// ComputeSourceHash returns the cache key for the current local KB content.
func (s *Service) ComputeSourceHash(ctx context.Context, cveID string) (string, error) {
	bundle, err := s.BuildSourceBundle(ctx, cveID)
	if err != nil {
		return "", err
	}
	return bundle.SourceHash, nil
}

func buildBundleMetadata(entry *store.KBEntry, license string) bundleMetadata {
	c := entry.CVE
	products := make([]bundleProduct, 0, len(entry.Products))
	for idx, p := range entry.Products {
		if idx >= 50 {
			break
		}
		products = append(products, bundleProduct{
			Vendor:   boundText(p.Vendor, 200),
			Product:  boundText(p.Product, 200),
			Versions: decodeBoundedStrings(p.VersionsJSON, 32, 256),
			CPEs:     decodeBoundedStrings(p.CPEEntriesJSON, 32, 256),
			Source:   boundText(p.Source, 200),
		})
	}
	published := ""
	if !c.PublishedAt.IsZero() {
		published = c.PublishedAt.UTC().Format(time.RFC3339)
	}
	return bundleMetadata{
		CVEID:             normalizeDistillCVE(c.CVEID),
		Title:             boundText(c.Title, distillBundleTextLim),
		Summary:           boundText(c.Summary, distillBundleTextLim),
		Description:       boundText(c.Description, distillBundleTextLim),
		CVSSScore:         c.CVSSScore,
		CVSSVector:        boundText(c.CVSSVector, 256),
		Severity:          boundText(c.Severity, 64),
		CISAKEV:           c.CISAKEV,
		EPSSScore:         c.EPSSScore,
		PublishedAt:       published,
		VulnClass:         boundText(c.VulnClass, 128),
		KBContentHash:     c.ContentHash,
		Products:          products,
		Prerequisites:     decodeBoundedStrings(c.PrerequisitesJSON, 20, 1000),
		ExploitationSteps: decodeBoundedStrings(c.ExploitationStepsJSON, 20, 1000),
		POCSummary:        boundText(c.POCSummary, distillBundleTextLim),
		Detection:         boundText(c.Detection, distillBundleTextLim),
		Remediation:       boundText(c.Remediation, distillBundleTextLim),
		References:        bundleReferences(c.ReferencesJSON),
		Tags:              decodeBoundedStrings(c.TagsJSON, 16, 64),
		SourcePrimary:     boundText(c.SourcePrimary, distillBundleURLRunes),
		LicenseNote:       license,
		Trust:             domain.ArtifactUntrusted,
	}
}

func bundleLicense(entry *store.KBEntry) string {
	seen := make(map[string]struct{})
	notes := make([]string, 0, 4)
	add := func(note string) {
		note = strings.TrimSpace(note)
		if note == "" {
			return
		}
		if _, ok := seen[note]; ok {
			return
		}
		seen[note] = struct{}{}
		notes = append(notes, note)
	}
	for _, src := range entry.Sources {
		add(src.LicenseNote)
	}
	for _, poc := range entry.POCs {
		add(poc.LicenseNote)
	}
	if len(notes) == 0 {
		return distillDefaultLicense
	}
	joined := strings.Join(notes, "; ")
	bound, _ := truncateBytesWithFlag(joined, 1024)
	return bound
}

func buildSourceCandidates(entry *store.KBEntry) []sourceCandidate {
	sourceURLs := make(map[string]string, len(entry.Sources))
	for _, src := range entry.Sources {
		sourceURLs[src.ID] = src.URL
	}
	out := make([]sourceCandidate, 0, len(entry.Sources)+len(entry.Writeups)+len(entry.POCs))
	for _, src := range entry.Sources {
		kind := "kb_source"
		if k := strings.TrimSpace(src.Kind); k != "" {
			kind += ":" + k
		}
		out = append(out, sourceCandidate{
			URL:        strings.TrimSpace(src.URL),
			Title:      boundText(src.Title, distillBundleTitleLen),
			Kind:       kind,
			ArtifactID: strings.TrimSpace(src.ArtifactID),
			SHA256:     normalizeSHA(src.SHA256),
		})
	}
	for _, w := range entry.Writeups {
		out = append(out, sourceCandidate{
			URL:        strings.TrimSpace(sourceURLs[w.SourceID]),
			Title:      boundText(w.Title, distillBundleTitleLen),
			Kind:       "kb_writeup",
			ArtifactID: strings.TrimSpace(w.ArtifactID),
			SHA256:     normalizeSHA(w.SHA256),
			Text:       boundText(w.Summary, distillSourceBytes),
		})
	}
	for _, p := range entry.POCs {
		u := strings.TrimSpace(p.FileURL)
		if u == "" {
			u = strings.TrimSpace(p.RepoURL)
		}
		out = append(out, sourceCandidate{
			URL:        u,
			Title:      boundText("PoC "+p.Language, distillBundleTitleLen),
			Kind:       "kb_poc",
			ArtifactID: strings.TrimSpace(p.ArtifactID),
			SHA256:     normalizeSHA(p.SHA256),
			Text:       boundText(p.Summary, distillPOCBytes),
			POC:        true,
		})
	}
	return out
}

func (s *Service) assembleSources(ctx context.Context, candidates []sourceCandidate) ([]agents.DistillerSource, []string, error) {
	sources := make([]agents.DistillerSource, 0, distillSourceCount)
	warnings := make([]string, 0, 4)
	warn := func(format string, args ...any) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}
	seenURL := make(map[string]struct{}, len(candidates))
	seenArtifact := make(map[string]struct{}, len(candidates))
	totalText := 0
	capWarning := false
	for idx, cand := range candidates {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, ctxErr
		}
		if len(sources) >= distillSourceCount {
			if !capWarning {
				warnings = append(warnings, fmt.Sprintf("source cap reached (%d sources)", distillSourceCount))
				capWarning = true
			}
			break
		}
		u := cand.URL
		if u == "" && cand.ArtifactID != "" {
			u = "artifact://" + cand.ArtifactID
		}
		if u == "" && cand.ArtifactID == "" {
			warn("candidate source %d has no URL or artifact; skipped", idx)
			continue
		}
		u = normalizeSourceURL(u)
		if u == "" && cand.ArtifactID != "" {
			u = "artifact://" + cand.ArtifactID
		}
		if u == "" {
			warn("candidate source %d has an invalid URL; skipped", idx)
			continue
		}
		urlKey := u + "\x00" + sourceFamily(cand.Kind)
		if _, ok := seenURL[urlKey]; ok {
			continue
		}
		if cand.ArtifactID != "" {
			if _, ok := seenArtifact[cand.ArtifactID]; ok {
				continue
			}
		}

		text := cand.Text
		sha := cand.SHA256
		if cand.ArtifactID != "" {
			limit := distillSourceBytes
			if cand.POC {
				limit = distillPOCBytes
			}
			artifactText, rec, err := s.readSourceArtifact(ctx, cand.ArtifactID, limit)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return nil, nil, ctxErr
				}
				warn("artifact %s for %s is unreadable; using metadata only", cand.ArtifactID, cand.Kind)
			} else {
				if rec != nil {
					if sha == "" {
						sha = normalizeSHA(rec.SHA256)
					}
					if sha == "" && rec.SHA256 == "" {
						// The artifact read succeeded; keep the triple stable even
						// for legacy rows without a stored digest.
						sha = sha256Hex(artifactText)
					}
				}
				if len(artifactText) > limit {
					warn("artifact %s for %s truncated to %d bytes", cand.ArtifactID, cand.Kind, limit)
					artifactText = artifactText[:limit]
				}
				text = joinSourceText(text, string(artifactText))
			}
		}
		perSource, _ := truncateBytesWithFlag(text, perSourceCap(cand.POC))
		if len(text) > perSourceCap(cand.POC) {
			warn("%s %s truncated to %d bytes", cand.Kind, u, perSourceCap(cand.POC))
		}
		remaining := distillSourceTotal - totalText
		if remaining <= 0 {
			if perSource != "" {
				warn("total source text cap reached; %s kept as metadata only", cand.Kind)
			}
			perSource = ""
		} else {
			var cut bool
			perSource, cut = truncateBytesWithFlag(perSource, remaining)
			if cut {
				warn("total source text cap reached; %s truncated", cand.Kind)
			}
		}
		totalText += len(perSource)

		seenURL[urlKey] = struct{}{}
		if cand.ArtifactID != "" {
			seenArtifact[cand.ArtifactID] = struct{}{}
		}
		sources = append(sources, agents.DistillerSource{
			URL:        boundText(u, distillBundleURLRunes),
			Title:      cand.Title,
			Kind:       cand.Kind,
			ArtifactID: cand.ArtifactID,
			SHA256:     sha,
			Text:       perSource,
		})
	}
	return sources, warnings, nil
}

func (s *Service) readSourceArtifact(ctx context.Context, artifactID string, limit int) ([]byte, *domain.Artifact, error) {
	arts := s.Artifacts
	if arts == nil && s.KB != nil {
		arts = s.KB.Artifacts
	}
	if arts == nil {
		return nil, nil, errors.New("artifact store is not configured")
	}
	data, rec, err := arts.Read(ctx, artifactID, int64(limit)+1)
	if err != nil {
		return nil, rec, err
	}
	return data, rec, nil
}

func (s *Service) bundleCatalogs(ctx context.Context) ([]agents.DistillerTechnique, []string, error) {
	var catalog []agents.DistillerTechnique
	if s.Techniques != nil {
		out, err := s.Techniques(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("distill: load ATT&CK catalog: %w", err)
		}
		catalog = out
	} else if s.Store != nil {
		ids, err := s.Store.KBTTPTechniqueIDs(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("distill: load ATT&CK catalog: %w", err)
		}
		catalog = make([]agents.DistillerTechnique, 0, len(ids))
		for _, id := range ids {
			catalog = append(catalog, agents.DistillerTechnique{ID: id, Name: id})
		}
	}
	catalog = boundedTechniques(catalog, distillTechniqueLimit)
	var probeTools []string
	if s.ProbeTools != nil {
		probeTools = append(probeTools, s.ProbeTools()...)
	}
	probeTools = boundedTools(probeTools, distillProbeToolLimit)
	return catalog, probeTools, nil
}

func boundedTechniques(in []agents.DistillerTechnique, limit int) []agents.DistillerTechnique {
	seen := make(map[string]struct{}, len(in))
	out := make([]agents.DistillerTechnique, 0, len(in))
	for _, t := range in {
		id := strings.TrimSpace(t.ID)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, agents.DistillerTechnique{ID: id, Name: boundText(t.Name, 300)})
		if len(out) >= limit {
			break
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func boundedTools(in []string, limit int) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, tool := range in {
		tool = strings.TrimSpace(tool)
		if tool == "" || len(tool) > 64 {
			continue
		}
		if _, ok := seen[tool]; ok {
			continue
		}
		seen[tool] = struct{}{}
		out = append(out, tool)
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func bundleReferences(raw string) []string {
	values := decodeBoundedStrings(raw, 100, distillBundleURLRunes)
	out := make([]string, 0, distillReferenceCount)
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		u := normalizeSourceURL(value)
		if u == "" {
			u = boundText(value, distillBundleURLRunes)
		}
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
		if len(out) >= distillReferenceCount {
			break
		}
	}
	return out
}

func hashSources(sources []agents.DistillerSource) []hashSource {
	out := make([]hashSource, 0, len(sources))
	for _, src := range sources {
		out = append(out, hashSource{
			URL:        src.URL,
			Title:      src.Title,
			ArtifactID: src.ArtifactID,
			SHA256:     src.SHA256,
			Kind:       src.Kind,
		})
	}
	return out
}

func sourceFamily(kind string) string {
	switch kind {
	case "kb_writeup":
		return "writeup"
	case "kb_poc":
		return "poc"
	default:
		return "source"
	}
}

func perSourceCap(poc bool) int {
	if poc {
		return distillPOCBytes
	}
	return distillSourceBytes
}

func joinSourceText(prefix, body string) string {
	prefix = strings.TrimSpace(prefix)
	body = strings.TrimSpace(body)
	switch {
	case prefix == "":
		return body
	case body == "":
		return prefix
	default:
		return prefix + "\n\n" + body
	}
}

func decodeBoundedStrings(raw string, maxItems, maxRunes int) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return []string{}
	}
	var values []string
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return []string{}
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = boundText(value, maxRunes)
		if value == "" {
			continue
		}
		out = append(out, value)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func boundText(value string, maxRunes int) string {
	value = strings.TrimSpace(value)
	if maxRunes <= 0 {
		return value
	}
	if utf8.RuneCountInString(value) <= maxRunes {
		return value
	}
	runes := []rune(value)
	return strings.TrimSpace(string(runes[:maxRunes]))
}

func truncateBytesWithFlag(value string, maxBytes int) (string, bool) {
	if maxBytes <= 0 {
		return "", value != ""
	}
	if len(value) <= maxBytes {
		return value, false
	}
	cut := value[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut, true
}

func normalizeSourceURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || strings.TrimSpace(u.Scheme) == "" {
		return ""
	}
	if strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https") {
		if u.Host == "" {
			return ""
		}
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		u.Path = strings.TrimSuffix(u.Path, "/")
		return u.String()
	}
	if u.Scheme == "artifact" {
		return "artifact://" + strings.TrimPrefix(raw, "artifact://")
	}
	return ""
}

func normalizeSHA(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if len(raw) != 64 {
		return ""
	}
	for _, r := range raw {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return ""
		}
	}
	return raw
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hashJSON(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return sha256Hex(raw)
}

func normalizeDistillCVE(raw string) string {
	return strings.ToUpper(strings.TrimSpace(raw))
}
