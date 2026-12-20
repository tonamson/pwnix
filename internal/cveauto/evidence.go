package cveauto

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/kb"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
)

const (
	maxBatchCVEs       = 50
	maxWarningsPerRow  = 64
	evidenceTimeLayout = "2006-01-02T15:04:05.000000000Z"
)

var cveIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// Fetcher collects bounded, sanitized CVE evidence through existing intel
// guards and persists metadata/artifacts with TTL caching.
type Fetcher struct {
	Intel             *intel.Service
	Client            *intel.Client
	Store             *store.Store
	KB                *kb.Service
	Artifacts         *artifacts.Store
	Redactor          *vault.Redactor
	Now               func() time.Time
	Allowlist         func(ctx context.Context) ([]string, error)
	HostLimiters      *HostLimiterRegistry
	AllowHTTPTestOnly bool

	MaxRawBytes    int64
	MaxTextBytes   int
	MaxBundleBytes int
	MaxSources     int
	MaxVendor      int
}

// FetchOptions controls one collection or batch prefetch.
type FetchOptions struct {
	Trigger domain.DistillTrigger
	Force   bool
	TTL     time.Duration
}

// EvidenceBundle is the bounded evidence input for the research agent.
type EvidenceBundle struct {
	CVEID          string
	CVEData        string
	ManifestHash   string
	Evidence       []agents.ResearchEvidence
	EvidenceIDs    []string
	Warnings       []domain.AutoWarning
	FetchedCount   int
	CachedCount    int
	StaleCount     int
	TruncatedCount int
	CollectedAt    time.Time
}

// DeferredCVE records one CVE deferred because a batch source quota was hit.
type DeferredCVE struct {
	CVEID      string
	ReasonCode domain.AutoWarningCode
	RetryAfter time.Duration
}

// BatchFetchResult partitions prefetched CVEs into ready, blocked and deferred.
type BatchFetchResult struct {
	Ready    []string
	Blocked  []string
	Deferred []DeferredCVE
	Warnings []domain.AutoWarning
}

type evidenceProvenance struct {
	Source             string   `json:"source"`
	PolicyVersion      string   `json:"policy_version"`
	Adapter            string   `json:"adapter,omitempty"`
	CollectionComplete bool     `json:"collection_complete,omitempty"`
	References         []string `json:"references,omitempty"`
}

type structuredFetchOutcome struct {
	render   structuredRender
	hasData  bool
	stale    bool
	warnings []domain.AutoWarning
}

type evidenceDraft struct {
	sourceKey  string
	primary    bool
	fresh      bool
	stale      bool
	rawSHA     string
	title      string
	url        string
	urlHash    string
	mediaType  string
	license    string
	httpStatus int
	text       string
	truncated  bool
	warnings   []domain.AutoWarning
	existing   *domain.AutoEvidence
	provenance evidenceProvenance
	adapter    string
}

type evidenceItem struct {
	row          domain.AutoEvidence
	text         string
	freshPrimary bool
	fromCache    bool
	fetched      bool
	stale        bool
}

func (f *Fetcher) now() time.Time {
	if f != nil && f.Now != nil {
		return f.Now().UTC()
	}
	return time.Now().UTC()
}

func (f *Fetcher) maxRawBytes() int64 {
	if f == nil || f.MaxRawBytes <= 0 || f.MaxRawBytes > MaxEvidenceRawBytes {
		return MaxEvidenceRawBytes
	}
	return f.MaxRawBytes
}

func (f *Fetcher) maxTextBytes() int {
	if f == nil || f.MaxTextBytes <= 0 || f.MaxTextBytes > MaxEvidenceTextBytes {
		return MaxEvidenceTextBytes
	}
	return f.MaxTextBytes
}

func (f *Fetcher) maxBundleBytes() int {
	if f == nil || f.MaxBundleBytes <= 0 || f.MaxBundleBytes > MaxEvidenceBundleBytes {
		return MaxEvidenceBundleBytes
	}
	return f.MaxBundleBytes
}

func (f *Fetcher) maxSources() int {
	if f == nil || f.MaxSources <= 0 || f.MaxSources > MaxEvidencePerCVE {
		return MaxEvidencePerCVE
	}
	return f.MaxSources
}

func (f *Fetcher) maxVendor() int {
	if f == nil || f.MaxVendor <= 0 || f.MaxVendor > MaxVendorEvidence {
		return MaxVendorEvidence
	}
	return f.MaxVendor
}

func (f *Fetcher) validateDeps() error {
	if f == nil {
		return fmt.Errorf("%w: nil fetcher", ErrEvidenceInvalid)
	}
	if f.Redactor == nil {
		return fmt.Errorf("%w: redactor required: %w", ErrEvidenceInvalid, trajectory.ErrRedactorRequired)
	}
	if f.Store == nil {
		return fmt.Errorf("%w: store not configured", ErrEvidenceInvalid)
	}
	if f.Artifacts == nil {
		return fmt.Errorf("%w: artifacts store not configured", ErrEvidenceInvalid)
	}
	if f.Intel == nil {
		return fmt.Errorf("%w: intel service not configured", ErrEvidenceInvalid)
	}
	return nil
}

func (f *Fetcher) allowlistFor(ctx context.Context) ([]string, error) {
	if f.Allowlist != nil {
		raw, err := f.Allowlist(ctx)
		if err != nil {
			return nil, fmt.Errorf("cveauto: load research allowlist: %w", err)
		}
		return normalizeAllowlist(raw), nil
	}
	st := f.Store
	if st == nil && f.Intel != nil {
		st = f.Intel.Store
	}
	raw, err := intel.LoadResearchAllowlist(ctx, st)
	if err != nil {
		return nil, fmt.Errorf("cveauto: load research allowlist: %w", err)
	}
	return normalizeAllowlist(raw), nil
}

func (f *Fetcher) shouldAllowLoopback(raw string) bool {
	if f == nil || !f.AllowHTTPTestOnly || f.Client == nil || !f.Client.AllowHTTP {
		return false
	}
	if len(f.Client.AllowPrivateHosts) == 0 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := normalizeHostString(u.Hostname())
	if !isLoopbackHost(host) {
		return false
	}
	return hostInAllowlist(host, f.Client.AllowPrivateHosts)
}

func appendWarnUnique(ws []domain.AutoWarning, add ...domain.AutoWarning) []domain.AutoWarning {
	for _, w := range add {
		if !w.Code.Valid() {
			continue
		}
		dup := false
		for _, existing := range ws {
			if existing.Code == w.Code && existing.SourceKey == w.SourceKey && existing.Detail == w.Detail {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		ws = append(ws, w)
	}
	return ws
}

func marshalWarnings(ws []domain.AutoWarning) (string, error) {
	unique := []domain.AutoWarning{}
	unique = appendWarnUnique(unique, ws...)
	if len(unique) > maxWarningsPerRow {
		unique = unique[:maxWarningsPerRow]
	}
	for _, w := range unique {
		if err := w.Validate(); err != nil {
			return "", fmt.Errorf("%w: invalid warning: %v", ErrEvidenceInvalid, err)
		}
	}
	raw, err := json.Marshal(unique)
	if err != nil {
		return "", fmt.Errorf("%w: encode warnings: %v", ErrEvidenceInvalid, err)
	}
	return string(raw), nil
}

func parseWarnings(raw string) []domain.AutoWarning {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []domain.AutoWarning{}
	}
	var ws []domain.AutoWarning
	if err := json.Unmarshal([]byte(trimmed), &ws); err != nil {
		return []domain.AutoWarning{}
	}
	out := make([]domain.AutoWarning, 0, len(ws))
	for _, w := range ws {
		if w.Validate() == nil {
			out = append(out, w)
		}
	}
	return out
}

func parseProvenance(raw string) evidenceProvenance {
	var p evidenceProvenance
	if strings.TrimSpace(raw) == "" {
		return p
	}
	_ = json.Unmarshal([]byte(raw), &p)
	return p
}

func marshalProvenance(p evidenceProvenance) (string, error) {
	if p.Source == "" {
		p.Source = "cve_auto"
	}
	if p.PolicyVersion == "" {
		p.PolicyVersion = EvidencePolicyVersion
	}
	p.References = limitStoredReferences(p.References)
	raw, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("%w: encode provenance: %v", ErrEvidenceInvalid, err)
	}
	if len(raw) > 60*1024 {
		p.References = nil
		raw, err = json.Marshal(p)
		if err != nil {
			return "", fmt.Errorf("%w: encode provenance: %v", ErrEvidenceInvalid, err)
		}
	}
	return string(raw), nil
}

func limitStoredReferences(refs []string) []string {
	out := make([]string, 0, len(refs))
	seen := map[string]bool{}
	total := 0
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" || seen[ref] || len(ref) > maxEvidenceURLLen {
			continue
		}
		if len(out) >= 64 || total+len(ref) > 32*1024 {
			break
		}
		seen[ref] = true
		total += len(ref)
		out = append(out, ref)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (f *Fetcher) sanitizeCaptureBytes(raw []byte) ([]byte, error) {
	if f == nil || f.Redactor == nil {
		return nil, fmt.Errorf("%w: redactor required: %w", ErrEvidenceInvalid, trajectory.ErrRedactorRequired)
	}
	out, err := trajectory.SanitizeForCapture(f.Redactor, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: sanitize evidence: %v", ErrEvidenceInvalid, err)
	}
	return out, nil
}

func (f *Fetcher) sanitizeEvidenceText(raw []byte, maxBytes int) (string, bool, error) {
	out, err := f.sanitizeCaptureBytes(raw)
	if err != nil {
		return "", false, err
	}
	s := strings.ToValidUTF8(string(out), "")
	s = cleanEvidenceControls(s)
	s, truncated := truncateUTF8Bytes(s, maxBytes)
	return s, truncated, nil
}

func (f *Fetcher) sanitizeTitle(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	out, err := f.sanitizeCaptureBytes([]byte(raw))
	if err != nil {
		return ""
	}
	s := strings.ToValidUTF8(string(out), "")
	s = strings.Join(strings.Fields(cleanEvidenceControls(s)), " ")
	s, _ = truncateUTF8Bytes(s, 300)
	return s
}

func (f *Fetcher) redactorForFetchURL(fetchURL string) *vault.Redactor {
	if f == nil || f.Redactor == nil {
		return nil
	}
	u, err := url.Parse(fetchURL)
	if err != nil {
		return f.Redactor
	}
	var secrets []string
	for k, vals := range u.Query() {
		if sensitiveQueryKey(k) {
			for _, v := range vals {
				if len(strings.TrimSpace(v)) >= 3 {
					secrets = append(secrets, v)
				}
			}
		}
	}
	if len(secrets) == 0 {
		return f.Redactor
	}
	r := f.Redactor.Clone()
	for _, s := range secrets {
		r.AddSecret(s)
	}
	return r
}

type kbBundleMetadata struct {
	CVEID             string            `json:"cve_id"`
	Title             string            `json:"title"`
	Summary           string            `json:"summary"`
	Description       string            `json:"description"`
	CVSSScore         float64           `json:"cvss_score"`
	CVSSVector        string            `json:"cvss_vector"`
	Severity          string            `json:"severity"`
	CISAKEV           bool              `json:"cisa_kev"`
	EPSSScore         float64           `json:"epss_score"`
	PublishedAt       string            `json:"published_at,omitempty"`
	VulnClass         string            `json:"vuln_class,omitempty"`
	KBContentHash     string            `json:"kb_content_hash,omitempty"`
	Products          []kbBundleProduct `json:"products"`
	Prerequisites     []string          `json:"prerequisites"`
	ExploitationSteps []string          `json:"exploitation_steps"`
	POCSummary        string            `json:"poc_summary,omitempty"`
	Detection         string            `json:"detection,omitempty"`
	Remediation       string            `json:"remediation,omitempty"`
	References        []string          `json:"references"`
	Tags              []string          `json:"tags"`
	SourcePrimary     string            `json:"source_primary,omitempty"`
	LicenseNote       string            `json:"license_note,omitempty"`
	Trust             string            `json:"trust"`
}

type kbBundleProduct struct {
	Vendor   string   `json:"vendor"`
	Product  string   `json:"product"`
	Versions []string `json:"versions"`
	CPEs     []string `json:"cpes"`
	Source   string   `json:"source,omitempty"`
}

func decodeBoundedStrings(raw string, maxItems, maxLen int) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}
	}
	var vals []string
	if err := json.Unmarshal([]byte(trimmed), &vals); err != nil {
		return []string{}
	}
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		v, _ = truncateUTF8Bytes(v, maxLen)
		out = append(out, v)
		if maxItems > 0 && len(out) >= maxItems {
			break
		}
	}
	return out
}

func boundText(s string, max int) string {
	s = strings.TrimSpace(s)
	if max > 0 {
		s, _ = truncateUTF8Bytes(s, max)
	}
	return s
}

func (f *Fetcher) loadCVEData(ctx context.Context, cveID string) (cveData, kbHash string, warnings []domain.AutoWarning, err error) {
	if f.KB != nil {
		if _, kerr := f.KB.Get(ctx, cveID); kerr != nil {
			return "", "", nil, fmt.Errorf("cveauto: load KB entry: %w", kerr)
		}
	}
	st := f.Store
	if f.KB != nil && f.KB.Store != nil {
		st = f.KB.Store
	}
	if st == nil {
		return "", "", nil, fmt.Errorf("%w: kb store not configured", ErrEvidenceInvalid)
	}
	entry, err := st.GetKBEntry(ctx, cveID)
	if err != nil {
		return "", "", nil, fmt.Errorf("cveauto: load KB entry: %w", err)
	}
	c := entry.CVE
	products := make([]kbBundleProduct, 0, len(entry.Products))
	for _, p := range entry.Products {
		if len(products) >= 50 {
			break
		}
		products = append(products, kbBundleProduct{
			Vendor:   boundText(p.Vendor, 200),
			Product:  boundText(p.Product, 200),
			Versions: decodeBoundedStrings(p.VersionsJSON, 32, 256),
			CPEs:     decodeBoundedStrings(p.CPEEntriesJSON, 32, 256),
			Source:   boundText(p.Source, 200),
		})
	}
	sort.SliceStable(products, func(i, j int) bool {
		ki := products[i].Vendor + "\x00" + products[i].Product + "\x00" + strings.Join(products[i].CPEs, ",")
		kj := products[j].Vendor + "\x00" + products[j].Product + "\x00" + strings.Join(products[j].CPEs, ",")
		return ki < kj
	})
	published := ""
	if !c.PublishedAt.IsZero() {
		published = c.PublishedAt.UTC().Format(time.RFC3339)
	}
	refs := sortedUnique(decodeBoundedStrings(c.ReferencesJSON, 100, maxEvidenceURLLen))
	tags := sortedUnique(decodeBoundedStrings(c.TagsJSON, 16, 64))
	meta := kbBundleMetadata{
		CVEID:             strings.ToUpper(strings.TrimSpace(c.CVEID)),
		Title:             boundText(c.Title, 16*1024),
		Summary:           boundText(c.Summary, 16*1024),
		Description:       boundText(c.Description, 16*1024),
		CVSSScore:         c.CVSSScore,
		CVSSVector:        boundText(c.CVSSVector, 256),
		Severity:          boundText(c.Severity, 64),
		CISAKEV:           c.CISAKEV,
		EPSSScore:         c.EPSSScore,
		PublishedAt:       published,
		VulnClass:         boundText(c.VulnClass, 128),
		KBContentHash:     strings.TrimSpace(c.ContentHash),
		Products:          products,
		Prerequisites:     decodeBoundedStrings(c.PrerequisitesJSON, 20, 1000),
		ExploitationSteps: decodeBoundedStrings(c.ExploitationStepsJSON, 20, 1000),
		POCSummary:        boundText(c.POCSummary, 16*1024),
		Detection:         boundText(c.Detection, 16*1024),
		Remediation:       boundText(c.Remediation, 16*1024),
		References:        refs,
		Tags:              tags,
		SourcePrimary:     boundText(c.SourcePrimary, maxEvidenceURLLen),
		LicenseNote:       "Local KB sources; individual source license notes apply.",
		Trust:             domain.ArtifactUntrusted,
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return "", "", nil, fmt.Errorf("%w: encode CVE metadata: %v", ErrEvidenceInvalid, err)
	}
	sanitized, serr := f.sanitizeCaptureBytes(raw)
	if serr != nil {
		return "", "", nil, serr
	}
	full := strings.ToValidUTF8(string(sanitized), "")
	full = cleanEvidenceControls(full)
	kbHash = sha256HexBytes([]byte(full))
	kData, trunc := truncateUTF8Bytes(full, MaxEvidenceMetadataBytes)
	if trunc {
		warnings = append(warnings, newWarning(f, domain.AutoWarningTruncated, "kb", "CVE metadata truncated to 24 KiB"))
	}
	return kData, kbHash, warnings, nil
}

func newEvidenceID() string { return "ev_" + uuid.NewString() }

func isFreshRow(row *domain.AutoEvidence, now time.Time) bool {
	return row != nil && !row.Stale && !row.ExpiresAt.IsZero() && now.Before(row.ExpiresAt)
}

func isStructuredSource(key string) bool {
	for _, k := range structuredSourceOrder {
		if k == key {
			return true
		}
	}
	return false
}

func (f *Fetcher) loadRowText(ctx context.Context, row *domain.AutoEvidence) (string, error) {
	if row == nil || f.Artifacts == nil {
		return "", errors.New("row or artifacts unavailable")
	}
	data, rec, err := f.Artifacts.Read(ctx, row.ArtifactID, int64(MaxEvidenceTextBytes)+1)
	if err != nil {
		return "", err
	}
	if rec == nil || rec.SHA256 != row.TextSHA256 {
		return "", errors.New("cached artifact hash mismatch")
	}
	if len(data) > MaxEvidenceTextBytes {
		return "", errors.New("cached artifact too large")
	}
	return string(data), nil
}

func itemFromRow(row domain.AutoEvidence, text string, primary bool) evidenceItem {
	return evidenceItem{
		row:          row,
		text:         text,
		freshPrimary: primary && !row.Stale,
		fromCache:    !row.Stale,
		// Stale fallback items are marked stale by callers.
		stale: row.Stale,
	}
}

func (f *Fetcher) hasFreshCompleteMarker(ctx context.Context, rows []domain.AutoEvidence, now time.Time) bool {
	for i := range rows {
		row := rows[i]
		if row.SourceKey != SourceCVEOrg && row.SourceKey != SourceNVD {
			continue
		}
		if !isFreshRow(&row, now) {
			continue
		}
		if !parseProvenance(row.ProvenanceJSON).CollectionComplete {
			continue
		}
		allOK := true
		for j := range rows {
			other := rows[j]
			if !isStructuredSource(other.SourceKey) {
				continue
			}
			if !isFreshRow(&other, now) {
				allOK = false
				break
			}
			if _, err := f.loadRowText(ctx, &other); err != nil {
				allOK = false
				break
			}
		}
		if allOK {
			return true
		}
	}
	return false
}

func (f *Fetcher) structuredMetaNorm(cveID, key string) (title, rawURL, urlHash, mediaType, license string, err error) {
	title, rawURL, mediaType, license = structuredMeta(key, cveID)
	norm, err := normalizeFetchURL(rawURL, false)
	if err != nil {
		return "", "", "", "", "", err
	}
	return title, norm.displayURL, norm.urlHash, mediaType, license, nil
}

func (f *Fetcher) fetchStructuredSource(ctx context.Context, cveID, key string) (structuredFetchOutcome, error) {
	switch key {
	case SourceCVEOrg:
		recs, stale, err := f.fetchCVEOrg(ctx, cveID)
		if err != nil {
			return structuredFetchOutcome{}, err
		}
		r, ws := renderCVEOrg(cveID, recs, stale)
		return structuredFetchOutcome{render: r, hasData: r.recordCount > 0, stale: stale, warnings: ws}, nil
	case SourceNVD:
		res, err := f.fetchNVD(ctx, cveID)
		if err != nil {
			return structuredFetchOutcome{}, err
		}
		r, ws := renderNVD(cveID, res, f)
		return structuredFetchOutcome{render: r, hasData: r.recordCount > 0, stale: res.Stale, warnings: ws}, nil
	case SourceGHSA:
		recs, stale, err := f.fetchGHSA(ctx, cveID)
		if err != nil {
			return structuredFetchOutcome{}, err
		}
		r, ws := renderGHSA(cveID, recs, stale, f)
		return structuredFetchOutcome{render: r, hasData: r.recordCount > 0, stale: stale, warnings: ws}, nil
	case SourceKEV:
		entries, stale, err := f.fetchKEV(ctx)
		if err != nil {
			return structuredFetchOutcome{}, err
		}
		r, ws := renderKEV(cveID, entries, stale)
		return structuredFetchOutcome{render: r, hasData: r.recordCount > 0, stale: stale, warnings: ws}, nil
	case SourceEPSS:
		entries, stale, err := f.fetchEPSS(ctx, []string{cveID})
		if err != nil {
			return structuredFetchOutcome{}, err
		}
		r, ws := renderEPSS(cveID, entries, stale)
		return structuredFetchOutcome{render: r, hasData: r.recordCount > 0, stale: stale, warnings: ws}, nil
	}
	return structuredFetchOutcome{}, fmt.Errorf("%w: unsupported source %q", ErrEvidenceInvalid, key)
}

func (f *Fetcher) draftFromStructured(cveID, key string, out structuredFetchOutcome, existing *domain.AutoEvidence) (*evidenceDraft, error) {
	policy, _ := SourcePolicyFor(key)
	text, truncated, err := f.sanitizeEvidenceText(out.render.canonical, f.maxTextBytes())
	if err != nil {
		return nil, err
	}
	warnings := append([]domain.AutoWarning(nil), out.warnings...)
	if truncated {
		warnings = appendWarnUnique(warnings, newWarning(f, domain.AutoWarningTruncated, key, "evidence text truncated to 16 KiB"))
	}
	title := f.sanitizeTitle(out.render.title)
	return &evidenceDraft{
		sourceKey:  key,
		primary:    policy.Primary,
		fresh:      !out.stale,
		stale:      out.stale,
		rawSHA:     out.render.rawSHA,
		title:      title,
		url:        out.render.url,
		urlHash:    out.render.urlHash,
		mediaType:  out.render.mediaType,
		license:    out.render.license,
		httpStatus: 200,
		text:       text,
		truncated:  truncated,
		warnings:   warnings,
		existing:   existing,
		adapter:    policy.Adapter,
	}, nil
}

func (f *Fetcher) persistDraft(ctx context.Context, cveID string, d *evidenceDraft, ttl time.Duration, now time.Time) (domain.AutoEvidence, error) {
	if d.url == "" || d.urlHash == "" || d.sourceKey == "" {
		return domain.AutoEvidence{}, fmt.Errorf("%w: incomplete evidence draft", ErrEvidenceInvalid)
	}
	artifactProvenance := fmt.Sprintf("cve_auto:%s:%s:%s", cveID, d.sourceKey, d.urlHash)
	art, err := f.Artifacts.PutOrReuse(ctx, "", artifactProvenance, domain.ArtifactUntrusted, d.mediaType, []byte(d.text))
	if err != nil {
		return domain.AutoEvidence{}, fmt.Errorf("cveauto: store evidence artifact: %w", err)
	}
	warningsJSON, err := marshalWarnings(d.warnings)
	if err != nil {
		return domain.AutoEvidence{}, err
	}
	prov := d.provenance
	if prov.Source == "" {
		prov.Source = "cve_auto"
	}
	if prov.PolicyVersion == "" {
		prov.PolicyVersion = EvidencePolicyVersion
	}
	if prov.Adapter == "" {
		prov.Adapter = d.adapter
		if prov.Adapter == "" && d.existing != nil {
			old := parseProvenance(d.existing.ProvenanceJSON)
			prov = old
			if prov.Source == "" {
				prov.Source = "cve_auto"
			}
			if prov.PolicyVersion == "" {
				prov.PolicyVersion = EvidencePolicyVersion
			}
		}
	}
	provJSON, err := marshalProvenance(prov)
	if err != nil {
		return domain.AutoEvidence{}, err
	}
	id := newEvidenceID()
	createdAt := now
	if d.existing != nil {
		if d.existing.ID != "" {
			id = d.existing.ID
		}
		if !d.existing.CreatedAt.IsZero() {
			createdAt = d.existing.CreatedAt
		}
	}
	if ttl <= 0 {
		ttl = DefaultEvidenceTTL
	}
	row := domain.AutoEvidence{
		ID:             id,
		CVEID:          cveID,
		SourceKey:      d.sourceKey,
		URL:            d.url,
		URLHash:        d.urlHash,
		Title:          d.title,
		MediaType:      d.mediaType,
		ArtifactID:     art.ID,
		RawSHA256:      d.rawSHA,
		TextSHA256:     art.SHA256,
		TextBytes:      len(d.text),
		Truncated:      d.truncated,
		Stale:          d.stale,
		HTTPStatus:     d.httpStatus,
		LicenseNote:    d.license,
		WarningsJSON:   warningsJSON,
		ProvenanceJSON: provJSON,
		FetchedAt:      now,
		ExpiresAt:      now.Add(ttl),
		CreatedAt:      createdAt,
		UpdatedAt:      now,
	}
	if err := f.Store.UpsertAutoEvidence(ctx, row); err != nil {
		return domain.AutoEvidence{}, fmt.Errorf("cveauto: store evidence metadata: %w", err)
	}
	if d.existing != nil && d.existing.ArtifactID != "" && d.existing.ArtifactID != art.ID {
		if _, cerr := f.Artifacts.DeleteIfUnreferenced(ctx, d.existing.ArtifactID); cerr != nil {
			return row, fmt.Errorf("cveauto: cleanup replaced evidence artifact %s: %w", d.existing.ArtifactID, cerr)
		}
	}
	return row, nil
}

func (f *Fetcher) persistStaleFallback(ctx context.Context, existing *domain.AutoEvidence, text, sourceKey string, fetchWarn *domain.AutoWarning, now time.Time) (domain.AutoEvidence, []domain.AutoWarning, error) {
	row := *existing
	warnings := parseWarnings(existing.WarningsJSON)
	if fetchWarn != nil {
		warnings = appendWarnUnique(warnings, *fetchWarn)
	}
	warnings = appendWarnUnique(warnings, newWarning(f, domain.AutoWarningStaleCacheFallback, sourceKey, "cached evidence used after fetch failure"))
	warningsJSON, err := marshalWarnings(warnings)
	if err != nil {
		return domain.AutoEvidence{}, nil, err
	}
	row.Stale = true
	row.WarningsJSON = warningsJSON
	row.UpdatedAt = now
	if err := f.Store.UpsertAutoEvidence(ctx, row); err != nil {
		return domain.AutoEvidence{}, nil, fmt.Errorf("cveauto: update stale evidence: %w", err)
	}
	return row, warnings, nil
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// refreshCollectionMarker updates cached primary evidence rows with the
// complete-collection marker and latest reference set after a run where every
// structured source succeeded (including optional sources that produced no
// evidence row). This prevents unpersisted optional sources from being
// re-called forever after recovering from an optional source failure.
func (f *Fetcher) refreshCollectionMarker(ctx context.Context, items []evidenceItem, aggregateRefs []string, now time.Time) error {
	refs := limitStoredReferences(aggregateRefs)
	for i := range items {
		item := &items[i]
		if item.row.Stale || (item.row.SourceKey != SourceCVEOrg && item.row.SourceKey != SourceNVD) {
			continue
		}
		prov := parseProvenance(item.row.ProvenanceJSON)
		effectiveRefs := refs
		if len(effectiveRefs) == 0 && len(prov.References) > 0 {
			effectiveRefs = limitStoredReferences(prov.References)
		}
		if prov.CollectionComplete && stringSlicesEqual(prov.References, effectiveRefs) {
			continue
		}
		next := prov
		next.Source = "cve_auto"
		if next.PolicyVersion == "" {
			next.PolicyVersion = EvidencePolicyVersion
		}
		next.CollectionComplete = true
		next.References = effectiveRefs
		provJSON, err := marshalProvenance(next)
		if err != nil {
			return err
		}
		row := item.row
		row.ProvenanceJSON = provJSON
		row.UpdatedAt = now
		if err := f.Store.UpsertAutoEvidence(ctx, row); err != nil {
			return fmt.Errorf("cveauto: refresh collection marker: %w", err)
		}
		item.row = row
	}
	return nil
}

func (f *Fetcher) kbEntryExists(ctx context.Context, cveID string) (bool, error) {
	st := f.Store
	if f.KB != nil && f.KB.Store != nil {
		st = f.KB.Store
	}
	if st == nil {
		return false, fmt.Errorf("%w: kb store not configured", ErrEvidenceInvalid)
	}
	if _, err := st.GetKBCVE(ctx, cveID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (f *Fetcher) processReferenceList(refs []string, exploitSet map[string]bool) (stored []string, norms []normalizedFetch, warnings []domain.AutoWarning) {
	seenDisplay := map[string]bool{}
	seenHash := map[string]bool{}
	for _, raw := range refs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if exploitSet[raw] || looksLikeExploitRef(raw) {
			warnings = appendWarnUnique(warnings, newWarning(f, domain.AutoWarningSkippedExploitReference, SourceVendor, "exploit/poc reference skipped"))
			continue
		}
		if hasArchiveOrBinaryExtension(raw) {
			warnings = appendWarnUnique(warnings, newWarning(f, domain.AutoWarningSkippedUnsupportedMediaType, SourceVendor, "archive/pdf/binary reference skipped"))
			continue
		}
		allowLoop := f.shouldAllowLoopback(raw)
		norm, err := normalizeFetchURL(raw, allowLoop)
		if err != nil {
			warnings = appendWarnUnique(warnings, newWarning(f, domain.AutoWarningBlocked, SourceVendor, err.Error()))
			// Preserve a sanitized loopback display reference for the explicit
			// test hatch without retaining secrets/userinfo; production still
			// refuses to fetch it unless the hatch is later enabled in tests.
			if display, ok := normalizeLoopbackReferenceDisplay(raw); ok && !seenDisplay[display] {
				seenDisplay[display] = true
				stored = append(stored, display)
			}
			continue
		}
		if !seenDisplay[norm.displayURL] {
			seenDisplay[norm.displayURL] = true
			stored = append(stored, norm.displayURL)
		}
		if !seenHash[norm.urlHash] {
			seenHash[norm.urlHash] = true
			norms = append(norms, norm)
		}
	}
	return stored, norms, warnings
}

func addReferenceAggregate(display, fetchURL string, aggregate *[]string, seen map[string]bool, fetchMap map[string]string) {
	display = strings.TrimSpace(display)
	if display == "" || seen[display] {
		if display != "" && fetchURL != "" && fetchMap[display] == "" {
			fetchMap[display] = fetchURL
		}
		return
	}
	seen[display] = true
	*aggregate = append(*aggregate, display)
	if fetchURL != "" {
		fetchMap[display] = fetchURL
	}
}

func (f *Fetcher) addCachedReferenceProvenance(existing *domain.AutoEvidence, aggregate *[]string, seen map[string]bool, fetchMap map[string]string) {
	if existing == nil {
		return
	}
	prov := parseProvenance(existing.ProvenanceJSON)
	for _, ref := range prov.References {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		allowLoop := f.shouldAllowLoopback(ref)
		norm, err := normalizeFetchURL(ref, allowLoop)
		if err != nil {
			continue
		}
		addReferenceAggregate(norm.displayURL, norm.fetchURL, aggregate, seen, fetchMap)
	}
}

func (f *Fetcher) processVendorCandidates(
	ctx context.Context,
	cveID string,
	opts FetchOptions,
	allowlist []string,
	rowsByHash map[string]*domain.AutoEvidence,
	aggregateRefs []string,
	fetchURLByDisplay map[string]string,
	items []evidenceItem,
	warnings []domain.AutoWarning,
	now time.Time,
	ttl time.Duration,
	maxSources int,
	maxVendor int,
) ([]evidenceItem, []domain.AutoWarning, error) {
	seenHash := map[string]bool{}
	vendorCount := 0
	vendorFetches := 0
	capWarned := false
	existingItemHashes := map[string]bool{}
	for _, it := range items {
		existingItemHashes[it.row.URLHash] = true
	}
	for _, display := range aggregateRefs {
		display = strings.TrimSpace(display)
		if display == "" {
			continue
		}
		allowLoop := f.shouldAllowLoopback(display)
		norm, err := normalizeFetchURL(display, allowLoop)
		if err != nil {
			continue
		}
		if fetchURL := fetchURLByDisplay[display]; fetchURL != "" {
			norm.fetchURL = fetchURL
		}
		if seenHash[norm.urlHash] {
			continue
		}
		seenHash[norm.urlHash] = true
		if hasArchiveOrBinaryExtension(norm.fetchURL) {
			warnings = appendWarnUnique(warnings, newWarning(f, domain.AutoWarningSkippedUnsupportedMediaType, SourceVendor, "archive/pdf/binary reference skipped"))
			continue
		}
		if !hostInAllowlist(norm.host, allowlist) {
			warnings = appendWarnUnique(warnings, newWarning(f, domain.AutoWarningSkippedUnallowlisted, SourceVendor, "host "+norm.host+" not in research allowlist"))
			continue
		}
		if existingItemHashes[norm.urlHash] || vendorCount >= maxVendor || len(items) >= maxSources {
			if existingItemHashes[norm.urlHash] {
				continue
			}
			if !capWarned {
				warnings = appendWarnUnique(warnings, newWarning(f, domain.AutoWarningTooLarge, SourceVendor, "vendor or evidence cap reached"))
				capWarned = true
			}
			continue
		}
		existing := rowsByHash[norm.urlHash]
		if existing != nil && existing.SourceKey != SourceVendor {
			continue
		}
		if !opts.Force && existing != nil && isFreshRow(existing, now) {
			if text, lerr := f.loadRowText(ctx, existing); lerr == nil {
				item := itemFromRow(*existing, text, false)
				items = append(items, item)
				existingItemHashes[norm.urlHash] = true
				warnings = appendWarnUnique(warnings, parseWarnings(existing.WarningsJSON)...)
				vendorCount++
				continue
			}
		}
		if vendorFetches >= maxVendor {
			if !capWarned {
				warnings = appendWarnUnique(warnings, newWarning(f, domain.AutoWarningTooLarge, SourceVendor, "vendor fetch cap reached"))
				capWarned = true
			}
			break
		}
		vendorFetches++
		raw, ferr := f.fetchVendorRaw(ctx, cveID, norm, allowlist)
		if ferr != nil {
			if ctx.Err() != nil {
				return items, warnings, ctx.Err()
			}
			warn := f.classifyError(SourceVendor, ferr)
			warnings = appendWarnUnique(warnings, warn)
			if existing != nil {
				if text, lerr := f.loadRowText(ctx, existing); lerr == nil {
					row, rowWarnings, perr := f.persistStaleFallback(ctx, existing, text, SourceVendor, &warn, now)
					if perr != nil {
						return items, warnings, perr
					}
					items = append(items, evidenceItem{row: row, text: text, stale: true})
					existingItemHashes[norm.urlHash] = true
					warnings = appendWarnUnique(warnings, rowWarnings...)
					vendorCount++
					continue
				}
			}
			continue
		}
		rawSHA := sha256HexBytes(raw)
		sanitizeFetcher := *f
		if red := f.redactorForFetchURL(norm.fetchURL); red != nil {
			sanitizeFetcher.Redactor = red
		}
		media, titleRaw, textRaw, ok := analyzeVendorResponse(raw)
		if !ok {
			warnings = appendWarnUnique(warnings, newWarning(f, domain.AutoWarningSkippedUnsupportedMediaType, SourceVendor, "unsupported media type or archive/pdf/binary response"))
			continue
		}
		if strings.TrimSpace(textRaw) == "" && strings.TrimSpace(titleRaw) == "" {
			warnings = appendWarnUnique(warnings, newWarning(f, domain.AutoWarningSourceUnavailable, SourceVendor, "no readable text extracted"))
			continue
		}
		sanitizedText, truncated, serr := sanitizeFetcher.sanitizeEvidenceText([]byte(textRaw), f.maxTextBytes())
		if serr != nil {
			return items, warnings, serr
		}
		title := sanitizeFetcher.sanitizeTitle(titleRaw)
		if title == "" {
			title = sanitizeFetcher.sanitizeTitle("Vendor advisory " + norm.host)
		}
		rowWarnings := []domain.AutoWarning{}
		if truncated {
			rowWarnings = append(rowWarnings, newWarning(f, domain.AutoWarningTruncated, SourceVendor, "evidence text truncated to 16 KiB"))
		}
		d := &evidenceDraft{
			sourceKey:  SourceVendor,
			fresh:      false,
			stale:      false,
			rawSHA:     rawSHA,
			title:      title,
			url:        norm.displayURL,
			urlHash:    norm.urlHash,
			mediaType:  media,
			license:    "",
			httpStatus: 200,
			text:       sanitizedText,
			truncated:  truncated,
			warnings:   rowWarnings,
			existing:   existing,
			provenance: evidenceProvenance{Source: "cve_auto", PolicyVersion: EvidencePolicyVersion, Adapter: "intel.Client.DoRaw"},
		}
		row, perr := f.persistDraft(ctx, cveID, d, ttl, now)
		if perr != nil {
			return items, warnings, perr
		}
		items = append(items, evidenceItem{row: row, text: sanitizedText, fetched: true})
		existingItemHashes[norm.urlHash] = true
		warnings = appendWarnUnique(warnings, rowWarnings...)
		vendorCount++
	}
	return items, warnings, nil
}

func (f *Fetcher) buildBundle(cveID, cveData, kbHash string, items []evidenceItem, warnings []domain.AutoWarning, now time.Time) (EvidenceBundle, error) {
	bundle := EvidenceBundle{
		CVEID:       cveID,
		CVEData:     cveData,
		Warnings:    appendWarnUnique([]domain.AutoWarning{}, warnings...),
		CollectedAt: now.UTC(),
	}
	totalText := 0
	maxBundle := f.maxBundleBytes()
	viewTruncated := false
	for _, item := range items {
		text := item.text
		truncatedView := item.row.Truncated
		remaining := maxBundle - totalText
		if remaining <= 0 {
			text = ""
			if len(item.text) > 0 {
				truncatedView = true
				viewTruncated = true
			}
		} else if len(text) > remaining {
			text, _ = truncateUTF8Bytes(text, remaining)
			truncatedView = true
			viewTruncated = true
		}
		totalText += len(text)
		bundle.Evidence = append(bundle.Evidence, agents.ResearchEvidence{
			ID:         item.row.ID,
			SourceKey:  item.row.SourceKey,
			URL:        item.row.URL,
			Title:      item.row.Title,
			Kind:       item.row.SourceKey,
			ArtifactID: item.row.ArtifactID,
			SHA256:     item.row.TextSHA256,
			RawSHA256:  item.row.RawSHA256,
			Text:       text,
			Truncated:  truncatedView,
			Stale:      item.row.Stale,
		})
		bundle.EvidenceIDs = append(bundle.EvidenceIDs, item.row.ID)
		if item.stale {
			bundle.StaleCount++
		} else if item.fromCache {
			bundle.CachedCount++
		} else if item.fetched {
			bundle.FetchedCount++
		}
		if item.row.Truncated || truncatedView {
			bundle.TruncatedCount++
		}
	}
	if viewTruncated {
		bundle.Warnings = appendWarnUnique(bundle.Warnings, newWarning(f, domain.AutoWarningTruncated, "", "evidence bundle truncated to size cap"))
	}
	rows := make([]domain.AutoEvidence, 0, len(items))
	for _, item := range items {
		rows = append(rows, item.row)
	}
	manifest, err := ComputeEvidenceManifestHash(cveID, kbHash, rows, "", "")
	if err != nil {
		return EvidenceBundle{}, err
	}
	bundle.ManifestHash = manifest
	return bundle, nil
}

// Collect fetches/reuses bounded evidence for one CVE. At least one fresh
// primary (cveorg/nvd) evidence item is required.
func (f *Fetcher) Collect(ctx context.Context, cveID string, opts FetchOptions) (EvidenceBundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return EvidenceBundle{}, err
	}
	if err := f.validateDeps(); err != nil {
		return EvidenceBundle{}, err
	}
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	if !cveIDPattern.MatchString(cveID) {
		return EvidenceBundle{}, fmt.Errorf("%w: invalid cve_id %q", ErrEvidenceInvalid, cveID)
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = DefaultEvidenceTTL
	}
	now := f.now()
	cveData, kbHash, metaWarnings, err := f.loadCVEData(ctx, cveID)
	if err != nil {
		return EvidenceBundle{}, err
	}
	warnings := append([]domain.AutoWarning(nil), metaWarnings...)
	allowlist, err := f.allowlistFor(ctx)
	if err != nil {
		return EvidenceBundle{}, err
	}
	existingRows, err := f.Store.ListAutoEvidenceByCVE(ctx, cveID)
	if err != nil {
		return EvidenceBundle{}, fmt.Errorf("cveauto: list evidence: %w", err)
	}
	rowsByHash := make(map[string]*domain.AutoEvidence, len(existingRows))
	for i := range existingRows {
		row := existingRows[i]
		rowsByHash[row.URLHash] = &row
	}
	completeMarker := !opts.Force && f.hasFreshCompleteMarker(ctx, existingRows, now)
	complete := true
	var items []evidenceItem
	var pending []*evidenceDraft
	aggregateRefs := []string{}
	seenAgg := map[string]bool{}
	fetchMap := map[string]string{}
	freshPrimary := false

	for _, key := range structuredSourceOrder {
		_, _, metaHash, _, _, merr := f.structuredMetaNorm(cveID, key)
		if merr != nil {
			return EvidenceBundle{}, merr
		}
		existing := rowsByHash[metaHash]
		if existing != nil && existing.SourceKey != key {
			existing = nil
		}
		if !opts.Force && existing != nil && isFreshRow(existing, now) {
			if text, lerr := f.loadRowText(ctx, existing); lerr == nil {
				policy, _ := SourcePolicyFor(key)
				item := evidenceItem{
					row:          *existing,
					text:         text,
					freshPrimary: policy.Primary && !existing.Stale,
					fromCache:    true,
				}
				items = append(items, item)
				warnings = appendWarnUnique(warnings, parseWarnings(existing.WarningsJSON)...)
				f.addCachedReferenceProvenance(existing, &aggregateRefs, seenAgg, fetchMap)
				if item.freshPrimary {
					freshPrimary = true
				}
				continue
			}
		}
		if completeMarker && !opts.Force && existing == nil {
			continue
		}
		out, ferr := f.fetchStructuredSource(ctx, cveID, key)
		if ferr != nil {
			if ctx.Err() != nil {
				return EvidenceBundle{}, ctx.Err()
			}
			complete = false
			warn := f.classifyError(key, ferr)
			warnings = appendWarnUnique(warnings, warn)
			if existing != nil {
				if text, lerr := f.loadRowText(ctx, existing); lerr == nil {
					row, rowWarnings, perr := f.persistStaleFallback(ctx, existing, text, key, &warn, now)
					if perr != nil {
						return EvidenceBundle{}, perr
					}
					items = append(items, evidenceItem{row: row, text: text, stale: true})
					warnings = appendWarnUnique(warnings, rowWarnings...)
					f.addCachedReferenceProvenance(existing, &aggregateRefs, seenAgg, fetchMap)
				}
			}
			if key == SourceNVD && !freshPrimary {
				complete = false
				break
			}
			continue
		}
		if out.stale {
			complete = false
		}
		warnings = appendWarnUnique(warnings, out.warnings...)
		if key == SourceCVEOrg || key == SourceNVD || key == SourceGHSA {
			stored, norms, refWarnings := f.processReferenceList(out.render.references, out.render.exploitRefs)
			warnings = appendWarnUnique(warnings, refWarnings...)
			for _, display := range stored {
				addReferenceAggregate(display, "", &aggregateRefs, seenAgg, fetchMap)
			}
			for _, norm := range norms {
				addReferenceAggregate(norm.displayURL, norm.fetchURL, &aggregateRefs, seenAgg, fetchMap)
			}
		}
		if !out.hasData {
			if !out.stale {
				// Source succeeded with no record for this CVE.
			}
			if key == SourceNVD && !freshPrimary {
				complete = false
				break
			}
			continue
		}
		draft, derr := f.draftFromStructured(cveID, key, out, existing)
		if derr != nil {
			return EvidenceBundle{}, derr
		}
		pending = append(pending, draft)
		if draft.primary && draft.fresh && !draft.stale {
			freshPrimary = true
		}
		if key == SourceNVD && !freshPrimary {
			complete = false
			break
		}
	}
	if ctx.Err() != nil {
		return EvidenceBundle{}, ctx.Err()
	}
	// Persist pending structured drafts, respecting the source/evidence cap.
	maxSources := f.maxSources()
	provRefs := limitStoredReferences(aggregateRefs)
	for _, draft := range pending {
		if len(items) >= maxSources {
			warnings = appendWarnUnique(warnings, newWarning(f, domain.AutoWarningTooLarge, draft.sourceKey, "evidence source cap reached"))
			complete = false
			continue
		}
		policy, _ := SourcePolicyFor(draft.sourceKey)
		draft.provenance = evidenceProvenance{
			Source:             "cve_auto",
			PolicyVersion:      EvidencePolicyVersion,
			Adapter:            policy.Adapter,
			CollectionComplete: complete,
			References:         provRefs,
		}
		row, perr := f.persistDraft(ctx, cveID, draft, ttl, now)
		if perr != nil {
			return EvidenceBundle{}, perr
		}
		item := evidenceItem{
			row:          row,
			text:         draft.text,
			freshPrimary: draft.primary && draft.fresh && !draft.stale,
			fetched:      !draft.stale,
			stale:        draft.stale,
		}
		items = append(items, item)
		warnings = appendWarnUnique(warnings, draft.warnings...)
		if item.freshPrimary {
			freshPrimary = true
		}
	}
	freshPrimary = false
	for _, item := range items {
		if (item.row.SourceKey == SourceCVEOrg || item.row.SourceKey == SourceNVD) && !item.row.Stale {
			freshPrimary = true
			break
		}
	}
	if !freshPrimary {
		bundle, berr := f.buildBundle(cveID, cveData, kbHash, items, warnings, now)
		if berr != nil {
			return EvidenceBundle{}, berr
		}
		return bundle, fmt.Errorf("%w: no fresh primary evidence for %s", ErrPrimarySourceUnavailable, cveID)
	}
	if complete && !completeMarker {
		if err := f.refreshCollectionMarker(ctx, items, aggregateRefs, now); err != nil {
			return EvidenceBundle{}, err
		}
	}

	var verr error
	items, warnings, verr = f.processVendorCandidates(ctx, cveID, opts, allowlist, rowsByHash, aggregateRefs, fetchMap, items, warnings, now, ttl, maxSources, f.maxVendor())
	if verr != nil {
		return EvidenceBundle{}, verr
	}
	return f.buildBundle(cveID, cveData, kbHash, items, warnings, now)
}

// CollectBatch prefetches evidence for up to 50 CVEs. It reuses fresh cache
// first, groups EPSS/KEV into one call per batch, isolates per-CVE failures and
// defers remaining CVEs on NVD quota errors. It writes evidence/artifacts only.
func (f *Fetcher) CollectBatch(ctx context.Context, cveIDs []string, opts FetchOptions) (BatchFetchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	result := BatchFetchResult{Ready: []string{}, Blocked: []string{}, Deferred: []DeferredCVE{}, Warnings: []domain.AutoWarning{}}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := f.validateDeps(); err != nil {
		return result, err
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = DefaultEvidenceTTL
	}
	now := f.now()
	allowlist, err := f.allowlistFor(ctx)
	if err != nil {
		return result, err
	}
	// Dedupe and cap batch input at 50.
	ids := make([]string, 0, maxBatchCVEs)
	seenIDs := map[string]bool{}
	for _, raw := range cveIDs {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id == "" || seenIDs[id] {
			continue
		}
		if !cveIDPattern.MatchString(id) {
			result.Blocked = append(result.Blocked, id)
			result.Warnings = appendWarnUnique(result.Warnings, newWarning(f, domain.AutoWarningBlocked, "", "invalid cve_id in batch"))
			continue
		}
		if len(ids) >= maxBatchCVEs {
			result.Warnings = appendWarnUnique(result.Warnings, newWarning(f, domain.AutoWarningTooLarge, "", "batch input capped at 50 CVEs"))
			break
		}
		seenIDs[id] = true
		ids = append(ids, id)
	}

	type batchState struct {
		cveID          string
		rows           []domain.AutoEvidence
		rowsByHash     map[string]*domain.AutoEvidence
		needs          bool
		completeMarker bool
		epssNeeded     bool
		kevNeeded      bool
	}
	states := make([]*batchState, 0, len(ids))
	epssNeedIDs := []string{}
	kevNeededAny := false
	for _, id := range ids {
		exists, kerr := f.kbEntryExists(ctx, id)
		if kerr != nil {
			return result, fmt.Errorf("cveauto: check KB entry: %w", kerr)
		}
		if !exists {
			result.Blocked = append(result.Blocked, id)
			result.Warnings = appendWarnUnique(result.Warnings, newWarning(f, domain.AutoWarningBlocked, "", "KB CVE entry not found"))
			continue
		}
		rows, rerr := f.Store.ListAutoEvidenceByCVE(ctx, id)
		if rerr != nil {
			return result, fmt.Errorf("cveauto: list evidence: %w", rerr)
		}
		byHash := make(map[string]*domain.AutoEvidence, len(rows))
		for i := range rows {
			row := rows[i]
			byHash[row.URLHash] = &row
		}
		completeMarker := !opts.Force && f.hasFreshCompleteMarker(ctx, rows, now)
		needs := opts.Force || !completeMarker
		st := &batchState{cveID: id, rows: rows, rowsByHash: byHash, needs: needs, completeMarker: completeMarker}
		if needs {
			_, _, epssHash, _, _, merr := f.structuredMetaNorm(id, SourceEPSS)
			if merr != nil {
				return result, merr
			}
			existing := byHash[epssHash]
			if opts.Force || existing == nil || !isFreshRow(existing, now) {
				st.epssNeeded = true
				epssNeedIDs = append(epssNeedIDs, id)
			} else if _, lerr := f.loadRowText(ctx, existing); lerr != nil {
				st.epssNeeded = true
				epssNeedIDs = append(epssNeedIDs, id)
			}
			_, _, kevHash, _, _, merr := f.structuredMetaNorm(id, SourceKEV)
			if merr != nil {
				return result, merr
			}
			existing = byHash[kevHash]
			if opts.Force || existing == nil || !isFreshRow(existing, now) {
				st.kevNeeded = true
				kevNeededAny = true
			} else if _, lerr := f.loadRowText(ctx, existing); lerr != nil {
				st.kevNeeded = true
				kevNeededAny = true
			}
		}
		states = append(states, st)
	}

	// Grouped optional batch calls: one EPSSBatch (<=50 IDs, under its 100-ID
	// limit) and one KEVCatalog per batch.
	var epssEntries []intel.EPSSEntry
	var epssStale bool
	var epssErr error
	if len(epssNeedIDs) > 0 {
		epssEntries, epssStale, epssErr = f.fetchEPSS(ctx, epssNeedIDs)
		if epssErr != nil {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			result.Warnings = appendWarnUnique(result.Warnings, f.classifyError(SourceEPSS, epssErr))
		} else if epssStale {
			result.Warnings = appendWarnUnique(result.Warnings, newWarning(f, domain.AutoWarningStaleCacheFallback, SourceEPSS, "upstream intel cache returned stale record"))
		}
	}
	var kevEntries []intel.KEVEntry
	var kevStale bool
	var kevErr error
	if kevNeededAny {
		kevEntries, kevStale, kevErr = f.fetchKEV(ctx)
		if kevErr != nil {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			result.Warnings = appendWarnUnique(result.Warnings, f.classifyError(SourceKEV, kevErr))
		} else if kevStale {
			result.Warnings = appendWarnUnique(result.Warnings, newWarning(f, domain.AutoWarningStaleCacheFallback, SourceKEV, "upstream intel cache returned stale record"))
		}
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}

	maxSources := f.maxSources()
	maxVendor := f.maxVendor()
	deferredActive := false
	var deferredRetry time.Duration
	persistStructuredDrafts := func(cveID string, drafts []*evidenceDraft, complete bool, aggregateRefs []string, items *[]evidenceItem, warnings *[]domain.AutoWarning) error {
		provRefs := limitStoredReferences(aggregateRefs)
		for _, draft := range drafts {
			if len(*items) >= maxSources {
				*warnings = appendWarnUnique(*warnings, newWarning(f, domain.AutoWarningTooLarge, draft.sourceKey, "evidence source cap reached"))
				continue
			}
			policy, _ := SourcePolicyFor(draft.sourceKey)
			draft.provenance = evidenceProvenance{
				Source:             "cve_auto",
				PolicyVersion:      EvidencePolicyVersion,
				Adapter:            policy.Adapter,
				CollectionComplete: complete,
				References:         provRefs,
			}
			row, perr := f.persistDraft(ctx, cveID, draft, ttl, now)
			if perr != nil {
				return perr
			}
			*items = append(*items, evidenceItem{
				row:          row,
				text:         draft.text,
				freshPrimary: draft.primary && draft.fresh && !draft.stale,
				fetched:      !draft.stale,
				stale:        draft.stale,
			})
			*warnings = appendWarnUnique(*warnings, draft.warnings...)
		}
		return nil
	}

	for _, st := range states {
		cveID := st.cveID
		if !st.needs {
			result.Ready = append(result.Ready, cveID)
			continue
		}
		if deferredActive {
			result.Deferred = append(result.Deferred, DeferredCVE{CVEID: cveID, ReasonCode: domain.AutoWarningSourceQuotaDeferred, RetryAfter: deferredRetry})
			continue
		}
		// If forced, cached evidence is bypassed; existingByHash still used for
		// stale fallback/id preservation.
		items := []evidenceItem{}
		pending := []*evidenceDraft{}
		cveWarnings := []domain.AutoWarning{}
		aggregateRefs := []string{}
		seenAgg := map[string]bool{}
		fetchMap := map[string]string{}
		okSources := map[string]bool{}
		anyStale := false
		freshPrimary := false
		quotaHit := false
		var quotaRetry time.Duration

		for _, key := range structuredSourceOrder {
			_, _, metaHash, _, _, merr := f.structuredMetaNorm(cveID, key)
			if merr != nil {
				return result, merr
			}
			existing := st.rowsByHash[metaHash]
			if existing != nil && existing.SourceKey != key {
				existing = nil
			}
			if !opts.Force && existing != nil && isFreshRow(existing, now) {
				if text, lerr := f.loadRowText(ctx, existing); lerr == nil {
					policy, _ := SourcePolicyFor(key)
					item := evidenceItem{row: *existing, text: text, freshPrimary: policy.Primary && !existing.Stale, fromCache: true}
					items = append(items, item)
					cveWarnings = appendWarnUnique(cveWarnings, parseWarnings(existing.WarningsJSON)...)
					f.addCachedReferenceProvenance(existing, &aggregateRefs, seenAgg, fetchMap)
					okSources[key] = true
					if item.freshPrimary {
						freshPrimary = true
					}
					continue
				}
			}
			if st.completeMarker && !opts.Force && existing == nil {
				okSources[key] = true
				continue
			}
			var out structuredFetchOutcome
			var ferr error
			switch key {
			case SourceCVEOrg:
				out, ferr = f.fetchStructuredSource(ctx, cveID, key)
			case SourceNVD:
				out, ferr = f.fetchStructuredSource(ctx, cveID, key)
			case SourceGHSA:
				out, ferr = f.fetchStructuredSource(ctx, cveID, key)
			case SourceKEV:
				if st.kevNeeded {
					if kevErr != nil {
						ferr = kevErr
					} else {
						r, ws := renderKEV(cveID, kevEntries, kevStale)
						out = structuredFetchOutcome{render: r, hasData: r.recordCount > 0, stale: kevStale, warnings: ws}
					}
				} else if existing != nil {
					if text, lerr := f.loadRowText(ctx, existing); lerr == nil {
						item := evidenceItem{row: *existing, text: text, fromCache: true}
						items = append(items, item)
						cveWarnings = appendWarnUnique(cveWarnings, parseWarnings(existing.WarningsJSON)...)
						okSources[key] = true
						continue
					}
					out, ferr = f.fetchStructuredSource(ctx, cveID, key)
				} else {
					out, ferr = f.fetchStructuredSource(ctx, cveID, key)
				}
			case SourceEPSS:
				if st.epssNeeded {
					if epssErr != nil {
						ferr = epssErr
					} else {
						r, ws := renderEPSS(cveID, epssEntries, epssStale)
						out = structuredFetchOutcome{render: r, hasData: r.recordCount > 0, stale: epssStale, warnings: ws}
					}
				} else if existing != nil {
					if text, lerr := f.loadRowText(ctx, existing); lerr == nil {
						item := evidenceItem{row: *existing, text: text, fromCache: true}
						items = append(items, item)
						cveWarnings = appendWarnUnique(cveWarnings, parseWarnings(existing.WarningsJSON)...)
						okSources[key] = true
						continue
					}
					out, ferr = f.fetchStructuredSource(ctx, cveID, key)
				} else {
					out, ferr = f.fetchStructuredSource(ctx, cveID, key)
				}
			}
			if ferr != nil {
				if ctx.Err() != nil {
					return result, ctx.Err()
				}
				var qerr *intel.QuotaError
				if key == SourceNVD && errors.As(ferr, &qerr) {
					quotaHit = true
					quotaRetry = qerr.RetryAfter
					break
				}
				warn := f.classifyError(key, ferr)
				cveWarnings = appendWarnUnique(cveWarnings, warn)
				if existing != nil {
					if text, lerr := f.loadRowText(ctx, existing); lerr == nil {
						row, rowWarnings, perr := f.persistStaleFallback(ctx, existing, text, key, &warn, now)
						if perr != nil {
							return result, perr
						}
						items = append(items, evidenceItem{row: row, text: text, stale: true})
						cveWarnings = appendWarnUnique(cveWarnings, rowWarnings...)
						anyStale = true
						f.addCachedReferenceProvenance(existing, &aggregateRefs, seenAgg, fetchMap)
					}
				}
				okSources[key] = false
				if key == SourceNVD && !freshPrimary {
					break
				}
				continue
			}
			okSources[key] = true
			if out.stale {
				anyStale = true
			}
			cveWarnings = appendWarnUnique(cveWarnings, out.warnings...)
			if key == SourceCVEOrg || key == SourceNVD || key == SourceGHSA {
				stored, norms, refWarnings := f.processReferenceList(out.render.references, out.render.exploitRefs)
				cveWarnings = appendWarnUnique(cveWarnings, refWarnings...)
				for _, display := range stored {
					addReferenceAggregate(display, "", &aggregateRefs, seenAgg, fetchMap)
				}
				for _, norm := range norms {
					addReferenceAggregate(norm.displayURL, norm.fetchURL, &aggregateRefs, seenAgg, fetchMap)
				}
			}
			if !out.hasData {
				if key == SourceNVD && !freshPrimary {
					okSources[key] = false
					break
				}
				continue
			}
			draft, derr := f.draftFromStructured(cveID, key, out, existing)
			if derr != nil {
				return result, derr
			}
			pending = append(pending, draft)
			if draft.primary && draft.fresh && !draft.stale {
				freshPrimary = true
			}
			if key == SourceNVD && !freshPrimary {
				break
			}
		}
		if quotaHit {
			deferredActive = true
			deferredRetry = quotaRetry
			result.Deferred = append(result.Deferred, DeferredCVE{CVEID: cveID, ReasonCode: domain.AutoWarningSourceQuotaDeferred, RetryAfter: quotaRetry})
			result.Warnings = appendWarnUnique(result.Warnings, newWarning(f, domain.AutoWarningSourceQuotaDeferred, SourceNVD, "NVD quota exhausted; remaining CVEs deferred"))
			// Do not persist partial drafts for a deferred CVE.
			continue
		}
		complete := !anyStale
		for _, key := range structuredSourceOrder {
			if !okSources[key] {
				complete = false
				break
			}
		}
		if err := persistStructuredDrafts(cveID, pending, complete, aggregateRefs, &items, &cveWarnings); err != nil {
			return result, err
		}
		// Recompute fresh primary from persisted/cached items after caps.
		freshPrimary = false
		for _, item := range items {
			if item.row.SourceKey == SourceCVEOrg || item.row.SourceKey == SourceNVD {
				if !item.row.Stale {
					freshPrimary = true
					break
				}
			}
		}
		if !freshPrimary {
			result.Blocked = append(result.Blocked, cveID)
			result.Warnings = appendWarnUnique(result.Warnings, cveWarnings...)
			continue
		}
		if complete && !st.completeMarker {
			if err := f.refreshCollectionMarker(ctx, items, aggregateRefs, now); err != nil {
				return result, err
			}
		}
		var verr error
		items, cveWarnings, verr = f.processVendorCandidates(ctx, cveID, opts, allowlist, st.rowsByHash, aggregateRefs, fetchMap, items, cveWarnings, now, ttl, maxSources, maxVendor)
		if verr != nil {
			return result, verr
		}
		result.Warnings = appendWarnUnique(result.Warnings, cveWarnings...)
		result.Ready = append(result.Ready, cveID)
	}
	return result, nil
}

// PurgeExpiredEvidence snapshots expired evidence artifact IDs, deletes the
// expired evidence rows in one transaction, then calls
// artifacts.DeleteIfUnreferenced for each artifact ID. Shared artifact metadata
// and physical blobs referenced elsewhere are retained by ownership checks.
func (f *Fetcher) PurgeExpiredEvidence(ctx context.Context, now time.Time, limit int) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if f == nil || f.Store == nil || f.Artifacts == nil {
		return 0, fmt.Errorf("%w: purge requires store and artifacts", ErrEvidenceInvalid)
	}
	if now.IsZero() {
		return 0, fmt.Errorf("%w: purge time required", ErrEvidenceInvalid)
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	nowStr := now.UTC().Format(evidenceTimeLayout)
	deleted := 0
	artifactIDs := []string{}
	err := f.Store.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		rows, err := conn.QueryContext(ctx, `SELECT id, artifact_id FROM cve_auto_evidence
			WHERE expires_at<>'' AND expires_at<=? ORDER BY expires_at, id LIMIT ?`, nowStr, limit)
		if err != nil {
			return err
		}
		ids := []string{}
		seenArtifacts := map[string]bool{}
		for rows.Next() {
			var id, artifactID string
			if err := rows.Scan(&id, &artifactID); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
			if artifactID != "" && !seenArtifacts[artifactID] {
				seenArtifacts[artifactID] = true
				artifactIDs = append(artifactIDs, artifactID)
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := conn.ExecContext(ctx, `DELETE FROM cve_auto_evidence WHERE id=?`, id); err != nil {
				return err
			}
		}
		deleted = len(ids)
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, artifactID := range artifactIDs {
		var remaining int
		if err := f.Store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM cve_auto_evidence WHERE artifact_id=?`, artifactID).Scan(&remaining); err != nil {
			return deleted, err
		}
		if remaining > 0 {
			continue
		}
		if _, err := f.Artifacts.DeleteIfUnreferenced(ctx, artifactID); err != nil {
			return deleted, err
		}
	}
	return deleted, nil
}

type manifestEvidence struct {
	SourceKey  string `json:"source_key"`
	URLHash    string `json:"url_hash"`
	URL        string `json:"url"`
	RawSHA256  string `json:"raw_sha256"`
	TextSHA256 string `json:"text_sha256"`
	Truncated  bool   `json:"truncated"`
}

type evidenceManifest struct {
	CVEID                 string             `json:"cve_id"`
	KBEntryHash           string             `json:"kb_entry_hash"`
	Evidence              []manifestEvidence `json:"evidence"`
	TechniqueCatalogHash  string             `json:"technique_catalog_hash"`
	ProbeToolsHash        string             `json:"probe_tools_hash"`
	EvidencePolicyVersion string             `json:"evidence_policy_version"`
}

// ComputeEvidenceManifestHash returns the deterministic canonical JSON hash
// over CVE/KB content, sorted evidence content hashes and catalog/policy
// versions. Warnings, timestamps and stale flags are excluded.
func ComputeEvidenceManifestHash(cveID, kbEntryHash string, evidence []domain.AutoEvidence, techniqueCatalogHash, probeToolsHash string) (string, error) {
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	if !cveIDPattern.MatchString(cveID) {
		return "", fmt.Errorf("%w: cve_id required for manifest hash", ErrEvidenceInvalid)
	}
	list := make([]manifestEvidence, 0, len(evidence))
	for _, e := range evidence {
		list = append(list, manifestEvidence{
			SourceKey:  e.SourceKey,
			URLHash:    e.URLHash,
			URL:        e.URL,
			RawSHA256:  e.RawSHA256,
			TextSHA256: e.TextSHA256,
			Truncated:  e.Truncated,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].SourceKey != list[j].SourceKey {
			return list[i].SourceKey < list[j].SourceKey
		}
		if list[i].URLHash != list[j].URLHash {
			return list[i].URLHash < list[j].URLHash
		}
		if list[i].URL != list[j].URL {
			return list[i].URL < list[j].URL
		}
		if list[i].RawSHA256 != list[j].RawSHA256 {
			return list[i].RawSHA256 < list[j].RawSHA256
		}
		if list[i].TextSHA256 != list[j].TextSHA256 {
			return list[i].TextSHA256 < list[j].TextSHA256
		}
		return !list[i].Truncated && list[j].Truncated
	})
	payload := evidenceManifest{
		CVEID:                 cveID,
		KBEntryHash:           kbEntryHash,
		Evidence:              list,
		TechniqueCatalogHash:  techniqueCatalogHash,
		ProbeToolsHash:        probeToolsHash,
		EvidencePolicyVersion: EvidencePolicyVersion,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("%w: encode manifest: %v", ErrEvidenceInvalid, err)
	}
	return sha256HexBytes(raw), nil
}
