package detection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/curator"
	"pwnix/internal/domain"
)

// ManifestFileName is the bounded JSON report IngestSigmaDir writes next to the
// Sigma packs directory. Per-rule path/SHA-256 provenance does not fit the U2
// pack envelope, so it is recorded here, never in a KB table.
const ManifestFileName = "sigma-ingest-manifest.json"

// maxPackContentBytes keeps one generated pack comfortably under the U2 2 MiB
// envelope cap once JSON overhead is added.
const maxPackContentBytes = 1536 * 1024

// Ingest-entry status values.
const (
	StatusIngested         = "ingested"
	StatusUnknownTechnique = "skipped_unknown_technique"
	StatusUnsupported      = "skipped_unsupported"
	StatusSecretLike       = "skipped_secret_like"
	StatusBadContent       = "skipped_bad_content"
	StatusInvalid          = "skipped_invalid"
	StatusIngestFailed     = "ingest_failed"
)

// PackMeta is the operator-supplied provenance for one Sigma pack source.
type PackMeta struct {
	PackID      string
	Name        string
	Version     string
	License     string
	LicenseNote string
	SourceURL   string
	Commit      string
	FetchedAt   time.Time
}

// IngestManifestEntry records the outcome for one source Sigma rule.
type IngestManifestEntry struct {
	RuleID       string   `json:"rule_id"`
	Path         string   `json:"path,omitempty"`
	SHA256       string   `json:"sha256"`
	TechniqueIDs []string `json:"technique_ids,omitempty"`
	PackID       string   `json:"pack_id,omitempty"`
	Status       string   `json:"status"`
}

// IngestManifest is the bounded JSON report describing a Sigma ingest run.
type IngestManifest struct {
	PackIDs                 []string              `json:"pack_ids"`
	Commit                  string                `json:"commit,omitempty"`
	Rules                   int                   `json:"rules"`
	DetectionRules          int                   `json:"detection_rules"`
	Packs                   int                   `json:"packs"`
	SkippedUnsupported      int                   `json:"skipped_unsupported"`
	SkippedUnknownTechnique int                   `json:"skipped_unknown_technique"`
	SkippedSecretLike       int                   `json:"skipped_secret_like"`
	SkippedBadContent       int                   `json:"skipped_bad_content"`
	SkippedInvalid          int                   `json:"skipped_invalid"`
	IngestFailed            int                   `json:"ingest_failed"`
	Entries                 []IngestManifestEntry `json:"entries"`
}

// IngestResult is the Sigma-ingestion result. It is deliberately distinct from
// the Task 11 coverage Result type so both compile in the same package.
type IngestResult struct {
	Manifest     IngestManifest
	Created      int
	Updated      int
	Skipped      int
	ManifestPath string
}

// Ingester is the subset of curator.OfflinePackStore the ingester needs.
type Ingester interface {
	IngestPack(ctx context.Context, source string, data []byte) (curator.PackIngestResult, error)
}

var (
	packIDInvalid   = regexp.MustCompile(`[^a-z0-9._-]+`)
	versionAllowed  = regexp.MustCompile(`^[0-9][A-Za-z0-9._-]{0,31}$`)
	secretLikeRules = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|client_secret)\s*[:=]\s*\S+`),
		regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
		regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
		regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}\b`),
	}
)

// pendingRule is one rule accepted for ingestion, with its detection-rule
// entries and the index of its manifest entry.
type pendingRule struct {
	entryIdx int
	drs      []curator.KBPackDetectionRule
	bytes    int
}

// ToKBPack converts parsed Sigma rules into one or more U2 KB pack envelopes
// (JSON bytes) plus a manifest. One detection-rule entry is emitted per
// (rule, known-technique) pair; a rule with several ATT&CK tags yields several
// entries. Rules whose only tags are unknown techniques, that the bounded
// matcher cannot evaluate, whose content trips the KB secret floor, or whose
// content carries characters the KB envelope rejects are counted and skipped
// individually, never ingested, so no single bad rule can poison a pack. A
// rule's detection-rule entries are never split across packs, so each rule maps
// to exactly one pack; packs hold at most 200 rules and stay under the envelope
// byte budget. The detection-rule name embeds the rule id so distinct SigmaHQ
// rules that share a title never collide on the curator's
// (technique_id, source, name) uniqueness key.
func ToKBPack(rules []Rule, meta PackMeta, knownTechniques map[string]bool) ([][]byte, IngestManifest, error) {
	basePackID := sanitizePackID(meta.PackID)
	if basePackID == "" {
		return nil, IngestManifest{}, fmt.Errorf("%w: pack_id is required", curator.ErrInvalidPack)
	}
	version := sanitizeVersion(meta.Version)
	name := meta.Name
	if strings.TrimSpace(name) == "" {
		name = basePackID
	}
	license := meta.License
	if strings.TrimSpace(license) == "" {
		license = "see license_note"
	}

	prov := curator.KBPackProvenance{
		Source:        "sigma",
		SourceURL:     strings.TrimSpace(meta.SourceURL),
		SourceVersion: strings.TrimSpace(meta.Commit),
	}
	if !meta.FetchedAt.IsZero() {
		prov.FetchedAt = meta.FetchedAt.UTC().Format(time.RFC3339)
	}

	manifest := IngestManifest{Commit: strings.TrimSpace(meta.Commit), Rules: len(rules)}

	// Classification pass: decide each rule's fate and build its entries.
	var pend []pendingRule
	for _, rule := range rules {
		entry := IngestManifestEntry{RuleID: rule.ID, SHA256: rule.SHA256}

		ids, err := AttackTechniqueIDs(rule)
		if err != nil {
			entry.Status = StatusInvalid
			manifest.SkippedInvalid++
			manifest.Entries = append(manifest.Entries, entry)
			continue
		}
		known := filterKnown(ids, knownTechniques)
		if len(known) == 0 {
			entry.Status = StatusUnknownTechnique
			manifest.SkippedUnknownTechnique++
			manifest.Entries = append(manifest.Entries, entry)
			continue
		}
		entry.TechniqueIDs = known

		if err := Supported(rule); err != nil {
			entry.Status = StatusUnsupported
			manifest.SkippedUnsupported++
			manifest.Entries = append(manifest.Entries, entry)
			continue
		}
		content := string(rule.RawYAML)
		if looksSecretLike(content) {
			entry.Status = StatusSecretLike
			manifest.SkippedSecretLike++
			manifest.Entries = append(manifest.Entries, entry)
			continue
		}
		if !contentIngestable(content) {
			// Characters the U2 envelope rejects (control chars / invalid UTF-8)
			// would otherwise fail the whole pack at ingest time.
			entry.Status = StatusBadContent
			manifest.SkippedBadContent++
			manifest.Entries = append(manifest.Entries, entry)
			continue
		}

		ruleName := uniqueRuleName(rule.Title, rule.ID)
		var drs []curator.KBPackDetectionRule
		b := 0
		for _, id := range known {
			dr := curator.KBPackDetectionRule{
				TechniqueID: id,
				Source:      "sigma",
				Name:        ruleName,
				Description: truncate(rule.ID, 4096),
				Content:     content,
			}
			drs = append(drs, dr)
			b += len(dr.Content) + len(dr.Name) + len(dr.Description) + 256
		}
		entry.Status = StatusIngested // tentative; reconciled after ingest
		idx := len(manifest.Entries)
		manifest.Entries = append(manifest.Entries, entry)
		pend = append(pend, pendingRule{entryIdx: idx, drs: drs, bytes: b})
	}

	// Packing pass: chunk accepted rules into envelopes without splitting a rule.
	var (
		packs       [][]byte
		cur         []curator.KBPackDetectionRule
		curBytes    int
		curEntryIdx []int
		packIndex   int
	)
	flush := func() error {
		if len(cur) == 0 {
			return nil
		}
		packIndex++
		pid := fmt.Sprintf("%s-%03d", basePackID, packIndex)
		if len(pid) > 128 {
			pid = pid[:128]
		}
		pack := curator.KBPack{
			FormatVersion:  curator.KBPackFormatVersion,
			PackID:         pid,
			Name:           truncate(fmt.Sprintf("%s (part %d)", name, packIndex), 256),
			Version:        version,
			License:        truncate(license, 256),
			LicenseNote:    truncate(meta.LicenseNote, 1024),
			Trust:          string(domain.PlaybookTrustUntrusted),
			Provenance:     prov,
			DetectionRules: cur,
		}
		raw, err := json.Marshal(pack)
		if err != nil {
			return fmt.Errorf("marshal pack %s: %w", pid, err)
		}
		packs = append(packs, raw)
		manifest.PackIDs = append(manifest.PackIDs, pid)
		for _, ei := range curEntryIdx {
			manifest.Entries[ei].PackID = pid
		}
		cur = nil
		curBytes = 0
		curEntryIdx = nil
		return nil
	}

	for _, p := range pend {
		if len(cur) > 0 && (len(cur)+len(p.drs) > curator.MaxDetectionRulesPerPack || curBytes+p.bytes > maxPackContentBytes) {
			if err := flush(); err != nil {
				return nil, IngestManifest{}, err
			}
		}
		cur = append(cur, p.drs...)
		curBytes += p.bytes
		curEntryIdx = append(curEntryIdx, p.entryIdx)
		manifest.DetectionRules += len(p.drs)
	}
	if err := flush(); err != nil {
		return nil, IngestManifest{}, err
	}
	manifest.Packs = len(packs)
	return packs, manifest, nil
}

// IngestSigmaDir parses every `.yml`/`.yaml` file under dir, converts the valid
// rules to KB packs, ingests each pack through the supplied Ingester, reconciles
// the manifest with the real ingest outcome (a pack the store rejects has its
// rules re-marked ingest_failed and excluded from the detection-rule count),
// writes the bounded manifest next to the packs, and returns the aggregated
// result.
func IngestSigmaDir(ctx context.Context, ing Ingester, dir string, meta PackMeta, knownTechniques map[string]bool) (IngestResult, error) {
	if ing == nil {
		return IngestResult{}, errors.New("detection: nil ingester")
	}
	if strings.TrimSpace(dir) == "" {
		return IngestResult{}, errors.New("detection: sigma packs dir is empty")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return IngestResult{}, fmt.Errorf("abs sigma dir: %w", err)
	}

	var (
		rules     []Rule
		pathBySHA = map[string]string{}
		invalid   []IngestManifestEntry
	)
	walkErr := filepath.WalkDir(abs, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yml" && ext != ".yaml" {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		rule, perr := ParseSigma(data)
		rel, _ := filepath.Rel(abs, path)
		if perr != nil {
			invalid = append(invalid, IngestManifestEntry{Path: rel, Status: StatusInvalid})
			return nil
		}
		pathBySHA[rule.SHA256] = rel
		rules = append(rules, rule)
		return nil
	})
	if walkErr != nil {
		return IngestResult{}, fmt.Errorf("walk sigma dir: %w", walkErr)
	}

	sort.Slice(rules, func(i, j int) bool { return rules[i].SHA256 < rules[j].SHA256 })

	packs, manifest, err := ToKBPack(rules, meta, knownTechniques)
	if err != nil {
		return IngestResult{}, err
	}
	for i := range manifest.Entries {
		if p, ok := pathBySHA[manifest.Entries[i].SHA256]; ok {
			manifest.Entries[i].Path = p
		}
	}
	for _, e := range invalid {
		manifest.SkippedInvalid++
		manifest.Entries = append(manifest.Entries, e)
	}

	result := IngestResult{}
	failedPacks := map[string]bool{}
	for i, pack := range packs {
		res, ierr := ing.IngestPack(ctx, "sigma:"+meta.PackID, pack)
		if ierr != nil {
			if i < len(manifest.PackIDs) {
				failedPacks[manifest.PackIDs[i]] = true
			}
			continue
		}
		result.Created += res.DetectionRules.Created
		result.Updated += res.DetectionRules.Updated
		result.Skipped += res.DetectionRules.Skipped
	}

	// Reconcile the manifest so it never claims rules landed that did not.
	if len(failedPacks) > 0 {
		for i := range manifest.Entries {
			e := &manifest.Entries[i]
			if e.PackID != "" && failedPacks[e.PackID] {
				e.Status = StatusIngestFailed
				manifest.DetectionRules -= len(e.TechniqueIDs)
				manifest.IngestFailed++
			}
		}
		manifest.Packs = len(packs) - len(failedPacks)
	}

	manifestPath := filepath.Join(abs, ManifestFileName)
	if err := writeManifest(manifestPath, manifest); err != nil {
		return IngestResult{}, err
	}
	result.Manifest = manifest
	result.ManifestPath = manifestPath
	return result, nil
}

func writeManifest(path string, m IngestManifest) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal manifest: %w", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	return nil
}

func filterKnown(ids []string, known map[string]bool) []string {
	if len(known) == 0 {
		return nil
	}
	var out []string
	for _, id := range ids {
		if known[id] {
			out = append(out, id)
		}
	}
	return out
}

func looksSecretLike(s string) bool {
	for _, re := range secretLikeRules {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// contentIngestable reports whether content passes the U2 envelope's text rules
// (valid UTF-8, no control characters other than \n\r\t and no 0x7f). A rule
// that fails this is skipped individually rather than failing its whole pack.
func contentIngestable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') {
			return false
		}
	}
	return true
}

// uniqueRuleName embeds the rule id so two SigmaHQ rules that share a title do
// not collide on the curator's (technique_id, source, name) key.
func uniqueRuleName(title, id string) string {
	title = strings.TrimSpace(title)
	id = strings.TrimSpace(id)
	name := truncate(title, 470)
	if id == "" {
		return name
	}
	return name + " [" + truncate(id, 38) + "]"
}

func sanitizePackID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = packIDInvalid.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-._")
	if s == "" {
		return ""
	}
	if !(s[0] >= 'a' && s[0] <= 'z' || s[0] >= '0' && s[0] <= '9') {
		s = "s" + s
	}
	if len(s) > 120 {
		s = strings.Trim(s[:120], "-._")
	}
	return s
}

func sanitizeVersion(s string) string {
	s = strings.TrimSpace(s)
	if versionAllowed.MatchString(s) {
		return s
	}
	cleaned := strings.Map(func(r rune) rune {
		switch {
		case r >= '0' && r <= '9', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r == '.', r == '_', r == '-':
			return r
		default:
			return -1
		}
	}, s)
	cleaned = "1" + strings.TrimLeft(cleaned, ".-_")
	if len(cleaned) > 32 {
		cleaned = cleaned[:32]
	}
	if versionAllowed.MatchString(cleaned) {
		return cleaned
	}
	return "1"
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}
