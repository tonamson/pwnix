package curator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"rtresearch/internal/domain"
	"rtresearch/internal/playbooks"
	"rtresearch/internal/store"
)

// Offline KB pack ingest: operator-supplied, strict-JSON APT TTP/detection/
// playbook packs. Packs are read only from a configured local directory (no
// network fetch), validated in full before writes, and never downgrade verified
// KB content or operator-enabled playbooks.

const (
	// KBMaxPackBytes caps one pack document (2 MiB).
	KBMaxPackBytes = 2 << 20
	// KBPackFormatVersion is the only supported pack schema version.
	KBPackFormatVersion = 1
	// Count caps per pack.
	MaxTTPsPerPack           = 500
	MaxDetectionRulesPerPack = 200
	MaxPlaybooksPerPack      = 50
	// AuditKBPackIngested is the audit event kind written after ingest.
	AuditKBPackIngested = "kb_pack_ingested"
)

var (
	// ErrNoPackDir means the configured KB pack directory is missing/empty.
	ErrNoPackDir = errors.New("curator: kb pack directory is not configured")
	// ErrPackTooLarge maps to HTTP 413 at the API boundary.
	ErrPackTooLarge = errors.New("curator: kb pack exceeds the size limit")
	// ErrInvalidPack covers schema, validation and secret-literal rejection.
	ErrInvalidPack = errors.New("curator: invalid kb pack")

	kbPackIDPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	kbPackVerPattern   = regexp.MustCompile(`^[0-9][A-Za-z0-9._-]{0,31}$`)
	kbPackFilePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}\.json$`)
	kbPackSecret       = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|client_secret)\s*[:=]\s*\S+`)
	kbPackAWSKey       = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	kbPackJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	kbPackPrivateKey   = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	kbPackBearer       = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}`)
	kbPackKnownSecrets = []*regexp.Regexp{
		kbPackSecret, kbPackAWSKey, kbPackJWT, kbPackPrivateKey, kbPackBearer,
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}\b`),
	}
)

// KBPackProvenance is the pack-level source/provenance block.
type KBPackProvenance struct {
	Source        string `json:"source"`
	SourceURL     string `json:"source_url,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
	FetchedAt     string `json:"fetched_at,omitempty"`
}

// KBPackTTP is one ATT&CK technique entry.
type KBPackTTP struct {
	TechniqueID   string   `json:"technique_id"`
	Tactic        string   `json:"tactic,omitempty"`
	Platform      string   `json:"platform"`
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	DetectionRefs []string `json:"detection_refs,omitempty"`
	PlaybookIDs   []string `json:"playbook_ids,omitempty"`
}

// KBPackDetectionRule is one detection/hunt rule entry.
type KBPackDetectionRule struct {
	TechniqueID string `json:"technique_id"`
	Source      string `json:"source"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Content     string `json:"content,omitempty"`
}

// KBPack is the strict pack document.
type KBPack struct {
	FormatVersion  int                      `json:"format_version"`
	PackID         string                   `json:"pack_id"`
	Name           string                   `json:"name"`
	Version        string                   `json:"version"`
	License        string                   `json:"license"`
	LicenseNote    string                   `json:"license_note,omitempty"`
	Trust          string                   `json:"trust"`
	Provenance     KBPackProvenance         `json:"provenance"`
	TTPs           []KBPackTTP              `json:"ttps,omitempty"`
	DetectionRules []KBPackDetectionRule    `json:"detection_rules,omitempty"`
	Playbooks      []playbooks.PlaybookSpec `json:"playbooks,omitempty"`
}

// PackEntryCounts reports per-kind ingest outcomes.
type PackEntryCounts struct {
	Created int `json:"created"`
	Updated int `json:"updated"`
	Skipped int `json:"skipped"`
}

// PackIngestResult is the sanitized ingest summary (no pack content/secrets).
type PackIngestResult struct {
	FormatVersion  int             `json:"format_version"`
	PackID         string          `json:"pack_id"`
	Name           string          `json:"name"`
	Version        string          `json:"version"`
	License        string          `json:"license"`
	LicenseNote    string          `json:"license_note,omitempty"`
	Trust          string          `json:"trust"`
	Source         string          `json:"source"`
	TTPs           PackEntryCounts `json:"ttps"`
	DetectionRules PackEntryCounts `json:"detection_rules"`
	Playbooks      PackEntryCounts `json:"playbooks"`
}

// PackRefreshResult aggregates one offline directory refresh.
type PackRefreshResult struct {
	Files          int                `json:"files"`
	TTPs           PackEntryCounts    `json:"ttps"`
	DetectionRules PackEntryCounts    `json:"detection_rules"`
	Playbooks      PackEntryCounts    `json:"playbooks"`
	Packs          []PackIngestResult `json:"packs"`
}

// OfflinePackStore ingests packs from a configured local directory. Dir is
// always operator configuration; no request or job payload can choose a path.
type OfflinePackStore struct {
	Store *store.Store
	Dir   string
	Now   func() time.Time
}

func (o *OfflinePackStore) now() time.Time {
	if o == nil || o.Now == nil {
		return time.Now().UTC()
	}
	return o.Now().UTC()
}

func sanitizePackSource(source string) string {
	source = strings.Map(func(r rune) rune {
		if r == 0 || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, source)
	source = strings.Join(strings.Fields(source), " ")
	if source == "" {
		source = "inline"
	}
	return string([]rune(source)[:minInt(len([]rune(source)), 256)])
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// decodeKBPack strictly decodes one pack document (unknown fields, trailing
// data and oversize input rejected).
func decodeKBPack(data []byte) (KBPack, error) {
	if len(data) > KBMaxPackBytes {
		return KBPack{}, fmt.Errorf("%w: %d bytes (max %d)", ErrPackTooLarge, len(data), KBMaxPackBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var pack KBPack
	if err := dec.Decode(&pack); err != nil {
		return KBPack{}, fmt.Errorf("%w: decode: %v", ErrInvalidPack, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return KBPack{}, fmt.Errorf("%w: trailing JSON data", ErrInvalidPack)
		}
		return KBPack{}, fmt.Errorf("%w: trailing JSON data: %v", ErrInvalidPack, err)
	}
	return pack, nil
}

func validatePackText(field, v string, max int, required bool) error {
	if required && strings.TrimSpace(v) == "" {
		return fmt.Errorf("%w: %s is required", ErrInvalidPack, field)
	}
	if len(v) > max {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalidPack, field, max)
	}
	if !utf8.ValidString(v) {
		return fmt.Errorf("%w: %s is not valid UTF-8", ErrInvalidPack, field)
	}
	for _, r := range v {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') {
			return fmt.Errorf("%w: %s contains control characters", ErrInvalidPack, field)
		}
	}
	for _, re := range kbPackKnownSecrets {
		if re.MatchString(v) {
			return fmt.Errorf("%w: %s contains secret-like content", ErrInvalidPack, field)
		}
	}
	return nil
}

func validatePackSourceURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	if err := validatePackText("provenance.source_url", raw, 2048, false); err != nil {
		return err
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: provenance.source_url must be an http(s) URL", ErrInvalidPack)
	}
	return nil
}

func validatePackList(field string, items []string, maxItems, maxLen int) error {
	if len(items) > maxItems {
		return fmt.Errorf("%w: %s exceeds %d entries", ErrInvalidPack, field, maxItems)
	}
	for i, item := range items {
		if strings.TrimSpace(item) == "" || strings.TrimSpace(item) != item || len(item) > maxLen {
			return fmt.Errorf("%w: %s[%d] is invalid", ErrInvalidPack, field, i)
		}
		if err := validatePackText(fmt.Sprintf("%s[%d]", field, i), item, maxLen, true); err != nil {
			return err
		}
	}
	return nil
}

// validateKBPack fully validates a decoded pack before any write.
func validateKBPack(pack KBPack) error {
	if pack.FormatVersion != KBPackFormatVersion {
		return fmt.Errorf("%w: unsupported format_version (want %d)", ErrInvalidPack, KBPackFormatVersion)
	}
	if !kbPackIDPattern.MatchString(pack.PackID) {
		return fmt.Errorf("%w: pack_id is invalid", ErrInvalidPack)
	}
	if err := validatePackText("name", pack.Name, 256, true); err != nil {
		return err
	}
	if !kbPackVerPattern.MatchString(pack.Version) {
		return fmt.Errorf("%w: version is invalid", ErrInvalidPack)
	}
	if err := validatePackText("license", pack.License, 256, true); err != nil {
		return err
	}
	if err := validatePackText("license_note", pack.LicenseNote, 1024, false); err != nil {
		return err
	}
	if pack.Trust != string(domain.PlaybookTrustUntrusted) && pack.Trust != string(domain.PlaybookTrustDerived) {
		return fmt.Errorf("%w: trust must be untrusted or derived", ErrInvalidPack)
	}
	if err := validatePackText("provenance.source", pack.Provenance.Source, 128, true); err != nil {
		return err
	}
	if err := validatePackText("provenance.source_version", pack.Provenance.SourceVersion, 128, false); err != nil {
		return err
	}
	if err := validatePackSourceURL(pack.Provenance.SourceURL); err != nil {
		return err
	}
	if pack.Provenance.FetchedAt != "" {
		if _, err := time.Parse(time.RFC3339, pack.Provenance.FetchedAt); err != nil {
			return fmt.Errorf("%w: provenance.fetched_at must be RFC3339", ErrInvalidPack)
		}
	}
	if len(pack.TTPs) > MaxTTPsPerPack {
		return fmt.Errorf("%w: ttps exceed %d entries", ErrInvalidPack, MaxTTPsPerPack)
	}
	if len(pack.DetectionRules) > MaxDetectionRulesPerPack {
		return fmt.Errorf("%w: detection_rules exceed %d entries", ErrInvalidPack, MaxDetectionRulesPerPack)
	}
	if len(pack.Playbooks) > MaxPlaybooksPerPack {
		return fmt.Errorf("%w: playbooks exceed %d entries", ErrInvalidPack, MaxPlaybooksPerPack)
	}

	playbookNames := map[string]bool{}
	for i, spec := range pack.Playbooks {
		if err := playbooks.ValidateSpec(spec); err != nil {
			return fmt.Errorf("%w: playbooks[%d]: %v", ErrInvalidPack, i, err)
		}
		if strings.TrimSpace(spec.License) == "" {
			return fmt.Errorf("%w: playbooks[%d].license is required", ErrInvalidPack, i)
		}
		specJSON, err := json.Marshal(spec)
		if err != nil {
			return fmt.Errorf("%w: playbooks[%d] could not be encoded", ErrInvalidPack, i)
		}
		if err := validatePackText(fmt.Sprintf("playbooks[%d]", i), string(specJSON), 256*1024, false); err != nil {
			return err
		}
		if err := validatePackText(fmt.Sprintf("playbooks[%d].license", i), spec.License, 256, true); err != nil {
			return err
		}
		if err := validatePackText(fmt.Sprintf("playbooks[%d].license_note", i), spec.LicenseNote, 1024, false); err != nil {
			return err
		}
		if playbookNames[spec.Name] {
			return fmt.Errorf("%w: duplicate playbook %q in pack", ErrInvalidPack, spec.Name)
		}
		playbookNames[spec.Name] = true
	}

	ttpKeys := map[string]bool{}
	for i, ttp := range pack.TTPs {
		field := fmt.Sprintf("ttps[%d]", i)
		techID := strings.ToUpper(strings.TrimSpace(ttp.TechniqueID))
		tech, ok := playbooks.LookupTechnique(techID)
		if !ok {
			return fmt.Errorf("%w: %s has unknown ATT&CK technique_id", ErrInvalidPack, field)
		}
		if err := validatePackText(field+".tactic", ttp.Tactic, 128, false); err != nil {
			return err
		}
		tactic := strings.TrimSpace(ttp.Tactic)
		if tactic != "" && !strings.Contains(strings.ToLower(tactic), tech.Tactic) {
			return fmt.Errorf("%w: %s tactic does not match verified ATT&CK tactic", ErrInvalidPack, field)
		}
		if err := validatePackText(field+".platform", ttp.Platform, 64, true); err != nil {
			return err
		}
		if err := validatePackText(field+".name", ttp.Name, 512, true); err != nil {
			return err
		}
		if err := validatePackText(field+".description", ttp.Description, 4096, false); err != nil {
			return err
		}
		if err := validatePackList(field+".detection_refs", ttp.DetectionRefs, 32, 128); err != nil {
			return err
		}
		if err := validatePackList(field+".playbook_ids", ttp.PlaybookIDs, 64, 128); err != nil {
			return err
		}
		key := techID + "\x00" + strings.TrimSpace(ttp.Platform)
		if ttpKeys[key] {
			return fmt.Errorf("%w: %s duplicates an earlier (technique_id, platform)", ErrInvalidPack, field)
		}
		ttpKeys[key] = true
	}

	ruleKeys := map[string]bool{}
	for i, rule := range pack.DetectionRules {
		field := fmt.Sprintf("detection_rules[%d]", i)
		if !playbooks.IsVerifiedTechnique(strings.ToUpper(strings.TrimSpace(rule.TechniqueID))) {
			return fmt.Errorf("%w: %s has unknown ATT&CK technique_id", ErrInvalidPack, field)
		}
		if err := validatePackText(field+".source", rule.Source, 128, true); err != nil {
			return err
		}
		if err := validatePackText(field+".name", rule.Name, 512, true); err != nil {
			return err
		}
		if err := validatePackText(field+".description", rule.Description, 4096, false); err != nil {
			return err
		}
		if err := validatePackText(field+".content", rule.Content, 16*1024, false); err != nil {
			return err
		}
		key := strings.ToUpper(strings.TrimSpace(rule.TechniqueID)) + "\x00" +
			strings.TrimSpace(rule.Source) + "\x00" + strings.TrimSpace(rule.Name)
		if ruleKeys[key] {
			return fmt.Errorf("%w: %s duplicates an earlier (technique_id, source, name)", ErrInvalidPack, field)
		}
		ruleKeys[key] = true
	}
	return nil
}

func packProvenanceJSON(pack KBPack) string {
	payload := map[string]string{
		"source":         strings.TrimSpace(pack.Provenance.Source),
		"source_url":     strings.TrimSpace(pack.Provenance.SourceURL),
		"source_version": strings.TrimSpace(pack.Provenance.SourceVersion),
		"fetched_at":     strings.TrimSpace(pack.Provenance.FetchedAt),
		"pack_id":        pack.PackID,
		"pack_version":   pack.Version,
	}
	out := map[string]string{}
	for key, value := range payload {
		if value != "" {
			out[key] = value
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func (o *OfflinePackStore) knownPlaybookIDs(ctx context.Context, pack KBPack) (map[string]bool, error) {
	known := map[string]bool{}
	for _, spec := range pack.Playbooks {
		known[spec.Name] = true
	}
	rows, err := o.Store.ListPlaybooks(ctx, "", nil)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		known[row.ID] = true
		known[row.Name] = true
	}
	return known, nil
}

func marshalPackList(items []string) ([]byte, error) {
	if items == nil {
		return []byte("[]"), nil
	}
	return json.Marshal(items)
}

func packTrustRank(t domain.PlaybookTrust) int {
	switch t {
	case domain.PlaybookTrustVerified:
		return 2
	case domain.PlaybookTrustDerived:
		return 1
	default:
		return 0
	}
}

func (o *OfflinePackStore) ingestPlaybooks(ctx context.Context, pack KBPack, provenance string, now time.Time) (PackEntryCounts, error) {
	counts := PackEntryCounts{}
	trust := domain.PlaybookTrust(pack.Trust)
	for i, spec := range pack.Playbooks {
		specJSON, err := playbooks.MarshalSpec(spec)
		if err != nil {
			return counts, fmt.Errorf("%w: marshal playbook: %v", ErrInvalidPack, err)
		}
		sum := sha256.Sum256(specJSON)
		hash := hex.EncodeToString(sum[:])
		existing, err := o.Store.GetPlaybookByNameVersion(ctx, spec.Name, spec.Version)
		if errors.Is(err, store.ErrNotFound) {
			row := domain.Playbook{
				ID:             uuid.NewString(),
				Name:           spec.Name,
				Version:        spec.Version,
				Profile:        domain.PlaybookProfile(spec.Profile),
				Description:    spec.Description,
				SpecJSON:       string(specJSON),
				License:        spec.License,
				LicenseNote:    spec.LicenseNote,
				Trust:          trust,
				ProvenanceJSON: provenance,
				ContentHash:    hash,
				Enabled:        false,
				CreatedAt:      now,
				UpdatedAt:      now,
			}
			if err := row.Validate(); err != nil {
				return counts, fmt.Errorf("%w: playbooks[%d]: %v", ErrInvalidPack, i, err)
			}
			if _, err := o.Store.UpsertPlaybook(ctx, row); err != nil {
				return counts, err
			}
			counts.Created++
			continue
		}
		if err != nil {
			return counts, err
		}
		if existing.Trust == domain.PlaybookTrustVerified || existing.Enabled ||
			existing.ContentHash == hash || packTrustRank(existing.Trust) > packTrustRank(trust) {
			counts.Skipped++
			continue
		}
		updated := *existing
		updated.Profile = domain.PlaybookProfile(spec.Profile)
		updated.Description = spec.Description
		updated.SpecJSON = string(specJSON)
		updated.License = spec.License
		updated.LicenseNote = spec.LicenseNote
		updated.Trust = trust
		updated.ProvenanceJSON = provenance
		updated.ContentHash = hash
		updated.UpdatedAt = now
		if err := updated.Validate(); err != nil {
			return counts, fmt.Errorf("%w: playbooks[%d]: %v", ErrInvalidPack, i, err)
		}
		if _, err := o.Store.UpsertPlaybook(ctx, updated); err != nil {
			return counts, err
		}
		counts.Updated++
	}
	return counts, nil
}

func (o *OfflinePackStore) ingestDetectionRules(ctx context.Context, pack KBPack, provenance string, now time.Time) (PackEntryCounts, error) {
	counts := PackEntryCounts{}
	trust := domain.PlaybookTrust(pack.Trust)
	for i, rule := range pack.DetectionRules {
		row := domain.DetectionRule{
			ID:             uuid.NewString(),
			TechniqueID:    strings.ToUpper(strings.TrimSpace(rule.TechniqueID)),
			Source:         rule.Source,
			Name:           rule.Name,
			Description:    rule.Description,
			Content:        rule.Content,
			SourceURL:      pack.Provenance.SourceURL,
			SourceVersion:  pack.Provenance.SourceVersion,
			License:        pack.License,
			LicenseNote:    pack.LicenseNote,
			Trust:          trust,
			ProvenanceJSON: provenance,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := row.Validate(); err != nil {
			return counts, fmt.Errorf("%w: detection_rules[%d]: %v", ErrInvalidPack, i, err)
		}
		existing, err := o.Store.GetDetectionRule(ctx, row.TechniqueID, row.Source, row.Name)
		switch {
		case errors.Is(err, store.ErrNotFound):
			if _, err := o.Store.UpsertDetectionRule(ctx, row); err != nil {
				if errors.Is(err, store.ErrTrustProtected) {
					counts.Skipped++
					continue
				}
				return counts, err
			}
			counts.Created++
		case err != nil:
			return counts, err
		default:
			if existing.Trust == domain.PlaybookTrustVerified && trust != domain.PlaybookTrustVerified {
				counts.Skipped++
				continue
			}
			if _, err := o.Store.UpsertDetectionRule(ctx, row); err != nil {
				if errors.Is(err, store.ErrTrustProtected) {
					counts.Skipped++
					continue
				}
				return counts, err
			}
			counts.Updated++
		}
	}
	return counts, nil
}

func (o *OfflinePackStore) ingestTTPs(ctx context.Context, pack KBPack, provenance string, now time.Time) (PackEntryCounts, error) {
	counts := PackEntryCounts{}
	trust := domain.PlaybookTrust(pack.Trust)
	for i, ttp := range pack.TTPs {
		techID := strings.ToUpper(strings.TrimSpace(ttp.TechniqueID))
		tactic := strings.TrimSpace(ttp.Tactic)
		if tactic == "" {
			if tech, ok := playbooks.LookupTechnique(techID); ok {
				tactic = tech.Tactic
			}
		}
		refs, err := marshalPackList(ttp.DetectionRefs)
		if err != nil {
			return counts, fmt.Errorf("%w: encode detection refs: %v", ErrInvalidPack, err)
		}
		playbookIDs, err := marshalPackList(ttp.PlaybookIDs)
		if err != nil {
			return counts, fmt.Errorf("%w: encode playbook ids: %v", ErrInvalidPack, err)
		}
		row := domain.KB_TTP{
			ID:                uuid.NewString(),
			TechniqueID:       techID,
			Tactic:            tactic,
			Platform:          strings.TrimSpace(ttp.Platform),
			Name:              ttp.Name,
			Description:       ttp.Description,
			DetectionRefsJSON: string(refs),
			PlaybookIDsJSON:   string(playbookIDs),
			Source:            pack.Provenance.Source,
			SourceURL:         pack.Provenance.SourceURL,
			SourceVersion:     pack.Provenance.SourceVersion,
			License:           pack.License,
			LicenseNote:       pack.LicenseNote,
			Trust:             trust,
			ProvenanceJSON:    provenance,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		if err := row.Validate(); err != nil {
			return counts, fmt.Errorf("%w: ttps[%d]: %v", ErrInvalidPack, i, err)
		}
		existing, err := o.Store.GetTTPByTechniquePlatform(ctx, row.TechniqueID, row.Platform)
		switch {
		case errors.Is(err, store.ErrNotFound):
			if _, err := o.Store.UpsertTTP(ctx, row); err != nil {
				if errors.Is(err, store.ErrTrustProtected) {
					counts.Skipped++
					continue
				}
				return counts, err
			}
			counts.Created++
		case err != nil:
			return counts, err
		default:
			if existing.Trust == domain.PlaybookTrustVerified && trust != domain.PlaybookTrustVerified {
				counts.Skipped++
				continue
			}
			if _, err := o.Store.UpsertTTP(ctx, row); err != nil {
				if errors.Is(err, store.ErrTrustProtected) {
					counts.Skipped++
					continue
				}
				return counts, err
			}
			counts.Updated++
		}
	}
	return counts, nil
}

// IngestPack validates and ingests one pack document. No content is echoed in
// errors; only field names, counts and pack identifiers appear in results.
func (o *OfflinePackStore) IngestPack(ctx context.Context, source string, data []byte) (PackIngestResult, error) {
	result := PackIngestResult{Source: sanitizePackSource(source)}
	if o == nil || o.Store == nil {
		return result, errors.New("curator: kb pack store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validatePackText("source", result.Source, 256, false); err != nil {
		return result, err
	}
	if len(data) > KBMaxPackBytes {
		return result, fmt.Errorf("%w: %d bytes (max %d)", ErrPackTooLarge, len(data), KBMaxPackBytes)
	}
	pack, err := decodeKBPack(data)
	if err != nil {
		return result, err
	}
	if err := validateKBPack(pack); err != nil {
		return result, err
	}
	known, err := o.knownPlaybookIDs(ctx, pack)
	if err != nil {
		return result, err
	}
	for i, ttp := range pack.TTPs {
		for _, id := range ttp.PlaybookIDs {
			if !known[strings.TrimSpace(id)] {
				return result, fmt.Errorf("%w: ttps[%d] references unknown playbook_id", ErrInvalidPack, i)
			}
		}
	}

	now := o.now()
	provenance := packProvenanceJSON(pack)
	playbookCounts, err := o.ingestPlaybooks(ctx, pack, provenance, now)
	if err != nil {
		return result, err
	}
	ruleCounts, err := o.ingestDetectionRules(ctx, pack, provenance, now)
	if err != nil {
		return result, err
	}
	ttpCounts, err := o.ingestTTPs(ctx, pack, provenance, now)
	if err != nil {
		return result, err
	}

	result = PackIngestResult{
		FormatVersion:  pack.FormatVersion,
		PackID:         pack.PackID,
		Name:           pack.Name,
		Version:        pack.Version,
		License:        pack.License,
		LicenseNote:    pack.LicenseNote,
		Trust:          pack.Trust,
		Source:         result.Source,
		TTPs:           ttpCounts,
		DetectionRules: ruleCounts,
		Playbooks:      playbookCounts,
	}
	if err := o.appendAuditEvent(ctx, result, now); err != nil {
		return result, err
	}
	return result, nil
}

func (o *OfflinePackStore) appendAuditEvent(ctx context.Context, result PackIngestResult, now time.Time) error {
	payload, err := json.Marshal(map[string]any{
		"pack_id":                 result.PackID,
		"pack_name":               result.Name,
		"pack_version":            result.Version,
		"license":                 result.License,
		"trust":                   result.Trust,
		"source":                  result.Source,
		"ttps_created":            result.TTPs.Created,
		"ttps_updated":            result.TTPs.Updated,
		"ttps_skipped":            result.TTPs.Skipped,
		"detection_rules_created": result.DetectionRules.Created,
		"detection_rules_updated": result.DetectionRules.Updated,
		"detection_rules_skipped": result.DetectionRules.Skipped,
		"playbooks_created":       result.Playbooks.Created,
		"playbooks_updated":       result.Playbooks.Updated,
		"playbooks_skipped":       result.Playbooks.Skipped,
	})
	if err != nil {
		return fmt.Errorf("curator: encode kb pack audit event: %w", err)
	}
	_, err = o.Store.AppendEvent(ctx, domain.Event{
		Ts:          now,
		Kind:        AuditKBPackIngested,
		ActorType:   domain.EventActorCurator,
		PayloadJSON: string(payload),
	})
	if err != nil {
		return fmt.Errorf("curator: append kb pack audit event: %w", err)
	}
	return nil
}

func readBoundedPackFile(path string, expected os.FileInfo) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Re-check after open to close the check-then-open TOCTOU window: the opened
	// file must still be the same regular file observed during the directory scan.
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || (expected != nil && !os.SameFile(expected, opened)) {
		return nil, fmt.Errorf("%w: pack file changed during refresh", ErrInvalidPack)
	}
	data, err := io.ReadAll(io.LimitReader(f, KBMaxPackBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > KBMaxPackBytes {
		return nil, fmt.Errorf("%w: %s (max %d)", ErrPackTooLarge, path, KBMaxPackBytes)
	}
	return data, nil
}

// Refresh reads sorted *.json packs from Dir and ingests each one. It performs
// no network access and never follows symlinks.
func (o *OfflinePackStore) Refresh(ctx context.Context) (PackRefreshResult, error) {
	result := PackRefreshResult{Packs: []PackIngestResult{}}
	if o == nil || o.Store == nil {
		return result, errors.New("curator: kb pack store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dir := strings.TrimSpace(o.Dir)
	if dir == "" {
		return result, fmt.Errorf("%w: set RT_KB_PACKS_DIR", ErrNoPackDir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return result, fmt.Errorf("%w: %v", ErrNoPackDir, err)
	}
	names := make([]string, 0, len(entries))
	expected := make(map[string]os.FileInfo, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return result, fmt.Errorf("%w: symlinks are not allowed in the pack directory", ErrInvalidPack)
		}
		name := entry.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		if !kbPackFilePattern.MatchString(name) {
			return result, fmt.Errorf("%w: invalid pack filename", ErrInvalidPack)
		}
		info, err := entry.Info()
		if err != nil {
			return result, err
		}
		if !info.Mode().IsRegular() {
			return result, fmt.Errorf("%w: pack entries must be regular files", ErrInvalidPack)
		}
		names = append(names, name)
		expected[name] = info
	}
	sort.Strings(names)
	for _, name := range names {
		data, err := readBoundedPackFile(filepath.Join(dir, name), expected[name])
		if err != nil {
			return result, fmt.Errorf("kb pack %s: %w", name, err)
		}
		ingested, err := o.IngestPack(ctx, name, data)
		if err != nil {
			return result, fmt.Errorf("kb pack %s: %w", name, err)
		}
		result.Files++
		result.Packs = append(result.Packs, ingested)
		result.TTPs.Created += ingested.TTPs.Created
		result.TTPs.Updated += ingested.TTPs.Updated
		result.TTPs.Skipped += ingested.TTPs.Skipped
		result.DetectionRules.Created += ingested.DetectionRules.Created
		result.DetectionRules.Updated += ingested.DetectionRules.Updated
		result.DetectionRules.Skipped += ingested.DetectionRules.Skipped
		result.Playbooks.Created += ingested.Playbooks.Created
		result.Playbooks.Updated += ingested.Playbooks.Updated
		result.Playbooks.Skipped += ingested.Playbooks.Skipped
	}
	return result, nil
}
