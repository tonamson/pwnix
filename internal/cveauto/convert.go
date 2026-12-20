package cveauto

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
)

const (
	researchMaxTechniques  = 500
	researchMaxProbeTools  = 200
	researchMaxWarnings    = 64
	researchMaxEvidenceIDs = 20
)

type researchSourceHashProvenance struct {
	SourceKey  string `json:"source_key"`
	URLHash    string `json:"url_hash"`
	RawSHA256  string `json:"raw_sha256"`
	TextSHA256 string `json:"text_sha256"`
}

type researchCatalogHashesProvenance struct {
	TechniqueCatalogHash string `json:"technique_catalog_hash"`
	ProbeToolsHash       string `json:"probe_tools_hash"`
}

type researchProvenanceExtra struct {
	ResearchRunID         string                          `json:"research_run_id"`
	EvidenceManifestHash  string                          `json:"evidence_manifest_hash"`
	ResearchSchemaVersion string                          `json:"research_schema_version"`
	PromptSHA256          string                          `json:"prompt_sha256"`
	SkillHashes           []string                        `json:"skill_hashes"`
	SourceHashes          []researchSourceHashProvenance  `json:"source_hashes"`
	CatalogHashes         researchCatalogHashesProvenance `json:"catalog_hashes"`
	WarningCodes          []string                        `json:"warning_codes,omitempty"`
	WarningCount          int                             `json:"warning_count,omitempty"`
}

type docProvenanceEnvelope struct {
	AutoVerify struct {
		Research *researchProvenanceExtra `json:"research"`
	} `json:"auto_verify"`
}

func normalizeResearchWarnings(ws []domain.AutoWarning) []domain.AutoWarning {
	out := make([]domain.AutoWarning, 0, len(ws))
	out = appendWarnUnique(out, validWarnings(ws)...)
	if len(out) > researchMaxWarnings {
		out = out[:researchMaxWarnings]
	}
	return out
}

func validWarnings(ws []domain.AutoWarning) []domain.AutoWarning {
	out := make([]domain.AutoWarning, 0, len(ws))
	for _, w := range ws {
		if err := w.Validate(); err != nil {
			continue
		}
		out = append(out, w)
	}
	return out
}

func researchWarningCodesJSON(ws []domain.AutoWarning) string {
	raw, err := json.Marshal(domain.WarningCodes(ws))
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func researchEvidenceIDsJSON(ids []string) string {
	out := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if len(out) >= researchMaxEvidenceIDs {
			break
		}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func normalizeUsageRecordIDs(ids []int64) []int64 {
	out := make([]int64, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if len(out) >= 100 {
			break
		}
	}
	return out
}

func researchUsageIDsJSON(ids []int64) string {
	raw, err := json.Marshal(normalizeUsageRecordIDs(ids))
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func (s *Service) loadResearchCatalogs(ctx context.Context) ([]agents.DistillerTechnique, []string, error) {
	var catalog []agents.DistillerTechnique
	if s.Techniques != nil {
		out, err := s.Techniques(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("cveauto: load ATT&CK catalog: %w", err)
		}
		catalog = out
	} else if s.Store != nil {
		ids, err := s.Store.KBTTPTechniqueIDs(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("cveauto: load ATT&CK catalog: %w", err)
		}
		catalog = make([]agents.DistillerTechnique, 0, len(ids))
		for _, id := range ids {
			catalog = append(catalog, agents.DistillerTechnique{ID: id, Name: id})
		}
	}
	catalog = canonicalResearchTechniques(catalog)
	var probeTools []string
	if s.ProbeTools != nil {
		probeTools = canonicalResearchTools(s.ProbeTools())
	}
	return catalog, probeTools, nil
}

func canonicalResearchTechniques(in []agents.DistillerTechnique) []agents.DistillerTechnique {
	seen := map[string]bool{}
	out := make([]agents.DistillerTechnique, 0, len(in))
	for _, t := range in {
		id := strings.TrimSpace(t.ID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		name := strings.TrimSpace(t.Name)
		if len(name) > 300 {
			name = name[:300]
		}
		out = append(out, agents.DistillerTechnique{ID: id, Name: name})
		if len(out) >= researchMaxTechniques {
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

func canonicalResearchTools(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, tool := range in {
		tool = strings.TrimSpace(tool)
		if tool == "" || len(tool) > 64 || seen[tool] {
			continue
		}
		seen[tool] = true
		out = append(out, tool)
	}
	sort.Strings(out)
	if len(out) > researchMaxProbeTools {
		out = out[:researchMaxProbeTools]
	}
	return out
}

// ResearchCatalogHashes returns the canonical hashes of the configured
// ATT&CK technique and probe-tool catalogs used in research provenance/cache
// keys. Scheduler staleness checks compare persisted provenance hashes with
// this current value; it never performs network I/O.
func (s *Service) ResearchCatalogHashes(ctx context.Context) (string, string, error) {
	if s == nil {
		return "", "", ErrAutoVerifyUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	techniques, probeTools, err := s.loadResearchCatalogs(ctx)
	if err != nil {
		return "", "", err
	}
	hashes, err := computeResearchCatalogHashes(techniques, probeTools)
	if err != nil {
		return "", "", err
	}
	return hashes.TechniqueCatalogHash, hashes.ProbeToolsHash, nil
}

func computeResearchCatalogHashes(techniques []agents.DistillerTechnique, probeTools []string) (researchCatalogHashesProvenance, error) {
	techRaw, err := json.Marshal(canonicalResearchTechniques(techniques))
	if err != nil {
		return researchCatalogHashesProvenance{}, fmt.Errorf("cveauto: encode technique catalog hash: %w", err)
	}
	toolsRaw, err := json.Marshal(canonicalResearchTools(probeTools))
	if err != nil {
		return researchCatalogHashesProvenance{}, fmt.Errorf("cveauto: encode probe tool catalog hash: %w", err)
	}
	return researchCatalogHashesProvenance{
		TechniqueCatalogHash: sha256HexBytes(techRaw),
		ProbeToolsHash:       sha256HexBytes(toolsRaw),
	}, nil
}

func buildSourceHashProvenance(bundle EvidenceBundle, rows []domain.AutoEvidence) []researchSourceHashProvenance {
	byID := make(map[string]domain.AutoEvidence, len(rows))
	for _, row := range rows {
		byID[row.ID] = row
	}
	out := make([]researchSourceHashProvenance, 0, len(bundle.Evidence))
	for _, item := range bundle.Evidence {
		entry := researchSourceHashProvenance{
			SourceKey:  item.SourceKey,
			URLHash:    sha256HexBytes([]byte(item.URL)),
			RawSHA256:  item.RawSHA256,
			TextSHA256: item.SHA256,
		}
		if row, ok := byID[item.ID]; ok {
			entry.SourceKey = row.SourceKey
			entry.URLHash = row.URLHash
			entry.RawSHA256 = row.RawSHA256
			entry.TextSHA256 = row.TextSHA256
		}
		out = append(out, entry)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].SourceKey != out[j].SourceKey {
			return out[i].SourceKey < out[j].SourceKey
		}
		if out[i].URLHash != out[j].URLHash {
			return out[i].URLHash < out[j].URLHash
		}
		if out[i].RawSHA256 != out[j].RawSHA256 {
			return out[i].RawSHA256 < out[j].RawSHA256
		}
		return out[i].TextSHA256 < out[j].TextSHA256
	})
	return out
}

func buildResearchProvenanceExtraJSON(runID, manifestHash, schemaVersion, promptSHA256 string, sourceHashes []researchSourceHashProvenance, catalogHashes researchCatalogHashesProvenance) (string, error) {
	if sourceHashes == nil {
		sourceHashes = []researchSourceHashProvenance{}
	}
	extra := researchProvenanceExtra{
		ResearchRunID:         runID,
		EvidenceManifestHash:  manifestHash,
		ResearchSchemaVersion: schemaVersion,
		PromptSHA256:          promptSHA256,
		SkillHashes:           []string{},
		SourceHashes:          sourceHashes,
		CatalogHashes:         catalogHashes,
	}
	raw, err := json.Marshal(extra)
	if err != nil {
		return "", fmt.Errorf("cveauto: encode research provenance: %w", err)
	}
	return string(raw), nil
}

func extractDocResearchProvenance(raw string) (*researchProvenanceExtra, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return nil, false
	}
	var envelope docProvenanceEnvelope
	if err := json.Unmarshal([]byte(trimmed), &envelope); err != nil {
		return nil, false
	}
	if envelope.AutoVerify.Research == nil {
		return nil, false
	}
	return envelope.AutoVerify.Research, true
}
