package research

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	// DefaultVariantMaxHits is the default variant hit cap.
	DefaultVariantMaxHits = 100
	// MaxVariantMaxHits is the hard variant hit cap.
	MaxVariantMaxHits = 500

	VariantConfidenceHigh   = "high"
	VariantConfidenceMedium = "medium"
	VariantConfidenceLow    = "low"

	variantEventCompleted = "research_patch_variant_completed"
	variantReportProv     = "variant-report"
)

var (
	// ErrVariantRequestInvalid reports an invalid variant analysis request.
	ErrVariantRequestInvalid = errors.New("research: invalid variant request")
	// ErrVariantNotConfigured reports a nil/misconfigured VariantService.
	ErrVariantNotConfigured = errors.New("research: variant service not configured")
)

// VariantRequest selects exactly one patch (by PatchID or CVEID) and scans
// indexed engagement sources for vulnerable variants of the removed pattern.
type VariantRequest struct {
	EngagementID     string   `json:"engagement_id,omitempty"`
	RunID            string   `json:"run_id,omitempty"`
	NodeID           string   `json:"node_id,omitempty"`
	PatchID          string   `json:"patch_id,omitempty"`
	CVEID            string   `json:"cve_id,omitempty"`
	SourceAssetIDs   []string `json:"source_asset_ids,omitempty"`
	MaxHits          int      `json:"max_hits,omitempty"`
	CreateHypotheses bool     `json:"create_hypotheses,omitempty"`
}

// VariantHit is one grounded file:line candidate match.
type VariantHit struct {
	SourceAssetID   string  `json:"source_asset_id"`
	SourceFileID    string  `json:"source_file_id"`
	FilePath        string  `json:"file_path"`
	Line            int     `json:"line"`
	Function        string  `json:"function,omitempty"`
	Confidence      string  `json:"confidence"`
	Score           float64 `json:"score"`
	Reason          string  `json:"reason"`
	PatchID         string  `json:"patch_id"`
	CVEID           string  `json:"cve_id,omitempty"`
	SourceFindingID string  `json:"source_finding_id,omitempty"`
}

// VariantResult is the deterministic, bounded variant analysis output.
type VariantResult struct {
	PatchID            string       `json:"patch_id"`
	CVEID              string       `json:"cve_id,omitempty"`
	ScannedAssets      int          `json:"scanned_assets"`
	ScannedFiles       int          `json:"scanned_files"`
	ScannedSymbols     int          `json:"scanned_symbols"`
	Hits               []VariantHit `json:"hits"`
	Hypotheses         []string     `json:"hypotheses,omitempty"`
	EvidenceArtifactID string       `json:"evidence_artifact_id,omitempty"`
	EvidenceID         string       `json:"evidence_id,omitempty"`
	Truncated          bool         `json:"truncated"`
	CandidateOnly      bool         `json:"candidate_only"`
}

// VariantService searches indexed sources for unpatched variants of an
// imported patch pattern. It is local-only, deterministic and never invokes
// network access or verification.
type VariantService struct {
	Store   *store.Store
	Source  *QueryService
	Patches *PatchService
	Caps    *Caps
	Now     func() time.Time
}

func (s *VariantService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *VariantService) artifactsStore() *artifacts.Store {
	if s == nil {
		return nil
	}
	if s.Source != nil && s.Source.Artifacts != nil {
		return s.Source.Artifacts
	}
	if s.Patches != nil {
		return s.Patches.Artifacts
	}
	return nil
}

func sanitizeVariantText(s string, maxRunes int) string {
	s = strings.ToValidUTF8(s, " ")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if maxRunes > 0 && len([]rune(out)) > maxRunes {
		out = string([]rune(out)[:maxRunes])
	}
	return out
}

type variantLinePattern struct {
	norm     string
	tokens   []string
	tokenSet map[string]struct{}
}

func newVariantLinePatterns(lines []string) []variantLinePattern {
	out := make([]variantLinePattern, 0, len(lines))
	for _, raw := range lines {
		norm := normalizePatchLine(raw)
		if norm == "" {
			continue
		}
		tokens := patchLineTokens(norm)
		if len(tokens) == 0 {
			// Punctuation-only lines (braces, closing parens) are not
			// meaningful variant or fix signatures.
			continue
		}
		set := make(map[string]struct{}, len(tokens))
		for _, tok := range tokens {
			set[tok] = struct{}{}
		}
		out = append(out, variantLinePattern{norm: norm, tokens: tokens, tokenSet: set})
	}
	return out
}

// newVariantFixPatterns keeps added lines that are not merely re-indented
// copies of lines removed by the same patch. Multi-line patches often move
// unchanged statements under new indentation; treating those as fix patterns
// would mark the vulnerable function as already fixed.
func newVariantFixPatterns(addedLines, removedLines []string) []variantLinePattern {
	removed := map[string]struct{}{}
	for _, raw := range removedLines {
		if norm := normalizePatchLine(raw); norm != "" {
			removed[norm] = struct{}{}
		}
	}
	filtered := make([]string, 0, len(addedLines))
	for _, raw := range addedLines {
		norm := normalizePatchLine(raw)
		if norm == "" {
			continue
		}
		if _, dup := removed[norm]; dup {
			continue
		}
		filtered = append(filtered, raw)
	}
	return newVariantLinePatterns(filtered)
}

func tokenSetForLine(s string) (map[string]struct{}, []string) {
	tokens := patchLineTokens(s)
	set := make(map[string]struct{}, len(tokens))
	for _, tok := range tokens {
		set[tok] = struct{}{}
	}
	return set, tokens
}

func linePatternRatio(pattern variantLinePattern, norm string, targetSet map[string]struct{}) float64 {
	if pattern.norm == "" {
		return 0
	}
	if norm == pattern.norm && strings.TrimSpace(norm) != "" {
		return 1
	}
	if len(pattern.tokens) == 0 {
		return 0
	}
	if len(targetSet) == 0 {
		return 0
	}
	matched := 0
	for _, tok := range pattern.tokens {
		if _, ok := targetSet[tok]; ok {
			matched++
		}
	}
	pairs := len(pattern.tokens) + len(targetSet) - matched
	if matched == 0 || pairs <= 0 {
		return 0
	}
	return float64(matched) / float64(pairs)
}

func bestLinePatternRatio(patterns []variantLinePattern, norm string, targetSet map[string]struct{}) (float64, int) {
	best := 0.0
	bestIdx := -1
	for i := range patterns {
		if r := linePatternRatio(patterns[i], norm, targetSet); r > best {
			best = r
			bestIdx = i
		}
	}
	return best, bestIdx
}

type variantFunction struct {
	name  string
	start int
	end   int
	line  int
}

func isVariantFunctionKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "function", "method":
		return true
	}
	return false
}

func variantConfidenceRank(c string) int {
	switch c {
	case VariantConfidenceHigh:
		return 3
	case VariantConfidenceMedium:
		return 2
	case VariantConfidenceLow:
		return 1
	}
	return 0
}

func roundVariantScore(v float64) float64 {
	return math.Round(v*1000) / 1000
}

func variantID(parts ...string) string {
	h := sha256.New()
	for i, part := range parts {
		if i > 0 {
			h.Write([]byte("|"))
		}
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *VariantService) FindVariants(ctx context.Context, req VariantRequest) (*VariantResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return nil, ErrVariantNotConfigured
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	engagementID := strings.TrimSpace(req.EngagementID)
	if engagementID == "" {
		return nil, fmt.Errorf("%w: engagement_id required", ErrVariantRequestInvalid)
	}
	patchID := strings.TrimSpace(req.PatchID)
	cveID := strings.TrimSpace(req.CVEID)
	if (patchID == "") == (cveID == "") {
		return nil, fmt.Errorf("%w: exactly one of patch_id or cve_id is required", ErrVariantRequestInvalid)
	}
	maxHits := req.MaxHits
	if maxHits <= 0 {
		maxHits = DefaultVariantMaxHits
	}
	if maxHits > MaxVariantMaxHits {
		maxHits = MaxVariantMaxHits
	}

	var patch *domain.PatchRecord
	var err error
	if patchID != "" {
		patch, err = s.Store.GetPatch(ctx, patchID)
	} else if s.Patches != nil {
		patch, err = s.Patches.FindPatchByCVE(ctx, cveID)
	} else {
		patch, err = s.Store.FindPatchByCVE(ctx, cveID)
	}
	if err != nil {
		return nil, err
	}
	if patch == nil {
		return nil, store.ErrNotFound
	}
	arts := s.artifactsStore()
	if arts == nil {
		return nil, ErrVariantNotConfigured
	}
	if strings.TrimSpace(patch.DiffArtifactID) == "" {
		return nil, errors.New("research: patch diff artifact missing")
	}
	diffData, diffRec, err := arts.Read(ctx, patch.DiffArtifactID, MaxPatchDiffBytes+1)
	if err != nil || diffRec == nil {
		return nil, errors.New("research: patch diff artifact unavailable")
	}
	if len(diffData) > MaxPatchDiffBytes || diffRec.Size > MaxPatchDiffBytes {
		return nil, patchDiffTooLarge(errors.New("diff_too_large"))
	}
	sig, err := ExtractPatchSignature(diffData)
	if err != nil {
		return nil, err
	}
	if sig.CVEID == "" {
		sig.CVEID = patch.CVEID
	}

	allAssets, err := s.Store.ListSourceAssetsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]domain.SourceAsset, len(allAssets))
	for _, a := range allAssets {
		byID[a.ID] = a
	}
	selected := make([]domain.SourceAsset, 0, len(allAssets))
	if len(req.SourceAssetIDs) > 0 {
		seen := map[string]bool{}
		for _, rawID := range req.SourceAssetIDs {
			id := strings.TrimSpace(rawID)
			if id == "" {
				continue
			}
			asset, ok := byID[id]
			if !ok {
				return nil, fmt.Errorf("%w: source asset %q", ErrScopeDenied, id)
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			selected = append(selected, asset)
		}
		sort.Slice(selected, func(i, j int) bool { return selected[i].ID < selected[j].ID })
	} else {
		for _, a := range allAssets {
			switch a.Status {
			case domain.SourceStatusIndexed, domain.SourceStatusBuildOK, domain.SourceStatusBuildFailed:
				selected = append(selected, a)
			}
		}
		sort.Slice(selected, func(i, j int) bool { return selected[i].ID < selected[j].ID })
	}

	if s.Caps == nil {
		return nil, errors.New("research: variant caps not configured")
	}
	if !capsAlreadyReserved(ctx, req.RunID, req.NodeID, domain.CapMetricActions) {
		if err := s.Caps.Consume(ctx, engagementID, req.RunID, req.NodeID, domain.CapMetricActions, 1); err != nil {
			return nil, err
		}
	}

	now := s.nowUTC()
	removedPatterns := newVariantLinePatterns(sig.RemovedLines)
	addedPatterns := newVariantFixPatterns(sig.AddedLines, sig.RemovedLines)
	touchedFuncs := map[string]string{}
	for _, name := range sig.TouchedFunctions {
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower != "" {
			if _, ok := touchedFuncs[lower]; !ok {
				touchedFuncs[lower] = name
			}
		}
	}
	patternTokens := map[string]struct{}{}
	for _, tok := range sig.PatternTokens {
		patternTokens[strings.ToLower(tok)] = struct{}{}
	}
	for _, p := range removedPatterns {
		for _, tok := range p.tokens {
			patternTokens[tok] = struct{}{}
		}
	}
	hasRemovedPattern := len(removedPatterns) > 0
	hasTouchedFunctions := len(touchedFuncs) > 0

	sourceQ := s.Source
	if sourceQ == nil || sourceQ.Store == nil {
		sourceQ = &QueryService{
			Store: s.Store, Artifacts: arts,
			Redactor: nil, Now: s.Now,
		}
		if s.Patches != nil {
			sourceQ.Redactor = s.Patches.Redactor
		}
	}

	result := &VariantResult{
		PatchID:       patch.ID,
		CVEID:         patch.CVEID,
		Hits:          []VariantHit{},
		CandidateOnly: true,
	}
	cveLabel := patch.CVEID
	if cveLabel == "" {
		cveLabel = "no-cve"
	}
	if result.CVEID == "" {
		result.CVEID = sig.CVEID
		cveLabel = result.CVEID
		if cveLabel == "" {
			cveLabel = "no-cve"
		}
	}
	reasonPrefix := fmt.Sprintf("patch %s (%s)", patch.ID, cveLabel)

	rawHits := []VariantHit{}
	for _, asset := range selected {
		result.ScannedAssets++
		files, err := s.Store.ListSourceFilesByAsset(ctx, asset.ID)
		if err != nil {
			return nil, err
		}
		symbols, err := s.Store.ListSourceSymbolsByAsset(ctx, asset.ID)
		if err != nil {
			return nil, err
		}
		result.ScannedSymbols += len(symbols)
		symbolsByFile := map[string][]domain.SourceSymbol{}
		for _, sym := range symbols {
			symbolsByFile[sym.SourceFileID] = append(symbolsByFile[sym.SourceFileID], sym)
		}
		for i := range symbolsByFile {
			list := symbolsByFile[i]
			sort.Slice(list, func(a, b int) bool {
				if list[a].Line != list[b].Line {
					return list[a].Line < list[b].Line
				}
				return list[a].ID < list[b].ID
			})
			symbolsByFile[i] = list
		}
		for _, file := range files {
			result.ScannedFiles++
			content, rerr := sourceQ.ReadFile(ctx, asset.ID, file.Path, 0)
			if rerr != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				continue
			}
			lines := splitSourceLines(content.Content)
			if len(lines) == 0 {
				continue
			}
			lineNorms := make([]string, len(lines))
			lineTokenSets := make([]map[string]struct{}, len(lines))
			for i, line := range lines {
				lineNorms[i] = normalizePatchLine(line)
				lineTokenSets[i], _ = tokenSetForLine(line)
			}
			fileSymbols := symbolsByFile[file.ID]
			funcs := []variantFunction{}
			for _, sym := range fileSymbols {
				if !isVariantFunctionKind(sym.Kind) {
					continue
				}
				start := sym.Line
				if start <= 0 {
					start = 1
				}
				if start > len(lines) {
					continue
				}
				funcs = append(funcs, variantFunction{name: sym.Name, start: start, end: len(lines), line: sym.Line})
			}
			sort.Slice(funcs, func(i, j int) bool {
				if funcs[i].start != funcs[j].start {
					return funcs[i].start < funcs[j].start
				}
				return funcs[i].name < funcs[j].name
			})
			for i := range funcs {
				if i+1 < len(funcs) {
					funcs[i].end = funcs[i+1].start - 1
					if funcs[i].end < funcs[i].start {
						funcs[i].end = funcs[i].start
					}
				}
			}
			functionAt := func(line int) *variantFunction {
				for i := range funcs {
					if line >= funcs[i].start && line <= funcs[i].end {
						return &funcs[i]
					}
				}
				return nil
			}
			functionHasFix := make([]bool, len(funcs))
			for i := range funcs {
				if len(addedPatterns) == 0 {
					continue
				}
				for ln := funcs[i].start; ln <= funcs[i].end && ln <= len(lines); ln++ {
					ratio, _ := bestLinePatternRatio(addedPatterns, lineNorms[ln-1], lineTokenSets[ln-1])
					if ratio >= 0.7 {
						functionHasFix[i] = true
						break
					}
				}
			}
			fileHasFix := false
			if len(addedPatterns) > 0 && len(funcs) == 0 {
				for i := range lines {
					ratio, _ := bestLinePatternRatio(addedPatterns, lineNorms[i], lineTokenSets[i])
					if ratio >= 0.7 {
						fileHasFix = true
						break
					}
				}
			}
			funcIndex := func(fn *variantFunction) int {
				if fn == nil {
					return -1
				}
				for i := range funcs {
					if &funcs[i] == fn {
						return i
					}
				}
				return -1
			}
			hitFunctions := map[int]bool{}
			hitLines := map[int]bool{}

			for i := range lines {
				lineNo := i + 1
				if lineNorms[i] == "" {
					continue
				}
				if functionNameFromLine(lines[i]) != "" {
					continue
				}
				fn := functionAt(lineNo)
				if fn != nil {
					if idx := funcIndex(fn); idx >= 0 && functionHasFix[idx] {
						continue
					}
				} else if fileHasFix {
					continue
				}
				if hasRemovedPattern {
					ratio, _ := bestLinePatternRatio(removedPatterns, lineNorms[i], lineTokenSets[i])
					if ratio >= 0.7 {
						funcName := ""
						if fn != nil {
							funcName = fn.name
							if idx := funcIndex(fn); idx >= 0 {
								hitFunctions[idx] = true
							}
						}
						hitLines[lineNo] = true
						rawHits = append(rawHits, VariantHit{
							SourceAssetID: asset.ID,
							SourceFileID:  file.ID,
							FilePath:      file.Path,
							Line:          lineNo,
							Function:      funcName,
							Confidence:    VariantConfidenceHigh,
							Score:         roundVariantScore(ratio),
							Reason:        fmt.Sprintf("%s removed-line match %.0f%% at %s:%d", reasonPrefix, ratio*100, file.Path, lineNo),
							PatchID:       patch.ID,
							CVEID:         patch.CVEID,
						})
						continue
					}
					if ratio >= 0.4 {
						funcName := ""
						if fn != nil {
							funcName = fn.name
							if idx := funcIndex(fn); idx >= 0 {
								hitFunctions[idx] = true
							}
						}
						hitLines[lineNo] = true
						rawHits = append(rawHits, VariantHit{
							SourceAssetID: asset.ID,
							SourceFileID:  file.ID,
							FilePath:      file.Path,
							Line:          lineNo,
							Function:      funcName,
							Confidence:    VariantConfidenceMedium,
							Score:         roundVariantScore(ratio),
							Reason:        fmt.Sprintf("%s partial removed-line match %.0f%% at %s:%d", reasonPrefix, ratio*100, file.Path, lineNo),
							PatchID:       patch.ID,
							CVEID:         patch.CVEID,
						})
					}
				}
			}

			// Same function name across assets/versions -> medium partial
			// function match when no stronger line hit was found.
			if hasTouchedFunctions {
				for i := range funcs {
					if functionHasFix[i] || hitFunctions[i] {
						continue
					}
					if _, ok := touchedFuncs[strings.ToLower(funcs[i].name)]; ok {
						hitFunctions[i] = true
						rawHits = append(rawHits, VariantHit{
							SourceAssetID: asset.ID,
							SourceFileID:  file.ID,
							FilePath:      file.Path,
							Line:          funcs[i].start,
							Function:      funcs[i].name,
							Confidence:    VariantConfidenceMedium,
							Score:         0.5,
							Reason:        fmt.Sprintf("%s same function %s at %s:%d", reasonPrefix, funcs[i].name, file.Path, funcs[i].start),
							PatchID:       patch.ID,
							CVEID:         patch.CVEID,
						})
					}
				}
			}

			// Symbol-only low confidence: symbol name or signature exposes a
			// removed pattern identifier without line-level token overlap.
			if len(patternTokens) > 0 {
				for _, sym := range fileSymbols {
					if sym.Line <= 0 {
						continue
					}
					fn := functionAt(sym.Line)
					fixPresent := fileHasFix
					if fn != nil {
						if idx := funcIndex(fn); idx >= 0 {
							fixPresent = functionHasFix[idx]
							if hitFunctions[idx] {
								continue
							}
						}
					}
					if fixPresent || hitLines[sym.Line] {
						continue
					}
					symTokens, _ := tokenSetForLine(sym.Name)
					matchedTok := ""
					for tok := range symTokens {
						if _, ok := patternTokens[tok]; ok {
							matchedTok = tok
							break
						}
					}
					if matchedTok == "" {
						continue
					}
					funcName := sym.Name
					rawHits = append(rawHits, VariantHit{
						SourceAssetID: asset.ID,
						SourceFileID:  file.ID,
						FilePath:      file.Path,
						Line:          sym.Line,
						Function:      funcName,
						Confidence:    VariantConfidenceLow,
						Score:         0.25,
						Reason:        fmt.Sprintf("%s symbol-only match %s at %s:%d", reasonPrefix, matchedTok, file.Path, sym.Line),
						PatchID:       patch.ID,
						CVEID:         patch.CVEID,
					})
				}
			}
		}
	}

	// Deterministic dedupe, sort, and cap.
	type hitKey struct {
		asset, file, path string
		line              int
		funcName, conf    string
	}
	deduped := make([]VariantHit, 0, len(rawHits))
	seen := map[hitKey]int{}
	for _, h := range rawHits {
		k := hitKey{asset: h.SourceAssetID, file: h.SourceFileID, path: h.FilePath, line: h.Line, funcName: h.Function, conf: h.Confidence}
		if idx, ok := seen[k]; ok {
			if variantConfidenceRank(h.Confidence) > variantConfidenceRank(deduped[idx].Confidence) {
				deduped[idx] = h
			}
			continue
		}
		seen[k] = len(deduped)
		deduped = append(deduped, h)
	}
	sort.Slice(deduped, func(i, j int) bool {
		ri, rj := variantConfidenceRank(deduped[i].Confidence), variantConfidenceRank(deduped[j].Confidence)
		if ri != rj {
			return ri > rj
		}
		if deduped[i].SourceAssetID != deduped[j].SourceAssetID {
			return deduped[i].SourceAssetID < deduped[j].SourceAssetID
		}
		if deduped[i].FilePath != deduped[j].FilePath {
			return deduped[i].FilePath < deduped[j].FilePath
		}
		if deduped[i].Line != deduped[j].Line {
			return deduped[i].Line < deduped[j].Line
		}
		return deduped[i].Function < deduped[j].Function
	})
	if len(deduped) > maxHits {
		result.Truncated = true
		deduped = deduped[:maxHits]
	}
	result.Hits = deduped

	// Persist candidate-only source findings deduped by deterministic id.
	existingFindings := map[string]map[string]bool{}
	for _, asset := range selected {
		existingFindings[asset.ID] = map[string]bool{}
	}
	for i := range result.Hits {
		h := &result.Hits[i]
		findingID := variantID("variant-finding", patch.ID, h.SourceAssetID, h.SourceFileID, h.FilePath, itoa(h.Line), h.Function, h.Confidence)
		h.SourceFindingID = findingID
		seenMap, ok := existingFindings[h.SourceAssetID]
		if !ok {
			findings, err := s.Store.ListSourceFindingsByAsset(ctx, h.SourceAssetID)
			if err != nil {
				return nil, err
			}
			seenMap = map[string]bool{}
			for _, f := range findings {
				seenMap[f.ID] = true
			}
			existingFindings[h.SourceAssetID] = seenMap
		}
		if seenMap[findingID] {
			continue
		}
		prov, err := json.Marshal(struct {
			PatchID      string  `json:"patch_id"`
			CVEID        string  `json:"cve_id,omitempty"`
			Confidence   string  `json:"confidence"`
			Score        float64 `json:"score"`
			Reason       string  `json:"reason"`
			File         string  `json:"file"`
			Path         string  `json:"path"`
			Line         int     `json:"line"`
			Function     string  `json:"function,omitempty"`
			Candidate    bool    `json:"candidate"`
			Verification string  `json:"verification"`
		}{
			PatchID: patch.ID, CVEID: patch.CVEID, Confidence: h.Confidence, Score: h.Score,
			Reason: sanitizeVariantText(h.Reason, 512), File: h.FilePath, Path: h.FilePath,
			Line: h.Line, Function: h.Function, Candidate: true, Verification: "unverified",
		})
		if err != nil {
			return nil, err
		}
		label := patch.CVEID
		if label == "" {
			label = patch.ID
		}
		severity := "medium"
		if h.Confidence == VariantConfidenceHigh {
			severity = "high"
		} else if h.Confidence == VariantConfidenceLow {
			severity = "low"
		}
		finding := domain.SourceFinding{
			ID:             findingID,
			SourceAssetID:  h.SourceAssetID,
			FileID:         h.SourceFileID,
			Path:           h.FilePath,
			Kind:           "variant",
			Severity:       severity,
			Title:          truncateRunes("Patch variant candidate: "+label+" in "+h.FilePath+":"+itoa(h.Line), 240),
			Description:    sanitizeVariantText(h.Reason, 1000),
			Confidence:     h.Confidence,
			Status:         domain.SourceFindingStatusNew,
			ProvenanceJSON: string(prov),
			Line:           h.Line,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := s.Store.CreateSourceFinding(ctx, finding); err != nil {
			if !errors.Is(err, store.ErrConflict) {
				return nil, err
			}
		}
		seenMap[findingID] = true
	}

	if req.CreateHypotheses {
		reportBytes, artifact, evidenceID, err := s.persistVariantReport(ctx, req, patch, result, now, arts)
		if err != nil {
			return nil, err
		}
		result.EvidenceArtifactID = artifact.ID
		result.EvidenceID = evidenceID
		evidenceCaseID := variantID("variant-evidence-case", req.RunID, artifact.ID)
		evidenceContent, _ := json.Marshal(map[string]any{
			"artifact_id": artifact.ID,
			"sha256":      artifact.SHA256,
			"patch_id":    patch.ID,
			"cve_id":      patch.CVEID,
			"report_type": variantReportProv,
		})
		if err := s.ensureCaseItem(ctx, domain.CaseItem{
			ID:               evidenceCaseID,
			RunID:            req.RunID,
			Kind:             domain.CaseObservation,
			Trust:            domain.CaseTrustDerived,
			Status:           domain.CaseStatusOpen,
			Title:            truncateRunes("Variant analysis report: "+patchLabel(patch), 240),
			ContentJSON:      string(evidenceContent),
			ProvenanceAgent:  "research:variant",
			ProvenanceNode:   req.NodeID,
			ProvenanceSource: "patch:" + patch.ID,
			ArtifactRefsJSON: mustJSONStringArray([]string{artifact.ID}),
			CreatedAt:        now,
			UpdatedAt:        now,
		}); err != nil {
			return nil, err
		}
		result.Hypotheses = make([]string, 0, len(result.Hits))
		for i := range result.Hits {
			h := result.Hits[i]
			hypID := variantID("variant-hypothesis", req.RunID, patch.ID, h.SourceAssetID, h.FilePath, itoa(h.Line), h.Function, h.Confidence)
			result.Hypotheses = append(result.Hypotheses, hypID)
			hypContent, _ := json.Marshal(map[string]any{
				"patch_id":          patch.ID,
				"cve_id":            patch.CVEID,
				"source_asset_id":   h.SourceAssetID,
				"path":              h.FilePath,
				"file":              h.FilePath,
				"line":              h.Line,
				"function":          h.Function,
				"confidence":        h.Confidence,
				"score":             h.Score,
				"reason":            sanitizeVariantText(h.Reason, 512),
				"source_finding_id": h.SourceFindingID,
				"candidate":         true,
				"verification":      "unverified",
			})
			if err := s.ensureCaseItem(ctx, domain.CaseItem{
				ID:               hypID,
				RunID:            req.RunID,
				Kind:             domain.CaseHypothesis,
				Trust:            domain.CaseTrustDerived,
				Status:           domain.CaseStatusOpen,
				Title:            truncateRunes("Hypothesis: "+patchLabel(patch)+" variant at "+h.FilePath+":"+itoa(h.Line), 240),
				ContentJSON:      string(hypContent),
				ProvenanceAgent:  "research:variant",
				ProvenanceNode:   req.NodeID,
				ProvenanceSource: "patch:" + patch.ID,
				ArtifactRefsJSON: mustJSONStringArray([]string{artifact.ID}),
				CreatedAt:        now,
				UpdatedAt:        now,
			}); err != nil {
				return nil, err
			}
			links, err := s.Store.ListCaseLinks(ctx, hypID)
			if err != nil {
				return nil, err
			}
			hasLink := false
			for _, link := range links {
				if link.Kind == domain.CaseLinkEvidenceFor && link.FromCaseID == evidenceCaseID && link.ToCaseID == hypID {
					hasLink = true
					break
				}
			}
			if !hasLink {
				link := domain.CaseLink{
					ID:         variantID("variant-evidence-link", evidenceCaseID, hypID),
					FromCaseID: evidenceCaseID,
					ToCaseID:   hypID,
					Kind:       domain.CaseLinkEvidenceFor,
					CreatedAt:  now,
				}
				if err := s.Store.CreateCaseLink(ctx, link); err != nil && !errors.Is(err, store.ErrConflict) {
					return nil, err
				}
			}
		}
		_ = reportBytes
	}

	high, medium, low := 0, 0, 0
	for _, h := range result.Hits {
		switch h.Confidence {
		case VariantConfidenceHigh:
			high++
		case VariantConfidenceMedium:
			medium++
		case VariantConfidenceLow:
			low++
		}
	}
	payload := struct {
		EngagementID       string   `json:"engagement_id"`
		RunID              string   `json:"run_id,omitempty"`
		NodeID             string   `json:"node_id,omitempty"`
		PatchID            string   `json:"patch_id"`
		CVEID              string   `json:"cve_id,omitempty"`
		SourceAssets       int      `json:"source_assets"`
		ScannedFiles       int      `json:"scanned_files"`
		ScannedSymbols     int      `json:"scanned_symbols"`
		Hits               int      `json:"hits"`
		High               int      `json:"high"`
		Medium             int      `json:"medium"`
		Low                int      `json:"low"`
		Hypotheses         int      `json:"hypotheses"`
		EvidenceArtifactID string   `json:"evidence_artifact_id,omitempty"`
		Truncated          bool     `json:"truncated"`
		HypothesisIDs      []string `json:"hypothesis_ids,omitempty"`
	}{
		EngagementID: engagementID, RunID: req.RunID, NodeID: req.NodeID,
		PatchID: patch.ID, CVEID: patch.CVEID,
		SourceAssets: result.ScannedAssets, ScannedFiles: result.ScannedFiles,
		ScannedSymbols: result.ScannedSymbols, Hits: len(result.Hits),
		High: high, Medium: medium, Low: low, Hypotheses: len(result.Hypotheses),
		EvidenceArtifactID: result.EvidenceArtifactID, Truncated: result.Truncated,
		HypothesisIDs: result.Hypotheses,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	var runPtr *string
	if strings.TrimSpace(req.RunID) != "" {
		r := strings.TrimSpace(req.RunID)
		runPtr = &r
	}
	actorID := engagementID
	if _, err := s.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          now,
		Kind:        variantEventCompleted,
		ActorType:   domain.EventActorSystem,
		ActorID:     actorID,
		NodeID:      req.NodeID,
		PayloadJSON: string(body),
	}); err != nil {
		return nil, fmt.Errorf("research: append variant event: %w", err)
	}
	return result, nil
}

func (s *VariantService) ensureCaseItem(ctx context.Context, item domain.CaseItem) error {
	if _, err := s.Store.GetCaseItem(ctx, item.ID); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err := s.Store.CreateCaseItem(ctx, item); err != nil && !errors.Is(err, store.ErrConflict) {
		return err
	}
	return nil
}

func (s *VariantService) persistVariantReport(ctx context.Context, req VariantRequest, patch *domain.PatchRecord, result *VariantResult, now time.Time, arts *artifacts.Store) ([]byte, *domain.Artifact, string, error) {
	report := struct {
		PatchID        string       `json:"patch_id"`
		CVEID          string       `json:"cve_id,omitempty"`
		ScannedAssets  int          `json:"scanned_assets"`
		ScannedFiles   int          `json:"scanned_files"`
		ScannedSymbols int          `json:"scanned_symbols"`
		Hits           []VariantHit `json:"hits"`
		Truncated      bool         `json:"truncated"`
		CandidateOnly  bool         `json:"candidate_only"`
	}{
		PatchID: patch.ID, CVEID: patch.CVEID,
		ScannedAssets: result.ScannedAssets, ScannedFiles: result.ScannedFiles,
		ScannedSymbols: result.ScannedSymbols, Hits: result.Hits,
		Truncated: result.Truncated, CandidateOnly: true,
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return nil, nil, "", err
	}
	artifact, err := arts.PutOrReuse(ctx, req.RunID, variantReportProv, domain.ArtifactGenerated, "application/json", raw)
	if err != nil {
		return nil, nil, "", fmt.Errorf("research: store variant report: %w", err)
	}
	evidenceID := "ev-" + variantID("variant-evidence", req.RunID, patch.ID, artifact.SHA256)[:48]
	prov, err := json.Marshal(map[string]any{
		"patch_id":     patch.ID,
		"cve_id":       patch.CVEID,
		"artifact_id":  artifact.ID,
		"report_type":  variantReportProv,
		"candidate":    true,
		"verification": "unverified",
	})
	if err != nil {
		return nil, nil, "", err
	}
	ev := domain.Evidence{
		ID:             evidenceID,
		EngagementID:   strings.TrimSpace(req.EngagementID),
		RunID:          strings.TrimSpace(req.RunID),
		Kind:           domain.EvidenceKindArtifact,
		Title:          truncateRunes("Variant analysis report: "+patchLabel(patch), 240),
		ArtifactID:     artifact.ID,
		SHA256:         artifact.SHA256,
		ProvenanceJSON: string(prov),
		Trust:          domain.EvidenceTrustDerived,
		Citation:       "patch:" + patch.ID,
		CreatedAt:      now,
	}
	if existing, gerr := s.Store.ListEvidenceByRun(ctx, ev.RunID); gerr == nil {
		for _, e := range existing {
			if e.ID == ev.ID {
				return raw, artifact, evidenceID, nil
			}
		}
	}
	if err := s.Store.CreateEvidence(ctx, ev); err != nil && !errors.Is(err, store.ErrConflict) {
		return nil, nil, "", err
	}
	return raw, artifact, evidenceID, nil
}

func patchLabel(patch *domain.PatchRecord) string {
	if patch == nil {
		return "patch"
	}
	if strings.TrimSpace(patch.CVEID) != "" {
		return patch.CVEID
	}
	if strings.TrimSpace(patch.ID) != "" {
		return patch.ID
	}
	return "patch"
}

func mustJSONStringArray(items []string) string {
	if items == nil {
		items = []string{}
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

// DiffSources delegates to the configured QueryService.
func (s *VariantService) DiffSources(ctx context.Context, req DiffRequest) (*DiffResult, error) {
	if s == nil {
		return nil, ErrQueryNotConfigured
	}
	if s.Source == nil {
		if s.Store != nil && s.Patches != nil && s.Patches.Artifacts != nil {
			q := &QueryService{Store: s.Store, Artifacts: s.Patches.Artifacts, Redactor: s.Patches.Redactor, Now: s.Now}
			return q.DiffSources(ctx, req)
		}
		return nil, ErrQueryNotConfigured
	}
	return s.Source.DiffSources(ctx, req)
}
