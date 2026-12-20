package toolexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	desktopParserMaxInputBytes = 4 << 20
	desktopSnippetSampleBytes  = 4096
	desktopSnippetMaxRunes     = 512

	maxDesktopASARFiles       = 2000
	maxDesktopCDPPages        = 256
	maxDesktopNativeFacts     = 64
	maxDesktopEvidenceIDs     = 64
	maxDesktopLimitations     = 32
	maxDesktopShortFieldRunes = 128
	maxDesktopTextRunes       = 512
)

var desktopCDPPageIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// DesktopASARNormalizedOutput is the bounded normalized output for the
// desktop-asar-json parser.
type DesktopASARNormalizedOutput struct {
	Parser      string   `json:"parser"`
	Files       []string `json:"files"`
	Total       int      `json:"total"`
	Main        string   `json:"main,omitempty"`
	Preload     string   `json:"preload,omitempty"`
	Fuses       []string `json:"fuses,omitempty"`
	Limitations []string `json:"limitations,omitempty"`
	Executed    bool     `json:"executed"`
	Truncated   bool     `json:"truncated,omitempty"`
	Malformed   bool     `json:"malformed,omitempty"`
	Snippet     string   `json:"snippet,omitempty"`
}

// DesktopCDPPage is one bounded CDP target/page record.
type DesktopCDPPage struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type,omitempty"`
	Title    string `json:"title,omitempty"`
	URL      string `json:"url,omitempty"`
	Attached bool   `json:"attached,omitempty"`
}

// DesktopCDPNormalizedOutput is the bounded normalized output for the
// desktop-cdp-json parser.
type DesktopCDPNormalizedOutput struct {
	Parser      string           `json:"parser"`
	Targets     []string         `json:"targets"`
	Pages       []DesktopCDPPage `json:"pages"`
	Limitations []string         `json:"limitations,omitempty"`
	Truncated   bool             `json:"truncated,omitempty"`
	Malformed   bool             `json:"malformed,omitempty"`
	Snippet     string           `json:"snippet,omitempty"`
}

// DesktopNativeNormalizedOutput is the bounded normalized output for the
// desktop-native-json parser.
type DesktopNativeNormalizedOutput struct {
	Parser       string   `json:"parser"`
	Provider     string   `json:"provider,omitempty"`
	Format       string   `json:"format,omitempty"`
	Architecture string   `json:"architecture,omitempty"`
	Facts        []string `json:"facts,omitempty"`
	EvidenceIDs  []string `json:"evidence_ids,omitempty"`
	Limitations  []string `json:"limitations,omitempty"`
	Truncated    bool     `json:"truncated,omitempty"`
	Malformed    bool     `json:"malformed,omitempty"`
	Snippet      string   `json:"snippet,omitempty"`
}

func init() {
	for parserName, fn := range map[string]ParserFunc{
		"desktop-asar-json":   parseDesktopASARStdout,
		"desktop-cdp-json":    parseDesktopCDPStdout,
		"desktop-native-json": parseDesktopNativeStdout,
	} {
		name, parserFn := parserName, fn
		if err := RegisterParser(name, parserFn); err != nil {
			panic(fmt.Sprintf("toolexec: register desktop parser %s: %v", name, err))
		}
	}
}

func decodeDesktopJSON(raw []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return value, true
}

func desktopSanitizedSnippet(input []byte) string {
	sample := input
	if len(sample) > desktopSnippetSampleBytes {
		sample = sample[:desktopSnippetSampleBytes]
	}
	return cleanParsedText(string(sample), desktopSnippetMaxRunes)
}

func desktopFallbackOutput(parser string, input []byte, maxBytes int) string {
	snippet := desktopSanitizedSnippet(input)
	payload := map[string]any{
		"parser":    parser,
		"malformed": true,
		"truncated": true,
		"snippet":   snippet,
	}
	encoded, err := json.Marshal(payload)
	if err == nil && (maxBytes <= 0 || len(encoded) <= maxBytes) {
		return string(encoded)
	}
	for len(snippet) > 0 {
		runes := []rune(snippet)
		if len(runes) <= 1 {
			break
		}
		runes = runes[:len(runes)/2]
		payload["snippet"] = string(runes)
		encoded, err = json.Marshal(payload)
		if err == nil && (maxBytes <= 0 || len(encoded) <= maxBytes) {
			return string(encoded)
		}
	}
	payload["snippet"] = ""
	encoded, err = json.Marshal(payload)
	if err == nil && (maxBytes <= 0 || len(encoded) <= maxBytes) {
		return string(encoded)
	}
	return boundedPartialJSON(parser, `{"malformed":true,"truncated":true}`, maxBytes)
}

func encodeDesktopOutput(parser string, value any, maxBytes int) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return `{"malformed":true,"truncated":true}`
	}
	if maxBytes <= 0 || len(encoded) <= maxBytes {
		return string(encoded)
	}
	return boundedPartialJSON(parser, string(encoded), maxBytes)
}

func desktopStringList(raw any, maxItems, maxRunes int) ([]string, bool) {
	items, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, minInt(len(items), maxItems))
	seen := make(map[string]bool, len(items))
	truncated := false
	for _, item := range items {
		if len(out) >= maxItems {
			truncated = true
			break
		}
		text, ok := item.(string)
		if !ok {
			continue
		}
		cleaned := cleanParsedText(text, maxRunes)
		if cleaned == "" || seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		out = append(out, cleaned)
	}
	return out, truncated
}

func parseDesktopASARStdout(input []byte, maxBytes int) (string, bool) {
	if len(bytes.TrimSpace(input)) == 0 {
		return "", false
	}
	if maxBytes <= 0 {
		maxBytes = parsedOutputDefaultMaxBytes
	}
	const parser = "desktop-asar-json"
	if len(input) > desktopParserMaxInputBytes {
		return desktopFallbackOutput(parser, input, maxBytes), true
	}
	value, ok := decodeDesktopJSON(input)
	if ok {
		if obj, isObj := value.(map[string]any); isObj {
			rawFiles, hasFiles := obj["files"]
			if hasFiles {
				if files, truncatedList := desktopStringList(rawFiles, maxDesktopASARFiles, maxDesktopTextRunes); files != nil {
					out := DesktopASARNormalizedOutput{
						Parser:    parser,
						Files:     files,
						Total:     len(files),
						Executed:  false,
						Truncated: truncatedList,
					}
					if totalRaw, ok := obj["total"].(json.Number); ok {
						if n, err := totalRaw.Int64(); err == nil && n >= int64(len(files)) {
							out.Total = int(n)
						}
					} else if len(files) == maxDesktopASARFiles {
						out.Truncated = true
					}
					if main, ok := obj["main"].(string); ok {
						out.Main = cleanParsedText(main, maxDesktopTextRunes)
					}
					if preload, ok := obj["preload"].(string); ok {
						out.Preload = cleanParsedText(preload, maxDesktopTextRunes)
					}
					if fuses, truncatedFuses := desktopStringList(obj["fuses"], 64, maxDesktopShortFieldRunes); fuses != nil {
						out.Fuses = fuses
						if truncatedFuses {
							out.Truncated = true
						}
					}
					if limitations, truncatedLimitations := desktopStringList(obj["limitations"], maxDesktopLimitations, maxDesktopTextRunes); limitations != nil {
						out.Limitations = limitations
						if truncatedLimitations {
							out.Truncated = true
						}
					}
					return encodeDesktopOutput(parser, out, maxBytes), true
				}
			}
		}
	}
	// @electron/asar list emits newline-separated relative paths.
	lines := bytes.Split(bytes.TrimSpace(input), []byte("\n"))
	files := make([]string, 0, minInt(len(lines), maxDesktopASARFiles))
	seen := make(map[string]bool, len(lines))
	truncated := false
	for _, rawLine := range lines {
		line := strings.TrimSpace(string(rawLine))
		if line == "" {
			continue
		}
		if !isDesktopASARListPath(line) {
			return desktopFallbackOutput(parser, input, maxBytes), true
		}
		if len(files) >= maxDesktopASARFiles {
			truncated = true
			break
		}
		cleaned := cleanParsedText(line, maxDesktopTextRunes)
		if cleaned == "" || seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		files = append(files, cleaned)
	}
	if len(files) == 0 {
		return desktopFallbackOutput(parser, input, maxBytes), true
	}
	return encodeDesktopOutput(parser, DesktopASARNormalizedOutput{
		Parser:    parser,
		Files:     files,
		Total:     len(files),
		Executed:  false,
		Truncated: truncated,
	}, maxBytes), true
}

func isDesktopASARListPath(line string) bool {
	if line == "" || len(line) > maxDesktopTextRunes || strings.Contains(line, "..") {
		return false
	}
	for _, r := range line {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '/', r == '.', r == '_', r == '-', r == '@', r == '+', r == '~':
		default:
			return false
		}
	}
	return true
}

func parseDesktopCDPStdout(input []byte, maxBytes int) (string, bool) {
	if len(bytes.TrimSpace(input)) == 0 {
		return "", false
	}
	if maxBytes <= 0 {
		maxBytes = parsedOutputDefaultMaxBytes
	}
	const parser = "desktop-cdp-json"
	if len(input) > desktopParserMaxInputBytes {
		return desktopFallbackOutput(parser, input, maxBytes), true
	}
	value, ok := decodeDesktopJSON(input)
	if !ok {
		return desktopFallbackOutput(parser, input, maxBytes), true
	}
	var rawPages []any
	var rawTargets []any
	var rawLimitations any
	switch typed := value.(type) {
	case []any:
		rawPages = typed
	case map[string]any:
		pagesVal, hasPages := typed["pages"]
		if hasPages {
			pages, ok := pagesVal.([]any)
			if !ok {
				return desktopFallbackOutput(parser, input, maxBytes), true
			}
			rawPages = pages
		}
		if targetsVal, hasTargets := typed["targets"]; hasTargets {
			if targets, ok := targetsVal.([]any); ok {
				rawTargets = targets
			}
		}
		rawLimitations = typed["limitations"]
		if !hasPages && len(rawTargets) == 0 {
			return desktopFallbackOutput(parser, input, maxBytes), true
		}
	default:
		return desktopFallbackOutput(parser, input, maxBytes), true
	}

	out := DesktopCDPNormalizedOutput{
		Parser:  parser,
		Targets: []string{},
		Pages:   []DesktopCDPPage{},
	}
	seen := make(map[string]bool, len(rawPages))
	for _, rawPage := range rawPages {
		if len(out.Pages) >= maxDesktopCDPPages {
			out.Truncated = true
			break
		}
		pageObj, ok := rawPage.(string)
		if ok {
			id := cleanParsedText(pageObj, maxDesktopShortFieldRunes)
			if !desktopCDPPageIDPattern.MatchString(id) || seen[id] {
				continue
			}
			seen[id] = true
			out.Targets = append(out.Targets, id)
			out.Pages = append(out.Pages, DesktopCDPPage{ID: id})
			continue
		}
		pageMap, ok := rawPage.(map[string]any)
		if !ok {
			continue
		}
		rawID, _ := pageMap["id"].(string)
		id := cleanParsedText(rawID, maxDesktopShortFieldRunes)
		if !desktopCDPPageIDPattern.MatchString(id) || seen[id] {
			continue
		}
		seen[id] = true
		page := DesktopCDPPage{ID: id}
		if rawType, ok := pageMap["type"].(string); ok {
			page.Type = cleanParsedText(rawType, 64)
		}
		if rawTitle, ok := pageMap["title"].(string); ok {
			page.Title = cleanParsedText(rawTitle, 256)
		}
		if rawURL, ok := pageMap["url"].(string); ok {
			page.URL = cleanDesktopCDPURL(rawURL)
		}
		if attached, ok := pageMap["attached"].(bool); ok {
			page.Attached = attached
		}
		out.Targets = append(out.Targets, id)
		out.Pages = append(out.Pages, page)
	}
	if len(rawTargets) > 0 {
		targets, truncatedTargets := desktopStringList(rawTargets, maxDesktopCDPPages, maxDesktopShortFieldRunes)
		if truncatedTargets {
			out.Truncated = true
		}
		seenTarget := make(map[string]bool, len(out.Targets))
		for _, id := range out.Targets {
			seenTarget[id] = true
		}
		for _, id := range targets {
			if desktopCDPPageIDPattern.MatchString(id) && !seenTarget[id] {
				seenTarget[id] = true
				out.Targets = append(out.Targets, id)
			}
		}
	}
	if rawLimitations != nil {
		if limitations, truncatedLimitations := desktopStringList(rawLimitations, maxDesktopLimitations, maxDesktopTextRunes); limitations != nil {
			out.Limitations = limitations
			if truncatedLimitations {
				out.Truncated = true
			}
		}
	}
	if len(out.Pages) == 0 && len(out.Targets) == 0 && len(rawPages) > 0 {
		return desktopFallbackOutput(parser, input, maxBytes), true
	}
	return encodeDesktopOutput(parser, out, maxBytes), true
}

func cleanDesktopCDPURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if i := strings.IndexAny(trimmed, "?#"); i >= 0 {
		trimmed = trimmed[:i]
	}
	return cleanParsedText(trimmed, maxDesktopTextRunes)
}

func parseDesktopNativeStdout(input []byte, maxBytes int) (string, bool) {
	if len(bytes.TrimSpace(input)) == 0 {
		return "", false
	}
	if maxBytes <= 0 {
		maxBytes = parsedOutputDefaultMaxBytes
	}
	const parser = "desktop-native-json"
	if len(input) > desktopParserMaxInputBytes {
		return desktopFallbackOutput(parser, input, maxBytes), true
	}
	value, ok := decodeDesktopJSON(input)
	if !ok {
		return desktopFallbackOutput(parser, input, maxBytes), true
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return desktopFallbackOutput(parser, input, maxBytes), true
	}
	recognized := false
	out := DesktopNativeNormalizedOutput{Parser: parser}
	readString := func(key string, maxRunes int) string {
		raw, exists := obj[key]
		if !exists {
			return ""
		}
		recognized = true
		text, ok := raw.(string)
		if !ok {
			return ""
		}
		return cleanParsedText(text, maxRunes)
	}
	out.Provider = readString("provider", maxDesktopShortFieldRunes)
	out.Format = readString("format", maxDesktopShortFieldRunes*2)
	out.Architecture = readString("architecture", maxDesktopShortFieldRunes)
	if factsRaw, exists := obj["facts"]; exists {
		recognized = true
		if facts, truncated := desktopStringList(factsRaw, maxDesktopNativeFacts, maxDesktopTextRunes); facts != nil {
			out.Facts = facts
			if truncated {
				out.Truncated = true
			}
		}
	}
	if idsRaw, exists := obj["evidence_ids"]; exists {
		recognized = true
		if ids, truncated := desktopStringList(idsRaw, maxDesktopEvidenceIDs, maxDesktopShortFieldRunes); ids != nil {
			for _, id := range ids {
				if desktopCDPPageIDPattern.MatchString(id) {
					out.EvidenceIDs = append(out.EvidenceIDs, id)
				}
			}
			if truncated {
				out.Truncated = true
			}
		}
	}
	if limitationsRaw, exists := obj["limitations"]; exists {
		recognized = true
		if limitations, truncated := desktopStringList(limitationsRaw, maxDesktopLimitations, maxDesktopTextRunes); limitations != nil {
			out.Limitations = limitations
			if truncated {
				out.Truncated = true
			}
		}
	}
	if !recognized {
		return desktopFallbackOutput(parser, input, maxBytes), true
	}
	return encodeDesktopOutput(parser, out, maxBytes), true
}
