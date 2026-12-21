package toolexec

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"pwnix/internal/toolcatalog"
)

const (
	maxSharpHoundZipBytes  = 32 << 20
	maxSharpHoundZipFiles  = 64
	maxSharpHoundZipEntry  = 8 << 20
	maxSharpHoundZipExpand = 64 << 20
)

func init() {
	if err := RegisterFileParser("sharphound_collect", parseSharpHoundFiles); err != nil {
		panic(fmt.Sprintf("toolexec: register sharphound file parser: %v", err))
	}
	if err := RegisterCollectFiles("sharphound_collect", func(_ toolcatalog.Manifest, _ map[string]any) ([]string, error) {
		return []string{"/work/out"}, nil
	}); err != nil {
		panic(fmt.Sprintf("toolexec: register sharphound collect files: %v", err))
	}
}

func normalizeSharpHoundOutput(obj map[string]any) (Phase3NormalizedOutput, error) {
	if !phase3KnownAny(obj, "tool", "parser", "domain", "collection", "files", "counts", "errors", "status", "actions", "summary", "evidence", "output") {
		return Phase3NormalizedOutput{}, fmt.Errorf("malformed sharphound output")
	}
	out := newPhase3Output("sharphound-json")
	setPhase3SummaryString(&out, "domain", obj["domain"], 253)
	setPhase3SummaryString(&out, "collection", obj["collection"], 64)
	setPhase3SummaryString(&out, "status", obj["status"], 64)
	for _, key := range []string{"users", "groups", "computers", "domains", "gpos", "ous", "containers", "trusts", "sessions", "acls"} {
		if raw, ok := obj["counts"]; ok {
			if m, ok := raw.(map[string]any); ok {
				if v, ok := m[key]; ok {
					setPhase3SummaryInt(&out, key, v)
				}
			}
		} else if v, ok := obj[key]; ok {
			setPhase3SummaryInt(&out, key, v)
		}
	}
	if files, ok := obj["files"].([]any); ok {
		out.Summary["files"] = int64(len(files))
	}
	if errs, ok := obj["errors"].([]any); ok {
		out.Summary["errors"] = int64(len(errs))
		for _, item := range errs {
			if s, ok := item.(string); ok {
				clean, changed := sanitizePhase3Text(s, 256)
				if changed {
					out.Redacted = true
				}
				if clean != "" {
					out.Evidence = append(out.Evidence, clean)
				}
			}
		}
	}
	actions, changed := phase3Actions(obj["actions"], []string{"collect"})
	out.Actions = actions
	if changed {
		out.Redacted = true
	}
	evidence, evChanged := phase3EvidenceFromObject(obj, "evidence", "output", "summary", "lines")
	if len(evidence) > 0 {
		out.Evidence = append(out.Evidence, evidence...)
	}
	if evChanged {
		out.Redacted = true
	}
	if b, ok := obj["redacted"].(bool); ok && b {
		out.Redacted = true
	}
	phase3MarkTruncated(&out, obj)
	return out, nil
}

func parseSharpHoundFiles(files []CollectedFile) (any, error) {
	if len(files) == 0 {
		return nil, fmt.Errorf("toolexec: no sharphound output files collected")
	}
	type fileSummary struct {
		Path      string `json:"path"`
		Bytes     int    `json:"bytes"`
		Objects   int    `json:"objects"`
		Kind      string `json:"kind,omitempty"`
		Truncated bool   `json:"truncated,omitempty"`
	}
	summary := map[string]any{
		"parser": "sharphound-summary",
		"files":  []fileSummary{},
		"counts": map[string]int{},
		"errors": []string{},
	}
	var fileOut []fileSummary
	counts := map[string]int{}
	var errorsOut []string
	var totalBytes int64
	for _, f := range files {
		if !strings.HasPrefix(f.Path, "/work/out/") || len(f.Data) == 0 {
			continue
		}
		if strings.HasSuffix(strings.ToLower(f.Path), ".zip") {
			if len(f.Data) > maxSharpHoundZipBytes {
				return nil, fmt.Errorf("%w: sharphound zip exceeds %d bytes", ErrOutputTooLarge, maxSharpHoundZipBytes)
			}
			entries, cerr := readSharpHoundZip(f.Data)
			if cerr != nil {
				return nil, cerr
			}
			for _, e := range entries {
				totalBytes += int64(len(e.Data))
				if totalBytes > maxSharpHoundZipExpand {
					return nil, fmt.Errorf("%w: sharphound zip expansion exceeds limit", ErrOutputTooLarge)
				}
				kind, objects, cnts := inspectSharpHoundJSON(e.Name, e.Data)
				fileOut = append(fileOut, fileSummary{Path: "/work/out/" + e.Name, Bytes: len(e.Data), Objects: objects, Kind: kind})
				for k, v := range cnts {
					counts[k] += v
				}
				if objects < 0 {
					errorsOut = append(errorsOut, "invalid json in "+e.Name)
				}
			}
			continue
		}
		if len(f.Data) > maxSharpHoundZipEntry {
			return nil, fmt.Errorf("%w: sharphound file %q exceeds entry limit", ErrOutputTooLarge, f.Path)
		}
		kind, objects, cnts := inspectSharpHoundJSON(f.Path, f.Data)
		fileOut = append(fileOut, fileSummary{Path: f.Path, Bytes: len(f.Data), Objects: objects, Kind: kind})
		for k, v := range cnts {
			counts[k] += v
		}
		if objects < 0 {
			errorsOut = append(errorsOut, "invalid json in "+f.Path)
		}
	}
	if len(fileOut) == 0 {
		return nil, fmt.Errorf("toolexec: no parseable sharphound files under /work/out")
	}
	summary["files"] = fileOut
	summary["counts"] = counts
	summary["errors"] = errorsOut
	encoded, err := json.Marshal(summary)
	if err != nil {
		return nil, err
	}
	// Reuse the strict phase3 redaction/normalization pipeline so secrets in
	// file names/summaries never leak.
	out, ok := parsePhase3Stdout("sharphound-json", encoded, parsedOutputDefaultMaxBytes)
	if !ok {
		return nil, fmt.Errorf("toolexec: normalize sharphound summary failed")
	}
	var normalized Phase3NormalizedOutput
	if err := json.Unmarshal([]byte(out), &normalized); err != nil {
		return nil, err
	}
	return normalized, nil
}

type sharpHoundZipEntry struct {
	Name string
	Data []byte
}

func readSharpHoundZip(data []byte) ([]sharpHoundZipEntry, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("toolexec: invalid sharphound zip: %w", err)
	}
	if len(zr.File) > maxSharpHoundZipFiles {
		return nil, fmt.Errorf("%w: sharphound zip exceeds %d entries", ErrOutputTooLarge, maxSharpHoundZipFiles)
	}
	seen := map[string]bool{}
	var out []sharpHoundZipEntry
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("toolexec: sharphound zip contains symlink %q", f.Name)
		}
		clean := strings.TrimPrefix(strings.ReplaceAll(f.Name, "\\", "/"), "./")
		if clean == "" || strings.HasPrefix(clean, "/") || strings.Contains(clean, "..") || strings.ContainsAny(clean, "\x00") {
			return nil, fmt.Errorf("toolexec: invalid sharphound zip path %q", f.Name)
		}
		if seen[clean] {
			return nil, fmt.Errorf("toolexec: duplicate sharphound zip entry %q", clean)
		}
		seen[clean] = true
		if !strings.HasSuffix(strings.ToLower(clean), ".json") {
			continue
		}
		rc, oerr := f.Open()
		if oerr != nil {
			return nil, fmt.Errorf("toolexec: open sharphound zip entry %q: %w", clean, oerr)
		}
		limited := io.LimitReader(rc, maxSharpHoundZipEntry+1)
		content, rerr := io.ReadAll(limited)
		_ = rc.Close()
		if rerr != nil {
			return nil, fmt.Errorf("toolexec: read sharphound zip entry %q: %w", clean, rerr)
		}
		if len(content) > maxSharpHoundZipEntry {
			return nil, fmt.Errorf("%w: sharphound zip entry %q exceeds limit", ErrOutputTooLarge, clean)
		}
		if len(content) == 0 {
			continue
		}
		out = append(out, sharpHoundZipEntry{Name: clean, Data: content})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("toolexec: sharphound zip contains no JSON files")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func inspectSharpHoundJSON(path string, data []byte) (string, int, map[string]int) {
	counts := map[string]int{}
	base := strings.ToLower(path)
	kind := "unknown"
	for _, candidate := range []string{"users", "groups", "computers", "domains", "gpos", "ous", "containers", "trusts", "sessions", "acls"} {
		if strings.Contains(base, candidate) {
			kind = candidate
			break
		}
	}
	trimmed := bytes.TrimSpace(data)
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		// Bounded text summary (for example SharpHound console summary).
		text := string(trimmed)
		if strings.Contains(strings.ToLower(text), "sharphound") || strings.Contains(strings.ToLower(text), "collected") {
			return "summary", 0, counts
		}
		return kind, -1, counts
	}
	if dataArr, ok := obj["data"].([]any); ok {
		counts[kind] = len(dataArr)
		return kind, len(dataArr), counts
	}
	if rows, ok := obj["rows"].([]any); ok {
		counts[kind] = len(rows)
		return kind, len(rows), counts
	}
	counts[kind] = len(obj)
	return kind, len(obj), counts
}
