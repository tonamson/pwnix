// Package desktoptools owns the V4 desktop Electron/CEF/native adapters:
// bounded ASAR header inspection without execution, loopback-only CDP target
// probing, native provider dispatch through isolated REA/executor backends and
// honest QEMU/Wine/macOS capability probes.
package desktoptools

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	stdpath "path"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/platform"
)

const (
	// DefaultASARMaxEntries bounds the returned file listing when maxEntries is
	// not supplied. MaxASAREntries is the hard upper bound.
	DefaultASARMaxEntries = 1000
	MaxASAREntries        = 20000
	// MaxASARHeaderBytes bounds the parsed ASAR header pickle. MaxASARMetadataBytes
	// bounds any file content read (root package.json only).
	MaxASARHeaderBytes   = 16 << 20
	MaxASARMetadataBytes = 256 << 10

	maxASARWalkEntries = 50000
	maxASARDepth       = 64
	maxASARNameBytes   = 255
	maxASARLimitations = 64
	maxASARFuses       = 64
)

// ASARReport is the bounded, read-only result of InspectASAR. Executed is
// always false: inspection never launches Node, Electron, npm or any other
// process.
type ASARReport struct {
	Files       []string `json:"files"`
	Main        string   `json:"main,omitempty"`
	Preload     string   `json:"preload,omitempty"`
	Fuses       []string `json:"fuses,omitempty"`
	Limitations []string `json:"limitations,omitempty"`
	Executed    bool     `json:"executed"`
}

type asarFileEntry struct {
	relPath    string
	offset     int64
	size       int64
	unpacked   bool
	executable bool
}

type asarWalker struct {
	file        *os.File
	dataStart   int64
	fileSize    int64
	entries     []asarFileEntry
	totalFiles  int
	unpacked    int
	walked      int
	pkgBytes    []byte
	pkgFound    bool
	pkgOversize bool
	limitations []string
}

// InspectASAR safely parses the ASAR header and file tree without executing
// or extracting anything. Traversal, absolute paths, backslash/drive paths,
// control characters and symlink-like entries fail closed with
// app_artifact_invalid; oversized headers fail with app_artifact_too_large.
func InspectASAR(artifactPath string, maxEntries int) (ASARReport, error) {
	if strings.TrimSpace(artifactPath) == "" || artifactPath != strings.TrimSpace(artifactPath) ||
		strings.ContainsAny(artifactPath, "\x00\r\n") || !utf8.ValidString(artifactPath) {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR artifact path is invalid")
	}
	if maxEntries <= 0 {
		maxEntries = DefaultASARMaxEntries
	}
	limitations := make([]string, 0, 4)
	if maxEntries > MaxASAREntries {
		maxEntries = MaxASAREntries
		limitations = appendASARLimitation(limitations, fmt.Sprintf("maxEntries capped at %d", MaxASAREntries))
	}

	f, err := os.Open(artifactPath)
	if err != nil {
		return ASARReport{}, platform.Wrap(platform.CodeAppArtifactInvalid, err, "open ASAR artifact")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return ASARReport{}, platform.Wrap(platform.CodeAppArtifactInvalid, err, "stat ASAR artifact")
	}
	if !info.Mode().IsRegular() {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR artifact must be a regular file")
	}
	fileSize := info.Size()
	if fileSize < 16 {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR artifact is too short")
	}

	var prefix [8]byte
	if _, err := io.ReadFull(f, prefix[:]); err != nil {
		return ASARReport{}, platform.Wrap(platform.CodeAppArtifactInvalid, err, "read ASAR size pickle")
	}
	if binary.LittleEndian.Uint32(prefix[0:4]) != 4 {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR size pickle is invalid")
	}
	headerSize := int64(binary.LittleEndian.Uint32(prefix[4:8]))
	if headerSize < 8 {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR header size is invalid")
	}
	if headerSize > MaxASARHeaderBytes {
		return ASARReport{}, platform.Errorf(platform.CodeAppArtifactTooLarge,
			"ASAR header size %d exceeds %d byte limit", headerSize, MaxASARHeaderBytes)
	}
	if headerSize > fileSize-8 {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR header extends beyond the file")
	}
	headerBuf := make([]byte, headerSize)
	if _, err := f.ReadAt(headerBuf, 8); err != nil {
		return ASARReport{}, platform.Wrap(platform.CodeAppArtifactInvalid, err, "read ASAR header")
	}
	payloadSize := int64(binary.LittleEndian.Uint32(headerBuf[0:4]))
	if payloadSize < 4 || payloadSize+4 > headerSize {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR header pickle is invalid")
	}
	jsonLen := int64(binary.LittleEndian.Uint32(headerBuf[4:8]))
	if jsonLen <= 0 || jsonLen > payloadSize-4 || 8+jsonLen > headerSize {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR header JSON length is invalid")
	}
	headerJSON := headerBuf[8 : 8+jsonLen]
	if !utf8.Valid(headerJSON) {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR header JSON is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(headerJSON))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR header JSON is invalid")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR header JSON has trailing data")
	}
	if root == nil {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR header must be a JSON object")
	}
	filesObj, ok := root["files"].(map[string]any)
	if !ok {
		return ASARReport{}, platform.NewError(platform.CodeAppArtifactInvalid, "ASAR header is missing the files object")
	}

	w := &asarWalker{
		file:        f,
		dataStart:   8 + headerSize,
		fileSize:    fileSize,
		limitations: limitations,
	}
	if err := w.walk("", filesObj, 0); err != nil {
		return ASARReport{}, err
	}

	allPaths := make([]string, len(w.entries))
	pathSet := make(map[string]bool, len(w.entries))
	for i, entry := range w.entries {
		allPaths[i] = entry.relPath
		pathSet[entry.relPath] = true
	}
	sort.Strings(allPaths)

	listed := allPaths
	if len(listed) > maxEntries {
		listed = listed[:maxEntries]
		w.limitations = appendASARLimitation(w.limitations,
			fmt.Sprintf("file listing truncated to %d of %d files", maxEntries, len(allPaths)))
	}

	report := ASARReport{
		Files:       listed,
		Limitations: w.limitations,
		Executed:    false,
	}
	if !w.pkgFound && !w.pkgOversize {
		report.Limitations = appendASARLimitation(report.Limitations,
			"package.json not found in ASAR; main, preload and declared fuse metadata are unavailable")
	}
	if w.pkgFound {
		w.applyPackageJSON(&report, pathSet)
	}
	if report.Preload == "" {
		if candidate := inferPreload(allPaths); candidate != "" {
			report.Preload = candidate
			report.Limitations = appendASARLimitation(report.Limitations,
				"preload inferred from file name because package.json declares no preload field")
		}
	}
	if len(report.Fuses) > 0 {
		report.Limitations = appendASARLimitation(report.Limitations,
			"fuse values are declared package.json metadata only; Electron fuse wire state in the native binary was not inspected")
	} else {
		report.Limitations = appendASARLimitation(report.Limitations,
			"Electron fuse state is stored in the Electron binary and cannot be verified from the ASAR header alone")
	}
	if w.unpacked > 0 {
		report.Limitations = appendASARLimitation(report.Limitations,
			fmt.Sprintf("%d unpacked ASAR entries are listed by name only and were not read from .asar.unpacked", w.unpacked))
	}
	if report.Files == nil {
		report.Files = []string{}
	}
	if report.Fuses == nil {
		report.Fuses = []string{}
	}
	return report, nil
}

func (w *asarWalker) walk(prefix string, entries map[string]any, depth int) error {
	if depth > maxASARDepth {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR directory depth exceeds %d", maxASARDepth)
	}
	keys := make([]string, 0, len(entries))
	for name := range entries {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		if err := validateASARComponent(name); err != nil {
			return err
		}
		w.walked++
		if w.walked > maxASARWalkEntries {
			return platform.Errorf(platform.CodeAppArtifactTooLarge,
				"ASAR entry count exceeds %d", maxASARWalkEntries)
		}
		rel := name
		if prefix != "" {
			rel = prefix + "/" + name
		}
		if len(rel) > 4096 {
			return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR entry path exceeds 4096 bytes")
		}
		rawEntry, ok := entries[name]
		if !ok {
			return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR entry %q is missing", rel)
		}
		entry, ok := rawEntry.(map[string]any)
		if !ok {
			return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR entry %q is not an object", rel)
		}
		for _, symKey := range []string{"link", "symlink"} {
			if _, exists := entry[symKey]; exists {
				return platform.Errorf(platform.CodeAppArtifactInvalid,
					"ASAR symlink-like entry %q is rejected", rel)
			}
		}
		if rawType, exists := entry["type"]; exists {
			if typeName, ok := rawType.(string); ok {
				lower := strings.ToLower(strings.TrimSpace(typeName))
				if lower == "symlink" || lower == "link" {
					return platform.Errorf(platform.CodeAppArtifactInvalid,
						"ASAR symlink-like entry %q is rejected", rel)
				}
			}
		}
		if childRaw, hasFiles := entry["files"]; hasFiles {
			if _, hasSize := entry["size"]; hasSize {
				return platform.Errorf(platform.CodeAppArtifactInvalid,
					"ASAR directory entry %q must not declare a size", rel)
			}
			child, ok := childRaw.(map[string]any)
			if !ok {
				return platform.Errorf(platform.CodeAppArtifactInvalid,
					"ASAR directory entry %q files field must be an object", rel)
			}
			if err := w.walk(rel, child, depth+1); err != nil {
				return err
			}
			continue
		}

		sizeRaw, hasSize := entry["size"]
		if !hasSize {
			return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR file entry %q is missing size", rel)
		}
		size, err := parseASARInt(sizeRaw)
		if err != nil || size < 0 {
			return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR file entry %q has invalid size", rel)
		}
		unpacked := false
		if rawUnpacked, exists := entry["unpacked"]; exists {
			value, ok := rawUnpacked.(bool)
			if !ok {
				return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR file entry %q has invalid unpacked flag", rel)
			}
			unpacked = value
		}
		offset := int64(-1)
		if rawOffset, exists := entry["offset"]; exists {
			offsetStr, ok := rawOffset.(string)
			if !ok {
				return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR file entry %q offset must be a decimal string", rel)
			}
			parsed, err := parseASAROffset(offsetStr)
			if err != nil {
				return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR file entry %q has invalid offset", rel)
			}
			offset = parsed
		}
		executable := false
		if rawExec, exists := entry["executable"]; exists {
			value, ok := rawExec.(bool)
			if !ok {
				return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR file entry %q has invalid executable flag", rel)
			}
			executable = value
		}
		if unpacked {
			w.unpacked++
		} else {
			if offset < 0 {
				return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR file entry %q is missing offset", rel)
			}
			dataSize := w.fileSize - w.dataStart
			if size > dataSize || offset > dataSize-size {
				return platform.Errorf(platform.CodeAppArtifactInvalid,
					"ASAR file entry %q range is outside the archive", rel)
			}
		}
		if rel == "package.json" && !unpacked {
			if size > MaxASARMetadataBytes {
				w.pkgOversize = true
				w.limitations = appendASARLimitation(w.limitations,
					fmt.Sprintf("package.json exceeds %d byte metadata limit; main, preload and fuses not parsed", MaxASARMetadataBytes))
			} else {
				data := make([]byte, size)
				if size > 0 {
					if _, err := w.file.ReadAt(data, w.dataStart+offset); err != nil {
						return platform.Wrap(platform.CodeAppArtifactInvalid, err, "read ASAR package.json")
					}
				}
				w.pkgBytes = data
				w.pkgFound = true
			}
		}
		w.entries = append(w.entries, asarFileEntry{
			relPath:    rel,
			offset:     offset,
			size:       size,
			unpacked:   unpacked,
			executable: executable,
		})
		w.totalFiles++
	}
	return nil
}

func (w *asarWalker) applyPackageJSON(report *ASARReport, pathSet map[string]bool) {
	if len(w.pkgBytes) == 0 {
		report.Limitations = appendASARLimitation(report.Limitations, "package.json is empty; main, preload and fuses unavailable")
		return
	}
	dec := json.NewDecoder(bytes.NewReader(w.pkgBytes))
	dec.UseNumber()
	var pkg map[string]any
	if err := dec.Decode(&pkg); err != nil || pkg == nil {
		report.Limitations = appendASARLimitation(report.Limitations, "package.json is not valid JSON; main, preload and fuses unavailable")
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		report.Limitations = appendASARLimitation(report.Limitations, "package.json has trailing JSON data; main, preload and fuses unavailable")
		return
	}
	if rawMain, exists := pkg["main"]; exists {
		if mainPath := safePackageRelativePath(rawMain); mainPath != "" {
			report.Main = mainPath
			if !pathSet[mainPath] {
				report.Limitations = appendASARLimitation(report.Limitations,
					fmt.Sprintf("package.json main %q is not present in the ASAR file listing", mainPath))
			}
		} else {
			report.Limitations = appendASARLimitation(report.Limitations, "package.json main is not a safe relative path")
		}
	}
	if rawPreload, exists := pkg["preload"]; exists {
		if preloadPath := safePackageRelativePath(rawPreload); preloadPath != "" {
			report.Preload = preloadPath
			if !pathSet[preloadPath] {
				report.Limitations = appendASARLimitation(report.Limitations,
					fmt.Sprintf("package.json preload %q is not present in the ASAR file listing", preloadPath))
			}
		} else {
			report.Limitations = appendASARLimitation(report.Limitations, "package.json preload is not a safe relative path")
		}
	}
	for _, key := range []string{"fuses", "electronFuses"} {
		raw, exists := pkg[key]
		if !exists {
			continue
		}
		fuseMap, ok := raw.(map[string]any)
		if !ok {
			report.Limitations = appendASARLimitation(report.Limitations,
				fmt.Sprintf("package.json %s is not an object; fuse metadata ignored", key))
			continue
		}
		keys := make([]string, 0, len(fuseMap))
		for name := range fuseMap {
			keys = append(keys, name)
		}
		sort.Strings(keys)
		for _, name := range keys {
			if len(report.Fuses) >= maxASARFuses {
				report.Limitations = appendASARLimitation(report.Limitations,
					fmt.Sprintf("fuse metadata truncated to %d entries", maxASARFuses))
				break
			}
			if !validASARFuseName(name) {
				report.Limitations = appendASARLimitation(report.Limitations, "invalid fuse metadata key ignored")
				continue
			}
			value, ok := formatASARFuseValue(fuseMap[name])
			if !ok {
				report.Limitations = appendASARLimitation(report.Limitations,
					fmt.Sprintf("fuse metadata value for %q ignored", name))
				continue
			}
			report.Fuses = append(report.Fuses, name+"="+value)
		}
	}
	sort.Strings(report.Fuses)
}

func validateASARComponent(name string) error {
	if name == "" || name == "." || name == ".." {
		return platform.NewError(platform.CodeAppArtifactInvalid, "ASAR entry has an invalid empty or dot name")
	}
	if len(name) > maxASARNameBytes {
		return platform.NewError(platform.CodeAppArtifactInvalid, "ASAR entry name exceeds 255 bytes")
	}
	if !utf8.ValidString(name) {
		return platform.NewError(platform.CodeAppArtifactInvalid, "ASAR entry name is not valid UTF-8")
	}
	if strings.ContainsAny(name, "/\\:") {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR entry %q contains a path separator or drive marker", name)
	}
	for _, r := range name {
		if r == 0 || r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR entry %q contains control characters", name)
		}
	}
	if strings.HasPrefix(name, "/") {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "ASAR entry %q is an absolute path", name)
	}
	return nil
}

func parseASARInt(raw any) (int64, error) {
	switch value := raw.(type) {
	case json.Number:
		if n, err := strconv.ParseInt(value.String(), 10, 64); err == nil {
			return n, nil
		}
		return 0, fmt.Errorf("not an integer")
	case float64:
		if value != float64(int64(value)) {
			return 0, fmt.Errorf("not an integer")
		}
		return int64(value), nil
	case int64:
		return value, nil
	case int:
		return int64(value), nil
	case string:
		return strconv.ParseInt(value, 10, 64)
	default:
		return 0, fmt.Errorf("unsupported number type")
	}
}

func parseASAROffset(raw string) (int64, error) {
	if raw == "" || len(raw) > 20 {
		return 0, fmt.Errorf("empty or too long")
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("not decimal digits")
		}
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || parsed < 0 {
		return 0, fmt.Errorf("out of range")
	}
	return parsed, nil
}

func safePackageRelativePath(raw any) string {
	value, ok := raw.(string)
	if !ok {
		return ""
	}
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 512 || !utf8.ValidString(value) ||
		strings.ContainsAny(value, "\\:\x00\r\n") {
		return ""
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ""
		}
	}
	if strings.HasPrefix(value, "/") {
		return ""
	}
	cleaned := stdpath.Clean(value)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return ""
	}
	return cleaned
}

func inferPreload(files []string) string {
	for _, file := range files {
		base := stdpath.Base(file)
		switch base {
		case "preload.js", "preload.cjs", "preload.mjs", "preload.ts":
			return file
		}
	}
	return ""
}

func validASARFuseName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
		default:
			return false
		}
	}
	return true
}

func formatASARFuseValue(raw any) (string, bool) {
	switch value := raw.(type) {
	case bool:
		if value {
			return "true", true
		}
		return "false", true
	case string:
		trimmed := strings.TrimSpace(value)
		if trimmed == "" || len(trimmed) > 64 {
			return "", false
		}
		for _, r := range trimmed {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return "", false
			}
		}
		return trimmed, true
	case json.Number:
		text := value.String()
		if len(text) > 32 {
			return "", false
		}
		return text, true
	default:
		return "", false
	}
}

func appendASARLimitation(base []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" || len(base) >= maxASARLimitations {
		return base
	}
	for _, existing := range base {
		if existing == value {
			return base
		}
	}
	return append(base, value)
}
