package research

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	// DefaultFuzzBudgetSeconds is the default wall-clock fuzz budget (10m).
	DefaultFuzzBudgetSeconds = 600
	// MaxFuzzBudgetSeconds is the hard wall-clock fuzz budget ceiling (1h).
	MaxFuzzBudgetSeconds = 3600
	// DefaultFuzzCPUs is the default fuzz CPU allocation.
	DefaultFuzzCPUs = 1
	// MaxFuzzCPUs is the maximum fuzz CPU allocation.
	MaxFuzzCPUs = 4
	// DefaultFuzzMemoryBytes is the default sandbox memory limit (512 MiB).
	DefaultFuzzMemoryBytes int64 = 512 << 20
	// MinFuzzMemoryBytes is the minimum sandbox memory limit (64 MiB).
	MinFuzzMemoryBytes int64 = 64 << 20
	// MaxFuzzMemoryBytes is the maximum sandbox memory limit (2 GiB).
	MaxFuzzMemoryBytes int64 = 2 << 30
	// DefaultFuzzMaxCrashes is the default saved crash cap (100).
	DefaultFuzzMaxCrashes = 100
	// MaxFuzzMaxCrashes is the maximum saved crash cap (100).
	MaxFuzzMaxCrashes = 100
	// DefaultMaxInputBytes is the default per-input/crash size cap (1 MiB).
	DefaultMaxInputBytes int64 = 1 << 20
	// MaxHarnessTotalBytes bounds the total bytes of all harness files (256 KiB).
	MaxHarnessTotalBytes = 256 << 10
	// MaxHarnessFiles bounds the number of files in one harness draft.
	MaxHarnessFiles = 8
	// MaxHarnessBundleBytes bounds the serialized harness artifact read.
	MaxHarnessBundleBytes = 512 << 10
	// MaxHarnessRequestBytes bounds strict JSON harness request input.
	MaxHarnessRequestBytes = 64 << 10
	// MaxCampaignRequestBytes bounds strict JSON campaign request input.
	MaxCampaignRequestBytes = 64 << 10
)

var (
	// ErrHarnessInvalid reports an invalid harness request, draft, or content.
	ErrHarnessInvalid = errors.New("research: invalid fuzz harness")
	// ErrHarnessEntrypointNotFound reports an entrypoint not present in the index.
	ErrHarnessEntrypointNotFound = errors.New("research: harness entrypoint not found")
	// ErrHarnessTooLarge reports harness content exceeding hard bounds.
	ErrHarnessTooLarge = errors.New("research: fuzz harness exceeds size limits")
)

// Budget is the clamped fuzz campaign budget bound into the approval hash.
type Budget struct {
	FuzzTimeSeconds int   `json:"fuzz_time_seconds"`
	CPUS            int   `json:"cpus"`
	MemoryBytes     int64 `json:"memory_bytes"`
	MaxCrashes      int   `json:"max_crashes"`
	MaxInputBytes   int64 `json:"max_input_bytes"`
}

// DefaultBudget returns the documented default fuzz campaign budget.
func DefaultBudget() Budget {
	return Budget{
		FuzzTimeSeconds: DefaultFuzzBudgetSeconds,
		CPUS:            DefaultFuzzCPUs,
		MemoryBytes:     DefaultFuzzMemoryBytes,
		MaxCrashes:      DefaultFuzzMaxCrashes,
		MaxInputBytes:   DefaultMaxInputBytes,
	}
}

func clampFuzzBudget(b Budget, maxSeconds, maxCrashes int, maxInputBytes int64) Budget {
	if maxSeconds <= 0 || maxSeconds > MaxFuzzBudgetSeconds {
		maxSeconds = MaxFuzzBudgetSeconds
	}
	if maxCrashes <= 0 || maxCrashes > MaxFuzzMaxCrashes {
		maxCrashes = MaxFuzzMaxCrashes
	}
	if maxInputBytes <= 0 || maxInputBytes > DefaultMaxInputBytes {
		maxInputBytes = DefaultMaxInputBytes
	}
	out := DefaultBudget()
	if b.FuzzTimeSeconds > 0 {
		out.FuzzTimeSeconds = b.FuzzTimeSeconds
	}
	if out.FuzzTimeSeconds < 1 {
		out.FuzzTimeSeconds = 1
	}
	if out.FuzzTimeSeconds > maxSeconds {
		out.FuzzTimeSeconds = maxSeconds
	}
	if b.CPUS > 0 {
		out.CPUS = b.CPUS
	}
	if out.CPUS < 1 {
		out.CPUS = 1
	}
	if out.CPUS > MaxFuzzCPUs {
		out.CPUS = MaxFuzzCPUs
	}
	if b.MemoryBytes > 0 {
		out.MemoryBytes = b.MemoryBytes
	}
	if out.MemoryBytes < MinFuzzMemoryBytes {
		out.MemoryBytes = MinFuzzMemoryBytes
	}
	if out.MemoryBytes > MaxFuzzMemoryBytes {
		out.MemoryBytes = MaxFuzzMemoryBytes
	}
	if b.MaxCrashes > 0 {
		out.MaxCrashes = b.MaxCrashes
	}
	if out.MaxCrashes < 1 {
		out.MaxCrashes = 1
	}
	if out.MaxCrashes > maxCrashes {
		out.MaxCrashes = maxCrashes
	}
	if b.MaxInputBytes > 0 {
		out.MaxInputBytes = b.MaxInputBytes
	}
	if out.MaxInputBytes < 1 {
		out.MaxInputBytes = 1
	}
	if out.MaxInputBytes > maxInputBytes {
		out.MaxInputBytes = maxInputBytes
	}
	return out
}

// ClampBudget clamps a requested budget to the static hard defaults.
func ClampBudget(b Budget) Budget {
	return clampFuzzBudget(b, MaxFuzzBudgetSeconds, MaxFuzzMaxCrashes, DefaultMaxInputBytes)
}

// HarnessRequest selects one indexed source entrypoint and fuzz engine.
type HarnessRequest struct {
	EngagementID  string `json:"engagement_id"`
	SourceAssetID string `json:"source_asset_id"`
	Entrypoint    string `json:"entrypoint"`
	Engine        string `json:"engine"`
}

// HarnessFile is one deterministic file in a harness draft.
type HarnessFile struct {
	Path     string `json:"path"`
	Content  []byte `json:"content"`
	ReadOnly bool   `json:"read_only"`
}

// HarnessDraft is the validated harness bundle returned by Generate. The
// artifact is stored with trust "untrusted" and SHA256 is the bundle digest.
type HarnessDraft struct {
	SourceAssetID string        `json:"source_asset_id"`
	Entrypoint    string        `json:"entrypoint"`
	Engine        string        `json:"engine"`
	Files         []HarnessFile `json:"files"`
	MetadataJSON  string        `json:"metadata_json"`
	ArtifactID    string        `json:"artifact_id"`
	SHA256        string        `json:"sha256"`
}

// HarnessGenerator generates deterministic fuzz harness bundles from indexed
// source entrypoints. It never includes network calls or secrets.
type HarnessGenerator struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Source    *QueryService
	Redactor  *vault.Redactor
	Now       func() time.Time
}

type harnessMetadata struct {
	SchemaVersion int    `json:"schema_version"`
	SourceAssetID string `json:"source_asset_id"`
	Entrypoint    string `json:"entrypoint"`
	Engine        string `json:"engine"`
	Language      string `json:"language"`
	HarnessFile   string `json:"harness_file"`
	BuildFile     string `json:"build_file,omitempty"`
	SymbolPath    string `json:"symbol_path,omitempty"`
	SymbolLine    int    `json:"symbol_line,omitempty"`
}

type harnessBundle struct {
	SchemaVersion int                   `json:"schema_version"`
	SourceAssetID string                `json:"source_asset_id"`
	Entrypoint    string                `json:"entrypoint"`
	Engine        string                `json:"engine"`
	Language      string                `json:"language"`
	MetadataJSON  string                `json:"metadata_json"`
	Files         []harnessBundleFileIn `json:"files"`
}

type harnessBundleFileIn struct {
	Path     string `json:"path"`
	Content  string `json:"content"`
	ReadOnly bool   `json:"read_only"`
}

var (
	harnessIdentifierRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	harnessPathRE       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}(/[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}){0,7}$`)
	goPackageLineRE     = regexp.MustCompile(`(?m)^\s*package\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	goIdentifierRE      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	javaPackageRE       = regexp.MustCompile(`(?m)^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;`)
	javaClassDeclRE     = regexp.MustCompile(`^\s*(?:(?:public|protected|private|abstract|final|static|sealed|non-sealed)\s+)*(?:class|record|enum)\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	javaIdentifierRE    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	javaPackageNameRE   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$`)
	javaStaticRE        = regexp.MustCompile(`\bstatic\s+`)
)

var harnessForbiddenTokens = []string{
	"net/http", "socket", "curl", "wget", `exec.command("sh"`, "os.system",
	"subprocess", "http://", "https://",
}

var harnessSuspiciousFragments = []string{
	// Go imports/network/process primitives.
	`"net"`, `"os/exec"`, `"syscall"`, `"plugin"`, `"runtime/cgo"`, `import "c"`,
	// Python network/process/dynamic imports.
	"import socket", "import subprocess", "import os", "from os",
	"import requests", "import urllib", "import http", "import ctypes",
	"import pty", "import importlib", "__import__",
	// JS/TS network/process/browser.
	`require("http")`, `require('http')`, `require("https")`, `require('https')`,
	`require("net")`, `require('net')`, `require("child_process")`, `require('child_process')`,
	`from "http"`, `from 'http'`, `from "https"`, `from 'https'`,
	`from "child_process"`, `from 'child_process'`, `from "net"`, `from 'net'`,
	"xmlhttprequest", "websocket", "fetch(",
	// Java network/process/load.
	"java.net", "processbuilder", "runtime.getruntime", "system.loadlibrary",
	// C shell/network/process primitives.
	"#include <sys/socket.h>", "#include <netinet/", "#include <arpa/inet.h>",
	"#include <unistd.h>", "#include <stdlib.h>", "system(", "popen(",
	"execve(", "fork(", "dlopen(",
	// Shell invocation fragments.
	"sh -c", "bash -c", "/bin/sh", "/bin/bash",
}

func (g *HarnessGenerator) source() *QueryService {
	if g != nil && g.Source != nil {
		return g.Source
	}
	if g == nil {
		return nil
	}
	return &QueryService{Store: g.Store, Artifacts: g.Artifacts, Redactor: g.Redactor, Now: g.Now}
}

func (g *HarnessGenerator) redactor() *vault.Redactor {
	if g != nil && g.Redactor != nil {
		return g.Redactor
	}
	return vault.NewRedactor()
}

func engineLanguageAllowed(engine domain.FuzzEngine, language string) bool {
	language = strings.ToLower(strings.TrimSpace(language))
	switch engine {
	case domain.FuzzEngineGoFuzz:
		return language == LangGo
	case domain.FuzzEngineLibFuzzer, domain.FuzzEngineAFLPP:
		return language == LangC || language == LangCPP
	case domain.FuzzEngineAtheris:
		return language == LangPython
	case domain.FuzzEngineJazzer:
		return language == LangJavaScript || language == LangTypeScript || language == LangJava
	}
	return false
}

func harnessFileForLanguage(engine domain.FuzzEngine, language string) (string, error) {
	switch {
	case language == LangGo && engine == domain.FuzzEngineGoFuzz:
		return "fuzz_harness.go", nil
	case language == LangC && (engine == domain.FuzzEngineLibFuzzer || engine == domain.FuzzEngineAFLPP):
		return "fuzz_harness.c", nil
	case language == LangCPP && (engine == domain.FuzzEngineLibFuzzer || engine == domain.FuzzEngineAFLPP):
		return "fuzz_harness.cc", nil
	case language == LangPython && engine == domain.FuzzEngineAtheris:
		return "fuzz_harness.py", nil
	case language == LangJavaScript && engine == domain.FuzzEngineJazzer:
		return "fuzz_harness.js", nil
	case language == LangTypeScript && engine == domain.FuzzEngineJazzer:
		return "fuzz_harness.ts", nil
	case language == LangJava && engine == domain.FuzzEngineJazzer:
		return "FuzzHarness.java", nil
	}
	return "", fmt.Errorf("%w: engine %q is not compatible with language %q", ErrHarnessInvalid, engine, language)
}

func goFuzzFuncName(entrypoint string) string {
	if entrypoint == "" {
		return "FuzzHarness"
	}
	runes := []rune(entrypoint)
	first := runes[0]
	if first == '_' {
		return "FuzzHarness"
	}
	if first >= 'a' && first <= 'z' {
		runes[0] = first - ('a' - 'A')
	}
	name := string(runes)
	if !goIdentifierRE.MatchString(name) {
		return "FuzzHarness"
	}
	return "Fuzz" + name
}

func goPackageName(content string) string {
	m := goPackageLineRE.FindStringSubmatch(content)
	if len(m) == 2 && goIdentifierRE.MatchString(m[1]) {
		return m[1]
	}
	return "fuzzharness"
}

func buildHarnessTemplate(engine domain.FuzzEngine, language, entrypoint, fuzzFunc, pkg string) string {
	switch engine {
	case domain.FuzzEngineGoFuzz:
		if pkg == "" {
			pkg = "fuzzharness"
		}
		return fmt.Sprintf("// Go fuzz harness generated for entrypoint %s.\n"+
			"package %s\n\nimport \"testing\"\n\n"+
			"func %s(f *testing.F) {\n"+
			"\tf.Add([]byte(\"seed\"))\n"+
			"\tf.Fuzz(func(t *testing.T, data []byte) {\n"+
			"\t\t%s(data)\n"+
			"\t})\n}\n", entrypoint, pkg, fuzzFunc, entrypoint)
	case domain.FuzzEngineLibFuzzer, domain.FuzzEngineAFLPP:
		if language == LangCPP {
			return fmt.Sprintf("// C++ fuzz harness generated for entrypoint %s.\n"+
				"#include <cstddef>\n#include <cstdint>\n\n"+
				"extern int %s(const unsigned char *data, size_t size);\n\n"+
				"extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"+
				"\t(void)%s(data, (size_t)size);\n\treturn 0;\n}\n", entrypoint, entrypoint, entrypoint)
		}
		return fmt.Sprintf("// C fuzz harness generated for entrypoint %s.\n"+
			"#include <stddef.h>\n#include <stdint.h>\n\n"+
			"extern int %s(const unsigned char *data, size_t size);\n\n"+
			"int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"+
			"\t(void)%s(data, (size_t)size);\n\treturn 0;\n}\n", entrypoint, entrypoint, entrypoint)
	case domain.FuzzEngineAtheris:
		return fmt.Sprintf("# Python atheris harness generated for entrypoint %s.\n"+
			"import sys\nimport atheris\n\n\n"+
			"def test_one_input(data):\n    %s(data)\n\n\n"+
			"def main():\n    atheris.Setup(sys.argv, test_one_input)\n    atheris.Fuzz()\n\n\n"+
			"if __name__ == \"__main__\":\n    main()\n", entrypoint, entrypoint)
	case domain.FuzzEngineJazzer:
		switch language {
		case LangJava:
			// Java templates are generated by buildJavaHarnessTemplate after
			// inspecting the indexed source class/method.
			return ""
		case LangTypeScript:
			return fmt.Sprintf("// TypeScript Jazzer harness generated for entrypoint %s.\n"+
				"import { FuzzedDataProvider } from \"@jazzer.js/core\";\n\n"+
				"export function fuzz(data: Buffer): void {\n"+
				"  const provider = new FuzzedDataProvider(data);\n"+
				"  %s(provider);\n}\n", entrypoint, entrypoint)
		default:
			return fmt.Sprintf("// JavaScript Jazzer harness generated for entrypoint %s.\n"+
				"const { FuzzedDataProvider } = require(\"@jazzer.js/core\");\n\n"+
				"function fuzz(data) {\n"+
				"  const provider = new FuzzedDataProvider(data);\n"+
				"  %s(provider);\n}\n\n"+
				"module.exports = { fuzz };\n", entrypoint, entrypoint)
		}
	}
	return ""
}

type javaEntrypointInfo struct {
	ClassName string
	Package   string
	Static    bool
}

func analyzeJavaEntrypoint(content, sourcePath string, symbol SymbolView) (javaEntrypointInfo, error) {
	var info javaEntrypointInfo
	if symbol.Kind != "method" {
		return info, fmt.Errorf("%w: java entrypoint %q must resolve to a method", ErrHarnessInvalid, symbol.Name)
	}
	if len(content) > 64<<10 {
		content = content[:64<<10]
	}
	if m := javaPackageRE.FindStringSubmatch(content); len(m) == 2 {
		if !javaPackageNameRE.MatchString(m[1]) {
			return info, fmt.Errorf("%w: invalid java package in source", ErrHarnessInvalid)
		}
		info.Package = m[1]
	}
	lines := splitSourceLines(content)
	limit := symbol.Line
	if limit <= 0 || limit > len(lines) {
		limit = len(lines)
	}
	className := ""
	for i := 0; i < limit; i++ {
		m := javaClassDeclRE.FindStringSubmatch(lines[i])
		if len(m) != 2 {
			continue
		}
		if !javaIdentifierRE.MatchString(m[1]) {
			return info, fmt.Errorf("%w: invalid java class name in source", ErrHarnessInvalid)
		}
		className = m[1]
	}
	if className == "" {
		base := strings.TrimSuffix(path.Base(sourcePath), path.Ext(sourcePath))
		if !javaIdentifierRE.MatchString(base) {
			return info, fmt.Errorf("%w: cannot determine java entrypoint class", ErrHarnessInvalid)
		}
		className = base
	}
	info.ClassName = className
	methodLine := ""
	if symbol.Line >= 1 && symbol.Line <= len(lines) {
		methodLine = lines[symbol.Line-1]
	}
	methodRE := regexp.MustCompile(`\b` + regexp.QuoteMeta(symbol.Name) + `\s*\(`)
	found := methodRE.MatchString(symbol.Signature) || methodRE.MatchString(methodLine)
	if !found {
		start := symbol.Line - 2
		if start < 0 {
			start = 0
		}
		end := symbol.Line + 2
		if end > len(lines) {
			end = len(lines)
		}
		for i := start; i < end; i++ {
			if methodRE.MatchString(lines[i]) {
				found = true
				methodLine = lines[i]
				break
			}
		}
	}
	if !found {
		return info, fmt.Errorf("%w: java entrypoint %q not found in source", ErrHarnessInvalid, symbol.Name)
	}
	info.Static = javaStaticRE.MatchString(symbol.Signature) || javaStaticRE.MatchString(methodLine)
	return info, nil
}

func buildJavaHarnessTemplate(entrypoint string, info javaEntrypointInfo) string {
	var imports strings.Builder
	if info.Package != "" {
		fmt.Fprintf(&imports, "import %s.%s;\n", info.Package, info.ClassName)
	}
	imports.WriteString("import com.code_intelligence.jazzer.api.FuzzedDataProvider;\n")
	call := info.ClassName + "." + entrypoint + "(data.consumeRemainingAsBytes());"
	if !info.Static {
		call = "new " + info.ClassName + "()." + entrypoint + "(data.consumeRemainingAsBytes());"
	}
	return fmt.Sprintf("// Java Jazzer harness generated for entrypoint %s.\n%s\n"+
		"public class FuzzHarness {\n"+
		"    public static void fuzzerTestOneInput(FuzzedDataProvider data) {\n"+
		"        %s\n"+
		"    }\n}\n", entrypoint, imports.String(), call)
}

func harnessBuildArgv(engine domain.FuzzEngine, language, harnessFile string) []string {
	switch engine {
	case domain.FuzzEngineLibFuzzer:
		compiler := "clang"
		if language == LangCPP {
			compiler = "clang++"
		}
		return []string{compiler, "-fsanitize=fuzzer,address", "-g", "-O1", "-o", "/work/fuzz_harness", harnessFile}
	case domain.FuzzEngineAFLPP:
		compiler := "afl-clang-fast"
		if language == LangCPP {
			compiler = "afl-clang-fast++"
		}
		return []string{compiler, "-fsanitize=fuzzer,address", "-g", "-O1", "-o", "/work/fuzz_harness", harnessFile}
	}
	return nil
}

// Generate validates the engagement/source scope and indexed entrypoint symbol,
// validates the engine/language pairing, and stores a deterministic harness
// bundle artifact with trust "untrusted".
func (g *HarnessGenerator) Generate(ctx context.Context, req HarnessRequest) (*HarnessDraft, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if g == nil || g.Store == nil || g.Artifacts == nil {
		return nil, errors.New("research: harness generator is not configured")
	}
	src := g.source()
	if src == nil || src.Store == nil {
		return nil, errors.New("research: harness source query is not configured")
	}
	engagementID := strings.TrimSpace(req.EngagementID)
	sourceAssetID := strings.TrimSpace(req.SourceAssetID)
	entrypoint := strings.TrimSpace(req.Entrypoint)
	engine := domain.FuzzEngine(strings.ToLower(strings.TrimSpace(req.Engine)))
	if engagementID == "" || sourceAssetID == "" {
		return nil, fmt.Errorf("%w: engagement_id and source_asset_id are required", ErrHarnessInvalid)
	}
	if !engine.Valid() {
		return nil, fmt.Errorf("%w: unsupported fuzz engine %q", ErrHarnessInvalid, req.Engine)
	}
	if !harnessIdentifierRE.MatchString(entrypoint) {
		return nil, fmt.Errorf("%w: entrypoint must be a safe identifier", ErrHarnessInvalid)
	}
	if _, err := src.VerifyAssetScope(ctx, engagementID, sourceAssetID); err != nil {
		return nil, err
	}
	symbols, err := src.Symbols(ctx, sourceAssetID, entrypoint, 100)
	if err != nil {
		return nil, fmt.Errorf("research: harness symbol lookup: %w", err)
	}
	exactFound := false
	var chosen *SymbolView
	for i := range symbols {
		if symbols[i].Name != entrypoint {
			continue
		}
		exactFound = true
		if engineLanguageAllowed(engine, symbols[i].Language) {
			chosen = &symbols[i]
			break
		}
	}
	if !exactFound {
		return nil, fmt.Errorf("%w: %q is not present in the source index", ErrHarnessEntrypointNotFound, entrypoint)
	}
	if chosen == nil {
		return nil, fmt.Errorf("%w: engine %q does not support the entrypoint language", ErrHarnessInvalid, engine)
	}
	language := strings.ToLower(strings.TrimSpace(chosen.Language))
	harnessFile, err := harnessFileForLanguage(engine, language)
	if err != nil {
		return nil, err
	}
	sourceContent := ""
	if language == LangGo || language == LangJava {
		file, readErr := src.ReadFile(ctx, sourceAssetID, chosen.Path, 64<<10)
		if language == LangJava && (readErr != nil || file == nil) {
			return nil, fmt.Errorf("%w: java source unavailable for harness entrypoint", ErrHarnessInvalid)
		}
		if readErr == nil && file != nil {
			sourceContent = file.Content
		}
	}
	template := ""
	if engine == domain.FuzzEngineJazzer && language == LangJava {
		info, infoErr := analyzeJavaEntrypoint(sourceContent, chosen.Path, *chosen)
		if infoErr != nil {
			return nil, infoErr
		}
		template = buildJavaHarnessTemplate(entrypoint, info)
	} else {
		pkg := ""
		if language == LangGo {
			pkg = goPackageName(sourceContent)
		}
		template = buildHarnessTemplate(engine, language, entrypoint, goFuzzFuncName(entrypoint), pkg)
	}
	if template == "" {
		return nil, fmt.Errorf("%w: no template for engine %q", ErrHarnessInvalid, engine)
	}
	files := []HarnessFile{{Path: harnessFile, Content: []byte(template), ReadOnly: true}}
	buildFile := ""
	if argv := harnessBuildArgv(engine, language, harnessFile); len(argv) > 0 {
		encoded, marshalErr := json.Marshal(argv)
		if marshalErr != nil {
			return nil, marshalErr
		}
		buildFile = "build.sh"
		files = append(files, HarnessFile{Path: buildFile, Content: encoded, ReadOnly: true})
	}
	metadata := harnessMetadata{
		SchemaVersion: 1, SourceAssetID: sourceAssetID, Entrypoint: entrypoint,
		Engine: string(engine), Language: language, HarnessFile: harnessFile,
		BuildFile: buildFile, SymbolPath: chosen.Path, SymbolLine: chosen.Line,
	}
	metaBytes, err := policy.CanonicalApprovalJSON(metadata)
	if err != nil {
		return nil, fmt.Errorf("research: encode harness metadata: %w", err)
	}
	files = append(files, HarnessFile{Path: "harness.json", Content: metaBytes, ReadOnly: true})
	sort.SliceStable(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	draft := &HarnessDraft{
		SourceAssetID: sourceAssetID, Entrypoint: entrypoint, Engine: string(engine),
		Files: files, MetadataJSON: string(metaBytes),
	}
	if err := ValidateHarness(draft); err != nil {
		return nil, err
	}
	bundle := harnessBundle{
		SchemaVersion: 1, SourceAssetID: sourceAssetID, Entrypoint: entrypoint,
		Engine: string(engine), Language: language, MetadataJSON: draft.MetadataJSON,
		Files: make([]harnessBundleFileIn, 0, len(files)),
	}
	for _, f := range files {
		bundle.Files = append(bundle.Files, harnessBundleFileIn{
			Path: f.Path, Content: string(f.Content), ReadOnly: f.ReadOnly,
		})
	}
	bundleBytes, err := policy.CanonicalApprovalJSON(bundle)
	if err != nil {
		return nil, fmt.Errorf("research: encode harness bundle: %w", err)
	}
	if len(bundleBytes) > MaxHarnessBundleBytes {
		return nil, fmt.Errorf("%w: harness bundle exceeds bounds", ErrHarnessTooLarge)
	}
	artifact, err := g.Artifacts.Put(ctx, "", "fuzz_harness:"+sourceAssetID+":"+string(engine)+":"+entrypoint,
		domain.ArtifactUntrusted, "application/json", bundleBytes)
	if err != nil {
		return nil, fmt.Errorf("research: store harness artifact: %w", err)
	}
	draft.ArtifactID = artifact.ID
	draft.SHA256 = artifact.SHA256
	return draft, nil
}

func validateHarnessPath(p string) error {
	if p == "" || len(p) > 256 || !utf8.ValidString(p) || hasControlRune(p) {
		return fmt.Errorf("%w: invalid harness path", ErrHarnessInvalid)
	}
	if strings.Contains(p, "\\") || strings.Contains(p, "..") || strings.HasPrefix(p, "/") ||
		strings.HasPrefix(p, "-") || strings.HasPrefix(p, "@") || strings.HasSuffix(p, "/") {
		return fmt.Errorf("%w: unsafe harness path", ErrHarnessInvalid)
	}
	if hasShellMetacharacters(p) || !harnessPathRE.MatchString(p) {
		return fmt.Errorf("%w: unsafe harness path", ErrHarnessInvalid)
	}
	return nil
}

func validateHarnessContent(path string, content []byte) error {
	if len(content) == 0 {
		return fmt.Errorf("%w: empty harness file %q", ErrHarnessInvalid, path)
	}
	if !utf8.ValidString(string(content)) {
		return fmt.Errorf("%w: harness file is not valid UTF-8", ErrHarnessInvalid)
	}
	for _, r := range string(content) {
		if r == 0 || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return fmt.Errorf("%w: harness file contains control characters", ErrHarnessInvalid)
		}
	}
	lower := strings.ToLower(string(content))
	for _, token := range harnessForbiddenTokens {
		if strings.Contains(lower, strings.ToLower(token)) {
			return fmt.Errorf("%w: forbidden content token", ErrHarnessInvalid)
		}
	}
	for _, fragment := range harnessSuspiciousFragments {
		if strings.Contains(lower, strings.ToLower(fragment)) {
			return fmt.Errorf("%w: suspicious harness content", ErrHarnessInvalid)
		}
	}
	if looksLikeSecret(string(content)) {
		return fmt.Errorf("%w: harness content must not contain secrets", ErrHarnessInvalid)
	}
	if path == "build.sh" {
		var argv []string
		if err := decodeStrictJSONBytes(content, &argv, '['); err != nil {
			return fmt.Errorf("%w: build.sh must be a JSON argv array", ErrHarnessInvalid)
		}
		if len(argv) == 0 || len(argv) > 64 {
			return fmt.Errorf("%w: build.sh argv length is invalid", ErrHarnessInvalid)
		}
		if isShellBinary(argv[0]) {
			return fmt.Errorf("%w: build.sh must not invoke a shell", ErrHarnessInvalid)
		}
		for _, arg := range argv {
			if arg == "" || len(arg) > 512 || !utf8.ValidString(arg) || hasControlRune(arg) ||
				hasShellMetacharacters(arg) || strings.HasPrefix(arg, "-") && strings.Contains(arg, "..") {
				return fmt.Errorf("%w: build.sh contains unsafe argv", ErrHarnessInvalid)
			}
			lowerArg := strings.ToLower(arg)
			for _, token := range harnessForbiddenTokens {
				if strings.Contains(lowerArg, strings.ToLower(token)) {
					return fmt.Errorf("%w: build.sh contains forbidden token", ErrHarnessInvalid)
				}
			}
			if looksLikeSecret(arg) {
				return fmt.Errorf("%w: build.sh contains secrets", ErrHarnessInvalid)
			}
		}
	}
	return nil
}

func decodeStrictJSONBytes(data []byte, out any, expectedPrefix byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return errors.New("empty JSON")
	}
	if expectedPrefix != 0 && trimmed[0] != expectedPrefix {
		return fmt.Errorf("JSON must start with %q", expectedPrefix)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON content")
		}
		return err
	}
	return nil
}

func parseHarnessMetadata(raw string) (harnessMetadata, error) {
	var meta harnessMetadata
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return meta, nil
	}
	if len(trimmed) > MaxHarnessTotalBytes {
		return meta, fmt.Errorf("%w: harness metadata too large", ErrHarnessTooLarge)
	}
	if err := decodeStrictJSONBytes([]byte(trimmed), &meta, '{'); err != nil {
		return meta, fmt.Errorf("%w: invalid harness metadata: %v", ErrHarnessInvalid, err)
	}
	return meta, nil
}

func validateHarnessMetadataSourcePath(p string) error {
	if err := validateBuildSourcePath(p); err != nil {
		return fmt.Errorf("%w: invalid metadata symbol_path", ErrHarnessInvalid)
	}
	return nil
}

func validateHarnessMetadataComplete(meta harnessMetadata, engine domain.FuzzEngine, draft *HarnessDraft, paths map[string][]byte) error {
	if meta.SchemaVersion != 1 {
		return fmt.Errorf("%w: metadata schema_version is required", ErrHarnessInvalid)
	}
	if meta.SourceAssetID == "" || meta.SourceAssetID != strings.TrimSpace(draft.SourceAssetID) {
		return fmt.Errorf("%w: metadata source asset mismatch", ErrHarnessInvalid)
	}
	if !harnessIdentifierRE.MatchString(meta.Entrypoint) || meta.Entrypoint != strings.TrimSpace(draft.Entrypoint) {
		return fmt.Errorf("%w: metadata entrypoint mismatch", ErrHarnessInvalid)
	}
	metaEngine := domain.FuzzEngine(strings.ToLower(strings.TrimSpace(meta.Engine)))
	if !metaEngine.Valid() || metaEngine != engine {
		return fmt.Errorf("%w: metadata engine mismatch", ErrHarnessInvalid)
	}
	language := strings.ToLower(strings.TrimSpace(meta.Language))
	if language == "" || !engineLanguageAllowed(engine, language) {
		return fmt.Errorf("%w: engine/language pairing is not allowed", ErrHarnessInvalid)
	}
	expected, err := harnessFileForLanguage(engine, language)
	if err != nil {
		return err
	}
	if meta.HarnessFile == "" || meta.HarnessFile != expected {
		return fmt.Errorf("%w: metadata harness file mismatch", ErrHarnessInvalid)
	}
	if err := validateHarnessPath(meta.HarnessFile); err != nil {
		return err
	}
	if _, ok := paths[meta.HarnessFile]; !ok {
		return fmt.Errorf("%w: metadata harness file missing", ErrHarnessInvalid)
	}
	if meta.BuildFile != "" {
		if err := validateHarnessPath(meta.BuildFile); err != nil {
			return err
		}
		if _, ok := paths[meta.BuildFile]; !ok {
			return fmt.Errorf("%w: metadata build file missing", ErrHarnessInvalid)
		}
	}
	if meta.SymbolPath != "" {
		if err := validateHarnessMetadataSourcePath(meta.SymbolPath); err != nil {
			return err
		}
	}
	if meta.SymbolLine < 0 {
		return fmt.Errorf("%w: invalid metadata symbol_line", ErrHarnessInvalid)
	}
	return nil
}

func inferHarnessLanguageAndPath(engine domain.FuzzEngine, paths map[string][]byte) (string, string, error) {
	candidates := []string{}
	for p := range paths {
		if p == "harness.json" || p == "build.sh" {
			continue
		}
		base := path.Base(p)
		if strings.HasPrefix(base, "fuzz_harness.") || base == "FuzzHarness.java" {
			candidates = append(candidates, p)
		}
	}
	sort.Strings(candidates)
	if len(candidates) == 0 {
		return "", "", fmt.Errorf("%w: harness file is missing", ErrHarnessInvalid)
	}
	if len(candidates) > 1 {
		return "", "", fmt.Errorf("%w: ambiguous harness files", ErrHarnessInvalid)
	}
	p := candidates[0]
	base := path.Base(p)
	language := ""
	switch {
	case base == "FuzzHarness.java":
		language = LangJava
	case strings.HasPrefix(base, "fuzz_harness."):
		switch strings.TrimPrefix(base, "fuzz_harness.") {
		case "go":
			language = LangGo
		case "c":
			language = LangC
		case "cc", "cpp":
			language = LangCPP
		case "py":
			language = LangPython
		case "js":
			language = LangJavaScript
		case "ts":
			language = LangTypeScript
		default:
			return "", "", fmt.Errorf("%w: unsupported harness file extension", ErrHarnessInvalid)
		}
	default:
		return "", "", fmt.Errorf("%w: harness file is missing", ErrHarnessInvalid)
	}
	if !engineLanguageAllowed(engine, language) {
		return "", "", fmt.Errorf("%w: engine/language pairing is not allowed", ErrHarnessInvalid)
	}
	expected, err := harnessFileForLanguage(engine, language)
	if err != nil {
		return "", "", err
	}
	if p != expected {
		return "", "", fmt.Errorf("%w: harness file does not match engine/language", ErrHarnessInvalid)
	}
	return language, p, nil
}

// ValidateHarness validates draft metadata, safe relative paths/charset,
// size bounds, forbidden network/shell tokens, suspicious imports, secrets,
// build.sh strict JSON argv, and engine/language pairing. Metadata may be
// supplied completely in MetadataJSON (and/or harness.json) or, when omitted,
// inferred from the harness file extension; the engine/language pairing is
// always enforced. harness.json is validated as metadata/path JSON rather than
// scanned as executable code so legitimate indexed source paths (for example
// socket.c) remain valid.
func ValidateHarness(draft *HarnessDraft) error {
	if draft == nil {
		return fmt.Errorf("%w: draft is nil", ErrHarnessInvalid)
	}
	engine := domain.FuzzEngine(strings.ToLower(strings.TrimSpace(draft.Engine)))
	if !engine.Valid() {
		return fmt.Errorf("%w: unsupported engine %q", ErrHarnessInvalid, draft.Engine)
	}
	if !harnessIdentifierRE.MatchString(strings.TrimSpace(draft.Entrypoint)) {
		return fmt.Errorf("%w: entrypoint must be a safe identifier", ErrHarnessInvalid)
	}
	if strings.TrimSpace(draft.SourceAssetID) == "" || hasControlRune(draft.SourceAssetID) {
		return fmt.Errorf("%w: source_asset_id is required", ErrHarnessInvalid)
	}
	if len(draft.Files) == 0 || len(draft.Files) > MaxHarnessFiles {
		return fmt.Errorf("%w: harness file count is invalid", ErrHarnessInvalid)
	}
	seen := map[string]bool{}
	total := 0
	paths := map[string][]byte{}
	for _, f := range draft.Files {
		if err := validateHarnessPath(f.Path); err != nil {
			return err
		}
		if seen[f.Path] {
			return fmt.Errorf("%w: duplicate harness path", ErrHarnessInvalid)
		}
		seen[f.Path] = true
		if len(f.Content) > MaxHarnessTotalBytes {
			return fmt.Errorf("%w: harness file exceeds size bound", ErrHarnessTooLarge)
		}
		total += len(f.Content)
		if total > MaxHarnessTotalBytes {
			return fmt.Errorf("%w: harness files exceed size bound", ErrHarnessTooLarge)
		}
		paths[f.Path] = f.Content
		if f.Path == "harness.json" {
			if len(bytes.TrimSpace(f.Content)) == 0 {
				return fmt.Errorf("%w: empty harness metadata file", ErrHarnessInvalid)
			}
			continue
		}
		if err := validateHarnessContent(f.Path, f.Content); err != nil {
			return err
		}
	}
	var meta harnessMetadata
	haveMeta := false
	if strings.TrimSpace(draft.MetadataJSON) != "" {
		parsed, err := parseHarnessMetadata(draft.MetadataJSON)
		if err != nil {
			return err
		}
		if err := validateHarnessMetadataComplete(parsed, engine, draft, paths); err != nil {
			return err
		}
		meta = parsed
		haveMeta = true
	}
	if rawMeta, ok := paths["harness.json"]; ok {
		fileMeta, err := parseHarnessMetadata(string(rawMeta))
		if err != nil {
			return err
		}
		if err := validateHarnessMetadataComplete(fileMeta, engine, draft, paths); err != nil {
			return err
		}
		if haveMeta && meta != fileMeta {
			return fmt.Errorf("%w: harness metadata file mismatch", ErrHarnessInvalid)
		}
		meta = fileMeta
		haveMeta = true
	}
	inferredLang, inferredPath, err := inferHarnessLanguageAndPath(engine, paths)
	if err != nil {
		return err
	}
	if haveMeta {
		if strings.ToLower(strings.TrimSpace(meta.Language)) != inferredLang || meta.HarnessFile != inferredPath {
			return fmt.Errorf("%w: metadata/inferred harness mismatch", ErrHarnessInvalid)
		}
	}
	if len(draft.SHA256) != 0 && len(draft.SHA256) != 64 {
		return fmt.Errorf("%w: invalid harness sha256", ErrHarnessInvalid)
	}
	return nil
}

type loadedHarness struct {
	Draft    *HarnessDraft
	Record   *domain.Artifact
	Language string
	Metadata harnessMetadata
}

func loadHarnessArtifact(ctx context.Context, arts *artifacts.Store, artifactID string) (*loadedHarness, error) {
	if arts == nil {
		return nil, errors.New("research: harness artifacts store is not configured")
	}
	artifactID = strings.TrimSpace(artifactID)
	if artifactID == "" {
		return nil, fmt.Errorf("%w: harness artifact id is required", ErrHarnessInvalid)
	}
	data, rec, err := arts.Read(ctx, artifactID, MaxHarnessBundleBytes+1)
	if err != nil || rec == nil {
		return nil, fmt.Errorf("research: harness artifact unavailable")
	}
	if len(data) > MaxHarnessBundleBytes || rec.Size > MaxHarnessBundleBytes {
		return nil, fmt.Errorf("%w: harness artifact exceeds size bound", ErrHarnessTooLarge)
	}
	if rec.Trust != domain.ArtifactUntrusted {
		return nil, fmt.Errorf("%w: harness artifact must have untrusted trust", ErrHarnessInvalid)
	}
	sum := sha256.Sum256(data)
	if rec.SHA256 == "" || !strings.EqualFold(hex.EncodeToString(sum[:]), rec.SHA256) {
		return nil, fmt.Errorf("%w: harness artifact hash mismatch", ErrHarnessInvalid)
	}
	var bundle harnessBundle
	if err := decodeStrictJSONBytes(data, &bundle, '{'); err != nil {
		return nil, fmt.Errorf("%w: invalid harness bundle: %v", ErrHarnessInvalid, err)
	}
	if bundle.SchemaVersion != 1 || strings.TrimSpace(bundle.SourceAssetID) == "" ||
		strings.TrimSpace(bundle.Entrypoint) == "" || strings.TrimSpace(bundle.Engine) == "" ||
		strings.TrimSpace(bundle.Language) == "" {
		return nil, fmt.Errorf("%w: incomplete harness bundle", ErrHarnessInvalid)
	}
	files := make([]HarnessFile, 0, len(bundle.Files))
	for _, f := range bundle.Files {
		files = append(files, HarnessFile{Path: f.Path, Content: []byte(f.Content), ReadOnly: f.ReadOnly})
	}
	draft := &HarnessDraft{
		SourceAssetID: bundle.SourceAssetID, Entrypoint: bundle.Entrypoint,
		Engine: bundle.Engine, Files: files, MetadataJSON: bundle.MetadataJSON,
		ArtifactID: artifactID, SHA256: rec.SHA256,
	}
	if err := ValidateHarness(draft); err != nil {
		return nil, err
	}
	meta, err := parseHarnessMetadata(bundle.MetadataJSON)
	if err != nil {
		return nil, err
	}
	if meta.SchemaVersion != 1 || meta.SourceAssetID != bundle.SourceAssetID ||
		meta.Entrypoint != bundle.Entrypoint || meta.Engine != bundle.Engine ||
		meta.Language != bundle.Language {
		return nil, fmt.Errorf("%w: harness manifest mismatch", ErrHarnessInvalid)
	}
	if !engineLanguageAllowed(domain.FuzzEngine(bundle.Engine), bundle.Language) {
		return nil, fmt.Errorf("%w: engine/language pairing is not allowed", ErrHarnessInvalid)
	}
	if meta.HarnessFile == "" {
		return nil, fmt.Errorf("%w: harness manifest missing harness file", ErrHarnessInvalid)
	}
	foundHarness := false
	for _, f := range files {
		if f.Path == meta.HarnessFile {
			foundHarness = true
			break
		}
	}
	if !foundHarness {
		return nil, fmt.Errorf("%w: harness manifest file missing", ErrHarnessInvalid)
	}
	return &loadedHarness{Draft: draft, Record: rec, Language: bundle.Language, Metadata: meta}, nil
}

// ParseHarnessRequestJSON strictly decodes and validates a harness request.
func ParseHarnessRequestJSON(data []byte) (HarnessRequest, error) {
	var req HarnessRequest
	if len(data) > MaxHarnessRequestBytes {
		return req, fmt.Errorf("%w: request exceeds size bound", ErrHarnessInvalid)
	}
	if err := decodeStrictJSONBytes(data, &req, '{'); err != nil {
		return req, fmt.Errorf("%w: invalid harness request: %v", ErrHarnessInvalid, err)
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.SourceAssetID = strings.TrimSpace(req.SourceAssetID)
	req.Entrypoint = strings.TrimSpace(req.Entrypoint)
	req.Engine = strings.ToLower(strings.TrimSpace(req.Engine))
	if req.EngagementID == "" || req.SourceAssetID == "" {
		return req, fmt.Errorf("%w: engagement_id and source_asset_id are required", ErrHarnessInvalid)
	}
	if !harnessIdentifierRE.MatchString(req.Entrypoint) {
		return req, fmt.Errorf("%w: invalid entrypoint", ErrHarnessInvalid)
	}
	if !domain.FuzzEngine(req.Engine).Valid() {
		return req, fmt.Errorf("%w: unsupported engine", ErrHarnessInvalid)
	}
	return req, nil
}
