package vulnresearch

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"pwnix/internal/domain"
)

var entrypointRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

func validateEngineLanguage(engine domain.FuzzEngine, language string) error {
	lang := normalizeLanguage(language)
	switch engine {
	case domain.FuzzEngineGoFuzz:
		if lang == "go" {
			return nil
		}
	case domain.FuzzEngineLibFuzzer, domain.FuzzEngineAFLPP:
		if lang == "c" || lang == "cpp" {
			return nil
		}
	case domain.FuzzEngineJazzer:
		if lang == "java" {
			return nil
		}
	case domain.FuzzEngineAtheris:
		if lang == "python" {
			return nil
		}
	default:
		return fmt.Errorf("%w: unknown engine %q", ErrUnsupportedEngine, engine)
	}
	return fmt.Errorf("%w: engine %q does not support language %q", ErrUnsupportedEngine, engine, language)
}

func goCamel(s string) string {
	parts := strings.Split(s, "_")
	var b strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		b.WriteString(strings.ToUpper(p[:1]))
		if len(p) > 1 {
			b.WriteString(p[1:])
		}
	}
	if b.Len() == 0 {
		return "Target"
	}
	return b.String()
}

// SynthesizeHarness builds a deterministic, bounded, network-free harness
// draft for the approved U5 engine/language pairing. The harness is a draft
// only; execution is always delegated to the isolated sandbox boundary.
func SynthesizeHarness(engine domain.FuzzEngine, language, entrypoint string) (HarnessArtifact, error) {
	lang := normalizeLanguage(language)
	if err := validateEngineLanguage(engine, lang); err != nil {
		return HarnessArtifact{}, err
	}
	entrypoint = strings.TrimSpace(entrypoint)
	if !entrypointRE.MatchString(entrypoint) {
		return HarnessArtifact{}, fmt.Errorf("%w: entrypoint is invalid", ErrInvalidRequest)
	}
	var path, content string
	switch engine {
	case domain.FuzzEngineGoFuzz:
		path = "fuzz_" + strings.ToLower(entrypoint) + "_test.go"
		content = fmt.Sprintf(`package target

import "testing"

// Deterministic go_fuzz harness draft. Target entrypoint: %s.
// No network, shell or host filesystem access is generated.
func Fuzz%s(f *testing.F) {
	f.Add([]byte("seed"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = t
		_ = data
		// Call the target entrypoint %s with bounded input.
		_ = %s
	})
}
`, entrypoint, goCamel(entrypoint), entrypoint, entrypoint)
	case domain.FuzzEngineLibFuzzer:
		path = "fuzz_harness.c"
		content = fmt.Sprintf(`/* libFuzzer harness draft for entrypoint %s; no network or exec. */
#include <stdint.h>
#include <stddef.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == NULL || size == 0) {
        return 0;
    }
    /* Invoke %s with bounded input in the sandbox. */
    return 0;
}
`, entrypoint, entrypoint)
	case domain.FuzzEngineAFLPP:
		path = "fuzz_harness.c"
		content = fmt.Sprintf(`/* AFL++ persistent harness draft for entrypoint %s; no network or exec. */
#include <stdint.h>
#include <stddef.h>
__AFL_FUZZ_INIT();

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == NULL || size == 0) {
        return 0;
    }
    /* Invoke %s with bounded input in the sandbox. */
    return 0;
}

int main(void) {
    __AFL_INIT();
    return 0;
}
`, entrypoint, entrypoint)
	case domain.FuzzEngineJazzer:
		path = "FuzzHarness.java"
		content = fmt.Sprintf(`// Jazzer harness draft for entrypoint %s; no network or exec.
import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public final class FuzzHarness {
    public static void fuzzerTestOneInput(FuzzedDataProvider data) {
        byte[] input = data.consumeRemainingAsBytes();
        // Invoke %s with bounded input in the sandbox.
        if (input.length == 0) {
            return;
        }
    }
}
`, entrypoint, entrypoint)
	case domain.FuzzEngineAtheris:
		path = "fuzz_harness.py"
		content = fmt.Sprintf(`# Atheris harness draft for entrypoint %s; no network or exec.
import sys
import atheris


def TestOneInput(data: bytes) -> None:
    if not data:
        return
    # Invoke %s with bounded input in the sandbox.
    _ = data


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)


if __name__ == "__main__":
    main()
`, entrypoint, entrypoint)
	default:
		return HarnessArtifact{}, fmt.Errorf("%w: engine %q", ErrUnsupportedEngine, engine)
	}
	file := HarnessFile{Path: path, Content: content, SHA256: sha256Hex([]byte(content))}
	artifact := HarnessArtifact{
		Engine: string(engine), Language: lang, Entrypoint: entrypoint,
		Files: []HarnessFile{file},
	}
	bundle := fmt.Sprintf("%s|%s|%s|%s|%s", artifact.Engine, artifact.Language, artifact.Entrypoint, file.Path, file.SHA256)
	artifact.SHA256 = sha256Hex([]byte(bundle))
	if err := ValidateHarness(artifact); err != nil {
		return HarnessArtifact{}, err
	}
	return artifact, nil
}

var harnessForbiddenTokens = []string{
	"net/" + "http", "net." + "Dial", "os/" + "exec", "exec." + "Command", "syscall." + "Exec",
	"Runtime." + "getRuntime", "Process" + "Builder", "sub" + "process", "os." + "system",
	"os." + "popen", "sock" + "et", "cu" + "rl ", "wg" + "et ", "/bin/" + "sh", "/bin/" + "bash",
	"http" + "://", "https" + "://", "0.0." + "0.0", "127.0." + "0.1",
}

func ValidateHarness(h HarnessArtifact) error {
	if !domain.FuzzEngine(h.Engine).Valid() {
		return fmt.Errorf("%w: harness engine is invalid", ErrValidationFailed)
	}
	if err := validateEngineLanguage(domain.FuzzEngine(h.Engine), h.Language); err != nil {
		return err
	}
	if !entrypointRE.MatchString(h.Entrypoint) {
		return fmt.Errorf("%w: harness entrypoint is invalid", ErrValidationFailed)
	}
	if len(h.Files) == 0 || len(h.Files) > 4 {
		return fmt.Errorf("%w: harness files out of bounds", ErrValidationFailed)
	}
	total := 0
	for _, f := range h.Files {
		if err := domain.ValidateSourcePath(f.Path); err != nil {
			return fmt.Errorf("%w: harness path: %v", ErrValidationFailed, err)
		}
		if len(f.Content) == 0 || len(f.Content) > MaxHarnessBytes {
			return fmt.Errorf("%w: harness file %q size out of bounds", ErrValidationFailed, f.Path)
		}
		total += len(f.Content)
		if total > 2*MaxHarnessBytes {
			return fmt.Errorf("%w: harness bundle exceeds bound", ErrValidationFailed)
		}
		if f.SHA256 != sha256Hex([]byte(f.Content)) {
			return fmt.Errorf("%w: harness file hash mismatch", ErrValidationFailed)
		}
		lower := strings.ToLower(f.Content)
		for _, tok := range harnessForbiddenTokens {
			if strings.Contains(lower, strings.ToLower(tok)) {
				return fmt.Errorf("%w: harness contains forbidden capability %q", ErrValidationFailed, tok)
			}
		}
	}
	if h.SHA256 == "" {
		return fmt.Errorf("%w: harness sha256 is required", ErrValidationFailed)
	}
	return nil
}

type sinkPattern struct {
	re       *regexp.Regexp
	pattern  string
	kind     string
	severity string
}

var sinkPatterns = []sinkPattern{
	{regexp.MustCompile(`\bmemcpy\s*\(`), "memcpy", "unsafe-memory", "high"},
	{regexp.MustCompile(`\bstrcpy\s*\(`), "strcpy", "unsafe-memory", "high"},
	{regexp.MustCompile(`\bstrcat\s*\(`), "strcat", "unsafe-memory", "high"},
	{regexp.MustCompile(`\bsprintf\s*\(`), "sprintf", "unsafe-memory", "high"},
	{regexp.MustCompile(`\bgets\s*\(`), "gets", "unbounded-input", "high"},
	{regexp.MustCompile(`\bscanf\s*\(`), "scanf", "unbounded-input", "medium"},
	{regexp.MustCompile(`\bfree\s*\(`), "free", "memory-lifetime", "medium"},
	{regexp.MustCompile(`\beval\s*\(`), "eval", "code-injection", "high"},
	{regexp.MustCompile(`\bos\.system\s*\(|\bsubprocess\.|\bRuntime\.getRuntime\b`), "command-exec", "command-exec", "high"},
	{regexp.MustCompile(`\bunsafe\.`), "unsafe", "unsafe-go", "medium"},
}

// AnalyzeSinks scans bounded, already-redacted source text for deterministic
// dangerous-sink markers. It is local-only and never executes source code.
func AnalyzeSinks(files []SourceFile) ([]Sink, error) {
	if len(files) == 0 || len(files) > MaxSourceFiles {
		return nil, fmt.Errorf("%w: source files out of bounds", ErrValidationFailed)
	}
	var out []Sink
	for _, f := range files {
		lines := strings.Split(f.Content, "\n")
		for idx, line := range lines {
			for _, sp := range sinkPatterns {
				if sp.re.MatchString(line) {
					out = append(out, Sink{
						File: f.Path, Line: idx + 1, Pattern: sp.pattern,
						Kind: sp.kind, Severity: sp.severity,
					})
					if len(out) >= 128 {
						break
					}
				}
			}
			if len(out) >= 128 {
				break
			}
		}
		if len(out) >= 128 {
			break
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].Pattern < out[j].Pattern
	})
	return out, nil
}
