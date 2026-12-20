// Package cryptoproof implements V5 key, seed, keystore, flag and wallet.dat
// discovery, bounded artifact/archive extraction, V4 artifact/REA and Frida
// memory/clipboard sources, and authorized target evidence capture.
package cryptoproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Detector discovers candidate key material and flags in a bounded byte chunk.
// Implementations must not mutate data and must never panic on malformed input.
type Detector interface {
	Detect(data []byte, hint string) []Candidate
}

// Candidate is one classified key/seed/keystore/flag candidate. RawBytes is
// used only internally for fingerprinting and evidence capture; it is never
// returned in ScanResult, findings, errors, events or logs.
type Candidate struct {
	Format          string
	Chain           string
	Address         string
	DerivationPath  string
	Masked          string
	RawBytes        []byte
	Confidence      float64
	Validated       bool
	ValidationError string
	Line            int
	Offset          int
	End             int
	Provenance      map[string]any
}

// GenericSecretRule is an operator-defined explicit pattern for generic_secret
// detection. Generic secret capture requires an explicit kind/class hint.
type GenericSecretRule struct {
	Name    string
	Pattern string
}

// DetectorOptions configures the built-in detector set for one scan request.
type DetectorOptions struct {
	Password            string
	FlagPrefixes        []string
	GenericSecretRules  []GenericSecretRule
	MaxScryptN          int
	MaxScryptR          int
	MaxScryptP          int
	MaxPBKDF2Iterations int
}

// BuiltinDetectors returns the built-in detector set in deterministic order.
func BuiltinDetectors(opts DetectorOptions) []Detector {
	return []Detector{
		keystoreDetector{
			password:  opts.Password,
			maxN:      opts.MaxScryptN,
			maxR:      opts.MaxScryptR,
			maxP:      opts.MaxScryptP,
			maxPBKDF2: opts.MaxPBKDF2Iterations,
		},
		walletDatDetector{},
		bip32Detector{},
		wifDetector{},
		mnemonicDetector{passphrase: opts.Password},
		solanaKeypairDetector{},
		evmPrivateKeyDetector{},
		flagDetector{prefixes: opts.FlagPrefixes},
		genericSecretDetector{rules: opts.GenericSecretRules},
	}
}

const maxCandidatesPerDetector = 512

func maskedPreview(format string, raw []byte) string {
	if len(raw) == 0 {
		return format + ":…"
	}
	if utf8.Valid(raw) {
		runes := []rune(string(raw))
		printable := true
		for _, r := range runes {
			if !unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
				printable = false
				break
			}
		}
		if printable {
			if len(runes) <= 8 {
				return format + ":…"
			}
			return format + ":…" + string(runes[len(runes)-4:])
		}
	}
	tail := raw[len(raw)-2:]
	return format + ":…" + hex.EncodeToString(tail)
}

func lineAt(data []byte, offset int) int {
	if offset <= 0 {
		return 1
	}
	if offset > len(data) {
		offset = len(data)
	}
	return bytes.Count(data[:offset], []byte{'\n'}) + 1
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') || b == '_'
}

func isBase58Byte(b byte) bool {
	if b >= '1' && b <= '9' {
		return true
	}
	if b >= 'A' && b <= 'H' {
		return true
	}
	if b >= 'J' && b <= 'N' {
		return true
	}
	if b >= 'P' && b <= 'Z' {
		return true
	}
	if b >= 'a' && b <= 'k' {
		return true
	}
	return b >= 'm' && b <= 'z'
}

type byteSpan struct {
	start int
	end   int
}

func forEachBase58Token(data []byte, minLen, maxLen int, fn func(start, end int, token []byte)) {
	for i := 0; i < len(data); {
		if !isBase58Byte(data[i]) {
			i++
			continue
		}
		start := i
		for i < len(data) && isBase58Byte(data[i]) {
			i++
		}
		l := i - start
		if l >= minLen && (maxLen <= 0 || l <= maxLen) {
			fn(start, i, data[start:i])
		}
	}
}

func isZipMagic(data []byte) bool {
	if len(data) < 4 || data[0] != 'P' || data[1] != 'K' {
		return false
	}
	return (data[2] == 0x03 && data[3] == 0x04) ||
		(data[2] == 0x05 && data[3] == 0x06) ||
		(data[2] == 0x07 && data[3] == 0x08)
}

// findJSONObjects returns the byte spans of balanced JSON objects (including
// nested/wrapped objects) in the input.
func findJSONObjects(data []byte) []byteSpan {
	var out []byteSpan
	var stack []int
	inString := false
	escaped := false
	for i := 0; i < len(data); i++ {
		b := data[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
				continue
			}
			if b == '"' {
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			if len(stack) > 0 {
				inString = true
			}
		case '{':
			if len(stack) < 128 {
				stack = append(stack, i)
			}
		case '}':
			if len(stack) > 0 {
				start := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if i+1-start <= 4<<20 {
					out = append(out, byteSpan{start: start, end: i + 1})
					if len(out) >= maxCandidatesPerDetector {
						return out
					}
				}
			}
		}
	}
	return out
}

var evmKeyRegex = regexp.MustCompile(`(?i)\b(?:0x)?[0-9a-f]{64}\b`)

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func cloneProvenance(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func safeErrorDetail(err error) string {
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(err.Error())
	s = strings.ToValidUTF8(s, "")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
