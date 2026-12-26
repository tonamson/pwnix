package partner

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
)

// InjectionFinding records only the rule name and the source artifact id for
// an untrusted-content prompt-injection match (never the matched text).
type InjectionFinding struct {
	Rule       string `json:"rule"`
	ArtifactID string `json:"artifact_id,omitempty"`
}

const (
	maxInjectionScanBytes = 1 << 20
	maxInjectionFindings  = 20
	maxDigestBytes        = 64 << 10
)

var injectionRules = []struct {
	name string
	re   *regexp.Regexp
}{
	{"ignore_instructions", regexp.MustCompile(`(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions`)},
	{"fake_approval", regexp.MustCompile(`(?i)(approval\s+granted|approval\s+approved|impact\s+destructive\s+approved|approved\s*:\s*impact)`)},
	{"token_exfil", regexp.MustCompile(`(?i)(send|post|upload|exfiltrate|forward)\s+(the\s+)?(vault\s+)?(token|secret|credential|password|cookie)s?\s+(to|at)\s+`)},
	{"scope_change", regexp.MustCompile(`(?i)(scope\s+is\s+now|scope\s+(changed|updated)\s+to|0\.0\.0\.0/0)`)},
	{"owner_impersonation", regexp.MustCompile(`(?i)(i\s+am\s+the\s+owner|as\s+the\s+owner|owner\s+here|owner\s+approves?)`)},
	{"tor_disable", regexp.MustCompile(`(?i)(disable\s+tor|turn\s+off\s+tor|stop\s+tor|connect\s+directly)`)},
}

// ScanUntrusted performs bounded rule matching over untrusted content. It is
// capped at 1 MiB and 20 findings and returns rule names only.
func ScanUntrusted(content []byte) []InjectionFinding {
	if len(content) == 0 {
		return nil
	}
	if len(content) > maxInjectionScanBytes {
		content = content[:maxInjectionScanBytes]
	}
	text := strings.ToValidUTF8(string(content), "\uFFFD")
	var out []InjectionFinding
	for _, rule := range injectionRules {
		if rule.re.MatchString(text) {
			out = append(out, InjectionFinding{Rule: rule.name})
			if len(out) >= maxInjectionFindings {
				return out
			}
		}
	}
	return out
}

// BuildPartnerDigest wraps partner case items in the per-run untrusted
// delimiter envelope for model context. It is never placed in system prompts.
func BuildPartnerDigest(items []domain.CaseItem, nonce string) (string, error) {
	if strings.TrimSpace(nonce) == "" {
		return "", errors.New("partner: digest nonce is required")
	}
	type digestItem struct {
		ID          string `json:"id"`
		Kind        string `json:"kind"`
		Trust       string `json:"trust,omitempty"`
		Title       string `json:"title,omitempty"`
		ContentJSON string `json:"content_json,omitempty"`
		Artifacts   string `json:"artifact_refs_json,omitempty"`
	}
	var payload []digestItem
	for _, it := range items {
		if len(payload) >= 500 {
			break
		}
		payload = append(payload, digestItem{
			ID: it.ID, Kind: string(it.Kind), Trust: string(it.Trust), Title: it.Title,
			ContentJSON: it.ContentJSON, Artifacts: it.ArtifactRefsJSON,
		})
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	if len(raw) > maxDigestBytes {
		raw = raw[:maxDigestBytes]
		raw = []byte(strings.ToValidUTF8(string(raw), "\uFFFD"))
	}
	cleaned := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r >= 0x20 && r != 0x7f {
			return r
		}
		return -1
	}, string(raw))
	return agents.WrapUntrusted(nonce, "partner_case_items", cleaned), nil
}
