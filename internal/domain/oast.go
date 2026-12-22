package domain

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// V2 U5 self-hosted OAST session/interaction domain types. TokenEncrypted holds
// sealed token bytes only; raw tokens are never stored in plaintext.

type OASTStatus string

const (
	OASTStatusStarting OASTStatus = "starting"
	OASTStatusRunning  OASTStatus = "running"
	OASTStatusStopped  OASTStatus = "stopped"
	OASTStatusFailed   OASTStatus = "failed"
)

func (s OASTStatus) Valid() bool {
	switch s {
	case OASTStatusStarting, OASTStatusRunning, OASTStatusStopped, OASTStatusFailed:
		return true
	}
	return false
}

var oastTransitions = map[OASTStatus][]OASTStatus{
	OASTStatusStarting: {OASTStatusRunning, OASTStatusStopped, OASTStatusFailed},
	OASTStatusRunning:  {OASTStatusStopped, OASTStatusFailed},
	OASTStatusStopped:  {},
	OASTStatusFailed:   {},
}

// CanTransitionTo reports whether next is a legal OAST session status change;
// remaining in the same status is idempotent.
func (s OASTStatus) CanTransitionTo(next OASTStatus) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next {
		return true
	}
	for _, allowed := range oastTransitions[s] {
		if allowed == next {
			return true
		}
	}
	return false
}

type OASTSession struct {
	ID                string     `json:"id"`
	EngagementID      string     `json:"engagement_id"`
	RunID             string     `json:"run_id"`
	NodeID            string     `json:"node_id"`
	ServerURL         string     `json:"server_url"`
	ClientID          string     `json:"client_id"`
	CorrelationDomain string     `json:"correlation_domain"`
	Status            OASTStatus `json:"status"`
	ArtifactID        string     `json:"artifact_id"`
	TokenEncrypted    []byte     `json:"-"`
	TTLSeconds        int        `json:"ttl_seconds"`
	ExpiresAt         time.Time  `json:"expires_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

func (s OASTSession) Validate() error {
	if strings.TrimSpace(s.ID) == "" {
		return fmt.Errorf("oast session id is required")
	}
	if strings.TrimSpace(s.EngagementID) == "" {
		return fmt.Errorf("oast session engagement_id is required")
	}
	if !s.Status.Valid() {
		return fmt.Errorf("unknown oast session status %q", s.Status)
	}
	if s.TTLSeconds < 0 {
		return fmt.Errorf("oast session ttl_seconds must be non-negative")
	}
	return nil
}

type OASTInteraction struct {
	ID                  string    `json:"id"`
	SessionID           string    `json:"session_id"`
	CorrelationID       string    `json:"correlation_id"`
	Protocol            string    `json:"protocol"`
	RemoteAddr          string    `json:"remote_addr"`
	RawArtifactID       string    `json:"raw_artifact_id"`
	RawSHA256           string    `json:"raw_sha256"`
	MatchedExperimentID string    `json:"matched_experiment_id"`
	CreatedAt           time.Time `json:"created_at"`
}

func (i OASTInteraction) Validate() error {
	if strings.TrimSpace(i.ID) == "" {
		return fmt.Errorf("oast interaction id is required")
	}
	if strings.TrimSpace(i.SessionID) == "" {
		return fmt.Errorf("oast interaction session_id is required")
	}
	return nil
}

// OAST callback routing helpers (V2 U5 Task 10). These are additive helpers
// only; the OAST session/interaction record types above are unchanged.

var oastDomainLabelRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidateOASTDomain validates an operator-owned callback FQDN
// (PWNIX_OAST_DOMAIN). The domain must be a lowercase, fully qualified ASCII
// hostname (at least two labels, each 1..63 chars, total <=253) with no
// scheme, path, port, wildcard, userinfo, whitespace or control characters.
// IP literals, single-label hosts, localhost/private/link-local/metadata host
// names and reserved .local/.internal suffixes fail closed.
func ValidateOASTDomain(domain string) error {
	if domain == "" {
		return errors.New("oast domain is required")
	}
	if len(domain) > 253 {
		return errors.New("oast domain exceeds 253 characters")
	}
	if domain != strings.TrimSpace(domain) {
		return errors.New("oast domain must not contain leading or trailing whitespace")
	}
	for _, r := range domain {
		if r <= 0x20 || r == 0x7f || r > 0x7e {
			return errors.New("oast domain contains whitespace or control characters")
		}
	}
	if strings.ContainsAny(domain, "*/\\:@?#[]%") {
		return errors.New("oast domain must not include scheme, path, port, wildcard or other punctuation")
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return errors.New("oast domain must be a clean FQDN without empty labels")
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return errors.New("oast domain must not be an IP literal")
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return errors.New("oast domain must be a fully qualified domain name with at least two labels")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return errors.New("oast domain labels must be 1..63 characters")
		}
		if !oastDomainLabelRE.MatchString(label) {
			return fmt.Errorf("oast domain label %q must use lowercase letters, digits or hyphen and start/end alphanumeric", label)
		}
	}
	lastAllDigits := true
	for _, r := range labels[len(labels)-1] {
		if r < '0' || r > '9' {
			lastAllDigits = false
			break
		}
	}
	if lastAllDigits {
		return errors.New("oast domain must not have an all-numeric top-level label")
	}
	switch domain {
	case "localhost", "localhost.localdomain", "metadata", "metadata.goog", "instance-data":
		return errors.New("oast domain must not be localhost or a metadata host")
	}
	for _, suffix := range []string{
		".localhost", ".local", ".internal", ".localdomain", ".home.arpa", ".lan",
	} {
		if strings.HasSuffix(domain, suffix) {
			return fmt.Errorf("oast domain must not use reserved suffix %q", suffix)
		}
	}
	if strings.Contains(domain, "metadata.") || strings.HasPrefix(domain, "metadata.") ||
		strings.HasPrefix(domain, "instance-data.") {
		return errors.New("oast domain must not be a metadata host")
	}
	return nil
}

// oastCorrelationAlphabet matches the interactsh v1.4.1 20-character xid
// correlation-ID alphabet (lowercase alphanumeric subset) so deterministic
// correlation IDs are safe DNS labels and protocol-compatible.
const oastCorrelationAlphabet = "0123456789abcdefghijklmnopqrstuv"

// GenerateCorrelationID derives a deterministic safe lowercase 20-character
// correlation ID for an experiment/session identifier using the interactsh
// v1.4.1 xid alphabet. The result is non-secret and a valid DNS label.
func GenerateCorrelationID(experimentID string) string {
	sum := sha256.Sum256([]byte("pwnix-oast-correlation:v1:" + strings.TrimSpace(experimentID)))
	out := make([]byte, 20)
	// Expand the digest deterministically if needed (a single SHA-256 digest
	// already provides 32 bytes; map each byte into the 32-char alphabet).
	for i := 0; i < len(out); i++ {
		if i < len(sum) {
			out[i] = oastCorrelationAlphabet[int(sum[i])%len(oastCorrelationAlphabet)]
			continue
		}
		next := sha256.Sum256(append(sum[:], byte(i)))
		out[i] = oastCorrelationAlphabet[int(next[0])%len(oastCorrelationAlphabet)]
	}
	return string(out)
}
