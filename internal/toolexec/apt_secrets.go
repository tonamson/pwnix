package toolexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"rtresearch/internal/domain"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/toolcatalog"
	"rtresearch/internal/vault"
)

var credentialRefIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// validateCredentialRefID rejects empty, whitespace/control/NUL-bearing or
// path-like credential references before any approval or container work.
func validateCredentialRefID(ref string) error {
	if !credentialRefIDPattern.MatchString(ref) {
		return credentialUnavailable("credential_ref_invalid")
	}
	return nil
}

// CredentialPrepareInput carries the non-secret invocation context required to
// stage vault credential material for one tool execution. It is passed only
// after approval consumption and before container creation.
type CredentialPrepareInput struct {
	EngagementID              string
	RunID                     string
	NodeID                    string
	SessionID                 string
	InvocationID              string
	Purpose                   string
	CredentialRef             string
	KeyCredentialRef          string
	CertPasswordCredentialRef string
	BaseRedactor              *vault.Redactor
}

// CredentialPrepared is the runtime-only result of credential preparation.
// Files are absolute /work/.rt/... paths, Env contains non-secret pointers
// only, and Redactor is the invocation-scoped exact-secret redactor.
type CredentialPrepared struct {
	Material CredentialMaterial
	Files    map[string][]byte
	Env      map[string]string
	Redactor *vault.Redactor
}

// CredentialPreparer is implemented by the vault-backed U2 injector. The M6
// CredentialResolver path remains valid for fakes and legacy callers.
type CredentialPreparer interface {
	Prepare(ctx context.Context, in CredentialPrepareInput) (CredentialPrepared, error)
}

// ErrCredentialKindUnsupported marks a valid vault credential whose kind is
// not consumable by U2 tools. It is also treated as credential_unavailable.
var ErrCredentialKindUnsupported = errors.New("toolexec: credential kind unsupported")

// CredentialUnavailableError carries a stable non-secret reason code for
// events and tests. It never includes credential material.
type CredentialUnavailableError struct {
	Reason string
}

func (e *CredentialUnavailableError) Error() string {
	if e == nil || e.Reason == "" {
		return ErrCredentialUnavailable.Error()
	}
	return ErrCredentialUnavailable.Error() + ": " + e.Reason
}

func (e *CredentialUnavailableError) Unwrap() error { return ErrCredentialUnavailable }

func credentialUnavailable(reason string) error {
	return &CredentialUnavailableError{Reason: reason}
}

func credentialUnavailableReason(err error) string {
	var target *CredentialUnavailableError
	if errors.As(err, &target) && target.Reason != "" {
		return target.Reason
	}
	if errors.Is(err, ErrCredentialKindUnsupported) {
		return "credential_kind_unsupported"
	}
	return "credential_resolution_failed"
}

// checkCredentialRequirements fails closed when runtime argv requires material
// the resolved credential kind cannot provide. Hash-only and password-only
// identities intentionally cannot satisfy each other's placeholder.
func checkCredentialRequirements(material CredentialMaterial, argv []string) error {
	if argvUsesPlaceholder(argv, credPlaceholderPassword) && material.Password == "" {
		if material.NTHash != "" {
			return credentialUnavailable("password_required_for_hash_only")
		}
		return credentialUnavailable("password_required")
	}
	if argvUsesPlaceholder(argv, credPlaceholderNTHash) && material.NTHash == "" {
		if material.Password != "" {
			return credentialUnavailable("nthash_required_for_password_only")
		}
		return credentialUnavailable("nthash_required")
	}
	if argvUsesPlaceholder(argv, credPlaceholderUser) && material.User == "" {
		return credentialUnavailable("user_required")
	}
	if argvUsesPlaceholder(argv, credPlaceholderDomain) && material.Domain == "" {
		return credentialUnavailable("domain_required")
	}
	// Certificate-auth helper invocations read the staged PFX path directly.
	// Fail closed before container creation when the resolved material has no
	// certificate file rather than letting Certipy fail at runtime.
	if argvUsesPlaceholder(argv, "/work/.rt/cert.pfx") &&
		len(material.Files["cert.pfx"]) == 0 && len(material.Files["/work/.rt/cert.pfx"]) == 0 {
		return credentialUnavailable("certificate_required")
	}
	return nil
}

var credentialStagingBasenames = map[string]bool{
	"cred.json": true,
	"ccache":    true,
	"keytab":    true,
	"cert.pfx":  true,
}

// validateCredentialStagingFiles enforces the U2 staging contract: prepared
// credential files live directly under /work/.rt/ with an allowlisted basename.
func validateCredentialStagingFiles(files map[string][]byte) error {
	if len(files) == 0 {
		return nil
	}
	if err := validateCredentialFiles(files); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if strings.Contains(name, "..") {
			return fmt.Errorf("%w: credential file must not contain path traversal", ErrCredentialUnavailable)
		}
		if !strings.HasPrefix(name, "/work/.rt/") {
			return fmt.Errorf("%w: credential file must be under /work/.rt", ErrCredentialUnavailable)
		}
		base := strings.TrimPrefix(name, "/work/.rt/")
		if !credentialStagingBasenames[base] {
			return fmt.Errorf("%w: credential file basename is not allowlisted", ErrCredentialUnavailable)
		}
	}
	return nil
}

// layeredRedactor applies the invocation redactor first (collision-safe
// markers and JSON-key protection) and the vault exact-secret redactor second,
// so both intra-run secrets and previously registered vault secrets are
// removed from every persisted byte.
type layeredRedactor struct {
	first  credRedactor
	second credRedactor
}

type credRedactor interface {
	RedactString(string) string
	RedactBytes([]byte) []byte
}

func chainRedactors(first, second credRedactor) credRedactor {
	switch {
	case first == nil:
		return second
	case second == nil:
		return first
	default:
		return &layeredRedactor{first: first, second: second}
	}
}

func (r *layeredRedactor) RedactString(s string) string {
	if r == nil {
		return s
	}
	return r.second.RedactString(r.first.RedactString(s))
}

func (r *layeredRedactor) RedactBytes(b []byte) []byte {
	if r == nil {
		return b
	}
	return r.second.RedactBytes(r.first.RedactBytes(b))
}

func cloneByteMap(in map[string][]byte) map[string][]byte {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]byte, len(in))
	for k, v := range in {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// --- Impacket secret extraction -------------------------------------------

// ErrSecretExtraction marks a fail-closed extraction or vault-persist failure
// for a tool run that produced credential material.
var ErrSecretExtraction = errors.New("toolexec: secret extraction failed")

type impacketExtractedSecret struct {
	Kind         domain.CredentialKind
	Principal    string
	Domain       string
	Secret       []byte
	MetadataJSON string
}

type impacketExtraction struct {
	Secrets   []impacketExtractedSecret
	Redaction []string
}

type impacketSecretMetadata struct {
	Source   string `json:"source"`
	Action   string `json:"action"`
	RID      int    `json:"rid,omitempty"`
	HashType string `json:"hash_type,omitempty"`
}

var (
	impacketNTHashLineRe     = regexp.MustCompile(`^([^:\s]+):([0-9]+):([0-9A-Fa-f]*):([0-9A-Fa-f]{32}):`)
	impacketASREPLineRe      = regexp.MustCompile(`^\$krb5asrep\$\d+\$([^:$\s]+):`)
	impacketPasswordRe       = regexp.MustCompile(`(?i)(?:password|passwd|pwd)\s*[:=]\s*(.+)$`)
	impacketClearTextRe      = regexp.MustCompile(`(?i):CLEARTEXT:(.+)$`)
	impacketNamedClearTextRe = regexp.MustCompile(`(?i)^(?:\(Unknown User\)|ASPNET|L\$_[^:\r\n]+|[^:\r\n]+\\[^:\r\n]+):(.+)$`)
	impacketHexSecretRe      = regexp.MustCompile(`\b[0-9A-Fa-f]{16,}\b`)
	impacket0xSecretRe       = regexp.MustCompile(`(?i)\b0x[0-9A-F]{8,}\b`)
)

func shouldExtractImpacketSecrets(manifest toolcatalog.Manifest, argsObj map[string]any) bool {
	found := false
	for _, name := range manifest.SecretExtractors {
		if name == "impacket-secrets" {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	action, _ := argsObj["action"].(string)
	switch action {
	case "secretsdump", "GetNPUsers", "GetUserSPNs":
		return true
	}
	return false
}

func boundedImpacketBytes(data []byte) []byte {
	if len(data) > maxAptParserInputBytes {
		return data[:maxAptParserInputBytes]
	}
	return data
}

// extractImpacketSecrets parses stdout / collected GetUserSPNs output into
// vault-bound credentials and exact redaction values. It never persists
// anything; the executor stores redacted artifacts only after this succeeds.
func extractImpacketSecrets(action, target, fallbackDomain string, result sandbox.ToolRunResult) (impacketExtraction, error) {
	var out impacketExtraction
	seen := map[string]bool{}
	add := func(secret impacketExtractedSecret, extraRedaction ...string) {
		key := string(secret.Kind) + "\x00" + secret.Principal + "\x00" + secret.Domain + "\x00" + string(secret.Secret)
		if !seen[key] {
			seen[key] = true
			out.Secrets = append(out.Secrets, secret)
		}
		out.Redaction = append(out.Redaction, string(secret.Secret))
		out.Redaction = append(out.Redaction, extraRedaction...)
	}

	stdout := boundedImpacketBytes(result.Stdout)
	switch action {
	case "secretsdump":
		for _, value := range impacket0xSecretRe.FindAllString(string(stdout), -1) {
			out.Redaction = append(out.Redaction, value)
		}
		for _, value := range impacketHexSecretRe.FindAllString(string(stdout), -1) {
			out.Redaction = append(out.Redaction, value)
		}
		for _, rawLine := range strings.Split(string(stdout), "\n") {
			line := strings.TrimSpace(rawLine)
			if line == "" {
				continue
			}
			if m := impacketNTHashLineRe.FindStringSubmatch(line); m != nil {
				nt := strings.ToLower(m[4])
				if nt == "" || nt == "00000000000000000000000000000000" {
					continue
				}
				principal, parsedDomain := splitImpacketPrincipal(m[1])
				if parsedDomain == "" {
					parsedDomain = fallbackDomain
				}
				rid, _ := strconv.Atoi(m[2])
				meta, _ := json.Marshal(impacketSecretMetadata{Source: "secretsdump", Action: "secretsdump", RID: rid})
				redact := []string{nt}
				if lm := strings.ToLower(m[3]); lm != "" {
					redact = append(redact, lm)
				}
				add(impacketExtractedSecret{
					Kind: domain.CredentialNTLMHash, Principal: principal, Domain: parsedDomain,
					Secret: []byte(nt), MetadataJSON: string(meta),
				}, redact...)
				continue
			}
			// Cleartext LSA/NTDS secrets are redacted but never vaulted: U1
			// has no plaintext password credential kind and the plan vaults
			// only ntlm_hash, kerberos_tgs, and kerberos_tgt.
			if m := impacketClearTextRe.FindStringSubmatch(line); m != nil {
				if value := strings.TrimSpace(m[1]); value != "" {
					out.Redaction = append(out.Redaction, value)
				}
			}
			if m := impacketPasswordRe.FindStringSubmatch(line); m != nil {
				if value := strings.TrimSpace(m[1]); value != "" {
					out.Redaction = append(out.Redaction, value)
				}
			}
			if m := impacketNamedClearTextRe.FindStringSubmatch(line); m != nil {
				if value := strings.TrimSpace(m[1]); value != "" {
					out.Redaction = append(out.Redaction, value)
				}
			}
		}
	case "GetNPUsers":
		parseImpacketASREPOutput(stdout, fallbackDomain, &out, add)
	case "GetUserSPNs":
		parseImpacketTGSOutput(stdout, fallbackDomain, &out, add)
		if _, err := ParseToolOutputFiles("impacket-spns", result.CollectedFiles); err != nil {
			return impacketExtraction{}, err
		}
		for _, file := range result.CollectedFiles {
			if file.Path == "/work/out/spns.txt" {
				parseImpacketTGSOutput(boundedImpacketBytes(file.Data), fallbackDomain, &out, add)
			}
		}
	default:
		return impacketExtraction{}, nil
	}
	return out, nil
}

func splitImpacketPrincipal(raw string) (principal, domain string) {
	raw = strings.TrimSpace(raw)
	if idx := strings.LastIndex(raw, "\\"); idx >= 0 {
		return cleanParsedText(raw[idx+1:], 128), cleanParsedText(raw[:idx], 253)
	}
	return cleanParsedText(raw, 128), ""
}

func parseImpacketASREPOutput(input []byte, fallbackDomain string, out *impacketExtraction,
	add func(impacketExtractedSecret, ...string)) {
	for _, rawLine := range strings.Split(string(input), "\n") {
		line := strings.TrimSpace(rawLine)
		idx := strings.Index(line, "$krb5asrep$")
		if idx < 0 {
			continue
		}
		hash := line[idx:]
		if space := strings.IndexAny(hash, " \t\""); space >= 0 {
			hash = hash[:space]
		}
		m := impacketASREPLineRe.FindStringSubmatch(hash)
		if m == nil {
			continue
		}
		user, realm := splitKrbPrincipal(m[1], fallbackDomain)
		meta, _ := json.Marshal(impacketSecretMetadata{Source: "GetNPUsers", Action: "GetNPUsers", HashType: "asrep"})
		add(impacketExtractedSecret{
			Kind: domain.CredentialKerberosTGT, Principal: user, Domain: realm,
			Secret: []byte(hash), MetadataJSON: string(meta),
		})
	}
}

func parseImpacketTGSOutput(input []byte, fallbackDomain string, out *impacketExtraction,
	add func(impacketExtractedSecret, ...string)) {
	for _, rawLine := range strings.Split(string(input), "\n") {
		line := strings.TrimSpace(rawLine)
		idx := strings.Index(line, "$krb5tgs$")
		if idx < 0 {
			continue
		}
		hash := line[idx:]
		if space := strings.IndexAny(hash, " \t\""); space >= 0 {
			hash = hash[:space]
		}
		entry, ok := impacketTGSPrincipal(hash)
		if !ok {
			continue
		}
		realm := entry.Realm
		if realm == "" {
			realm = fallbackDomain
		}
		meta, _ := json.Marshal(impacketSecretMetadata{Source: "GetUserSPNs", Action: "GetUserSPNs", HashType: "tgs"})
		add(impacketExtractedSecret{
			Kind: domain.CredentialKerberosTGS, Principal: entry.Principal, Domain: realm,
			Secret: []byte(hash), MetadataJSON: string(meta),
		})
	}
}

func splitKrbPrincipal(raw, fallbackDomain string) (user, realm string) {
	raw = strings.TrimSpace(raw)
	if idx := strings.Index(raw, "@"); idx > 0 {
		return cleanParsedText(raw[:idx], 128), cleanParsedText(raw[idx+1:], 253)
	}
	return cleanParsedText(raw, 128), fallbackDomain
}

func (e *Executor) persistImpacketSecrets(ctx context.Context, engagementID, target, invocationID, artifactID string, extraction impacketExtraction) ([]string, error) {
	if len(extraction.Secrets) == 0 {
		return nil, nil
	}
	if e.Vault == nil {
		return nil, fmt.Errorf("%w: vault is not configured", ErrSecretExtraction)
	}
	if strings.TrimSpace(artifactID) == "" {
		return nil, fmt.Errorf("%w: provenance artifact is missing", ErrSecretExtraction)
	}
	added := make([]string, 0, len(extraction.Secrets))
	for _, secret := range extraction.Secrets {
		cred, err := e.Vault.AddCredential(ctx, vault.AddCredentialInput{
			EngagementID:           engagementID,
			Kind:                   secret.Kind,
			Principal:              secret.Principal,
			Domain:                 secret.Domain,
			Target:                 target,
			Secret:                 secret.Secret,
			MetadataJSON:           secret.MetadataJSON,
			ProvenanceInvocationID: invocationID,
			ProvenanceArtifactID:   artifactID,
			SourceHost:             target,
			Confidence:             0.8,
		})
		if err != nil {
			for _, id := range added {
				_ = e.Vault.Revoke(ctx, id)
			}
			return added, fmt.Errorf("%w: persist %s credential: %v", ErrSecretExtraction, secret.Kind, err)
		}
		added = append(added, cred.ID)
	}
	return added, nil
}

// impacketProvenanceArtifactID prefers stdout, then the collected GetUserSPNs
// spns.txt artifact, then any created artifact. This keeps TGS provenance off
// a stderr-only artifact when stdout is empty.
func impacketProvenanceArtifactID(stdoutID string, created []domain.Artifact) string {
	if stdoutID != "" {
		return stdoutID
	}
	for _, art := range created {
		if strings.HasSuffix(art.Provenance, ":out:spns.txt") {
			return art.ID
		}
	}
	if len(created) > 0 {
		return created[0].ID
	}
	return ""
}
