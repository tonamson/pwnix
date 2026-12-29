package cryptotools

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"

	"github.com/tyler-smith/go-bip39"

	"pwnix/internal/cryptoproof/lab"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/impactproof"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
)

// V5 Task 9 internal crypto tool names.
const (
	ToolKeyScan         = "crypto_key_scan"
	ToolWalletInspect   = "crypto_wallet_inspect"
	ToolSweepPlan       = "crypto_sweep_plan"
	ToolSweepExecute    = "crypto_sweep_execute"
	ToolSweepVerify     = "crypto_sweep_verify"
	ToolCapabilityProbe = "crypto_capability_probe"
)

// Lazy image pins and documented capability skips. No floating tags and no
// invented digests: resolved Task 6 image refs are reused and unfinished
// tooling is reported as an exact capability skip.
const (
	EVMToolImage          = "pwnix-tools-crypto-evm:local"
	SolanaToolImage       = "pwnix-tools-crypto-solana:local"
	BitcoinToolImage      = "pwnix-tools-crypto-btc:local"
	EVMToolDockerfile     = "docker/crypto-evm.Dockerfile"
	SolanaDockerfile      = "docker/crypto-solana.Dockerfile"
	BitcoinToolDockerfile = "docker/crypto-btc.Dockerfile"
	EVMToolVersion        = "foundry-v1.4.1"
	SolanaToolVersion     = "solana-v1.18.26"
	BitcoinToolVersion    = "bitcoin-core-28.0"

	SkipAnvilImageUnavailable           = "anvil_image_unavailable"
	SkipHardhatImageUnavailable         = lab.SkipHardhatImageUnavailable
	SkipSolanaValidatorImageUnavailable = "solana_validator_image_unavailable"
	SkipBitcoindImageUnavailable        = "bitcoind_image_unavailable"
	SkipVerifierToolImageUnavailable    = "verifier_tool_image_unavailable"
	SkipImageUnverified                 = "image_unverified"
	SkipRPCNotConfigured                = "rpc_not_configured"
	SkipScannerUnavailable              = "scanner_unavailable"
	SkipVerifierUnavailable             = "verifier_unavailable"
	SkipCryptoServiceUnavailable        = "crypto_service_unavailable"
	SkipPasswordRefProviderUnavailable  = "password_ref_provider_unavailable"
)

const (
	schemaKeyScan         = `{"type":"object","additionalProperties":false,"required":["engagement_id","source"],"properties":{"engagement_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"run_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"node_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"artifact_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"source":{"type":"string","minLength":1,"maxLength":128},"path":{"type":"string","minLength":1,"maxLength":512},"kind_hint":{"type":"string","minLength":1,"maxLength":128},"password_ref":{"type":"string","minLength":1,"maxLength":256}}}`
	schemaWalletInspect   = `{"type":"object","additionalProperties":false,"required":["proof_id"],"properties":{"proof_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}}}`
	schemaSweepPlan       = `{"type":"object","additionalProperties":false,"required":["proof_id","destination_id"],"properties":{"proof_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"destination_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"token_allowlist":{"type":"array","maxItems":1024,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":256}}}}`
	schemaSweepExecute    = `{"type":"object","additionalProperties":false,"required":["proof_id","plan_id","intent_hash","approval_id","approval_hash"],"properties":{"proof_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"plan_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"intent_hash":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"approval_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"approval_hash":{"type":"string","pattern":"^[0-9a-f]{64}$"},"confirmation_approval_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"confirmation_hash":{"type":"string","pattern":"^[0-9a-f]{64}$"},"dry_run":{"type":"boolean"}}}`
	schemaSweepVerify     = `{"type":"object","additionalProperties":false,"required":["proof_id"],"properties":{"proof_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"transfer_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}}}`
	schemaCapabilityProbe = `{"type":"object","additionalProperties":false,"required":["engagement_id"],"properties":{"engagement_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"chain":{"type":"string","enum":["evm","solana","bitcoin"]},"network":{"type":"string","enum":["lab_local","testnet","mainnet"]}}}`
)

// KeyScanArgs is the strict crypto_key_scan argument object.
type KeyScanArgs struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
	ArtifactID   string `json:"artifact_id,omitempty"`
	Source       string `json:"source"`
	Path         string `json:"path,omitempty"`
	KindHint     string `json:"kind_hint,omitempty"`
	PasswordRef  string `json:"password_ref,omitempty"`
}

// WalletInspectArgs is the strict crypto_wallet_inspect argument object.
type WalletInspectArgs struct {
	ProofID string `json:"proof_id"`
}

// SweepPlanArgs is the strict crypto_sweep_plan argument object.
type SweepPlanArgs struct {
	ProofID        string   `json:"proof_id"`
	DestinationID  string   `json:"destination_id"`
	TokenAllowlist []string `json:"token_allowlist,omitempty"`
}

// SweepExecuteArgs is the strict crypto_sweep_execute argument object.
type SweepExecuteArgs struct {
	ProofID                string `json:"proof_id"`
	PlanID                 string `json:"plan_id"`
	IntentHash             string `json:"intent_hash"`
	ApprovalID             string `json:"approval_id"`
	ApprovalHash           string `json:"approval_hash"`
	ConfirmationApprovalID string `json:"confirmation_approval_id,omitempty"`
	ConfirmationHash       string `json:"confirmation_hash,omitempty"`
	DryRun                 bool   `json:"dry_run,omitempty"`
}

// SweepVerifyArgs is the strict crypto_sweep_verify argument object.
type SweepVerifyArgs struct {
	ProofID    string `json:"proof_id"`
	TransferID string `json:"transfer_id,omitempty"`
}

// CapabilityProbeArgs is the strict crypto_capability_probe argument object.
type CapabilityProbeArgs struct {
	EngagementID string `json:"engagement_id"`
	Chain        string `json:"chain,omitempty"`
	Network      string `json:"network,omitempty"`
}

// ImagePin describes one lazy crypto verification image or documented skip.
type ImagePin struct {
	Name         string
	Chain        impactproof.Chain
	Dockerfile   string
	BaseImageRef string
	Version      string
	Binaries     []string
	Status       string
	SkipReason   string
}

// ImagePins returns the V5 crypto image pin manifest. Verified entries reuse
// the digest-pinned refs resolved in Task 6; skipped entries carry exact
// capability_unavailable reasons instead of invented tags/digests.
func ImagePins() []ImagePin {
	return []ImagePin{
		{
			Name: EVMToolImage, Chain: impactproof.ChainEVM,
			Dockerfile: EVMToolDockerfile, BaseImageRef: lab.EVMLabImageRef,
			Version: EVMToolVersion, Binaries: []string{"anvil", "cast", "forge"},
			Status: "verified",
		},
		{
			Name: SolanaToolImage, Chain: impactproof.ChainSolana,
			Dockerfile: SolanaDockerfile, BaseImageRef: lab.SolanaLabImageRef,
			Version: SolanaToolVersion, Binaries: []string{"solana", "solana-test-validator", "spl-token"},
			Status: "verified",
		},
		{
			Name: BitcoinToolImage, Chain: impactproof.ChainBitcoin,
			Dockerfile: BitcoinToolDockerfile, BaseImageRef: lab.BitcoinLabImageRef,
			Version: BitcoinToolVersion, Binaries: []string{"bitcoind", "bitcoin-cli"},
			Status: "verified",
		},
		{
			Name: "hardhat-compat", Chain: impactproof.ChainEVM,
			Version: "unresolved", Status: "skipped",
			SkipReason: CapabilityUnavailable(SkipHardhatImageUnavailable),
		},
		{
			Name: "verifier-tool", Version: "unresolved", Status: "skipped",
			SkipReason: CapabilityUnavailable(SkipVerifierToolImageUnavailable),
		},
	}
}

// CapabilityUnavailable formats a deterministic capability skip reason.
func CapabilityUnavailable(reason string) string {
	return "capability_unavailable:" + reason
}

// ToolNames returns the six V5 crypto internal tool names in stable order.
func ToolNames() []string {
	return []string{
		ToolKeyScan, ToolWalletInspect, ToolSweepPlan,
		ToolSweepExecute, ToolSweepVerify, ToolCapabilityProbe,
	}
}

// DecodeStrict decodes one strict JSON object: unknown fields, trailing
// content, null and empty input all fail closed. It is exported so handlers
// and tests share the exact decoder contract.
func DecodeStrict(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("arguments are required")
	}
	if len(trimmed) > 64*1024 {
		return errors.New("arguments exceed 64KiB")
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return errors.New("arguments must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing content")
		}
		return err
	}
	return nil
}

var (
	evmKeyPattern                = regexp.MustCompile(`0[xX][0-9a-fA-F]{64}`)
	bareHexSecretPattern         = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	xprvSecretPattern            = regexp.MustCompile(`(?i)\b[xtyz]prv[1-9A-HJ-NP-Za-km-z]{20,}\b`)
	wifSecretPattern             = regexp.MustCompile(`\b[5KL][1-9A-HJ-NP-Za-km-z]{50,52}\b`)
	solanaSecretPattern          = regexp.MustCompile(`\b[1-9A-HJ-NP-Za-km-z]{80,120}\b`)
	solanaKeypairArrayPattern    = regexp.MustCompile(`\[\s*(?:[0-9]{1,3}\s*,\s*){31,}[0-9]{1,3}\s*\]`)
	flagValuePattern             = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])([A-Za-z][A-Za-z0-9_]{1,31}\{[^{}\r\n]{1,512}\})`)
	base64CandidatePattern       = regexp.MustCompile(`[A-Za-z0-9+/_-][A-Za-z0-9+/_=-]{31,}`)
	secretLabelPattern           = `(?:[a-z0-9_-]*(?:password|passwd|pwd|secret|token)[a-z0-9_-]*|api[_-]?key|access[_-]?key|authorization|auth|credential|credentials|private_key|seed_phrase|mnemonic)`
	secretAssignmentPattern      = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])["']?` + secretLabelPattern + `["']?\s*[:=]`)
	secretAssignmentValuePattern = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])["']?` + secretLabelPattern + `["']?\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\r\n,;|]+)`)
	wordTokenPattern             = regexp.MustCompile(`[A-Za-z]+`)
	sha256HashPattern            = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	approvalHashPattern          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	knownIDPattern               = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	passwordRefPattern           = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$`)

	bip39WordOnce sync.Once
	bip39Words    map[string]struct{}
)

func isBIP39WordToken(word string) bool {
	bip39WordOnce.Do(func() {
		bip39Words = map[string]struct{}{}
		for _, w := range bip39.GetWordList() {
			bip39Words[w] = struct{}{}
		}
	})
	_, ok := bip39Words[strings.ToLower(word)]
	return ok
}

// mnemonicRuns returns byte spans of 12+ consecutive BIP39 words separated by
// whitespace. It is used for both strict rejection and error redaction.
func mnemonicRuns(value string) [][2]int {
	locs := wordTokenPattern.FindAllStringIndex(value, -1)
	var out [][2]int
	runStart := -1
	runWords := 0
	runLastEnd := -1
	flush := func() {
		if runWords >= 12 {
			out = append(out, [2]int{runStart, runLastEnd})
		}
		runStart = -1
		runWords = 0
		runLastEnd = -1
	}
	for _, loc := range locs {
		token := value[loc[0]:loc[1]]
		isWord := isBIP39WordToken(token)
		if isWord && runWords > 0 {
			between := value[runLastEnd:loc[0]]
			if strings.Trim(between, " \t\r\n") != "" {
				flush()
			}
		}
		if isWord {
			if runWords == 0 {
				runStart = loc[0]
			}
			runWords++
			runLastEnd = loc[1]
			continue
		}
		flush()
	}
	flush()
	return out
}

func containsMnemonicRun(value string) bool {
	return len(mnemonicRuns(value)) > 0
}

func isBase64AlphaNum(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

func looksLikeUUID(tok string) bool {
	if len(tok) != 36 {
		return false
	}
	for i, r := range tok {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
	}
	return true
}

func validBase64SecretToken(tok string) bool {
	if len(tok) < 32 || len(tok) > 1024 {
		return false
	}
	pad := 0
	for i := len(tok) - 1; i >= 0 && tok[i] == '='; i-- {
		pad++
	}
	if pad > 2 {
		return false
	}
	body := tok[:len(tok)-pad]
	if len(body) == 0 || strings.ContainsRune(body, '=') {
		return false
	}
	stdSymbols := strings.ContainsAny(body, "+/")
	urlSymbols := strings.ContainsAny(body, "-_")
	if stdSymbols && urlSymbols {
		return false
	}
	hasUpper, hasLower, hasDigit := false, false, false
	for _, r := range body {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		case stdSymbols && (r == '+' || r == '/'):
		case urlSymbols && (r == '-' || r == '_'):
		default:
			return false
		}
	}
	if hasUpper && hasLower && hasDigit {
		// mixed classes are typical of base64 secrets
	} else if !hasUpper && !hasDigit && !stdSymbols && !urlSymbols && pad == 0 {
		// all-lowercase alphabetic tokens are ordinary words, not secrets
		return false
	}
	if pad > 0 {
		if len(tok)%4 != 0 || len(body)%4 == 0 || len(body)%4+pad != 4 {
			return false
		}
	} else if len(tok)%4 == 1 {
		return false
	}
	if len(tok) < 45 && pad == 0 && !stdSymbols && !urlSymbols {
		// Preserve the short base58-address/identifier guard for 32-44 char
		// alphanumeric tokens, while still accepting 43/44-char raw base64
		// secrets (for example repeated-byte 32/33-byte keys). Base58
		// addresses typically mix lowercase and digits; require base64-only
		// characters, uppercase-only/digit-free structure, or uppercase+lower
		// without digits.
		if !strings.ContainsAny(body, "0OIl") {
			if !hasUpper || (hasLower && hasDigit) {
				return false
			}
		}
	}
	if urlSymbols {
		if !hasUpper || !hasDigit || looksLikeUUID(tok) {
			return false
		}
	}
	var err error
	switch {
	case urlSymbols:
		if pad > 0 {
			_, err = base64.URLEncoding.DecodeString(tok)
		} else {
			_, err = base64.RawURLEncoding.DecodeString(tok)
		}
	case pad > 0:
		_, err = base64.StdEncoding.DecodeString(tok)
	default:
		_, err = base64.RawStdEncoding.DecodeString(tok)
	}
	return err == nil
}

func base64SecretSpans(value string) [][2]int {
	locs := base64CandidatePattern.FindAllStringIndex(value, -1)
	var out [][2]int
	for _, loc := range locs {
		if validBase64SecretToken(value[loc[0]:loc[1]]) {
			out = append(out, [2]int{loc[0], loc[1]})
		}
	}
	return out
}

func containsBase64Secret(value string) bool {
	return len(base64SecretSpans(value)) > 0
}

func redactBase64Secrets(value string) string {
	spans := base64SecretSpans(value)
	for i := len(spans) - 1; i >= 0; i-- {
		value = value[:spans[i][0]] + "[REDACTED]" + value[spans[i][1]:]
	}
	return value
}

func isSecretLike(value string) bool {
	if value == "" {
		return false
	}
	if evmKeyPattern.MatchString(value) || bareHexSecretPattern.MatchString(value) ||
		xprvSecretPattern.MatchString(value) || wifSecretPattern.MatchString(value) ||
		solanaSecretPattern.MatchString(value) || solanaKeypairArrayPattern.MatchString(value) ||
		flagValuePattern.MatchString(value) || containsBase64Secret(value) ||
		secretAssignmentPattern.MatchString(value) || containsMnemonicRun(value) {
		return true
	}
	lower := strings.ToLower(value)
	if strings.Contains(lower, "-----begin") || strings.Contains(lower, "mnemonic=") ||
		strings.Contains(lower, "seed_phrase=") || strings.Contains(lower, "private_key=") {
		return true
	}
	return false
}

func validateIDArg(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if !knownIDPattern.MatchString(value) || isSecretLike(value) {
		return fmt.Errorf("%s is invalid", field)
	}
	return nil
}

func validateSourceArg(value string) error {
	if value == "" {
		return errors.New("source is required")
	}
	if len(value) > 128 || strings.Contains(value, "://") || strings.Contains(value, "..") || isSecretLike(value) {
		return errors.New("source is invalid")
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '.' || r == '/' || r == ':' || r == '-':
		default:
			return errors.New("source is invalid")
		}
	}
	return nil
}

func validatePathArg(value string) error {
	if value == "" {
		return nil
	}
	if len(value) > 512 || strings.HasPrefix(value, "/") || strings.Contains(value, "\\") ||
		strings.Contains(value, "://") || isSecretLike(value) {
		return errors.New("path is invalid")
	}
	for _, seg := range strings.Split(value, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("path is invalid")
		}
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '.' || r == '/' || r == '-':
		default:
			return errors.New("path is invalid")
		}
	}
	return nil
}

func validateKindHint(value string) error {
	if value == "" {
		return nil
	}
	if len(value) > 128 || isSecretLike(value) {
		return errors.New("kind_hint is invalid")
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == ':' || r == '.' || r == '-' || r == ',' || r == '{' || r == '}' ||
			r == '[' || r == ']' || r == '(' || r == ')' || r == '*' || r == '+' || r == '?' ||
			r == '^' || r == '$' || r == '|':
		default:
			return errors.New("kind_hint is invalid")
		}
	}
	return nil
}

func validatePasswordRefArg(value string) error {
	if value == "" {
		return nil
	}
	if !passwordRefPattern.MatchString(value) || strings.Contains(value, "://") || isSecretLike(value) {
		return errors.New("password_ref is invalid")
	}
	return nil
}

func validateAllowlistArg(entries []string) error {
	if len(entries) > 1024 {
		return errors.New("token_allowlist exceeds 1024 entries")
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		if entry == "" || len(entry) > 256 || strings.TrimSpace(entry) != entry || isSecretLike(entry) {
			return errors.New("token_allowlist contains an invalid entry")
		}
		for _, r := range entry {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			case r == '_' || r == '.' || r == ':' || r == '-':
			default:
				return errors.New("token_allowlist contains an invalid entry")
			}
		}
		if seen[entry] {
			return errors.New("token_allowlist contains a duplicate entry")
		}
		seen[entry] = true
	}
	return nil
}

func parseKeyScanArgs(raw json.RawMessage) (KeyScanArgs, error) {
	var args KeyScanArgs
	if err := DecodeStrict(raw, &args); err != nil {
		return KeyScanArgs{}, fmt.Errorf("crypto_key_scan args: %w", err)
	}
	if err := validateIDArg("engagement_id", args.EngagementID, true); err != nil {
		return KeyScanArgs{}, err
	}
	if err := validateIDArg("run_id", args.RunID, false); err != nil {
		return KeyScanArgs{}, err
	}
	if err := validateIDArg("node_id", args.NodeID, false); err != nil {
		return KeyScanArgs{}, err
	}
	if err := validateIDArg("artifact_id", args.ArtifactID, false); err != nil {
		return KeyScanArgs{}, err
	}
	if err := validateSourceArg(args.Source); err != nil {
		return KeyScanArgs{}, err
	}
	if err := validatePathArg(args.Path); err != nil {
		return KeyScanArgs{}, err
	}
	if err := validateKindHint(args.KindHint); err != nil {
		return KeyScanArgs{}, err
	}
	if err := validatePasswordRefArg(args.PasswordRef); err != nil {
		return KeyScanArgs{}, err
	}
	return args, nil
}

func parseWalletInspectArgs(raw json.RawMessage) (WalletInspectArgs, error) {
	var args WalletInspectArgs
	if err := DecodeStrict(raw, &args); err != nil {
		return WalletInspectArgs{}, fmt.Errorf("crypto_wallet_inspect args: %w", err)
	}
	if err := validateIDArg("proof_id", args.ProofID, true); err != nil {
		return WalletInspectArgs{}, err
	}
	return args, nil
}

func parseSweepPlanArgs(raw json.RawMessage) (SweepPlanArgs, error) {
	var args SweepPlanArgs
	if err := DecodeStrict(raw, &args); err != nil {
		return SweepPlanArgs{}, fmt.Errorf("crypto_sweep_plan args: %w", err)
	}
	if err := validateIDArg("proof_id", args.ProofID, true); err != nil {
		return SweepPlanArgs{}, err
	}
	if err := validateIDArg("destination_id", args.DestinationID, true); err != nil {
		return SweepPlanArgs{}, err
	}
	if err := validateAllowlistArg(args.TokenAllowlist); err != nil {
		return SweepPlanArgs{}, err
	}
	return args, nil
}

func parseSweepExecuteArgs(raw json.RawMessage) (SweepExecuteArgs, error) {
	var args SweepExecuteArgs
	if err := DecodeStrict(raw, &args); err != nil {
		return SweepExecuteArgs{}, fmt.Errorf("crypto_sweep_execute args: %w", err)
	}
	if err := validateIDArg("proof_id", args.ProofID, true); err != nil {
		return SweepExecuteArgs{}, err
	}
	if err := validateIDArg("plan_id", args.PlanID, true); err != nil {
		return SweepExecuteArgs{}, err
	}
	if !sha256HashPattern.MatchString(args.IntentHash) {
		return SweepExecuteArgs{}, errors.New("intent_hash must be sha256:<64 lowercase hex>")
	}
	if err := validateIDArg("approval_id", args.ApprovalID, true); err != nil {
		return SweepExecuteArgs{}, err
	}
	if !approvalHashPattern.MatchString(args.ApprovalHash) {
		return SweepExecuteArgs{}, errors.New("approval_hash must be 64 lowercase hex characters")
	}
	if err := validateIDArg("confirmation_approval_id", args.ConfirmationApprovalID, false); err != nil {
		return SweepExecuteArgs{}, err
	}
	if args.ConfirmationHash != "" && !approvalHashPattern.MatchString(args.ConfirmationHash) {
		return SweepExecuteArgs{}, errors.New("confirmation_hash must be 64 lowercase hex characters")
	}
	if (args.ConfirmationApprovalID == "") != (args.ConfirmationHash == "") {
		return SweepExecuteArgs{}, errors.New("confirmation_approval_id and confirmation_hash must be provided together")
	}
	return args, nil
}

func parseSweepVerifyArgs(raw json.RawMessage) (SweepVerifyArgs, error) {
	var args SweepVerifyArgs
	if err := DecodeStrict(raw, &args); err != nil {
		return SweepVerifyArgs{}, fmt.Errorf("crypto_sweep_verify args: %w", err)
	}
	if err := validateIDArg("proof_id", args.ProofID, true); err != nil {
		return SweepVerifyArgs{}, err
	}
	if err := validateIDArg("transfer_id", args.TransferID, false); err != nil {
		return SweepVerifyArgs{}, err
	}
	return args, nil
}

func parseCapabilityProbeArgs(raw json.RawMessage) (CapabilityProbeArgs, error) {
	var args CapabilityProbeArgs
	if err := DecodeStrict(raw, &args); err != nil {
		return CapabilityProbeArgs{}, fmt.Errorf("crypto_capability_probe args: %w", err)
	}
	if err := validateIDArg("engagement_id", args.EngagementID, true); err != nil {
		return CapabilityProbeArgs{}, err
	}
	if args.Chain != "" && !impactproof.Chain(args.Chain).Valid() {
		return CapabilityProbeArgs{}, errors.New("chain is invalid")
	}
	if args.Network != "" && !impactproof.Network(args.Network).Valid() {
		return CapabilityProbeArgs{}, errors.New("network is invalid")
	}
	return args, nil
}

// ValidateArgs validates and canonicalizes one crypto internal tool invocation.
func ValidateArgs(toolName string, raw json.RawMessage) (json.RawMessage, error) {
	switch toolName {
	case ToolKeyScan:
		args, err := parseKeyScanArgs(raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(args)
	case ToolWalletInspect:
		args, err := parseWalletInspectArgs(raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(args)
	case ToolSweepPlan:
		args, err := parseSweepPlanArgs(raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(args)
	case ToolSweepExecute:
		args, err := parseSweepExecuteArgs(raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(args)
	case ToolSweepVerify:
		args, err := parseSweepVerifyArgs(raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(args)
	case ToolCapabilityProbe:
		args, err := parseCapabilityProbeArgs(raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(args)
	default:
		return nil, fmt.Errorf("cryptotools: unknown tool %q", toolName)
	}
}

func sanitizeArgs(toolName string, canonical json.RawMessage) (json.RawMessage, error) {
	if _, err := ValidateArgs(toolName, canonical); err != nil {
		return nil, err
	}
	return append(json.RawMessage(nil), canonical...), nil
}

func cryptoToolPolicyMeta(name string) (policy.ToolMeta, error) {
	switch name {
	case ToolKeyScan:
		return policy.ToolMeta{
			Name: name, Pack: policy.PackCrypto, Class: policy.ClassCryptoDiscovery,
			Risk: "medium", RequiresApproval: false, NetworkMode: "local",
			ApprovalClass: policy.ApprovalClassCryptoDiscovery,
			ActionKey:     "_default",
			ActionClasses: map[string]string{"_default": policy.ApprovalClassCryptoDiscovery},
		}, nil
	case ToolWalletInspect, ToolSweepVerify, ToolCapabilityProbe:
		return policy.ToolMeta{
			Name: name, Pack: policy.PackCrypto, Class: policy.ClassCryptoDiscovery,
			Risk: "low", RequiresApproval: false, NetworkMode: "local",
			ApprovalClass: policy.ApprovalClassCryptoDiscovery,
			ActionKey:     "_default",
			ActionClasses: map[string]string{"_default": policy.ApprovalClassCryptoDiscovery},
		}, nil
	case ToolSweepPlan:
		return policy.ToolMeta{
			Name: name, Pack: policy.PackCrypto, Class: policy.ClassCryptoTransfer,
			Risk: "high", RequiresApproval: false, NetworkMode: "local",
			ApprovalClass: policy.ApprovalClassCryptoTransfer,
			ActionKey:     "_default",
			ActionClasses: map[string]string{"_default": policy.ApprovalClassCryptoTransfer},
		}, nil
	case ToolSweepExecute:
		return policy.ToolMeta{
			Name: name, Pack: policy.PackCrypto, Class: policy.ClassCryptoTransfer,
			Risk: "critical", RequiresApproval: true, NetworkMode: "local",
			ApprovalClass: policy.ApprovalClassCryptoTransfer,
			ActionKey:     "_default",
			ActionClasses: map[string]string{"_default": policy.ApprovalClassCryptoTransfer},
		}, nil
	default:
		return policy.ToolMeta{}, fmt.Errorf("cryptotools: unknown tool %q", name)
	}
}

func cryptoToolRoles(name string) []string {
	switch name {
	case ToolKeyScan:
		return []string{"exploit", "rea_analyst", "lab_replay", "verifier"}
	case ToolWalletInspect:
		return []string{"exploit", "verifier"}
	case ToolSweepPlan, ToolSweepExecute:
		return []string{"exploit"}
	case ToolSweepVerify:
		return []string{"verifier"}
	case ToolCapabilityProbe:
		return []string{"recon", "exploit"}
	default:
		return nil
	}
}

func cryptoToolRequiresApproval(name string) bool {
	return name == ToolSweepExecute
}

func cryptoToolSchema(name string) json.RawMessage {
	switch name {
	case ToolKeyScan:
		return json.RawMessage(schemaKeyScan)
	case ToolWalletInspect:
		return json.RawMessage(schemaWalletInspect)
	case ToolSweepPlan:
		return json.RawMessage(schemaSweepPlan)
	case ToolSweepExecute:
		return json.RawMessage(schemaSweepExecute)
	case ToolSweepVerify:
		return json.RawMessage(schemaSweepVerify)
	case ToolCapabilityProbe:
		return json.RawMessage(schemaCapabilityProbe)
	default:
		return nil
	}
}

func cryptoToolDescription(name string) string {
	switch name {
	case ToolKeyScan:
		return "Scan an approved local artifact/source for private keys, seeds, keystores and flags with strict bounds; captures authorized target evidence and never executes content. lab_replay requires an isolated lab context."
	case ToolWalletInspect:
		return "Inspect a proof run's target wallet through a configured read-only chain adapter (native and token balances) and record masked wallet evidence; missing RPC returns capability_unavailable:rpc_not_configured."
	case ToolSweepPlan:
		return "Create an intent-bound sweep plan for a proof and operator-registered destination using the configured chain adapter and engagement caps (plan only; no signing or broadcast)."
	case ToolSweepExecute:
		return "Execute an approved sweep plan bound to the proof intent hash and single-use operator approvals; consumes the referenced approvals through impactproof and signs/broadcasts via the injected executor only (requires explicit approval; exploit only)."
	case ToolSweepVerify:
		return "Verify broadcast sweep transfers through the independent verifier/chain adapter and persist verifier evidence; never fabricates a verified result."
	case ToolCapabilityProbe:
		return "Probe configured crypto chain adapters, lazy image pins and provider availability for an engagement, persisting truthful capabilities and exact capability_unavailable skips."
	default:
		return ""
	}
}

func cryptoToolSpec(name string, resolve func() *Executor) engine.InternalToolSpec {
	roles := cryptoToolRoles(name)
	plannerSelectable := name == ToolKeyScan || name == ToolWalletInspect || name == ToolSweepVerify || name == ToolCapabilityProbe
	return engine.InternalToolSpec{
		Name:                 name,
		Description:          cryptoToolDescription(name),
		Roles:                append([]string(nil), roles...),
		AllowedRoles:         append([]string(nil), roles...),
		Schema:               cryptoToolSchema(name),
		AdditionalProperties: false,
		RequiresApproval:     cryptoToolRequiresApproval(name),
		GateMode:             engine.GateModeGated,
		ApprovalKind:         domain.ApprovalKindToolInvocation,
		TargetExtractor:      engine.NoTargetExtractor(),
		NetworkMode:          "local",
		CapMetric:            domain.CapMetricActions,
		PlannerSelectable:    plannerSelectable,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return cryptoToolPolicyMeta(name)
		},
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			return ValidateArgs(name, raw)
		},
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			return sanitizeArgs(name, canonical)
		},
		Execute: func(ctx context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
			exec := resolve()
			if exec == nil {
				exec = &Executor{}
			}
			req.ToolName = name
			return exec.execute(ctx, name, req)
		},
	}
}
