package cryptoproof

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	DefaultScanMaxBytes         = 8 << 20
	MaxScanMaxBytes             = 64 << 20
	DefaultArchiveMaxEntryBytes = int64(8 << 20)
	DefaultArchiveMaxEntries    = 5000
	DefaultArchiveMaxDepth      = 32
	DefaultArchiveMaxTotalBytes = int64(64 << 20)
	capturedByCryptoScanner     = "crypto_scanner"
	eventCryptoKeyFound         = "crypto_key_found"
	eventCryptoCapabilitySkip   = "crypto_capability_skip"
)

// Scanner discovers key material/flags in bounded bytes/artifacts/archives and
// captures authorized target evidence through evidence.Service. Store defaults
// to Evidence.Store; Now defaults to time.Now.
type Scanner struct {
	Evidence *evidence.Service
	Now      func() time.Time
	Store    *store.Store
	Redactor *vault.Redactor
	Salt     []byte

	ArtifactSource ArtifactSource
	KeySource      KeySource
	KeySources     []KeySource
	Frida          *FridaAdapter

	MaxBytes             int
	ArchiveMaxEntryBytes int64
	ArchiveMaxEntries    int
	ArchiveMaxDepth      int
	ArchiveMaxTotalBytes int64

	FlagPrefixes       []string
	GenericSecretRules []GenericSecretRule
	Detectors          []Detector
}

// ScanRequest is one bounded discovery request. Data is scanned directly;
// ScanArtifact resolves data from an ArtifactSource/KeySource instead.
type ScanRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	ProofRunID   string
	LabID        string
	OperationID  string
	ArtifactID   string
	Source       string
	SourceRef    string
	Path         string
	Data         []byte
	MaxBytes     int
	KindHint     string
	Password     string
	Class        domain.SecretClass
	SourceKind   domain.KeySourceKind
}

// ScanResult contains persisted findings, newly captured evidence and truthful
// capability skips. It never contains raw key/seed/keystore/flag bytes.
type ScanResult struct {
	Findings []domain.CryptoWalletFinding `json:"findings"`
	Captures []domain.EvidenceCapture     `json:"captures"`
	Skipped  []CapabilitySkip             `json:"skipped"`
}

// CapabilitySkip records a truthful unavailable/skipped capability.
type CapabilitySkip struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
	Detail string `json:"detail,omitempty"`
}

type scanRun struct {
	s     *Scanner
	ctx   context.Context
	in    ScanRequest
	st    *store.Store
	svc   *evidence.Service
	now   time.Time
	class domain.SecretClass
	salt  []byte

	redactor  *vault.Redactor
	detectors []Detector

	existingFindings map[string]domain.CryptoWalletFinding
	existingCaptures map[string]domain.EvidenceCapture
	seen             map[string]bool
	passCaptures     map[string]string

	result            ScanResult
	totalEntries      int
	totalArchiveBytes int64
	redactedInput     bool
}

func (s *Scanner) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Scanner) storeRef() *store.Store {
	if s == nil {
		return nil
	}
	if s.Store != nil {
		return s.Store
	}
	if s.Evidence != nil {
		return s.Evidence.Store
	}
	return nil
}

func (s *Scanner) redactorRef() *vault.Redactor {
	if s == nil {
		return nil
	}
	if s.Redactor != nil {
		return s.Redactor
	}
	if s.Evidence != nil {
		return s.Evidence.Redactor
	}
	return nil
}

func (s *Scanner) resolveScanLimit(requestMax int) (int64, error) {
	var limit int64
	switch {
	case requestMax > 0:
		limit = int64(requestMax)
	case s != nil && s.MaxBytes > 0:
		limit = int64(s.MaxBytes)
	default:
		limit = DefaultScanMaxBytes
	}
	if limit > MaxScanMaxBytes {
		return 0, fmt.Errorf("cryptoproof: scan limit %d exceeds maximum %d bytes", limit, MaxScanMaxBytes)
	}
	return limit, nil
}

func (s *Scanner) archiveMaxEntryBytes() int64 {
	if s != nil && s.ArchiveMaxEntryBytes > 0 {
		return s.ArchiveMaxEntryBytes
	}
	return DefaultArchiveMaxEntryBytes
}

func (s *Scanner) archiveMaxEntries() int {
	if s != nil && s.ArchiveMaxEntries > 0 {
		return s.ArchiveMaxEntries
	}
	return DefaultArchiveMaxEntries
}

func (s *Scanner) archiveMaxDepth() int {
	if s != nil && s.ArchiveMaxDepth > 0 {
		return s.ArchiveMaxDepth
	}
	return DefaultArchiveMaxDepth
}

func (s *Scanner) archiveMaxTotalBytes() int64 {
	if s != nil && s.ArchiveMaxTotalBytes > 0 {
		return s.ArchiveMaxTotalBytes
	}
	return DefaultArchiveMaxTotalBytes
}

func inferSourceKind(in ScanRequest) domain.KeySourceKind {
	if in.SourceKind != "" && in.SourceKind.Valid() {
		return in.SourceKind
	}
	if ks := domain.KeySourceKind(strings.TrimSpace(in.Source)); ks.Valid() {
		return ks
	}
	hay := strings.ToLower(in.Source + " " + in.Path + " " + in.KindHint)
	switch {
	case strings.Contains(hay, "memory") || strings.Contains(hay, "clipboard"):
		return domain.SourceMemory
	case strings.Contains(hay, "log"):
		return domain.SourceLog
	case strings.Contains(hay, "env"):
		return domain.SourceEnv
	case strings.Contains(hay, "partner"):
		return domain.SourcePartnerFlag
	}
	if strings.TrimSpace(in.LabID) != "" {
		return domain.SourceLab
	}
	if strings.TrimSpace(in.ArtifactID) != "" {
		return domain.SourceAppArtifact
	}
	return domain.SourceConfig
}

func (s *Scanner) loadOrCreateSalt(ctx context.Context, st *store.Store, engagementID string, now time.Time) ([]byte, error) {
	var override []byte
	if len(s.Salt) > 0 {
		if len(s.Salt) != 32 {
			return nil, errors.New("cryptoproof: configured fingerprint salt must be exactly 32 bytes")
		}
		override = s.Salt
	}
	cfg, err := st.GetCryptoProofConfig(ctx, engagementID)
	if err == nil {
		if len(cfg.FingerprintSalt) != 32 {
			return nil, errors.New("cryptoproof: stored fingerprint salt is invalid")
		}
		if len(override) > 0 && !bytes.Equal(override, cfg.FingerprintSalt) {
			return nil, errors.New("cryptoproof: configured fingerprint salt does not match persisted engagement salt")
		}
		return append([]byte(nil), cfg.FingerprintSalt...), nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if len(override) > 0 {
		return nil, errors.New("cryptoproof: fingerprint salt override requires an existing persisted engagement salt")
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("cryptoproof: generate fingerprint salt: %w", err)
	}
	newCfg := domain.CryptoProofConfig{
		EngagementID:       engagementID,
		FingerprintSalt:    salt,
		DefaultNetwork:     domain.NetworkLabLocal,
		MainnetEnabled:     false,
		TokenAllowlistJSON: "[]",
		CapsJSON:           "{}",
		UpdatedBy:          capturedByCryptoScanner,
		UpdatedAt:          now.UTC(),
	}
	if err := st.UpsertCryptoProofConfig(ctx, newCfg); err != nil {
		return nil, err
	}
	loaded, err := st.GetCryptoProofConfig(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	if len(loaded.FingerprintSalt) != 32 {
		return nil, errors.New("cryptoproof: stored fingerprint salt is invalid")
	}
	return append([]byte(nil), loaded.FingerprintSalt...), nil
}

func (s *Scanner) newScanRun(ctx context.Context, st *store.Store, in ScanRequest, redactedInput bool) (*scanRun, error) {
	if in.Class != "" && !in.Class.Valid() {
		return nil, fmt.Errorf("cryptoproof: unknown secret class %q", in.Class)
	}
	if in.Class == domain.SecretClassOperator {
		return nil, fmt.Errorf("%w: operator-class secrets are never captured", evidence.ErrOperatorClassNotCapturable)
	}
	sourceKind := inferSourceKind(in)
	labContext := strings.TrimSpace(in.LabID) != "" || sourceKind == domain.SourceLab
	class := in.Class
	if labContext {
		// Lab provenance always stays SecretClassLabSeed (masked, never raw
		// readable) until an explicit operator evidence promotion; a caller
		// cannot opt lab-origin material into target evidence.
		class = domain.SecretClassLabSeed
	} else if class == "" {
		class = domain.SecretClassTargetEvidence
	}
	source := strings.TrimSpace(in.Source)
	if source == "" {
		source = string(sourceKind)
	}
	if source == "" {
		source = "scan"
	}
	in.Source = source
	in.SourceKind = sourceKind
	now := s.nowUTC()
	salt, err := s.loadOrCreateSalt(ctx, st, in.EngagementID, now)
	if err != nil {
		return nil, err
	}
	existingFindings := map[string]domain.CryptoWalletFinding{}
	findings, err := st.ListCryptoWalletFindings(ctx, in.EngagementID)
	if err != nil {
		return nil, err
	}
	for _, f := range findings {
		existingFindings[f.KeyFingerprint+"\x00"+f.SourceRef] = f
	}
	existingCaptures := map[string]domain.EvidenceCapture{}
	captures, err := st.ListEvidenceCaptures(ctx, in.EngagementID)
	if err != nil {
		return nil, err
	}
	for _, c := range captures {
		existingCaptures[c.SourceRef+"\x00"+c.PlaintextSHA256+"\x00"+c.Format] = c
	}
	opts := DetectorOptions{
		Password:           in.Password,
		FlagPrefixes:       s.FlagPrefixes,
		GenericSecretRules: s.GenericSecretRules,
	}
	detectors := BuiltinDetectors(opts)
	detectors = append(detectors, s.Detectors...)
	return &scanRun{
		s:                s,
		ctx:              ctx,
		in:               in,
		st:               st,
		svc:              s.Evidence,
		now:              now,
		class:            class,
		salt:             salt,
		redactor:         s.redactorRef(),
		detectors:        detectors,
		existingFindings: existingFindings,
		existingCaptures: existingCaptures,
		seen:             map[string]bool{},
		passCaptures:     map[string]string{},
		redactedInput:    redactedInput,
	}, nil
}

// ScanBytes detects, validates, fingerprints, captures evidence, persists
// findings and returns masked results for bounded input bytes (including
// safe ZIP/APK extraction).
func (s *Scanner) ScanBytes(ctx context.Context, in ScanRequest) (ScanResult, error) {
	return s.scanBytesInternal(ctx, in, false)
}

func (s *Scanner) scanBytesInternal(ctx context.Context, in ScanRequest, redactedInput bool) (ScanResult, error) {
	var zero ScanResult
	if s == nil || s.Evidence == nil || s.Evidence.Store == nil {
		return zero, errors.New("cryptoproof: evidence service is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if strings.TrimSpace(in.EngagementID) == "" {
		return zero, errors.New("cryptoproof: engagement_id is required")
	}
	st := s.storeRef()
	if st == nil {
		return zero, errors.New("cryptoproof: store is not configured")
	}
	if _, err := st.GetEngagement(ctx, in.EngagementID); err != nil {
		return zero, err
	}
	limit, err := s.resolveScanLimit(in.MaxBytes)
	if err != nil {
		return zero, err
	}
	if len(in.Data) == 0 {
		return ScanResult{}, nil
	}
	if int64(len(in.Data)) > limit {
		return zero, fmt.Errorf("cryptoproof: scan input is %d bytes, limit is %d bytes", len(in.Data), limit)
	}
	run, err := s.newScanRun(ctx, st, in, redactedInput)
	if err != nil {
		return zero, err
	}
	if isZipMagic(in.Data) {
		if err := run.scanArchive(in.Data, in.Path, 1); err != nil {
			return run.result, err
		}
		return run.result, nil
	}
	if err := run.scanPlain(in.Data, in.Path); err != nil {
		return run.result, err
	}
	return run.result, nil
}

func overlapsAny(start, end int, spans []byteSpan) bool {
	if end <= start {
		return false
	}
	for _, sp := range spans {
		if start < sp.end && end > sp.start {
			return true
		}
	}
	return false
}

func formatPriority(format string) int {
	if format == "evm_keystore" {
		return 0
	}
	return 1
}

func (r *scanRun) scanPlain(data []byte, filePath string) error {
	if len(data) == 0 {
		return nil
	}
	var candidates []Candidate
	for _, d := range r.detectors {
		if d == nil {
			continue
		}
		cands := d.Detect(data, r.in.KindHint)
		candidates = append(candidates, cands...)
	}
	// A Berkeley DB wallet.dat is never parsed for keys without a verified
	// unencrypted parser: suppress any incidental raw pattern matches inside it.
	hasWalletDat := false
	for _, c := range candidates {
		if c.Format == "bitcoin_wallet_dat" {
			hasWalletDat = true
			break
		}
	}
	if hasWalletDat {
		filtered := candidates[:0]
		for _, c := range candidates {
			if c.Format == "bitcoin_wallet_dat" {
				filtered = append(filtered, c)
			}
		}
		candidates = filtered
	}
	var keystoreSpans []byteSpan
	for _, c := range candidates {
		if c.Format == "evm_keystore" && c.End > c.Offset {
			keystoreSpans = append(keystoreSpans, byteSpan{start: c.Offset, end: c.End})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].Offset != candidates[j].Offset {
			return candidates[i].Offset < candidates[j].Offset
		}
		return formatPriority(candidates[i].Format) < formatPriority(candidates[j].Format)
	})
	for _, c := range candidates {
		if c.Format != "evm_keystore" && overlapsAny(c.Offset, c.End, keystoreSpans) {
			continue
		}
		if err := r.processCandidate(c, filePath); err != nil {
			return err
		}
	}
	return nil
}

func fingerprintHex(salt, raw []byte) string {
	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write(raw)
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

func sourceRefFor(source, filePath, explicit string) string {
	base := strings.TrimSpace(explicit)
	if base == "" {
		base = strings.TrimSpace(source)
	}
	p := strings.TrimSpace(filePath)
	if p != "" {
		if base == "" || base == p {
			return p
		}
		return base + ":" + p
	}
	if base != "" {
		return base
	}
	return "unknown"
}

func evidenceKindForFormat(format string) domain.EvidenceKind {
	switch format {
	case string(domain.KeyFormatEVMPrivateKey), string(domain.KeyFormatBIP32XPRV):
		return domain.EvidenceKindPrivateKey
	case string(domain.KeyFormatBIP39Mnemonic):
		return domain.EvidenceKindMnemonic
	case string(domain.KeyFormatEVMKeystore), string(domain.KeyFormatBitcoinWalletDat):
		return domain.EvidenceKindKeystore
	case string(domain.KeyFormatBitcoinWIF):
		return domain.EvidenceKindWIF
	case string(domain.KeyFormatSolanaKeypair):
		return domain.EvidenceKindSolanaKeypair
	case string(domain.KeyFormatCTFFlag), string(domain.KeyFormatProductFlag):
		return domain.EvidenceKindFlag
	case string(domain.KeyFormatGenericSecret):
		return domain.EvidenceKindCredential
	}
	return ""
}

func (r *scanRun) ensurePassphraseCapture(sourceRef, relatedFormat string) (string, error) {
	if r.in.Password == "" {
		return "", nil
	}
	passRef := sourceRef + ":passphrase"
	if id, ok := r.passCaptures[passRef]; ok {
		return id, nil
	}
	passwordHash := "sha256:" + sha256HexBytes([]byte(r.in.Password))
	if cap, ok := r.existingCaptures[passRef+"\x00"+passwordHash+"\x00"+string(domain.KeyFormatGenericSecret)]; ok {
		r.passCaptures[passRef] = cap.ID
		return cap.ID, nil
	}
	prov := map[string]any{
		"purpose":            "passphrase",
		"related_source_ref": sourceRef,
		"related_format":     relatedFormat,
		"password_sha256":    passwordHash,
	}
	provJSON, err := json.Marshal(prov)
	if err != nil {
		return "", fmt.Errorf("cryptoproof: encode passphrase provenance: %w", err)
	}
	cap, err := r.svc.Capture(r.ctx, evidence.CaptureRequest{
		EngagementID:           r.in.EngagementID,
		RunID:                  r.in.RunID,
		NodeID:                 r.in.NodeID,
		LabID:                  r.in.LabID,
		OperationID:            r.in.OperationID,
		Class:                  r.class,
		Kind:                   domain.EvidenceKindCredential,
		Format:                 string(domain.KeyFormatGenericSecret),
		Source:                 r.in.Source,
		SourceRef:              passRef,
		Data:                   []byte(r.in.Password),
		ProvenanceJSON:         provJSON,
		RequestExemptionScopes: nil,
		CapturedBy:             capturedByCryptoScanner,
	})
	if err != nil {
		if errors.Is(err, evidence.ErrOperatorSecretInTarget) {
			return "", err
		}
		return "", fmt.Errorf("cryptoproof: capture same-target passphrase evidence: %w", err)
	}
	r.passCaptures[passRef] = cap.ID
	r.result.Captures = append(r.result.Captures, cap)
	return cap.ID, nil
}

func (r *scanRun) processCandidate(c Candidate, filePath string) error {
	kf := domain.KeyFormat(strings.TrimSpace(c.Format))
	if !kf.Valid() {
		return nil
	}
	kind := evidenceKindForFormat(string(kf))
	if kind == "" {
		return nil
	}
	raw := c.RawBytes
	if len(raw) == 0 {
		return nil
	}
	if r.redactedInput && bytes.Contains(raw, []byte(vault.RedactionMarker)) {
		return nil
	}
	chain := domain.Chain(strings.TrimSpace(c.Chain))
	if chain != "" && !chain.Valid() {
		return fmt.Errorf("cryptoproof: candidate has invalid chain %q", c.Chain)
	}
	confidence := c.Confidence
	if confidence < 0 {
		confidence = 0
	}
	if confidence > 1 {
		confidence = 1
	}
	line := c.Line
	if line < 0 {
		line = 0
	}
	sourceRef := sourceRefFor(r.in.Source, filePath, r.in.SourceRef)
	fingerprint := fingerprintHex(r.salt, raw)
	rawSHA := "sha256:" + sha256HexBytes(raw)
	dedupeKey := fingerprint + "\x00" + sourceRef
	if r.seen[dedupeKey] {
		return nil
	}

	var existing *domain.CryptoWalletFinding
	var reusedCapture *domain.EvidenceCapture
	if ef, ok := r.existingFindings[dedupeKey]; ok {
		if ef.EvidenceID != "" && ef.RawSHA256 == rawSHA && ef.Format == kf {
			if cap, err := r.st.GetEvidenceCapture(r.ctx, ef.EvidenceID); err == nil {
				if cap.PlaintextSHA256 == rawSHA && cap.Format == string(kf) && cap.SourceRef == sourceRef {
					e := ef
					existing = &e
					reusedCapture = cap
				}
			}
		}
	}

	prov := cloneProvenance(c.Provenance)
	prov["format"] = string(kf)
	if chain != "" {
		prov["chain"] = string(chain)
	}
	if c.Address != "" {
		prov["address"] = c.Address
	}
	if c.DerivationPath != "" {
		prov["derivation_path"] = c.DerivationPath
	}
	if filePath != "" {
		prov["path"] = filePath
	}
	if line > 0 {
		prov["line"] = line
	}
	prov["offset"] = c.Offset
	prov["fingerprint"] = fingerprint
	prov["confidence"] = confidence
	prov["source"] = r.in.Source
	if r.in.ArtifactID != "" {
		prov["artifact_id"] = r.in.ArtifactID
	}
	if r.in.RunID != "" {
		prov["run_id"] = r.in.RunID
	}
	if r.in.NodeID != "" {
		prov["node_id"] = r.in.NodeID
	}
	if r.in.OperationID != "" {
		prov["operation_id"] = r.in.OperationID
	}
	if r.in.LabID != "" {
		prov["lab_id"] = r.in.LabID
	}
	prov["validated"] = c.Validated
	if c.ValidationError != "" {
		prov["validation_error"] = c.ValidationError
	}
	if r.in.Password != "" && (kf == domain.KeyFormatEVMKeystore || kf == domain.KeyFormatBIP39Mnemonic) {
		passID, err := r.ensurePassphraseCapture(sourceRef, string(kf))
		if err != nil {
			return err
		}
		if passID != "" {
			prov["passphrase_evidence_id"] = passID
			prov["passphrase_used"] = true
		}
	}
	provJSON, err := json.Marshal(prov)
	if err != nil {
		return fmt.Errorf("cryptoproof: encode finding provenance: %w", err)
	}

	var cap domain.EvidenceCapture
	createdCapture := false
	if existing != nil && reusedCapture != nil {
		cap = *reusedCapture
	} else {
		captureReq := evidence.CaptureRequest{
			EngagementID:           r.in.EngagementID,
			RunID:                  r.in.RunID,
			NodeID:                 r.in.NodeID,
			LabID:                  r.in.LabID,
			OperationID:            r.in.OperationID,
			Class:                  r.class,
			Kind:                   kind,
			Format:                 string(kf),
			Chain:                  string(chain),
			Address:                c.Address,
			Source:                 r.in.Source,
			SourceRef:              sourceRef,
			Data:                   raw,
			ProvenanceJSON:         provJSON,
			RequestExemptionScopes: nil,
			CapturedBy:             capturedByCryptoScanner,
			KeyFingerprint:         fingerprint,
		}
		cap, err = r.svc.Capture(r.ctx, captureReq)
		if err != nil {
			if errors.Is(err, evidence.ErrOperatorSecretInTarget) {
				return err
			}
			return fmt.Errorf("cryptoproof: capture evidence for format %s: %w", kf, err)
		}
		createdCapture = true
	}
	if createdCapture {
		r.result.Captures = append(r.result.Captures, cap)
	}

	findingID := "find_" + uuid.NewString()
	createdAt := r.now
	if existing != nil {
		findingID = existing.ID
		if !existing.CreatedAt.IsZero() {
			createdAt = existing.CreatedAt
		}
	}
	proofRunID := r.in.ProofRunID
	if proofRunID == "" {
		proofRunID = r.in.RunID
	}
	masked := cap.MaskedPreview
	if masked == "" {
		masked = c.Masked
	}
	finding := domain.CryptoWalletFinding{
		ID:              findingID,
		EngagementID:    r.in.EngagementID,
		ProofRunID:      proofRunID,
		NodeID:          r.in.NodeID,
		EvidenceID:      cap.ID,
		SourceKind:      r.in.SourceKind,
		SourceRef:       sourceRef,
		ArtifactID:      r.in.ArtifactID,
		Path:            filePath,
		Line:            line,
		Format:          kf,
		Chain:           chain,
		Address:         c.Address,
		DerivationPath:  c.DerivationPath,
		KeyFingerprint:  fingerprint,
		RawSHA256:       rawSHA,
		MaskedPreview:   masked,
		Confidence:      confidence,
		Validated:       c.Validated,
		ValidationError: c.ValidationError,
		ProvenanceJSON:  string(provJSON),
		CreatedAt:       createdAt.UTC(),
	}
	if err := finding.Validate(); err != nil {
		return fmt.Errorf("cryptoproof: invalid finding for format %s: %w", kf, err)
	}
	if err := r.st.UpsertCryptoWalletFinding(r.ctx, finding); err != nil {
		return err
	}
	r.existingFindings[dedupeKey] = finding
	r.seen[dedupeKey] = true
	r.result.Findings = append(r.result.Findings, finding)
	if err := r.appendFindingEvent(finding); err != nil {
		return err
	}
	return nil
}

func (r *scanRun) appendFindingEvent(f domain.CryptoWalletFinding) error {
	payload := map[string]any{
		"engagement_id":   f.EngagementID,
		"finding_id":      f.ID,
		"capture_id":      f.EvidenceID,
		"evidence_id":     f.EvidenceID,
		"format":          string(f.Format),
		"chain":           string(f.Chain),
		"source_ref":      f.SourceRef,
		"key_fingerprint": f.KeyFingerprint,
		"raw_sha256":      f.RawSHA256,
		"validated":       f.Validated,
	}
	if f.ValidationError != "" {
		payload["validation_error"] = f.ValidationError
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("cryptoproof: encode event payload: %w", err)
	}
	if r.redactor != nil {
		data = []byte(r.redactor.RedactString(string(data)))
	}
	var runPtr *string
	if strings.TrimSpace(r.in.RunID) != "" {
		runID := r.in.RunID
		runPtr = &runID
	}
	_, err = r.st.AppendEvent(r.ctx, domain.Event{
		Kind:        eventCryptoKeyFound,
		ActorType:   domain.EventActorOperator,
		ActorID:     capturedByCryptoScanner,
		NodeID:      r.in.NodeID,
		PayloadJSON: string(data),
		RunID:       runPtr,
		Ts:          r.now,
	})
	if err != nil {
		return fmt.Errorf("cryptoproof: append finding event: %w", err)
	}
	return nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func validateArchivePath(name string) (string, error) {
	if name == "" {
		return "", errors.New("empty path")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("invalid path control character")
		}
	}
	if strings.Contains(name, "\\") {
		return "", errors.New("invalid path separator")
	}
	if strings.HasPrefix(name, "/") {
		return "", errors.New("absolute path")
	}
	if len(name) >= 2 && name[1] == ':' {
		return "", errors.New("absolute path")
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", errors.New("path traversal")
		}
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", errors.New("path traversal")
	}
	if len(clean) > 4096 {
		return "", errors.New("path too long")
	}
	return clean, nil
}

func joinArchivePath(outer, inner string) string {
	outer = strings.TrimSpace(outer)
	if outer == "" {
		return inner
	}
	return outer + "!" + inner
}

func (r *scanRun) scanArchive(data []byte, archivePath string, depth int) error {
	maxDepth := r.s.archiveMaxDepth()
	if depth > maxDepth {
		return fmt.Errorf("cryptoproof: archive depth limit exceeded (%d > %d)", depth, maxDepth)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("cryptoproof: invalid zip archive: %w", err)
	}
	maxEntries := r.s.archiveMaxEntries()
	if len(zr.File) > maxEntries {
		return fmt.Errorf("cryptoproof: archive entries limit exceeded (%d > %d)", len(zr.File), maxEntries)
	}
	r.totalEntries += len(zr.File)
	if r.totalEntries > maxEntries {
		return fmt.Errorf("cryptoproof: archive entries limit exceeded (%d > %d)", r.totalEntries, maxEntries)
	}
	maxEntry := r.s.archiveMaxEntryBytes()
	maxTotal := r.s.archiveMaxTotalBytes()
	type validatedEntry struct {
		f     *zip.File
		clean string
	}
	entries := make([]validatedEntry, 0, len(zr.File))
	var declaredTotal uint64
	for _, f := range zr.File {
		clean, err := validateArchivePath(f.Name)
		if err != nil {
			return fmt.Errorf("cryptoproof: unsafe archive entry name: %w", err)
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return fmt.Errorf("cryptoproof: archive symlink entry rejected")
		}
		if mode&(os.ModeDevice|os.ModeCharDevice|os.ModeNamedPipe|os.ModeSocket) != 0 {
			return fmt.Errorf("cryptoproof: archive device entry rejected")
		}
		if f.Flags&0x1 != 0 {
			return fmt.Errorf("cryptoproof: encrypted archive entry unsupported")
		}
		if !f.FileInfo().IsDir() {
			if f.UncompressedSize64 > uint64(maxEntry) {
				return fmt.Errorf("cryptoproof: archive entry size limit exceeded")
			}
			declaredTotal += f.UncompressedSize64
			if declaredTotal > uint64(maxTotal) {
				return fmt.Errorf("cryptoproof: archive total size limit exceeded")
			}
		}
		entries = append(entries, validatedEntry{f: f, clean: clean})
	}
	for _, e := range entries {
		if e.f.FileInfo().IsDir() {
			continue
		}
		rc, err := e.f.Open()
		if err != nil {
			return fmt.Errorf("cryptoproof: open archive entry: %w", err)
		}
		content, readErr := io.ReadAll(io.LimitReader(rc, maxEntry+1))
		closeErr := rc.Close()
		if readErr != nil {
			zeroBytes(content)
			return fmt.Errorf("cryptoproof: archive entry size limit or corrupt compressed stream: %w", readErr)
		}
		if closeErr != nil {
			zeroBytes(content)
			return fmt.Errorf("cryptoproof: close archive entry: %w", closeErr)
		}
		if int64(len(content)) > maxEntry {
			zeroBytes(content)
			return fmt.Errorf("cryptoproof: archive entry size limit exceeded")
		}
		if len(content) == 0 {
			continue
		}
		r.totalArchiveBytes += int64(len(content))
		if r.totalArchiveBytes > maxTotal {
			zeroBytes(content)
			return fmt.Errorf("cryptoproof: archive total size limit exceeded")
		}
		entryPath := joinArchivePath(archivePath, e.clean)
		if isZipMagic(content) {
			if err := r.scanArchive(content, entryPath, depth+1); err != nil {
				zeroBytes(content)
				return err
			}
		} else {
			if err := r.scanPlain(content, entryPath); err != nil {
				zeroBytes(content)
				return err
			}
		}
		zeroBytes(content)
	}
	return nil
}

func reaUnavailableSkip(detail string) ScanResult {
	return ScanResult{Skipped: []CapabilitySkip{{
		Name:   "rea_provider",
		Reason: "capability_unavailable:rea_provider_unavailable",
		Detail: detail,
	}}}
}

func reaSkipForError(err error) (CapabilitySkip, bool) {
	if err == nil {
		return CapabilitySkip{}, false
	}
	code := platform.Code(err)
	var reason string
	switch code {
	case platform.CodeREAProviderUnavailable:
		reason = "capability_unavailable:rea_provider_unavailable"
	case platform.CodeProviderLicenseUnverified:
		reason = "capability_unavailable:provider_license_unverified"
	case platform.CodeCapabilitySkip:
		reason = "capability_unavailable:capability_skip"
	default:
		return CapabilitySkip{}, false
	}
	return CapabilitySkip{Name: "rea_provider", Reason: reason, Detail: safeErrorDetail(err)}, true
}

func (s *Scanner) appendCapabilitySkipEvent(ctx context.Context, in ScanRequest, skip CapabilitySkip) {
	st := s.storeRef()
	if st == nil {
		return
	}
	payload := map[string]any{
		"name":   skip.Name,
		"reason": skip.Reason,
		"detail": skip.Detail,
	}
	if in.EngagementID != "" {
		payload["engagement_id"] = in.EngagementID
	}
	if in.ArtifactID != "" {
		payload["artifact_id"] = in.ArtifactID
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	if redactor := s.redactorRef(); redactor != nil {
		data = []byte(redactor.RedactString(string(data)))
	}
	var runPtr *string
	if strings.TrimSpace(in.RunID) != "" {
		runID := in.RunID
		runPtr = &runID
	}
	_, _ = st.AppendEvent(ctx, domain.Event{
		Kind:        eventCryptoCapabilitySkip,
		ActorType:   domain.EventActorOperator,
		ActorID:     capturedByCryptoScanner,
		NodeID:      in.NodeID,
		PayloadJSON: string(data),
		RunID:       runPtr,
		Ts:          s.nowUTC(),
	})
}

func applyArtifactRef(in ScanRequest, ref ArtifactRef) ScanRequest {
	if strings.TrimSpace(in.Source) == "" {
		if ref.SourceKind != "" {
			in.Source = ref.SourceKind
		} else {
			in.Source = ref.SourceRef
		}
	}
	if in.SourceKind == "" || !in.SourceKind.Valid() {
		if ks := domain.KeySourceKind(ref.SourceKind); ks.Valid() {
			in.SourceKind = ks
		}
	}
	if strings.TrimSpace(in.Path) == "" {
		in.Path = ref.Path
	}
	if strings.TrimSpace(in.SourceRef) == "" && strings.TrimSpace(ref.SourceRef) != "" {
		// Preserve the source artifact identity even when the ref also carries
		// a display path; otherwise same-named artifacts would share a
		// source_ref and dedupe into a single finding/capture.
		in.SourceRef = ref.SourceRef
	}
	return in
}

func mergeScanResult(dst *ScanResult, src ScanResult) {
	dst.Skipped = append(dst.Skipped, src.Skipped...)
	for _, c := range src.Captures {
		dup := false
		for _, e := range dst.Captures {
			if e.ID == c.ID {
				dup = true
				break
			}
		}
		if !dup {
			dst.Captures = append(dst.Captures, c)
		}
	}
	for _, f := range src.Findings {
		dup := false
		for _, e := range dst.Findings {
			if e.ID == f.ID {
				dup = true
				break
			}
		}
		if !dup {
			dst.Findings = append(dst.Findings, f)
		}
	}
}

// ScanArtifact resolves an artifact through the configured V4 artifact source or
// key source and scans its bounded bytes (safe recursive archive extraction).
func (s *Scanner) ScanArtifact(ctx context.Context, in ScanRequest) (ScanResult, error) {
	if s == nil || s.Evidence == nil || s.Evidence.Store == nil {
		return ScanResult{}, errors.New("cryptoproof: evidence service is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ScanResult{}, err
	}
	if len(in.Data) > 0 && strings.TrimSpace(in.ArtifactID) == "" {
		return s.ScanBytes(ctx, in)
	}
	if strings.TrimSpace(in.EngagementID) == "" {
		return ScanResult{}, errors.New("cryptoproof: engagement_id is required")
	}
	if s.ArtifactSource == nil && s.KeySource == nil && len(s.KeySources) == 0 {
		res := reaUnavailableSkip("no artifact or REA evidence source configured")
		s.appendCapabilitySkipEvent(ctx, in, res.Skipped[0])
		return res, nil
	}
	if s.ArtifactSource != nil {
		return s.scanFromArtifactSource(ctx, in)
	}
	return s.scanFromKeySources(ctx, in)
}

func (s *Scanner) scanFromArtifactSource(ctx context.Context, in ScanRequest) (ScanResult, error) {
	if strings.TrimSpace(in.ArtifactID) == "" {
		return ScanResult{}, errors.New("cryptoproof: artifact_id is required")
	}
	refs, err := s.ArtifactSource.List(ctx, in.EngagementID)
	if err != nil {
		if skip, ok := reaSkipForError(err); ok {
			s.appendCapabilitySkipEvent(ctx, in, skip)
			return ScanResult{Skipped: []CapabilitySkip{skip}}, nil
		}
		return ScanResult{}, err
	}
	var ref *ArtifactRef
	for i := range refs {
		if refs[i].ID == in.ArtifactID || refs[i].SourceRef == in.ArtifactID {
			r := refs[i]
			ref = &r
			break
		}
	}
	if ref == nil {
		return ScanResult{}, fmt.Errorf("cryptoproof: artifact %q is not available for engagement %q", in.ArtifactID, in.EngagementID)
	}
	var data []byte
	if opener, ok := s.ArtifactSource.(interface {
		OpenForEngagement(context.Context, string, string) ([]byte, error)
	}); ok {
		data, err = opener.OpenForEngagement(ctx, in.EngagementID, ref.ID)
	} else {
		data, err = s.ArtifactSource.Open(ctx, ref.ID)
	}
	if err != nil {
		if skip, ok := reaSkipForError(err); ok {
			s.appendCapabilitySkipEvent(ctx, in, skip)
			return ScanResult{Skipped: []CapabilitySkip{skip}}, nil
		}
		return ScanResult{}, err
	}
	req := applyArtifactRef(in, *ref)
	req.ArtifactID = ref.ID
	req.Data = data
	return s.ScanBytes(ctx, req)
}

func (s *Scanner) scanFromKeySources(ctx context.Context, in ScanRequest) (ScanResult, error) {
	type openedRef struct {
		src KeySource
		ref ArtifactRef
	}
	var matches []openedRef
	filterKind := ""
	if in.SourceKind != "" && in.SourceKind.Valid() {
		filterKind = string(in.SourceKind)
	}
	keySources := make([]KeySource, 0, len(s.KeySources)+1)
	if s.KeySource != nil {
		keySources = append(keySources, s.KeySource)
	}
	keySources = append(keySources, s.KeySources...)
	for _, src := range keySources {
		if src == nil {
			continue
		}
		refs, err := src.List(ctx, in.EngagementID, filterKind)
		if err != nil {
			if skip, ok := reaSkipForError(err); ok {
				s.appendCapabilitySkipEvent(ctx, in, skip)
				return ScanResult{Skipped: []CapabilitySkip{skip}}, nil
			}
			return ScanResult{}, err
		}
		for _, ref := range refs {
			if in.ArtifactID != "" && ref.ID != in.ArtifactID && ref.SourceRef != in.ArtifactID {
				continue
			}
			matches = append(matches, openedRef{src: src, ref: ref})
			if in.ArtifactID != "" {
				break
			}
		}
	}
	if len(matches) == 0 {
		if strings.TrimSpace(in.ArtifactID) != "" {
			return ScanResult{}, fmt.Errorf("cryptoproof: artifact %q is not available for engagement %q", in.ArtifactID, in.EngagementID)
		}
		return ScanResult{}, nil
	}
	var out ScanResult
	for _, m := range matches {
		data, err := m.src.Open(ctx, m.ref)
		if err != nil {
			if skip, ok := reaSkipForError(err); ok {
				out.Skipped = append(out.Skipped, skip)
				s.appendCapabilitySkipEvent(ctx, in, skip)
				continue
			}
			return out, err
		}
		req := applyArtifactRef(in, m.ref)
		req.ArtifactID = m.ref.ID
		req.Data = data
		res, err := s.ScanBytes(ctx, req)
		mergeScanResult(&out, res)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}
