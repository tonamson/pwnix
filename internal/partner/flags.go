package partner

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	maxRawCaptureBytes = 8 << 20
	flagCategory       = "other"
)

var (
	ErrPartnerOperationRequired  = errors.New("partner: single active partner operation is required")
	ErrExemptionRegistryRequired = errors.New("partner: exemption registry is required")
)

type FlagService struct {
	Store     *store.Store
	Evidence  *EvidenceVault
	Artifacts *artifacts.Store
	Exempt    *ExemptionRegistry
	Now       func() time.Time
}

type CaptureRequest struct {
	EngagementID string
	OperationID  string
	CollectionID string
	Path         string
	Filename     string
	Data         []byte
	Provenance   string
}

type FlagManifestEntry struct {
	FlagID        string    `json:"flag_id"`
	Label         string    `json:"label"`
	Path          string    `json:"path"`
	Filename      string    `json:"filename"`
	Format        string    `json:"format"`
	Chain         string    `json:"chain"`
	KeyType       string    `json:"key_type"`
	WalletAddress string    `json:"wallet_address"`
	Fingerprint   string    `json:"fingerprint"`
	SHA256        string    `json:"sha256"`
	RawValue      string    `json:"raw_value"`
	RawEncoding   string    `json:"raw_encoding"`
	SizeBytes     int64     `json:"size_bytes"`
	Captured      bool      `json:"captured"`
	CapturedAt    time.Time `json:"captured_at"`
	Provenance    string    `json:"provenance"`
	StorageRef    string    `json:"storage_ref"`
}

type FlagManifest struct {
	OperationID    string              `json:"operation_id"`
	Entries        []FlagManifestEntry `json:"entries"`
	TotalBytes     int64               `json:"total_bytes"`
	EntryCount     int                 `json:"entry_count"`
	ManifestSHA256 string              `json:"manifest_sha256"`
}

func (s *FlagService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func detectFlag(data []byte, filename string) (format, rawValue, rawEncoding, chain, keyType string) {
	text := string(data)
	lowerName := strings.ToLower(filename)
	switch {
	case strings.Contains(text, "BEGIN RSA PRIVATE KEY"), strings.Contains(text, "BEGIN EC PRIVATE KEY"),
		strings.Contains(text, "BEGIN PRIVATE KEY"), strings.Contains(text, "BEGIN OPENSSH PRIVATE KEY"):
		return "pem_private_key", text, "utf8", "", "pem"
	case lowerName == "wallet.dat":
		return "bitcoin_wallet", base64.StdEncoding.EncodeToString(data), "base64", "bitcoin", "wallet"
	case strings.Contains(text, `"crypto"`) && strings.Contains(text, `"kdf"`):
		return "ethereum_keystore", text, "utf8", "ethereum", "keystore"
	case regexp.MustCompile(`^\s*\[(\s*\d+\s*,){63}\s*\d+\s*\]\s*$`).MatchString(text):
		return "solana_keypair", text, "utf8", "solana", "keypair"
	case regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`).MatchString(strings.TrimSpace(text)):
		return "jwt", strings.TrimSpace(text), "utf8", "", "jwt"
	case regexp.MustCompile(`flag\{[^}\r\n]+\}`).MatchString(text):
		m := regexp.MustCompile(`flag\{[^}\r\n]+\}`).FindString(text)
		return "ctf_flag", m, "utf8", "", "ctf"
	case regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password)\s*=\s*\S+`).MatchString(text):
		return "env_secret", text, "utf8", "", "env"
	case regexp.MustCompile(`^[0-9a-fA-F]{64}$`).MatchString(strings.TrimSpace(text)):
		return "cloud_key", strings.TrimSpace(text), "hex", "", "hex"
	default:
		if !isMostlyText(data) {
			return "other", base64.StdEncoding.EncodeToString(data), "base64", "", "binary"
		}
		return "generic_token", text, "utf8", "", "token"
	}
}

func isMostlyText(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	printable := 0
	for _, b := range data {
		if b == '\n' || b == '\r' || b == '\t' || (b >= 32 && b < 127) {
			printable++
		}
	}
	return printable*100/len(data) >= 90
}

func (s *FlagService) fingerprint(ctx context.Context, engagementID, rawValue string) (string, error) {
	var salt []byte
	row, err := s.Store.GetPartnerEngagement(ctx, engagementID)
	if err == nil && row != nil {
		salt = row.FlagFingerprintSalt
	}
	if len(salt) != 32 {
		return "", errors.New("partner: engagement fingerprint salt is unavailable")
	}
	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write([]byte(rawValue))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func (s *FlagService) collectionCategory(format string) string {
	switch format {
	case "pem_private_key", "openssh_private_key":
		return "private_keys"
	case "bitcoin_wallet", "ethereum_keystore", "solana_keypair", "bip39_seed":
		return "crypto_wallet_files"
	default:
		return flagCategory
	}
}

func (s *FlagService) Capture(ctx context.Context, req CaptureRequest) (domain.FlagRecord, error) {
	return s.capture(ctx, domain.RawCaptureRequest{
		EngagementID: req.EngagementID, OperationID: req.OperationID, CollectionID: req.CollectionID,
		Path: req.Path, RemotePath: req.Path, Data: req.Data, MaxBytes: maxRawCaptureBytes, Purpose: req.Provenance,
	})
}

func (s *FlagService) capture(ctx context.Context, req domain.RawCaptureRequest) (domain.FlagRecord, error) {
	if s == nil || s.Store == nil || s.Evidence == nil || s.Exempt == nil {
		return domain.FlagRecord{}, ErrExemptionRegistryRequired
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	if req.EngagementID == "" {
		return domain.FlagRecord{}, errors.New("partner: engagement_id is required")
	}
	if len(req.Data) == 0 {
		return domain.FlagRecord{}, errors.New("partner: raw capture data is empty")
	}
	if int64(len(req.Data)) > maxRawCaptureBytes || (req.MaxBytes > 0 && int64(len(req.Data)) > req.MaxBytes) {
		return domain.FlagRecord{}, errors.New("partner: raw capture exceeds max bytes")
	}
	opID := strings.TrimSpace(req.OperationID)
	if opID == "" {
		op, err := s.Store.FindPartnerOperationForCapture(ctx, req.EngagementID, req.RunID, req.NodeID)
		if err != nil || op == nil {
			return domain.FlagRecord{}, ErrPartnerOperationRequired
		}
		opID = op.ID
	}
	// Ensure operation exists and belongs to engagement.
	if op, err := s.Store.GetPartnerOperation(ctx, opID); err != nil || op.EngagementID != req.EngagementID {
		return domain.FlagRecord{}, ErrPartnerOperationRequired
	}
	path := strings.TrimSpace(req.RemotePath)
	if path == "" {
		path = strings.TrimSpace(req.Path)
	}
	if path == "" {
		path = "captured-file"
	}
	dataCopy := append([]byte(nil), req.Data...)
	defer func() {
		for i := range dataCopy {
			dataCopy[i] = 0
		}
	}()
	filename := path
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		filename = path[i+1:]
	}
	format, rawValue, rawEncoding, chain, keyType := detectFlag(dataCopy, filename)
	ev, err := s.Evidence.Put(ctx, req.EngagementID, "partner_raw_flag:"+opID, dataCopy)
	if err != nil {
		return domain.FlagRecord{}, err
	}
	collectionID := strings.TrimSpace(req.CollectionID)
	if collectionID == "" {
		coll := domain.PartnerCollection{
			ID: uuid.NewString(), EngagementID: req.EngagementID, RunID: req.RunID, OperationID: opID,
			Category: s.collectionCategory(format), ArtifactID: ev.ID, SHA256: ev.SHA256, SizeBytes: ev.Size,
			ProvenanceJSON: "{}", CustodyJSON: "[]", CustodyStatus: domain.PartnerCustodyCollected,
			CreatedAt: s.now(), UpdatedAt: s.now(),
		}
		if err := s.Store.CreatePartnerCollection(ctx, coll); err != nil {
			return domain.FlagRecord{}, err
		}
		collectionID = coll.ID
	}
	sum := sha256.Sum256(dataCopy)
	sha := hex.EncodeToString(sum[:])
	fp, err := s.fingerprint(ctx, req.EngagementID, rawValue)
	if err != nil {
		return domain.FlagRecord{}, err
	}
	now := s.now()
	flagID := uuid.NewString()
	prov, _ := json.Marshal(map[string]any{"purpose": req.Purpose, "source_session_id": req.SessionID, "evidence_id": ev.ID})
	row := domain.FlagRecord{
		ID: flagID, EngagementID: req.EngagementID, OperationID: opID, CollectionID: collectionID,
		Label: filename, Path: path, Filename: filename, Format: format, SizeBytes: int64(len(dataCopy)),
		SHA256: sha, Chain: chain, KeyType: keyType, Fingerprint: fp,
		RawValue: rawValue, RawEncoding: rawEncoding, Captured: true, StorageRef: ev.ID,
		ProvenanceJSON: string(prov), CapturedAt: now, CreatedAt: now,
	}
	if err := s.Store.CreatePartnerFlag(ctx, row); err != nil {
		_ = s.Evidence.Delete(ctx, ev)
		return domain.FlagRecord{}, err
	}
	if err := s.Exempt.Add(flagID, rawValue); err != nil {
		return domain.FlagRecord{}, err
	}
	return row, nil
}

func (s *FlagService) CaptureRaw(ctx context.Context, req domain.RawCaptureRequest) (domain.RawFlagRef, error) {
	row, err := s.capture(ctx, req)
	if err != nil {
		return domain.RawFlagRef{}, err
	}
	return domain.RawFlagRef{FlagID: row.ID, ArtifactID: row.StorageRef, SHA256: row.SHA256, Size: row.SizeBytes, SizeBytes: row.SizeBytes}, nil
}

func (s *FlagService) LoadExemptions(ctx context.Context) error {
	if s == nil || s.Store == nil || s.Exempt == nil {
		return ErrExemptionRegistryRequired
	}
	rows, err := s.Store.ListPartnerFlagExemptions(ctx)
	if err != nil {
		return err
	}
	for _, e := range rows {
		if strings.TrimSpace(e.RawValue) == "" {
			continue
		}
		if err := s.Exempt.Add(e.FlagID, e.RawValue); err != nil {
			return err
		}
	}
	return nil
}

func BuildFlagManifest(entries []FlagManifestEntry) (FlagManifest, error) {
	var total int64
	for _, e := range entries {
		total += e.SizeBytes
	}
	manifest := FlagManifest{Entries: append([]FlagManifestEntry(nil), entries...), TotalBytes: total, EntryCount: len(entries)}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return FlagManifest{}, err
	}
	sum := sha256.Sum256(raw)
	manifest.ManifestSHA256 = hex.EncodeToString(sum[:])
	return manifest, nil
}

func RenderFlagManifest(m FlagManifest) ([]byte, error) {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString("# Partner Flag Manifest\n\n")
	b.WriteString("Operation: " + m.OperationID + "\n\n")
	b.WriteString("Entries: ")
	b.WriteString(jsonNumber(int64(m.EntryCount)))
	b.WriteString("; Total bytes: ")
	b.WriteString(jsonNumber(m.TotalBytes))
	b.WriteString("; Manifest SHA-256: ")
	b.WriteString(m.ManifestSHA256)
	b.WriteString("\n\n```json\n")
	b.Write(raw)
	b.WriteString("\n```\n")
	return []byte(b.String()), nil
}

func jsonNumber(n int64) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

func (s *FlagService) BuildManifest(ctx context.Context, operationID string) (FlagManifest, string, error) {
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return FlagManifest{}, "", errors.New("partner: flag service is not configured")
	}
	rows, err := s.Store.ListPartnerFlagsByOperation(ctx, strings.TrimSpace(operationID))
	if err != nil {
		return FlagManifest{}, "", err
	}
	entries := make([]FlagManifestEntry, 0, len(rows))
	for _, r := range rows {
		entries = append(entries, FlagManifestEntry{
			FlagID: r.ID, Label: r.Label, Path: r.Path, Filename: r.Filename, Format: r.Format,
			Chain: r.Chain, KeyType: r.KeyType, WalletAddress: r.WalletAddress, Fingerprint: r.Fingerprint,
			SHA256: r.SHA256, RawValue: r.RawValue, RawEncoding: r.RawEncoding, SizeBytes: r.SizeBytes,
			Captured: r.Captured, CapturedAt: r.CapturedAt, Provenance: r.ProvenanceJSON, StorageRef: r.StorageRef,
		})
	}
	manifest, err := BuildFlagManifest(entries)
	if err != nil {
		return FlagManifest{}, "", err
	}
	manifest.OperationID = operationID
	rendered, err := RenderFlagManifest(manifest)
	if err != nil {
		return FlagManifest{}, "", err
	}
	art, err := s.Artifacts.Put(ctx, "", "partner_flag_manifest:"+operationID, domain.ArtifactGenerated, "text/markdown", rendered)
	if err != nil {
		return FlagManifest{}, "", err
	}
	return manifest, art.ID, nil
}

var _ domain.RawCaptureSink = (*FlagService)(nil)
