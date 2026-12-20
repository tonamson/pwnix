package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// ManifestCapture is the deterministic per-capture metadata included in an
// engagement evidence manifest. It carries IDs, counts and hashes only; raw
// evidence bytes are never included.
type ManifestCapture struct {
	ID                 string              `json:"id"`
	Class              domain.SecretClass  `json:"class"`
	OriginClass        domain.SecretClass  `json:"origin_class"`
	Kind               domain.EvidenceKind `json:"kind"`
	Format             string              `json:"format"`
	Chain              string              `json:"chain"`
	Address            string              `json:"address"`
	Source             string              `json:"source"`
	SourceRef          string              `json:"source_ref"`
	ArtifactID         string              `json:"artifact_id"`
	PlaintextSHA256    string              `json:"plaintext_sha256"`
	CiphertextSHA256   string              `json:"ciphertext_sha256"`
	SizeBytes          int64               `json:"size_bytes"`
	MaskedPreview      string              `json:"masked_preview"`
	RawReadable        bool                `json:"raw_readable"`
	Purged             bool                `json:"purged"`
	PurgedAt           string              `json:"purged_at,omitempty"`
	CapturedAt         string              `json:"captured_at"`
	RetentionUntil     string              `json:"retention_until,omitempty"`
	ExemptionScopes    []string            `json:"exemption_scopes"`
	CustodyCount       int                 `json:"custody_count"`
	CustodyHead        string              `json:"custody_head"`
	CustodyVerified    bool                `json:"custody_verified"`
	AccessCount        int                 `json:"access_count"`
	AccessAllowedCount int                 `json:"access_allowed_count"`
}

// Manifest is a deterministic JSON-serializable evidence manifest for one
// engagement. Building it twice over unchanged state yields identical bytes.
type Manifest struct {
	Version           int               `json:"version"`
	EngagementID      string            `json:"engagement_id"`
	CaptureCount      int               `json:"capture_count"`
	PurgedCount       int               `json:"purged_count"`
	TotalSizeBytes    int64             `json:"total_size_bytes"`
	ActiveExemptions  int               `json:"active_exemptions"`
	CustodyEntryCount int               `json:"custody_entry_count"`
	Captures          []ManifestCapture `json:"captures"`
	ManifestSHA256    string            `json:"manifest_sha256"`
}

func formatManifestTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// BuildManifest builds a deterministic counts/hashes manifest for one
// engagement. It never includes raw evidence bytes.
func BuildManifest(ctx context.Context, st *store.Store, engagementID string, now time.Time) (Manifest, error) {
	m := Manifest{Version: 1, EngagementID: engagementID, Captures: []ManifestCapture{}}
	if st == nil {
		return m, errors.New("evidence: manifest store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	captures, err := st.ListEvidenceCaptures(ctx, engagementID)
	if err != nil {
		return m, err
	}
	sort.Slice(captures, func(i, j int) bool { return captures[i].ID < captures[j].ID })
	for _, cap := range captures {
		mc := ManifestCapture{
			ID: cap.ID, Class: cap.Class, OriginClass: cap.OriginClass,
			Kind: cap.Kind, Format: cap.Format, Chain: string(cap.Chain),
			Address: cap.Address, Source: cap.Source, SourceRef: cap.SourceRef,
			ArtifactID: cap.ArtifactID, PlaintextSHA256: cap.PlaintextSHA256,
			CiphertextSHA256: cap.CiphertextSHA256, SizeBytes: cap.SizeBytes,
			MaskedPreview: cap.MaskedPreview, RawReadable: cap.RawReadable,
			Purged:          !cap.PurgedAt.IsZero() || cap.Custody == domain.CustodyPurged,
			PurgedAt:        formatManifestTime(cap.PurgedAt),
			CapturedAt:      formatManifestTime(cap.CapturedAt),
			RetentionUntil:  formatManifestTime(cap.RetentionUntil),
			ExemptionScopes: []string{},
		}
		if exs, lerr := st.ListEvidenceExemptions(ctx, cap.ID); lerr == nil {
			scopes := map[string]struct{}{}
			for _, ex := range exs {
				if !ex.ActiveAt(now) {
					continue
				}
				if ex.ContentSHA256 != cap.PlaintextSHA256 {
					continue
				}
				if ex.ArtifactID == "" || ex.ArtifactID != cap.ArtifactID {
					continue
				}
				scopes[ex.Scope] = struct{}{}
				m.ActiveExemptions++
			}
			for scope := range scopes {
				mc.ExemptionScopes = append(mc.ExemptionScopes, scope)
			}
			sort.Strings(mc.ExemptionScopes)
		}
		if entries, cerr := st.ListEvidenceCustodyEntries(ctx, cap.ID); cerr == nil {
			mc.CustodyCount = len(entries)
			if len(entries) > 0 {
				mc.CustodyHead = entries[len(entries)-1].Hash
			}
			m.CustodyEntryCount += len(entries)
			if verr := st.VerifyEvidenceCustodyChain(ctx, cap.ID); verr == nil {
				mc.CustodyVerified = len(entries) > 0
			}
		}
		if logs, lerr := st.ListEvidenceAccessLogs(ctx, cap.ID); lerr == nil {
			mc.AccessCount = len(logs)
			for _, l := range logs {
				if l.Allowed {
					mc.AccessAllowedCount++
				}
			}
		}
		if mc.Purged {
			m.PurgedCount++
		}
		m.CaptureCount++
		m.TotalSizeBytes += cap.SizeBytes
		m.Captures = append(m.Captures, mc)
	}
	payload, err := json.Marshal(m)
	if err != nil {
		return m, err
	}
	sum := sha256.Sum256(payload)
	m.ManifestSHA256 = "sha256:" + hex.EncodeToString(sum[:])
	return m, nil
}

// JSON returns the deterministic manifest JSON including ManifestSHA256.
func (m Manifest) JSON() ([]byte, error) {
	copyManifest := m
	if copyManifest.Captures == nil {
		copyManifest.Captures = []ManifestCapture{}
	}
	payload := copyManifest
	payload.ManifestSHA256 = ""
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if copyManifest.ManifestSHA256 == "" {
		sum := sha256.Sum256(raw)
		copyManifest.ManifestSHA256 = "sha256:" + hex.EncodeToString(sum[:])
	}
	return json.Marshal(copyManifest)
}

// BuildManifest builds a manifest for the engagement using the service's
// configured store and clock.
func (s *Service) BuildManifest(ctx context.Context, engagementID string) (Manifest, error) {
	if s == nil || s.Store == nil {
		return Manifest{}, errors.New("evidence: service store is not configured")
	}
	return BuildManifest(ctx, s.Store, engagementID, s.nowUTC())
}
