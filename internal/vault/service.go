package vault

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

// Sentinel errors returned by Service.
var (
	// ErrCredentialUnavailable hides why a credential cannot be used
	// (missing, wrong engagement, revoked/expired, undecryptable) so callers
	// cannot probe other engagements' secrets.
	ErrCredentialUnavailable = errors.New("credential unavailable")
	ErrLootNotFound          = errors.New("loot item not found")
)

// Service is the canonical secret resolver for credentials and loot. It seals
// secrets before they reach the store and only ever returns plaintext from
// Resolve; every list/create/update response is masked or redacted.
type Service struct {
	Store  *store.Store
	Sealer *secrets.Sealer
	Now    func() time.Time
	// Redactor is an optional shared exact-secret set (for example one
	// populated by a run or session). Operations clone it before adding
	// per-request secrets, so callers never see cross-request mutation.
	Redactor *Redactor
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) redactor() *Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor.Clone()
	}
	return NewRedactor()
}

// redactorFor clones the service redactor and adds per-request exact secrets.
func (s *Service) redactorFor(exact ...[]byte) *Redactor {
	r := s.redactor()
	for _, secret := range exact {
		r.AddSecretBytes(secret)
	}
	return r
}

func normalizeMetadata(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "{}"
	}
	return raw
}

// --- Credentials ---

type AddCredentialInput struct {
	ID                     string
	EngagementID           string
	Kind                   domain.CredentialKind
	Principal              string
	Domain                 string
	Target                 string
	Secret                 []byte
	MetadataJSON           string
	ProvenanceInvocationID string
	ProvenanceArtifactID   string
	SourceHost             string
	Confidence             float64
	ValidUntil             time.Time
}

// AddCredential seals the secret with AES-256-GCM and stores only ciphertext.
// The returned credential never contains plaintext.
func (s *Service) AddCredential(ctx context.Context, in AddCredentialInput) (*domain.Credential, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("vault store is not configured")
	}
	if s.Sealer == nil {
		return nil, errors.New("vault sealer is not configured")
	}
	if len(in.Secret) == 0 {
		return nil, errors.New("credential secret is required")
	}
	if in.ID == "" {
		in.ID = uuid.NewString()
	}
	sealed, err := s.Sealer.Seal(in.Secret)
	if err != nil {
		return nil, errors.New("seal credential secret failed")
	}
	now := s.now()
	metadata := s.redactorFor(in.Secret).RedactString(normalizeMetadata(in.MetadataJSON))
	cred := domain.Credential{
		ID:                     in.ID,
		EngagementID:           in.EngagementID,
		Kind:                   in.Kind,
		Principal:              in.Principal,
		Domain:                 in.Domain,
		Target:                 in.Target,
		SecretEncrypted:        sealed,
		MetadataJSON:           metadata,
		ProvenanceInvocationID: in.ProvenanceInvocationID,
		ProvenanceArtifactID:   in.ProvenanceArtifactID,
		SourceHost:             in.SourceHost,
		Confidence:             in.Confidence,
		ValidUntil:             in.ValidUntil,
		Status:                 domain.CredentialStatusActive,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	if err := s.Store.CreateCredential(ctx, cred); err != nil {
		return nil, err
	}
	return &cred, nil
}

// AddCredentialTx seals and inserts a credential on an existing immediate
// transaction connection. Cloud legacy migration uses it so migration rows
// commit or roll back atomically with the vault credential and scope.
func (s *Service) AddCredentialTx(ctx context.Context, conn *sql.Conn, in AddCredentialInput) (*domain.Credential, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("vault store is not configured")
	}
	if s.Sealer == nil {
		return nil, errors.New("vault sealer is not configured")
	}
	if conn == nil {
		return nil, errors.New("vault tx connection is required")
	}
	if len(in.Secret) == 0 {
		return nil, errors.New("credential secret is required")
	}
	if in.ID == "" {
		in.ID = uuid.NewString()
	}
	sealed, err := s.Sealer.Seal(in.Secret)
	if err != nil {
		return nil, errors.New("seal credential secret failed")
	}
	now := s.now()
	metadata := s.redactorFor(in.Secret).RedactString(normalizeMetadata(in.MetadataJSON))
	cred := domain.Credential{
		ID:                     in.ID,
		EngagementID:           in.EngagementID,
		Kind:                   in.Kind,
		Principal:              in.Principal,
		Domain:                 in.Domain,
		Target:                 in.Target,
		SecretEncrypted:        sealed,
		MetadataJSON:           metadata,
		ProvenanceInvocationID: in.ProvenanceInvocationID,
		ProvenanceArtifactID:   in.ProvenanceArtifactID,
		SourceHost:             in.SourceHost,
		Confidence:             in.Confidence,
		ValidUntil:             in.ValidUntil,
		Status:                 domain.CredentialStatusActive,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	if err := s.Store.CreateCredentialTx(ctx, conn, cred); err != nil {
		return nil, err
	}
	return &cred, nil
}

// RotateCredential replaces the sealed secret and metadata of an active
// credential, bumps updated_at, and returns the updated metadata-only record.
// Revoked/expired credentials cannot be rotated (fail closed). Existing
// approval hashes bound to the previous updated_at/version become invalid.
func (s *Service) RotateCredential(ctx context.Context, credentialID string, newSecret []byte, metadataJSON string) (*domain.Credential, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("vault store is not configured")
	}
	if s.Sealer == nil {
		return nil, errors.New("vault sealer is not configured")
	}
	if strings.TrimSpace(credentialID) == "" {
		return nil, errors.New("credential id is required")
	}
	if len(newSecret) == 0 {
		return nil, errors.New("credential secret is required")
	}
	existing, err := s.Store.GetCredential(ctx, credentialID)
	if err != nil {
		return nil, err
	}
	if existing.Status != domain.CredentialStatusActive {
		return nil, store.ErrConflict
	}
	sealed, err := s.Sealer.Seal(newSecret)
	if err != nil {
		return nil, errors.New("seal credential secret failed")
	}
	metadata := normalizeMetadata(metadataJSON)
	if s.Redactor != nil {
		metadata = s.Redactor.RedactString(metadata)
	}
	if err := s.Store.UpdateCredentialSecret(ctx, credentialID, sealed, metadata, s.now()); err != nil {
		return nil, err
	}
	return s.Store.GetCredential(ctx, credentialID)
}

// Resolve opens a credential secret for its owning engagement only. It fails
// closed with ErrCredentialUnavailable when the credential is missing, belongs
// to another engagement, is not active, is past valid_until, or cannot be
// opened. The resolved secret is registered with the service redactor.
func (s *Service) Resolve(ctx context.Context, credentialID, engagementID string) ([]byte, error) {
	if s == nil || s.Store == nil || s.Sealer == nil {
		return nil, ErrCredentialUnavailable
	}
	cred, err := s.Store.GetCredential(ctx, credentialID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrCredentialUnavailable
		}
		return nil, err
	}
	if cred.EngagementID != engagementID {
		return nil, ErrCredentialUnavailable
	}
	if cred.Status != domain.CredentialStatusActive {
		return nil, ErrCredentialUnavailable
	}
	if !cred.ValidUntil.IsZero() && s.now().After(cred.ValidUntil) {
		return nil, ErrCredentialUnavailable
	}
	plaintext, err := s.Sealer.Open(cred.SecretEncrypted)
	if err != nil {
		return nil, ErrCredentialUnavailable
	}
	if s.Redactor != nil {
		s.Redactor.AddSecretBytes(plaintext)
	}
	return plaintext, nil
}

// MaskedCredential is the safe list/response shape: metadata only and a fixed
// secret mask, never plaintext or ciphertext.
type MaskedCredential struct {
	ID           string                  `json:"id"`
	EngagementID string                  `json:"engagement_id"`
	Kind         domain.CredentialKind   `json:"kind"`
	Principal    string                  `json:"principal"`
	Domain       string                  `json:"domain"`
	Target       string                  `json:"target"`
	MetadataJSON string                  `json:"metadata_json"`
	Status       domain.CredentialStatus `json:"status"`
	ValidUntil   time.Time               `json:"valid_until,omitempty"`
	HasSecret    bool                    `json:"has_secret"`
	SecretMasked string                  `json:"secret_masked"`
	CreatedAt    time.Time               `json:"created_at"`
	UpdatedAt    time.Time               `json:"updated_at"`
}

func (s *Service) ListMasked(ctx context.Context, engagementID string) ([]MaskedCredential, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("vault store is not configured")
	}
	creds, err := s.Store.ListCredentialsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	r := s.redactor()
	out := make([]MaskedCredential, 0, len(creds))
	for _, c := range creds {
		hasSecret := len(c.SecretEncrypted) > 0
		masked := MaskedCredential{
			ID:           c.ID,
			EngagementID: c.EngagementID,
			Kind:         c.Kind,
			Principal:    c.Principal,
			Domain:       c.Domain,
			Target:       c.Target,
			MetadataJSON: r.RedactString(c.MetadataJSON),
			Status:       c.Status,
			ValidUntil:   c.ValidUntil,
			HasSecret:    hasSecret,
			CreatedAt:    c.CreatedAt,
			UpdatedAt:    c.UpdatedAt,
		}
		if hasSecret {
			masked.SecretMasked = r.MaskSecret("")
		}
		out = append(out, masked)
	}
	return out, nil
}

// Revoke marks a credential revoked. A missing credential returns
// store.ErrNotFound.
func (s *Service) Revoke(ctx context.Context, credentialID string) error {
	if s == nil || s.Store == nil {
		return errors.New("vault store is not configured")
	}
	return s.Store.UpdateCredentialStatus(ctx, credentialID, domain.CredentialStatusRevoked, s.now())
}

// RecordUse appends a secret-use audit row, defaulting the ID and used_at and
// deriving the engagement from the credential when omitted.
func (s *Service) RecordUse(ctx context.Context, use domain.SecretUse) error {
	if s == nil || s.Store == nil {
		return errors.New("vault store is not configured")
	}
	if use.ID == "" {
		use.ID = uuid.NewString()
	}
	if use.UsedAt.IsZero() {
		use.UsedAt = s.now()
	}
	if use.EngagementID == "" && use.CredentialID != "" {
		cred, err := s.Store.GetCredential(ctx, use.CredentialID)
		if err != nil {
			return err
		}
		use.EngagementID = cred.EngagementID
	}
	return s.Store.RecordSecretUse(ctx, use)
}

// --- Loot ---

type AddLootInput struct {
	ID                     string
	EngagementID           string
	Kind                   string
	Title                  string
	AssetID                string
	ArtifactID             string
	ProvenanceInvocationID string
	MetadataJSON           string
	SecretKind             string
	Secret                 []byte
}

// UpdateLootInput patches a loot item. Empty Title/MetadataJSON/SecretKind
// leave the stored value unchanged unless ClearSecretKind is set, which
// explicitly clears secret_kind; a non-nil Secret replaces the stored
// secret (an empty non-nil slice clears it).
type UpdateLootInput struct {
	ID              string
	Title           string
	MetadataJSON    string
	SecretKind      string
	ClearSecretKind bool
	Secret          []byte
}

// sanitizeLoot redacts title/metadata again for the response and fills the
// read-model secret fields. The sealed secret stays json:"-" only.
func sanitizeLoot(l domain.LootItem, r *Redactor) domain.LootItem {
	l.Title = r.RedactString(l.Title)
	l.MetadataJSON = r.RedactString(l.MetadataJSON)
	l.HasSecret = len(l.SecretEncrypted) > 0
	l.SecretMasked = ""
	if l.HasSecret {
		l.SecretMasked = r.MaskSecret("")
	}
	return l
}

func (s *Service) AddLootItem(ctx context.Context, in AddLootInput) (*domain.LootItem, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("vault store is not configured")
	}
	if in.ID == "" {
		in.ID = uuid.NewString()
	}
	r := s.redactorFor(in.Secret)
	now := s.now()
	item := domain.LootItem{
		ID:                     in.ID,
		EngagementID:           in.EngagementID,
		Kind:                   in.Kind,
		Title:                  r.RedactString(in.Title),
		AssetID:                in.AssetID,
		ArtifactID:             in.ArtifactID,
		ProvenanceInvocationID: in.ProvenanceInvocationID,
		MetadataJSON:           r.RedactString(normalizeMetadata(in.MetadataJSON)),
		SecretKind:             in.SecretKind,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	if len(in.Secret) > 0 {
		if s.Sealer == nil {
			return nil, errors.New("vault sealer is not configured")
		}
		sealed, err := s.Sealer.Seal(in.Secret)
		if err != nil {
			return nil, errors.New("seal loot secret failed")
		}
		item.SecretEncrypted = sealed
	}
	if err := s.Store.CreateLootItem(ctx, item); err != nil {
		return nil, err
	}
	out := sanitizeLoot(item, r)
	return &out, nil
}

func (s *Service) UpdateLootItem(ctx context.Context, in UpdateLootInput) (*domain.LootItem, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("vault store is not configured")
	}
	existing, err := s.Store.GetLootItem(ctx, in.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrLootNotFound
		}
		return nil, err
	}
	exact := [][]byte{}
	if len(existing.SecretEncrypted) > 0 && s.Sealer != nil {
		if plaintext, err := s.Sealer.Open(existing.SecretEncrypted); err == nil {
			exact = append(exact, plaintext)
		}
	}
	if in.Secret != nil {
		exact = append(exact, in.Secret)
	}
	r := s.redactorFor(exact...)

	if in.Title != "" {
		existing.Title = in.Title
	}
	if in.MetadataJSON != "" {
		existing.MetadataJSON = in.MetadataJSON
	}
	if in.ClearSecretKind {
		existing.SecretKind = ""
	} else if in.SecretKind != "" {
		existing.SecretKind = in.SecretKind
	}
	if in.Secret != nil {
		if len(in.Secret) == 0 {
			existing.SecretEncrypted = nil
		} else {
			if s.Sealer == nil {
				return nil, errors.New("vault sealer is not configured")
			}
			sealed, err := s.Sealer.Seal(in.Secret)
			if err != nil {
				return nil, errors.New("seal loot secret failed")
			}
			existing.SecretEncrypted = sealed
		}
	}
	existing.MetadataJSON = normalizeMetadata(existing.MetadataJSON)
	existing.Title = r.RedactString(existing.Title)
	existing.MetadataJSON = r.RedactString(existing.MetadataJSON)
	existing.UpdatedAt = s.now()
	if err := s.Store.UpdateLootItem(ctx, *existing); err != nil {
		return nil, err
	}
	out := sanitizeLoot(*existing, r)
	return &out, nil
}

// MaskedLootItem is the safe list shape; Title and MetadataJSON are redacted
// and the secret is only ever reported as a fixed mask.
type MaskedLootItem struct {
	ID                     string    `json:"id"`
	EngagementID           string    `json:"engagement_id"`
	Kind                   string    `json:"kind"`
	Title                  string    `json:"title"`
	AssetID                string    `json:"asset_id"`
	ArtifactID             string    `json:"artifact_id"`
	ProvenanceInvocationID string    `json:"provenance_invocation_id"`
	MetadataJSON           string    `json:"metadata_json"`
	SecretKind             string    `json:"secret_kind"`
	HasSecret              bool      `json:"has_secret"`
	SecretMasked           string    `json:"secret_masked"`
	CreatedAt              time.Time `json:"created_at"`
	UpdatedAt              time.Time `json:"updated_at"`
}

func (s *Service) ListLootMasked(ctx context.Context, engagementID string) ([]MaskedLootItem, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("vault store is not configured")
	}
	items, err := s.Store.ListLootItemsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	r := s.redactor()
	out := make([]MaskedLootItem, 0, len(items))
	for _, l := range items {
		l = sanitizeLoot(l, r)
		out = append(out, MaskedLootItem{
			ID:                     l.ID,
			EngagementID:           l.EngagementID,
			Kind:                   l.Kind,
			Title:                  l.Title,
			AssetID:                l.AssetID,
			ArtifactID:             l.ArtifactID,
			ProvenanceInvocationID: l.ProvenanceInvocationID,
			MetadataJSON:           l.MetadataJSON,
			SecretKind:             l.SecretKind,
			HasSecret:              l.HasSecret,
			SecretMasked:           l.SecretMasked,
			CreatedAt:              l.CreatedAt,
			UpdatedAt:              l.UpdatedAt,
		})
	}
	return out, nil
}
