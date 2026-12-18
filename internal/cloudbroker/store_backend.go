package cloudbroker

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

// CredentialMetadata is the non-secret credential view used by PreviewScope.
// It never contains ciphertext or plaintext secret material.
type CredentialMetadata struct {
	ID             string
	EngagementID   string
	CloudAccountID string
	Provider       domain.CloudProvider
	Label          string
	CredentialType string
	Status         domain.CloudCredentialStatus
	HasSecret      bool
	MetadataJSON   json.RawMessage
	UpdatedAt      time.Time
}

// CredentialBackend is the narrow broker backing interface. M7 implements it
// over sealed SQLite tables; V2 U3 can substitute a vault.Service adapter
// without changing Broker public methods.
type CredentialBackend interface {
	PreviewCredentialMetadata(ctx context.Context, engagementID, credentialID string) (*CredentialMetadata, error)
	CheckCredentialActive(ctx context.Context, engagementID, credentialID string) error
	DecryptCredential(ctx context.Context, engagementID, credentialID string) ([]byte, error)
	RecordUse(ctx context.Context, use domain.CloudCredentialUse) error
}

type storeBackend struct {
	store  *store.Store
	sealer *secrets.Sealer
	openFn func([]byte) ([]byte, error) // test seam for counting decrypts
}

func newStoreBackend(st *store.Store, sealer *secrets.Sealer) *storeBackend {
	return &storeBackend{store: st, sealer: sealer}
}

func (s *storeBackend) loadCredential(ctx context.Context, engagementID, credentialID string) (*domain.CloudCredential, error) {
	if s == nil || s.store == nil {
		return nil, errors.New("cloud credential store is not configured")
	}
	if engagementID == "" || credentialID == "" {
		return nil, store.ErrNotFound
	}
	cred, err := s.store.GetCloudCredential(ctx, credentialID)
	if err != nil {
		return nil, err
	}
	if cred.EngagementID != engagementID {
		return nil, store.ErrNotFound
	}
	return cred, nil
}

func (s *storeBackend) PreviewCredentialMetadata(ctx context.Context, engagementID, credentialID string) (*CredentialMetadata, error) {
	cred, err := s.loadCredential(ctx, engagementID, credentialID)
	if err != nil {
		return nil, err
	}
	return &CredentialMetadata{
		ID:             cred.ID,
		EngagementID:   cred.EngagementID,
		CloudAccountID: cred.CloudAccountID,
		Provider:       cred.Provider,
		Label:          cred.Label,
		CredentialType: cred.CredentialType,
		Status:         cred.Status,
		HasSecret:      len(cred.SecretEncrypted) > 0,
		MetadataJSON:   append([]byte(nil), cred.MetadataJSON...),
		UpdatedAt:      cred.UpdatedAt,
	}, nil
}

func (s *storeBackend) CheckCredentialActive(ctx context.Context, engagementID, credentialID string) error {
	cred, err := s.loadCredential(ctx, engagementID, credentialID)
	if err != nil {
		return err
	}
	if cred.Status != domain.CloudCredentialStatusActive || !cred.RevokedAt.IsZero() || len(cred.SecretEncrypted) == 0 {
		return errors.New("cloud credential is not active")
	}
	return nil
}

func (s *storeBackend) openSecret(ciphertext []byte) ([]byte, error) {
	if s.openFn != nil {
		return s.openFn(ciphertext)
	}
	if s.sealer == nil {
		return nil, errors.New("cloud sealer is not configured")
	}
	return s.sealer.Open(ciphertext)
}

func (s *storeBackend) DecryptCredential(ctx context.Context, engagementID, credentialID string) ([]byte, error) {
	cred, err := s.loadCredential(ctx, engagementID, credentialID)
	if err != nil {
		return nil, err
	}
	if cred.Status != domain.CloudCredentialStatusActive || !cred.RevokedAt.IsZero() || len(cred.SecretEncrypted) == 0 {
		return nil, errors.New("cloud credential is not active")
	}
	plaintext, err := s.openSecret(cred.SecretEncrypted)
	if err != nil || len(plaintext) == 0 {
		return nil, errors.New("cloud credential decryption failed")
	}
	return plaintext, nil
}

func (s *storeBackend) RecordUse(ctx context.Context, use domain.CloudCredentialUse) error {
	if s == nil || s.store == nil {
		return errors.New("cloud credential store is not configured")
	}
	return s.store.CreateCloudCredentialUse(ctx, use)
}
