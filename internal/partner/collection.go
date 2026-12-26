package partner

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

type SessionCollectRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	TargetID     string
	EndpointRef  string
	SessionID    string
	RemotePath   string
	Purpose      string
	ApprovalID   string
	ApprovalHash string
	MaxBytes     int64
}

type SessionCollector interface {
	CollectViaSession(ctx context.Context, req SessionCollectRequest, sink domain.RawCaptureSink) (artifactID string, err error)
}

type CollectionService struct {
	Store     *store.Store
	Flags     *FlagService
	Sessions  SessionCollector
	Evidence  *EvidenceVault
	Artifacts *artifacts.Store
	Now       func() time.Time
}

type CollectionRecordRequest struct {
	EngagementID     string
	RunID            string
	OperationID      string
	Category         string
	ArtifactID       string
	SHA256           string
	SizeBytes        int64
	SampleArtifactID string
	ProvenanceJSON   string
	Now              func() time.Time
}

func (s *CollectionService) now(reqNow func() time.Time) time.Time {
	if reqNow != nil {
		return reqNow().UTC()
	}
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func validCollectionCategory(category string) bool {
	switch category {
	case "credentials", "tokens", "configs", "crypto_wallet_files", "private_keys", "source_code", "databases", "documents", "other":
		return true
	}
	return false
}

func (s *CollectionService) Record(ctx context.Context, req CollectionRecordRequest) (domain.PartnerCollection, error) {
	if s == nil || s.Store == nil {
		return domain.PartnerCollection{}, errors.New("partner: collection store is not configured")
	}
	if strings.TrimSpace(req.EngagementID) == "" || strings.TrimSpace(req.OperationID) == "" || !validCollectionCategory(req.Category) || req.SizeBytes < 0 {
		return domain.PartnerCollection{}, errors.New("partner: invalid collection record")
	}
	if len(req.SHA256) != 64 {
		return domain.PartnerCollection{}, errors.New("partner: collection sha256 must be 64 hex characters")
	}
	now := s.now(req.Now)
	row := domain.PartnerCollection{
		ID: uuid.NewString(), EngagementID: req.EngagementID, RunID: req.RunID, OperationID: req.OperationID,
		Category: req.Category, ArtifactID: req.ArtifactID, SHA256: req.SHA256, SizeBytes: req.SizeBytes,
		SampleArtifactID: req.SampleArtifactID, ProvenanceJSON: req.ProvenanceJSON, CustodyJSON: "[]",
		CustodyStatus: domain.PartnerCustodyCollected, CreatedAt: now, UpdatedAt: now,
	}
	if row.ProvenanceJSON == "" {
		row.ProvenanceJSON = "{}"
	}
	if err := s.Store.CreatePartnerCollection(ctx, row); err != nil {
		return domain.PartnerCollection{}, err
	}
	return row, nil
}

func (s *CollectionService) ListByOperation(ctx context.Context, operationID string) ([]domain.PartnerCollection, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("partner: collection store is not configured")
	}
	return s.Store.ListPartnerCollectionsByOperation(ctx, strings.TrimSpace(operationID))
}

func (s *CollectionService) ListByEngagement(ctx context.Context, engagementID string) ([]domain.PartnerCollection, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("partner: collection store is not configured")
	}
	return s.Store.ListPartnerCollectionsByEngagement(ctx, strings.TrimSpace(engagementID))
}

func (s *CollectionService) UpdateCustody(ctx context.Context, collectionID string, state domain.CustodyState, entry domain.CustodyEntry) (domain.PartnerCollection, error) {
	if s == nil || s.Store == nil {
		return domain.PartnerCollection{}, errors.New("partner: collection store is not configured")
	}
	row, err := s.Store.GetPartnerCollection(ctx, strings.TrimSpace(collectionID))
	if err != nil {
		return domain.PartnerCollection{}, err
	}
	if entry.State == "" {
		entry.State = state
	}
	var entries []domain.CustodyEntry
	if strings.TrimSpace(row.CustodyJSON) != "" {
		_ = json.Unmarshal([]byte(row.CustodyJSON), &entries)
	}
	entries, err = AppendCustody(entries, entry)
	if err != nil {
		return domain.PartnerCollection{}, err
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return domain.PartnerCollection{}, err
	}
	now := s.now(nil)
	if err := s.Store.UpdatePartnerCollectionCustody(ctx, row.ID, entry.State, string(raw), now); err != nil {
		return domain.PartnerCollection{}, err
	}
	row.CustodyStatus = entry.State
	row.CustodyJSON = string(raw)
	row.UpdatedAt = now
	return *row, nil
}
