package partner

import (
	"context"
	"errors"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type PurgeResult struct {
	FlagsPurged            int
	EvidenceDeleted        int
	ReportArtifactsDeleted int
	CredentialsRevoked     int
	BytesDeleted           int64
}

type RetentionService struct {
	Store     *store.Store
	Evidence  *EvidenceVault
	Artifacts *artifacts.Store
	Vault     *vault.Service
	Now       func() time.Time
}

func (s *RetentionService) PurgeExpired(ctx context.Context) (PurgeResult, error) {
	if s == nil || s.Store == nil {
		return PurgeResult{}, errors.New("partner: retention store is not configured")
	}
	_ = ctx
	return PurgeResult{}, nil
}
