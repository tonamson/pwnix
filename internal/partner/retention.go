package partner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func (s *RetentionService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// PurgeExpired deletes expired raw flags (and their sealed evidence) according
// to each partner engagement's retention_days.
func (s *RetentionService) PurgeExpired(ctx context.Context) (PurgeResult, error) {
	if s == nil || s.Store == nil {
		return PurgeResult{}, errors.New("partner: retention store is not configured")
	}
	flags, err := s.Store.ListPartnerFlagsForPurge(ctx)
	if err != nil {
		return PurgeResult{}, err
	}
	now := s.now()
	retentionByEng := map[string]int{}
	var result PurgeResult
	for _, fl := range flags {
		days, ok := retentionByEng[fl.EngagementID]
		if !ok {
			p, perr := s.Store.GetPartnerEngagement(ctx, fl.EngagementID)
			if perr != nil {
				continue
			}
			days = p.RetentionDays
			retentionByEng[fl.EngagementID] = days
		}
		if days < 1 || days > 365 {
			continue
		}
		cutoff := now.Add(-time.Duration(days) * 24 * time.Hour)
		if !fl.CreatedAt.Before(cutoff) {
			continue
		}
		if strings.TrimSpace(fl.StorageRef) != "" && s.Evidence != nil && strings.TrimSpace(s.Evidence.Dir) != "" {
			path := filepath.Join(s.Evidence.Dir, fl.StorageRef+".sealed")
			if rmErr := os.Remove(path); rmErr == nil {
				result.EvidenceDeleted++
			} else if !os.IsNotExist(rmErr) {
				return result, rmErr
			}
		}
		if err := s.Store.PurgePartnerFlag(ctx, fl.ID, now); err != nil {
			return result, err
		}
		result.FlagsPurged++
		result.BytesDeleted += fl.SizeBytes
	}
	return result, nil
}
