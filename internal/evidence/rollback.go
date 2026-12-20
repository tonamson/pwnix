package evidence

import (
	"context"
	"errors"
	"os"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

// DeleteCapture rolls back an uncommitted target-evidence capture created by
// an analysis job that later failed or was canceled before the analysis
// terminal output referenced the evidence. Only captured-custody rows may be
// rolled back; verified/report_included/retained/purged rows fail closed with
// target_evidence_purge_refused. The encrypted blob, access-audit rows and
// metadata row are removed atomically enough for cleanup (blob first, then
// DB transaction), and any scoped exemption is removed.
func (s *Store) DeleteCapture(ctx context.Context, id string) error {
	if s == nil || s.Records == nil {
		return platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "evidence store is not configured")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence id is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ev, err := s.Records.GetTargetEvidence(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	if ev.Custody != domain.CustodyCaptured {
		return platform.Errorf(platform.CodeTargetEvidencePurgeRefused, "only uncommitted captured evidence may be rolled back (got %s)", ev.Custody)
	}
	if strings.TrimSpace(ev.StorageRef) != "" {
		blobPath, pathErr := resolveBlobPath(s.Dir, ev.StorageRef)
		if pathErr != nil && !errors.Is(pathErr, os.ErrNotExist) {
			return platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "resolve evidence blob for rollback: %v", pathErr)
		}
		if pathErr == nil {
			if rmErr := os.Remove(blobPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "remove evidence blob for rollback: %v", rmErr)
			}
		}
	}
	tx, err := s.Records.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM evidence_access_log WHERE evidence_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM target_evidence WHERE id=?`, id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if s.Exempt != nil {
		s.Exempt.Remove(id)
	}
	return nil
}
