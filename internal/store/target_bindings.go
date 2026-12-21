package store

import (
	"context"
	"time"

	"pwnix/internal/domain"
)

// V2 U5 target bindings map source assets to deployed hosts/URLs/versions.

const targetBindingCols = `id, engagement_id, source_asset_id, asset_id, url, version, ref, note, created_at`

func normalizeTargetBindingForCreate(b domain.TargetBinding, now time.Time) domain.TargetBinding {
	if b.CreatedAt.IsZero() {
		b.CreatedAt = now
	} else {
		b.CreatedAt = b.CreatedAt.UTC()
	}
	return b
}

func scanTargetBinding(sc scanner) (domain.TargetBinding, error) {
	var b domain.TargetBinding
	var createdAt string
	if err := sc.Scan(&b.ID, &b.EngagementID, &b.SourceAssetID, &b.AssetID, &b.URL,
		&b.Version, &b.Ref, &b.Note, &createdAt); err != nil {
		return b, err
	}
	b.CreatedAt = parseTime(createdAt)
	return b, nil
}

func (s *Store) CreateTargetBinding(ctx context.Context, binding domain.TargetBinding) error {
	binding = normalizeTargetBindingForCreate(binding, s.nowUTC())
	if err := binding.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO target_bindings (`+targetBindingCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
		binding.ID, binding.EngagementID, binding.SourceAssetID, binding.AssetID, binding.URL,
		binding.Version, binding.Ref, binding.Note, formatTime(binding.CreatedAt))
	return mapConstraintErr(err)
}

func (s *Store) listTargetBindings(ctx context.Context, where, arg string) ([]domain.TargetBinding, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+targetBindingCols+` FROM target_bindings WHERE `+where+` ORDER BY created_at, id`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.TargetBinding{}
	for rows.Next() {
		b, err := scanTargetBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) ListTargetBindingsByEngagement(ctx context.Context, engagementID string) ([]domain.TargetBinding, error) {
	return s.listTargetBindings(ctx, "engagement_id=?", engagementID)
}

func (s *Store) ListTargetBindingsBySource(ctx context.Context, sourceAssetID string) ([]domain.TargetBinding, error) {
	return s.listTargetBindings(ctx, "source_asset_id=?", sourceAssetID)
}
