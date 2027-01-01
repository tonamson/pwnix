package store

import (
	"context"
	"database/sql"

	"pwnix/internal/domain"
)

const nodeIdentityOverrideCols = `id, engagement_id, kind, node_a, node_b, created_at`

// CreateNodeIdentityOverride stores one merge/split decision and returns it as
// stored (At defaults to now). Duplicate ids map to ErrConflict.
func (s *Store) CreateNodeIdentityOverride(ctx context.Context, o domain.NodeIdentityOverride) (domain.NodeIdentityOverride, error) {
	if err := o.Validate(); err != nil {
		return domain.NodeIdentityOverride{}, err
	}
	if o.At.IsZero() {
		o.At = s.nowUTC()
	}
	o.At = o.At.UTC()
	nodeB := sql.NullString{String: o.NodeB, Valid: o.NodeB != ""}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO node_identity_overrides (`+nodeIdentityOverrideCols+`) VALUES (?,?,?,?,?,?)`,
		o.ID, o.EngagementID, string(o.Kind), o.NodeA, nodeB, formatTime(o.At)); err != nil {
		return domain.NodeIdentityOverride{}, mapConstraintErr(err)
	}
	return o, nil
}

// ListNodeIdentityOverridesByEngagement lists an engagement's overrides oldest
// first (then id for determinism on equal timestamps).
func (s *Store) ListNodeIdentityOverridesByEngagement(ctx context.Context, engagementID string) ([]domain.NodeIdentityOverride, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+nodeIdentityOverrideCols+` FROM node_identity_overrides WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.NodeIdentityOverride{}
	for rows.Next() {
		var o domain.NodeIdentityOverride
		var kind, at string
		var nodeB sql.NullString
		if err := rows.Scan(&o.ID, &o.EngagementID, &kind, &o.NodeA, &nodeB, &at); err != nil {
			return nil, err
		}
		o.Kind, o.NodeB, o.At = domain.NodeIdentityOverrideKind(kind), nodeB.String, parseTime(at)
		out = append(out, o)
	}
	return out, rows.Err()
}

// DeleteNodeIdentityOverride removes (undoes) one override; ErrNotFound if the
// id does not exist.
func (s *Store) DeleteNodeIdentityOverride(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM node_identity_overrides WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
