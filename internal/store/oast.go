package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// V2 U5 self-hosted OAST session/interaction persistence. Token bytes are
// stored only in the sealed token_encrypted column; interaction dedupe is keyed
// by (session_id, correlation_id, raw_sha256).

const oastSessionCols = `id, engagement_id, run_id, node_id, server_url, client_id,
	correlation_domain, token_encrypted, status, artifact_id, ttl_seconds, expires_at,
	created_at, updated_at`

const oastInteractionCols = `id, session_id, correlation_id, protocol, remote_addr,
	raw_artifact_id, raw_sha256, matched_experiment_id, created_at`

func normalizeOASTSessionForCreate(sess domain.OASTSession, now time.Time) domain.OASTSession {
	if sess.Status == "" {
		sess.Status = domain.OASTStatusStarting
	}
	if sess.TTLSeconds == 0 {
		sess.TTLSeconds = 3600
	}
	if !sess.ExpiresAt.IsZero() {
		sess.ExpiresAt = sess.ExpiresAt.UTC()
	}
	sess.CreatedAt, sess.UpdatedAt = normalizeResearchTimes(sess.CreatedAt, sess.UpdatedAt, now)
	return sess
}

func scanOASTSession(sc scanner) (domain.OASTSession, error) {
	var sess domain.OASTSession
	var status, expiresAt, createdAt, updatedAt string
	if err := sc.Scan(&sess.ID, &sess.EngagementID, &sess.RunID, &sess.NodeID, &sess.ServerURL,
		&sess.ClientID, &sess.CorrelationDomain, &sess.TokenEncrypted, &status, &sess.ArtifactID,
		&sess.TTLSeconds, &expiresAt, &createdAt, &updatedAt); err != nil {
		return sess, err
	}
	sess.Status = domain.OASTStatus(status)
	if !sess.Status.Valid() {
		return domain.OASTSession{}, fmt.Errorf("stored oast session %s has invalid status %q", sess.ID, status)
	}
	sess.ExpiresAt = parseTime(expiresAt)
	sess.CreatedAt = parseTime(createdAt)
	sess.UpdatedAt = parseTime(updatedAt)
	return sess, nil
}

func (s *Store) CreateOASTSession(ctx context.Context, session domain.OASTSession) error {
	session = normalizeOASTSessionForCreate(session, s.nowUTC())
	if err := session.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO oast_sessions (`+oastSessionCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		session.ID, session.EngagementID, session.RunID, session.NodeID, session.ServerURL,
		session.ClientID, session.CorrelationDomain, session.TokenEncrypted, string(session.Status),
		session.ArtifactID, session.TTLSeconds, formatOptionalTime(session.ExpiresAt),
		formatTime(session.CreatedAt), formatTime(session.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetOASTSession(ctx context.Context, id string) (*domain.OASTSession, error) {
	sess, err := scanOASTSession(s.db.QueryRowContext(ctx, `SELECT `+oastSessionCols+` FROM oast_sessions WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

func (s *Store) ListOASTSessionsByEngagement(ctx context.Context, engagementID string) ([]domain.OASTSession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+oastSessionCols+` FROM oast_sessions WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.OASTSession{}
	for rows.Next() {
		sess, err := scanOASTSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// UpdateOASTSession validates the requested status transition and updates
// mutable session fields. Empty optional fields preserve stored values.
func (s *Store) UpdateOASTSession(ctx context.Context, session domain.OASTSession) error {
	if strings.TrimSpace(session.ID) == "" {
		return fmt.Errorf("oast session id is required")
	}
	if session.Status != "" && !session.Status.Valid() {
		return fmt.Errorf("unknown oast session status %q", session.Status)
	}
	if session.TTLSeconds < 0 {
		return fmt.Errorf("oast session ttl_seconds must be non-negative")
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		existing, err := scanOASTSession(conn.QueryRowContext(ctx,
			`SELECT `+oastSessionCols+` FROM oast_sessions WHERE id=?`, session.ID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		next := existing
		if session.Status != "" {
			if !existing.Status.CanTransitionTo(session.Status) {
				return fmt.Errorf("%w: invalid oast session status transition %s -> %s",
					ErrConflict, existing.Status, session.Status)
			}
			next.Status = session.Status
		}
		if session.RunID != "" {
			next.RunID = session.RunID
		}
		if session.NodeID != "" {
			next.NodeID = session.NodeID
		}
		if session.ServerURL != "" {
			next.ServerURL = session.ServerURL
		}
		if session.ClientID != "" {
			next.ClientID = session.ClientID
		}
		if session.CorrelationDomain != "" {
			next.CorrelationDomain = session.CorrelationDomain
		}
		if len(session.TokenEncrypted) > 0 {
			next.TokenEncrypted = session.TokenEncrypted
		}
		if session.ArtifactID != "" {
			next.ArtifactID = session.ArtifactID
		}
		if session.TTLSeconds > 0 {
			next.TTLSeconds = session.TTLSeconds
		}
		if !session.ExpiresAt.IsZero() {
			next.ExpiresAt = session.ExpiresAt.UTC()
		}
		if session.UpdatedAt.IsZero() {
			next.UpdatedAt = s.nowUTC()
		} else {
			next.UpdatedAt = session.UpdatedAt.UTC()
		}
		_, err = conn.ExecContext(ctx, `UPDATE oast_sessions SET run_id=?, node_id=?, server_url=?,
			client_id=?, correlation_domain=?, token_encrypted=?, status=?, artifact_id=?,
			ttl_seconds=?, expires_at=?, updated_at=? WHERE id=?`,
			next.RunID, next.NodeID, next.ServerURL, next.ClientID, next.CorrelationDomain,
			next.TokenEncrypted, string(next.Status), next.ArtifactID, next.TTLSeconds,
			formatOptionalTime(next.ExpiresAt), formatTime(next.UpdatedAt), next.ID)
		return mapConstraintErr(err)
	})
}

func normalizeOASTInteractionForCreate(in domain.OASTInteraction, now time.Time) domain.OASTInteraction {
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	} else {
		in.CreatedAt = in.CreatedAt.UTC()
	}
	return in
}

func scanOASTInteraction(sc scanner) (domain.OASTInteraction, error) {
	var in domain.OASTInteraction
	var createdAt string
	if err := sc.Scan(&in.ID, &in.SessionID, &in.CorrelationID, &in.Protocol, &in.RemoteAddr,
		&in.RawArtifactID, &in.RawSHA256, &in.MatchedExperimentID, &createdAt); err != nil {
		return in, err
	}
	in.CreatedAt = parseTime(createdAt)
	return in, nil
}

// CreateOASTInteractionIfNew inserts an interaction once per
// (session_id, correlation_id, raw_sha256); duplicates return the existing row
// with created=false.
func (s *Store) CreateOASTInteractionIfNew(ctx context.Context, interaction domain.OASTInteraction) (domain.OASTInteraction, bool, error) {
	interaction = normalizeOASTInteractionForCreate(interaction, s.nowUTC())
	if err := interaction.Validate(); err != nil {
		return domain.OASTInteraction{}, false, err
	}
	var result domain.OASTInteraction
	created := false
	err := s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		existing, err := scanOASTInteraction(conn.QueryRowContext(ctx,
			`SELECT `+oastInteractionCols+` FROM oast_interactions
			 WHERE session_id=? AND correlation_id=? AND raw_sha256=?`,
			interaction.SessionID, interaction.CorrelationID, interaction.RawSHA256))
		if err == nil {
			result = existing
			created = false
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = conn.ExecContext(ctx, `INSERT INTO oast_interactions (`+oastInteractionCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
			interaction.ID, interaction.SessionID, interaction.CorrelationID, interaction.Protocol,
			interaction.RemoteAddr, interaction.RawArtifactID, interaction.RawSHA256,
			interaction.MatchedExperimentID, formatTime(interaction.CreatedAt))
		if err != nil {
			mapped := mapConstraintErr(err)
			if errors.Is(mapped, ErrConflict) {
				existing, qerr := scanOASTInteraction(conn.QueryRowContext(ctx,
					`SELECT `+oastInteractionCols+` FROM oast_interactions
					 WHERE session_id=? AND correlation_id=? AND raw_sha256=?`,
					interaction.SessionID, interaction.CorrelationID, interaction.RawSHA256))
				if qerr == nil {
					result = existing
					created = false
					return nil
				}
			}
			return mapped
		}
		result = interaction
		created = true
		return nil
	})
	if err != nil {
		return domain.OASTInteraction{}, false, err
	}
	return result, created, nil
}

func (s *Store) listOASTInteractions(ctx context.Context, where, arg string) ([]domain.OASTInteraction, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+oastInteractionCols+` FROM oast_interactions WHERE `+where+` ORDER BY created_at, id`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.OASTInteraction{}
	for rows.Next() {
		in, err := scanOASTInteraction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

func (s *Store) ListOASTInteractionsBySession(ctx context.Context, sessionID string) ([]domain.OASTInteraction, error) {
	return s.listOASTInteractions(ctx, "session_id=?", sessionID)
}

func (s *Store) ListOASTInteractionsByCorrelation(ctx context.Context, correlationID string) ([]domain.OASTInteraction, error) {
	return s.listOASTInteractions(ctx, "correlation_id=?", correlationID)
}
