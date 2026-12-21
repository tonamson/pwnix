package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/labrunner"
	"pwnix/internal/store"
)

type legacyLabServiceRow struct {
	ID, EngagementID, RunID, NodeID, ServiceName, ImageRef, Status, Health, CleanupState string
	ContainerID, NetworkName, ApprovalID, MetadataJSON                                   string
	ExpiresAt, CreatedAt, UpdatedAt, StoppedAt                                           string
}

// AdaptLegacyLabServices maps M7 lab_services rows not yet present in
// lab_service_migrations into U1 sessions (status cleaned), stops any active
// legacy container through the runner once, copies bounded redacted legacy
// actions into session_actions and records a migration marker transactionally
// per legacy row. A second run is idempotent; after markers exist legacy M7
// labservice writes fail closed with store.ErrLegacyLabServiceRetired.
func (m *Manager) AdaptLegacyLabServices(ctx context.Context) (int, error) {
	if m == nil || m.Store == nil {
		return 0, errors.New("services: store is not configured")
	}
	rows, err := m.Store.DB().QueryContext(ctx, `SELECT id, engagement_id, run_id, node_id, service_name, image_ref, status, health, cleanup_state, container_id, network_name, approval_id, metadata_json, expires_at, created_at, updated_at, stopped_at FROM lab_services ORDER BY created_at, id`)
	if err != nil {
		return 0, fmt.Errorf("services: list legacy lab services: %w", err)
	}
	var legacy []legacyLabServiceRow
	for rows.Next() {
		var r legacyLabServiceRow
		if err := rows.Scan(&r.ID, &r.EngagementID, &r.RunID, &r.NodeID, &r.ServiceName, &r.ImageRef,
			&r.Status, &r.Health, &r.CleanupState, &r.ContainerID, &r.NetworkName, &r.ApprovalID,
			&r.MetadataJSON, &r.ExpiresAt, &r.CreatedAt, &r.UpdatedAt, &r.StoppedAt); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("services: scan legacy lab service: %w", err)
		}
		legacy = append(legacy, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	mapped := 0
	for _, row := range legacy {
		if _, err := m.Store.GetLabServiceMigration(ctx, row.ID); err == nil {
			continue // already migrated (idempotent)
		} else if !errors.Is(err, store.ErrNotFound) {
			return mapped, err
		}
		if row.Status == "creating" || row.Status == "running" || row.Status == "stopping" {
			if strings.TrimSpace(row.ContainerID) != "" {
				if m.Runner == nil {
					return mapped, fmt.Errorf("services: legacy lab service %s is active and no runner is configured: %w", row.ID, store.ErrLegacyLabServiceRetired)
				}
				_ = m.Runner.StopContainer(ctx, row.ContainerID, 10*time.Second)
				if err := m.Runner.RemoveContainer(ctx, row.ContainerID, true); err != nil && !errors.Is(err, labrunner.ErrContainerNotFound) {
					return mapped, fmt.Errorf("services: stop legacy lab service container %s: %w", row.ContainerID, err)
				}
			}
		}
		sessionID := uuid.NewString()
		now := m.now()
		meta := map[string]any{
			"service_profile":       row.ServiceName,
			"legacy_lab_service_id": row.ID,
			"legacy_status":         row.Status,
			"legacy_health":         row.Health,
			"legacy_cleanup_state":  row.CleanupState,
			"secret_refs":           []string{},
		}
		metaJSON, _ := jsonMarshalCanonical(meta)
		kind := sessionKindForLegacyService(row.ServiceName)
		created := parseLegacyTime(row.CreatedAt, now)
		updated := parseLegacyTime(row.UpdatedAt, now)
		stopped := parseLegacyTime(row.StoppedAt, now)
		if stopped.IsZero() {
			stopped = now
		}
		expires := parseLegacyTime(row.ExpiresAt, time.Time{})
		sess := domain.Session{
			ID: sessionID, EngagementID: row.EngagementID, RunID: row.RunID, NodeID: row.NodeID,
			Provider: domain.SessionProviderDind, Kind: kind, Status: domain.SessionStatusCleaned,
			NetworkID: row.NetworkName, SegmentID: "", ImageRef: row.ImageRef,
			ContainerID: row.ContainerID, ExpiresAt: expires, CleanupSpecJSON: `{"remove":true}`,
			MetadataJSON: metaJSON, CreatedAt: created, UpdatedAt: updated, StoppedAt: stopped,
		}
		if strings.TrimSpace(sess.ImageRef) == "" {
			sess.ImageRef = "pwnix-lab-sliver:local"
		}
		if err := sess.Validate(); err != nil {
			return mapped, fmt.Errorf("services: migrated legacy lab service %s invalid: %w", row.ID, err)
		}
		// Copy bounded redacted legacy actions.
		type legacyAction struct {
			ID, Action, InputJSON, Status, ApprovalID, OutputArtifactID, Error, CreatedAt, EndedAt string
		}
		var actions []legacyAction
		arows, aerr := m.Store.DB().QueryContext(ctx, `SELECT id, action, input_json, status, approval_id, output_artifact_id, error, created_at, ended_at FROM lab_service_actions WHERE service_id=? ORDER BY created_at, id`, row.ID)
		if aerr != nil {
			return mapped, fmt.Errorf("services: list legacy actions for %s: %w", row.ID, aerr)
		}
		for arows.Next() {
			var a legacyAction
			if err := arows.Scan(&a.ID, &a.Action, &a.InputJSON, &a.Status, &a.ApprovalID, &a.OutputArtifactID, &a.Error, &a.CreatedAt, &a.EndedAt); err != nil {
				_ = arows.Close()
				return mapped, err
			}
			actions = append(actions, a)
		}
		if err := arows.Err(); err != nil {
			_ = arows.Close()
			return mapped, err
		}
		if err := arows.Close(); err != nil {
			return mapped, err
		}
		red := m.redactor()
		err = m.Store.WithImmediateTx(ctx, func(conn *sql.Conn) error {
			// Re-check marker inside tx (idempotent under concurrency).
			var exists int
			if err := conn.QueryRowContext(ctx, `SELECT 1 FROM lab_service_migrations WHERE legacy_service_id=?`, row.ID).Scan(&exists); err == nil {
				return nil
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if _, err := conn.ExecContext(ctx, `INSERT INTO sessions (id, engagement_id, run_id, node_id, provider, kind, status, network_id, segment_id, image_ref, container_id, vm_id, expires_at, cleanup_spec_json, metadata_json, logs_artifact_id, created_at, updated_at, stopped_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				sess.ID, sess.EngagementID, sess.RunID, sess.NodeID, string(sess.Provider), string(sess.Kind), string(sess.Status),
				sess.NetworkID, sess.SegmentID, sess.ImageRef, sess.ContainerID, sess.VMID,
				formatLegacyOptionalTime(sess.ExpiresAt), sess.CleanupSpecJSON, sess.MetadataJSON, sess.LogsArtifactID,
				formatLegacyTime(sess.CreatedAt), formatLegacyTime(sess.UpdatedAt), formatLegacyTime(sess.StoppedAt)); err != nil {
				return err
			}
			for _, a := range actions {
				actionStatus := domain.SessionActionDone
				switch a.Status {
				case "failed":
					actionStatus = domain.SessionActionFailed
				case "denied":
					actionStatus = domain.SessionActionDenied
				}
				input := strings.TrimSpace(a.InputJSON)
				if input == "" || len(input) > 64*1024 || !jsonValidObject(input) {
					input = "{}"
				}
				input = red.RedactString(input)
				errMsg := a.Error
				if len(errMsg) > 1000 {
					errMsg = errMsg[:1000]
				}
				errMsg = red.RedactString(errMsg)
				actionName := a.Action
				if actionName == "" {
					actionName = "legacy"
				}
				createdAt := parseLegacyTime(a.CreatedAt, now)
				endedAt := parseLegacyTime(a.EndedAt, time.Time{})
				if endedAt.IsZero() {
					endedAt = createdAt
				}
				if _, err := conn.ExecContext(ctx, `INSERT INTO session_actions (id, session_id, run_id, node_id, approval_id, action, input_json, output_artifact_id, status, error, started_at, ended_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
					uuid.NewString(), sess.ID, sess.RunID, sess.NodeID, a.ApprovalID, actionName, input,
					a.OutputArtifactID, string(actionStatus), errMsg, formatLegacyOptionalTime(createdAt), formatLegacyOptionalTime(endedAt), formatLegacyTime(createdAt)); err != nil {
					return err
				}
			}
			if row.Status == "creating" || row.Status == "running" || row.Status == "stopping" {
				if _, err := conn.ExecContext(ctx, `UPDATE lab_services SET status='cleaned', health='unknown', cleanup_state='done', last_error='', stopped_at=?, updated_at=? WHERE id=?`,
					formatLegacyTime(now), formatLegacyTime(now), row.ID); err != nil {
					return err
				}
			}
			_, err := conn.ExecContext(ctx, `INSERT INTO lab_service_migrations (legacy_service_id, session_id, outcome, migrated_at) VALUES (?,?,?,?)`,
				row.ID, sess.ID, "mapped", formatLegacyTime(now))
			return err
		})
		if err != nil {
			return mapped, fmt.Errorf("services: map legacy lab service %s: %w", row.ID, err)
		}
		mapped++
	}
	// Always record the global retirement marker, even when there were zero
	// legacy rows, so legacy M7 labservice writes are permanently retired.
	if _, err := m.Store.DB().ExecContext(ctx, `INSERT INTO lab_service_migrations (legacy_service_id, session_id, outcome, migrated_at) VALUES ('__services_manager_retired__','','complete',?) ON CONFLICT(legacy_service_id) DO UPDATE SET outcome=excluded.outcome, migrated_at=excluded.migrated_at`, formatLegacyTime(m.now())); err != nil {
		return mapped, fmt.Errorf("services: record global legacy retirement marker: %w", err)
	}
	return mapped, nil
}

func jsonMarshalCanonical(v any) (string, error) {
	b, err := jsonMarshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func sessionKindForLegacyService(name string) domain.SessionKind {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "sliver", "caldera", "metasploit", "mythic", "empire":
		return domain.SessionKindC2
	case "chisel", "ligolo-ng":
		return domain.SessionKindPivot
	default:
		return domain.SessionKindService
	}
}

func parseLegacyTime(raw string, fallback time.Time) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	for _, layout := range []string{"2006-01-02T15:04:05.000000000Z", time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return fallback
}

func formatLegacyTime(t time.Time) string {
	if t.IsZero() {
		return time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
	}
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func formatLegacyOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func jsonValidObject(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	return trimmed != "" && strings.HasPrefix(trimmed, "{") && jsonValid([]byte(trimmed))
}
