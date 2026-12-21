package cloudbroker

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const legacyCloudTimeLayout = "2006-01-02T15:04:05.000000000Z"

// LegacyMigrationResult summarizes one idempotent M7 cloud credential
// migration run.
type LegacyMigrationResult struct {
	AlreadyMigrated     bool `json:"already_migrated"`
	LegacyTablesAbsent  bool `json:"legacy_tables_absent"`
	MigratedAccounts    int  `json:"migrated_accounts"`
	MigratedCredentials int  `json:"migrated_credentials"`
	MigratedUses        int  `json:"migrated_uses"`
}

func legacyTableExists(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, name string) (bool, error) {
	var one int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func parseLegacyCloudTime(raw string, fallback time.Time) time.Time {
	if t, err := time.Parse(legacyCloudTimeLayout, strings.TrimSpace(raw)); err == nil && !t.IsZero() {
		return t.UTC()
	}
	return fallback.UTC()
}

// MigrateLegacyCloudCredentials migrates M7 sealed cloud accounts/credentials
// and uses into U1 vault credentials (kind cloud) + cloud_account_scopes +
// secret_uses in one immediate SQLite transaction, inserting the
// cloud_legacy_migration singleton marker. Re-running is idempotent. If the
// legacy tables are absent (fresh deviated environment) it records a zero-count
// marker and logs legacy_cloud_tables_absent. Any error rolls back completely
// and leaves the marker absent.
func (b *Broker) MigrateLegacyCloudCredentials(ctx context.Context) (*LegacyMigrationResult, error) {
	if b == nil || b.Store == nil {
		return nil, errors.New("cloud broker store is not configured")
	}
	if b.Vault == nil {
		return nil, errors.New("vault is not configured for cloud migration")
	}
	if b.Vault.Sealer != nil {
		return MigrateLegacyCloudCredentials(ctx, b.Store, b.Vault, b.Vault.Sealer)
	}
	return MigrateLegacyCloudCredentials(ctx, b.Store, b.Vault, b.Sealer)
}

// MigrateLegacyCloudCredentials is the package-level migration entry point
// used at rtw startup before the broker serves requests.
func MigrateLegacyCloudCredentials(ctx context.Context, st *store.Store, vaultSvc *vault.Service, sealer *secrets.Sealer) (*LegacyMigrationResult, error) {
	if st == nil {
		return nil, errors.New("cloud migration store is not configured")
	}
	if vaultSvc == nil {
		return nil, errors.New("cloud migration vault is not configured")
	}
	if sealer == nil {
		sealer = vaultSvc.Sealer
	}
	if sealer == nil {
		return nil, errors.New("cloud migration sealer is not configured")
	}
	if migrated, err := st.IsCloudLegacyMigrated(ctx); err != nil {
		return nil, fmt.Errorf("cloud migration: read marker: %w", err)
	} else if migrated {
		m, mErr := st.GetCloudLegacyMigration(ctx)
		res := &LegacyMigrationResult{AlreadyMigrated: true}
		if mErr == nil && m != nil {
			res.MigratedAccounts = m.MigratedAccounts
			res.MigratedCredentials = m.MigratedCredentials
			res.MigratedUses = m.MigratedUses
		}
		return res, nil
	}
	result := &LegacyMigrationResult{}
	err := st.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		// Re-check marker inside the transaction for concurrent startup safety.
		var one int
		err := conn.QueryRowContext(ctx, `SELECT 1 FROM cloud_legacy_migration WHERE id=1`).Scan(&one)
		if err == nil {
			result.AlreadyMigrated = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("cloud migration: check marker: %w", err)
		}
		hasAccounts, err := legacyTableExists(ctx, conn, "cloud_accounts")
		if err != nil {
			return fmt.Errorf("cloud migration: inspect legacy tables: %w", err)
		}
		hasCreds, err := legacyTableExists(ctx, conn, "cloud_credentials")
		if err != nil {
			return fmt.Errorf("cloud migration: inspect legacy tables: %w", err)
		}
		hasUses, err := legacyTableExists(ctx, conn, "cloud_credential_uses")
		if err != nil {
			return fmt.Errorf("cloud migration: inspect legacy tables: %w", err)
		}
		now := time.Now().UTC()
		if !hasAccounts && !hasCreds && !hasUses {
			result.LegacyTablesAbsent = true
			slog.Info("legacy_cloud_tables_absent", "reason", "m7 cloud tables absent; recording empty migration marker")
			return insertLegacyMigrationMarker(ctx, conn, now, 0, 0, 0)
		}
		if !hasAccounts || !hasCreds || !hasUses {
			return errors.New("cloud migration: legacy cloud tables are incomplete")
		}

		type legacyAccount struct {
			ID, EngagementID, Provider, AccountID, DisplayName, RegionsJSON, LabelsJSON string
			Enabled                                                                     bool
			CreatedAt, UpdatedAt                                                        time.Time
		}
		accounts := map[string]legacyAccount{}
		rows, err := conn.QueryContext(ctx, `SELECT id, engagement_id, provider, account_id, display_name, regions_json, labels_json, enabled, created_at, updated_at FROM cloud_accounts ORDER BY created_at, id`)
		if err != nil {
			return fmt.Errorf("cloud migration: read cloud_accounts: %w", err)
		}
		for rows.Next() {
			var a legacyAccount
			var enabled int
			var createdAt, updatedAt string
			if err := rows.Scan(&a.ID, &a.EngagementID, &a.Provider, &a.AccountID, &a.DisplayName, &a.RegionsJSON, &a.LabelsJSON, &enabled, &createdAt, &updatedAt); err != nil {
				rows.Close()
				return fmt.Errorf("cloud migration: scan cloud_accounts: %w", err)
			}
			a.Enabled = enabled != 0
			a.CreatedAt = parseLegacyCloudTime(createdAt, now)
			a.UpdatedAt = parseLegacyCloudTime(updatedAt, now)
			accounts[a.ID] = a
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("cloud migration: read cloud_accounts: %w", err)
		}
		rows.Close()
		result.MigratedAccounts = len(accounts)

		type legacyCred struct {
			ID, EngagementID, CloudAccountID, Provider, Label, CredentialType string
			SecretEncrypted                                                   []byte
			MetadataJSON, Status, CreatedAt, UpdatedAt, RevokedAt             string
		}
		creds := []legacyCred{}
		crows, err := conn.QueryContext(ctx, `SELECT id, engagement_id, cloud_account_id, provider, label, credential_type, secret_encrypted, metadata_json, status, created_at, updated_at, revoked_at FROM cloud_credentials ORDER BY created_at, id`)
		if err != nil {
			return fmt.Errorf("cloud migration: read cloud_credentials: %w", err)
		}
		for crows.Next() {
			var c legacyCred
			if err := crows.Scan(&c.ID, &c.EngagementID, &c.CloudAccountID, &c.Provider, &c.Label, &c.CredentialType, &c.SecretEncrypted, &c.MetadataJSON, &c.Status, &c.CreatedAt, &c.UpdatedAt, &c.RevokedAt); err != nil {
				crows.Close()
				return fmt.Errorf("cloud migration: scan cloud_credentials: %w", err)
			}
			creds = append(creds, c)
		}
		if err := crows.Err(); err != nil {
			crows.Close()
			return fmt.Errorf("cloud migration: read cloud_credentials: %w", err)
		}
		crows.Close()

		migratedByLegacy := map[string]string{}
		for _, c := range creds {
			if c.Status != string(domain.CloudCredentialStatusActive) || strings.TrimSpace(c.RevokedAt) != "" {
				continue
			}
			acct, ok := accounts[c.CloudAccountID]
			if !ok {
				return fmt.Errorf("cloud migration: legacy credential %s references missing account", c.ID)
			}
			if acct.EngagementID != c.EngagementID || acct.Provider != c.Provider {
				return fmt.Errorf("cloud migration: legacy credential %s account mismatch", c.ID)
			}
			if !domain.CloudProvider(c.Provider).Valid() {
				return fmt.Errorf("cloud migration: legacy credential %s provider invalid", c.ID)
			}
			// Unique legacy ID guard: if a prior partial run somehow left a
			// scope row (marker absent), fail closed instead of duplicating.
			var existing int
			err := conn.QueryRowContext(ctx, `SELECT 1 FROM cloud_account_scopes WHERE legacy_cloud_credential_id=? LIMIT 1`, c.ID).Scan(&existing)
			if err == nil {
				return fmt.Errorf("cloud migration: duplicate legacy credential mapping")
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("cloud migration: check legacy credential mapping: %w", err)
			}
			plaintext, oerr := sealer.Open(c.SecretEncrypted)
			if oerr != nil || len(plaintext) == 0 {
				return fmt.Errorf("cloud migration: cannot decrypt legacy credential %s", c.ID)
			}
			if _, perr := parseCredentialSecret(domain.CloudProvider(c.Provider), c.CredentialType, plaintext); perr != nil {
				zeroBytes(plaintext)
				return fmt.Errorf("cloud migration: legacy credential %s secret invalid", c.ID)
			}
			regions := []string{}
			if strings.TrimSpace(acct.RegionsJSON) != "" {
				if err := json.Unmarshal([]byte(acct.RegionsJSON), &regions); err != nil {
					zeroBytes(plaintext)
					return fmt.Errorf("cloud migration: legacy account regions invalid")
				}
			}
			projects := []string{}
			scopes := []string{}
			readOnly := true
			version := "1"
			meta := map[string]any{
				"provider":                   c.Provider,
				"account_id":                 acct.AccountID,
				"regions":                    regions,
				"projects":                   projects,
				"scopes":                     scopes,
				"read_only":                  readOnly,
				"credential_type":            c.CredentialType,
				"label":                      c.Label,
				"version":                    version,
				"legacy_cloud_account_id":    c.CloudAccountID,
				"legacy_cloud_credential_id": c.ID,
			}
			metaJSON, merr := json.Marshal(meta)
			if merr != nil {
				zeroBytes(plaintext)
				return fmt.Errorf("cloud migration: encode metadata: %w", merr)
			}
			credCreated := parseLegacyCloudTime(c.CreatedAt, now)
			credUpdated := parseLegacyCloudTime(c.UpdatedAt, now)
			migrated, aerr := vaultSvc.AddCredentialTx(ctx, conn, vault.AddCredentialInput{
				EngagementID: c.EngagementID,
				Kind:         domain.CredentialCloud,
				Principal:    c.Label,
				Target:       acct.AccountID,
				Secret:       plaintext,
				MetadataJSON: string(metaJSON),
				Confidence:   1,
			})
			zeroBytes(plaintext)
			if aerr != nil {
				return fmt.Errorf("cloud migration: add vault credential failed: %w", aerr)
			}
			// Preserve legacy timestamps when available.
			if !credCreated.IsZero() || !credUpdated.IsZero() {
				_, _ = conn.ExecContext(ctx, `UPDATE credentials SET created_at=?, updated_at=? WHERE id=?`,
					credCreated.UTC().Format(legacyCloudTimeLayout), credUpdated.UTC().Format(legacyCloudTimeLayout), migrated.ID)
			}
			regionsJSON, _ := json.Marshal(regions)
			projectsJSON, _ := json.Marshal(projects)
			scopesJSON, _ := json.Marshal(scopes)
			_, err = conn.ExecContext(ctx, `INSERT INTO cloud_account_scopes
				(credential_ref, engagement_id, provider, account_id, regions_json, projects_json, scopes_json, read_only, legacy_cloud_account_id, legacy_cloud_credential_id, created_at, updated_at)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
				migrated.ID, c.EngagementID, acct.Provider, acct.AccountID, string(regionsJSON), string(projectsJSON), string(scopesJSON),
				boolIntSQL(readOnly), c.CloudAccountID, c.ID,
				credCreated.UTC().Format(legacyCloudTimeLayout), credUpdated.UTC().Format(legacyCloudTimeLayout))
			if err != nil {
				return fmt.Errorf("cloud migration: insert cloud_account_scopes: %w", err)
			}
			migratedByLegacy[c.ID] = migrated.ID
			result.MigratedCredentials++
		}

		// Copy legacy credential uses into U1 secret_uses for migrated creds.
		urows, err := conn.QueryContext(ctx, `SELECT id, credential_id, engagement_id, cloud_account_id, run_id, tool_invocation_id, purpose, used_at FROM cloud_credential_uses ORDER BY used_at, id`)
		if err != nil {
			return fmt.Errorf("cloud migration: read cloud_credential_uses: %w", err)
		}
		type useRow struct {
			ID, CredentialID, EngagementID, CloudAccountID, RunID, ToolInvocationID, Purpose, UsedAt string
		}
		uses := []useRow{}
		for urows.Next() {
			var u useRow
			if err := urows.Scan(&u.ID, &u.CredentialID, &u.EngagementID, &u.CloudAccountID, &u.RunID, &u.ToolInvocationID, &u.Purpose, &u.UsedAt); err != nil {
				urows.Close()
				return fmt.Errorf("cloud migration: scan cloud_credential_uses: %w", err)
			}
			uses = append(uses, u)
		}
		if err := urows.Err(); err != nil {
			urows.Close()
			return fmt.Errorf("cloud migration: read cloud_credential_uses: %w", err)
		}
		urows.Close()
		for _, u := range uses {
			newCredID, ok := migratedByLegacy[u.CredentialID]
			if !ok {
				continue
			}
			purpose := "legacy:" + strings.TrimSpace(u.Purpose)
			if len(purpose) > 1024 {
				purpose = purpose[:1024]
			}
			usedAt := parseLegacyCloudTime(u.UsedAt, now)
			_, err := conn.ExecContext(ctx, `INSERT INTO secret_uses
				(id, credential_id, engagement_id, run_id, node_id, session_id, invocation_id, purpose, used_at)
				VALUES (?,?,?,?,?,?,?,?,?)`,
				"legacy-use-"+u.ID, newCredID, u.EngagementID, u.RunID, "", "", u.ToolInvocationID, purpose, usedAt.UTC().Format(legacyCloudTimeLayout))
			if err != nil {
				return fmt.Errorf("cloud migration: insert secret_uses: %w", err)
			}
			result.MigratedUses++
		}
		return insertLegacyMigrationMarker(ctx, conn, now, result.MigratedAccounts, result.MigratedCredentials, result.MigratedUses)
	})
	if err != nil {
		return nil, fmt.Errorf("cloud migration: rollback: %w", err)
	}
	return result, nil
}

func boolIntSQL(v bool) int {
	if v {
		return 1
	}
	return 0
}

func insertLegacyMigrationMarker(ctx context.Context, conn *sql.Conn, now time.Time, accounts, creds, uses int) error {
	_, err := conn.ExecContext(ctx, `INSERT INTO cloud_legacy_migration (id, migrated_at, migrated_accounts, migrated_credentials, migrated_uses) VALUES (1,?,?,?,?)`,
		now.UTC().Format(legacyCloudTimeLayout), accounts, creds, uses)
	if err != nil {
		return fmt.Errorf("cloud migration: insert marker: %w", err)
	}
	return nil
}
