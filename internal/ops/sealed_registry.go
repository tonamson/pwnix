package ops

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// SealedColumn names one database column whose BLOB value is sealed with the
// master key (secrets.Sealer). Rotation must re-encrypt every such column, so
// the registry below is the authoritative allowlist. A sealed-looking column
// that is not registered makes Rekey fail closed (see ScanUnregisteredSealedColumns).
type SealedColumn struct {
	Table  string
	Column string
	// IDColumn is the primary-key column used to address rows for update.
	IDColumn string
}

// sealedColumns is the authoritative list of master-key-sealed DB columns.
// Keep it in step with the schema: the contract test
// TestNoUnregisteredSealedColumns fails when a new *_encrypted BLOB column is
// added without an entry here.
var sealedColumns = []SealedColumn{
	{Table: "provider_profiles", Column: "api_key_encrypted", IDColumn: "id"},
	{Table: "provider_profiles", Column: "extra_headers_encrypted", IDColumn: "id"},
	{Table: "intel_providers", Column: "api_key_encrypted", IDColumn: "id"},
	{Table: "cloud_credentials", Column: "secret_encrypted", IDColumn: "id"},
	{Table: "credentials", Column: "secret_encrypted", IDColumn: "id"},
	{Table: "loot_items", Column: "secret_encrypted", IDColumn: "id"},
	{Table: "oast_sessions", Column: "token_encrypted", IDColumn: "id"},
	{Table: "notification_channels", Column: "bot_token_encrypted", IDColumn: "id"},
	{Table: "tor_settings", Column: "control_password_encrypted", IDColumn: "id"},
	{Table: "tor_settings", Column: "bridges_encrypted", IDColumn: "id"},
	{Table: "tor_profiles", Column: "socks_password_encrypted", IDColumn: "engagement_id"},
}

// SealedColumns returns a copy of the registered sealed columns.
func SealedColumns() []SealedColumn {
	out := make([]SealedColumn, len(sealedColumns))
	copy(out, sealedColumns)
	return out
}

func registeredColumnKey(table, column string) string {
	return strings.ToLower(table) + "." + strings.ToLower(column)
}

// ScanUnregisteredSealedColumns returns every live column whose name ends in
// "_encrypted" that is not in the registry. Rekey refuses to run when this is
// non-empty, so a newly added sealed column can never be silently left under
// the old key.
func ScanUnregisteredSealedColumns(ctx context.Context, db *sql.DB) ([]SealedColumn, error) {
	registered := map[string]bool{}
	for _, c := range sealedColumns {
		registered[registeredColumnKey(c.Table, c.Column)] = true
	}
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return nil, err
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, err
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	var unregistered []SealedColumn
	for _, table := range tables {
		cols, err := db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%q)", table))
		if err != nil {
			return nil, err
		}
		for cols.Next() {
			var cid int
			var name, ctype string
			var notnull, pk int
			var dflt sql.NullString
			if err := cols.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				cols.Close()
				return nil, err
			}
			if !strings.HasSuffix(strings.ToLower(name), "_encrypted") {
				continue
			}
			if registered[registeredColumnKey(table, name)] {
				continue
			}
			unregistered = append(unregistered, SealedColumn{Table: table, Column: name})
		}
		if err := cols.Err(); err != nil {
			cols.Close()
			return nil, err
		}
		cols.Close()
	}
	sort.Slice(unregistered, func(i, j int) bool {
		return registeredColumnKey(unregistered[i].Table, unregistered[i].Column) <
			registeredColumnKey(unregistered[j].Table, unregistered[j].Column)
	})
	return unregistered, nil
}
