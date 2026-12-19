package store

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
)

var migrationFilenamePattern = regexp.MustCompile(`^([0-9]{5})_[A-Za-z0-9_]+\.sql$`)

// validateMigrationSequence fails closed unless the embedded migration set is
// exactly 1..N with no gaps, duplicates or malformed SQL filenames. The global
// assistant migration 00019 requires D1 00018 to be present first; a gap at 18
// (1..17 + 19) therefore aborts before goose can skip it.
func validateMigrationSequence(fsys fs.FS, dir string) error {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	versions := make([]int64, 0, len(entries))
	seen := make(map[int64]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		match := migrationFilenamePattern.FindStringSubmatch(name)
		if match == nil {
			if len(name) >= 4 && name[len(name)-4:] == ".sql" {
				return fmt.Errorf("migration %q does not match NNNNN_name.sql", name)
			}
			continue
		}
		var version int64
		if _, err := fmt.Sscanf(match[1], "%d", &version); err != nil {
			return fmt.Errorf("migration %q has an invalid version: %w", name, err)
		}
		if version <= 0 {
			return fmt.Errorf("migration %q has a non-positive version", name)
		}
		if previous, ok := seen[version]; ok {
			return fmt.Errorf("duplicate migration version %05d: %q and %q", version, previous, name)
		}
		seen[version] = name
		versions = append(versions, version)
	}
	if len(versions) == 0 {
		return fmt.Errorf("no migrations found in %s", dir)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })
	for i, version := range versions {
		want := int64(i + 1)
		if version != want {
			return fmt.Errorf("migration sequence gap: expected %05d, found %05d", want, version)
		}
	}
	if _, has19 := seen[19]; has19 {
		if _, has18 := seen[18]; !has18 {
			return fmt.Errorf("migration 00019 requires predecessor 00018")
		}
	}
	return nil
}

// verifyRequiredMigrationPredecessor reads goose_db_version and refuses a
// database where requiredVersion is recorded as applied without
// appliedVersion. The caller passes (19, 18) for the global assistant schema.
// When requiredVersion is not applied there is nothing to verify yet.
func verifyRequiredMigrationPredecessor(ctx context.Context, db *sql.DB, requiredVersion, appliedVersion int64) error {
	if requiredVersion <= 0 || appliedVersion <= 0 {
		return fmt.Errorf("migration predecessor versions must be positive")
	}
	if appliedVersion >= requiredVersion {
		return fmt.Errorf("migration predecessor %d must be older than required %d", appliedVersion, requiredVersion)
	}
	var requiredApplied, predecessorApplied int64
	err := db.QueryRowContext(ctx, `
		SELECT
		  COALESCE(SUM(CASE WHEN version_id=? AND is_applied=1 THEN 1 ELSE 0 END), 0),
		  COALESCE(SUM(CASE WHEN version_id=? AND is_applied=1 THEN 1 ELSE 0 END), 0)
		FROM goose_db_version`, requiredVersion, appliedVersion).Scan(&requiredApplied, &predecessorApplied)
	if err != nil {
		return fmt.Errorf("read goose_db_version: %w", err)
	}
	if requiredApplied == 0 {
		return nil
	}
	if predecessorApplied == 0 {
		return fmt.Errorf("migration %d is applied without required predecessor %d", requiredVersion, appliedVersion)
	}
	return nil
}
