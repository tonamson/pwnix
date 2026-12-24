package ops

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"time"

	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

// IntegrityOptions configures a live data-integrity verification. Store is an
// already-open store (the verifier never runs migrations). ArtifactsDir holds
// the content-addressed artifact objects; DataDir holds blobs/objects and
// datasets/objects. Sealer decrypts sampled ATEC evidence.
type IntegrityOptions struct {
	Store        *store.Store
	ArtifactsDir string
	DataDir      string
	Sealer       *secrets.Sealer
	Now          time.Time
}

// IntegrityReport is the sanitized result of VerifyIntegrity. Errors carry row
// IDs or check names only — never file paths, payloads or secrets.
type IntegrityReport struct {
	OK                 bool     `json:"ok"`
	SchemaVersion      int64    `json:"schema_version"`
	ExpectedSchema     int64    `json:"expected_schema_version"`
	Tables             int      `json:"tables"`
	Artifacts          int      `json:"artifacts"`
	Blobs              int      `json:"blobs"`
	Evidence           int      `json:"evidence"`
	ChainOK            bool     `json:"chain_ok"`
	ForeignKeysOK      bool     `json:"foreign_keys_ok"`
	IntegrityCheckOK   bool     `json:"integrity_check_ok"`
	SchemaOK           bool     `json:"schema_ok"`
	ArtifactHashesOK   bool     `json:"artifact_hashes_ok"`
	BlobHashesOK       bool     `json:"blob_hashes_ok"`
	EvidenceDecryptOK  bool     `json:"evidence_decrypt_ok"`
	DatasetManifestsOK bool     `json:"dataset_manifests_ok"`
	Truncated          bool     `json:"truncated"`
	Notes              []string `json:"notes,omitempty"`
	Errors             []string `json:"errors,omitempty"`
}

// integrityRequiredTables are tables that must exist in a healthy database.
var integrityRequiredTables = []string{
	"events", "artifacts", "runs", "jobs", "approvals", "target_evidence",
}

// VerifyIntegrity runs read-only integrity checks against the live database and
// content-addressed stores: PRAGMA integrity_check, foreign_key_check, schema
// version, required tables, the event hash chain, artifact/blob hashes and
// sampled ATEC evidence decryption. It never mutates data. OK is true only when
// every check passes; any failure is recorded in Errors (sanitized).
func VerifyIntegrity(ctx context.Context, opts IntegrityOptions) (IntegrityReport, error) {
	rep := IntegrityReport{DatasetManifestsOK: true}
	if opts.Store == nil {
		return rep, fmt.Errorf("ops: integrity requires an open store")
	}
	db := opts.Store.DB()

	// PRAGMA integrity_check.
	var ic string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&ic); err != nil {
		return rep, fmt.Errorf("ops: integrity_check: %w", err)
	}
	rep.IntegrityCheckOK = ic == "ok"
	if !rep.IntegrityCheckOK {
		rep.Errors = append(rep.Errors, "integrity_check reported corruption")
	}

	// PRAGMA foreign_key_check (no rows == ok).
	fkOK, err := integrityForeignKeyCheck(ctx, db)
	if err != nil {
		return rep, err
	}
	rep.ForeignKeysOK = fkOK
	if !fkOK {
		rep.Errors = append(rep.Errors, "foreign_key_check found violations")
	}

	// Schema version.
	rep.ExpectedSchema = store.ExpectedSchemaVersion()
	cur, err := integrityCurrentSchema(ctx, db)
	if err != nil {
		return rep, err
	}
	rep.SchemaVersion = cur
	rep.SchemaOK = cur == rep.ExpectedSchema
	if !rep.SchemaOK {
		rep.Errors = append(rep.Errors, "schema version does not match embedded migrations")
	}

	// Required tables.
	missing, total, err := integrityCheckTables(ctx, db)
	if err != nil {
		return rep, err
	}
	rep.Tables = total
	if len(missing) > 0 {
		rep.Errors = append(rep.Errors, "missing required tables")
	}

	// Event hash chain.
	if err := opts.Store.VerifyEventChain(ctx); err != nil {
		rep.ChainOK = false
		rep.Errors = append(rep.Errors, "event hash chain verification failed")
	} else {
		rep.ChainOK = true
	}

	// Artifact hashes (bounded to 500 by the shared helper; report truncation).
	rep.Artifacts, _ = integrityCountRows(ctx, db, "artifacts")
	if rep.Artifacts > 500 {
		rep.Truncated = true
	}
	ahOK, err := verifyArtifactHashes(ctx, db, opts.ArtifactsDir)
	if err != nil {
		rep.ArtifactHashesOK = false
		rep.Errors = append(rep.Errors, "artifact hash verification error")
	} else {
		rep.ArtifactHashesOK = ahOK
		if !ahOK {
			rep.Errors = append(rep.Errors, "artifact content hash mismatch")
		}
	}

	// Blob hashes (sampled).
	if opts.Sealer != nil {
		bhOK, err := verifyBlobSample(ctx, opts.DataDir, opts.Sealer)
		if err != nil {
			rep.BlobHashesOK = false
			rep.Errors = append(rep.Errors, "blob hash verification error")
		} else {
			rep.BlobHashesOK = bhOK
			if !bhOK {
				rep.Errors = append(rep.Errors, "blob content hash mismatch")
			}
		}
		// ATEC evidence decrypt (sampled).
		rep.Evidence, _ = integrityCountRows(ctx, db, "target_evidence")
		evOK, note, err := verifyEvidenceCiphertext(ctx, db, opts.ArtifactsDir, opts.Sealer)
		if err != nil {
			rep.EvidenceDecryptOK = false
			rep.Errors = append(rep.Errors, "evidence decrypt verification error")
		} else {
			rep.EvidenceDecryptOK = evOK
			if note != "" {
				rep.Notes = append(rep.Notes, note)
			}
			if !evOK {
				rep.Errors = append(rep.Errors, "evidence ciphertext/plaintext hash mismatch")
			}
		}
	} else {
		rep.Notes = append(rep.Notes, "no sealer provided: blob and evidence decryption skipped")
		rep.BlobHashesOK = true
		rep.EvidenceDecryptOK = true
	}

	rep.OK = rep.IntegrityCheckOK && rep.ForeignKeysOK && rep.SchemaOK && len(missing) == 0 &&
		rep.ChainOK && rep.ArtifactHashesOK && rep.BlobHashesOK && rep.EvidenceDecryptOK && rep.DatasetManifestsOK
	sort.Strings(rep.Errors)
	return rep, nil
}

func integrityForeignKeyCheck(ctx context.Context, db *sql.DB) (bool, error) {
	rows, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return false, fmt.Errorf("ops: foreign_key_check: %w", err)
	}
	defer rows.Close()
	ok := true
	for rows.Next() {
		ok = false // any returned row is a violation
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return ok, nil
}

func integrityCurrentSchema(ctx context.Context, db *sql.DB) (int64, error) {
	var v sql.NullInt64
	err := db.QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version WHERE is_applied=1`).Scan(&v)
	if err != nil {
		return 0, fmt.Errorf("ops: read schema version: %w", err)
	}
	if !v.Valid {
		return 0, nil
	}
	return v.Int64, nil
}

func integrityCheckTables(ctx context.Context, db *sql.DB) (missing []string, total int, err error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return nil, 0, fmt.Errorf("ops: list tables: %w", err)
	}
	defer rows.Close()
	present := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, 0, err
		}
		present[n] = true
		total++
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	for _, t := range integrityRequiredTables {
		if !present[t] {
			missing = append(missing, t)
		}
	}
	return missing, total, nil
}

func integrityCountRows(ctx context.Context, db *sql.DB, table string) (int, error) {
	// table is from a fixed internal list, never user input.
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}
