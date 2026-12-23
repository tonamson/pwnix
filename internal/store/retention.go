package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"pwnix/internal/domain"
)

const (
	// RetentionPolicySettingKey stores the retention policy JSON record in the
	// generic settings table (no migration needed).
	RetentionPolicySettingKey = "retention_policy"
	// RetentionLastRunSettingKey stores the last retention report summary JSON.
	RetentionLastRunSettingKey = "retention_last_run"

	retentionDefaultUpdatedBy = "default"
	retentionDefaultActor     = "operator"
)

// RetentionPolicyRecord is the persisted retention policy plus its audit
// metadata. Policy fields are flattened on the wire when stored so the
// "retention_policy" setting remains directly readable as a policy object.
type RetentionPolicyRecord struct {
	Policy    domain.RetentionPolicy
	UpdatedAt string
	UpdatedBy string
}

// retentionPolicyWire is the settings-table JSON shape for retention_policy.
type retentionPolicyWire struct {
	domain.RetentionPolicy
	UpdatedAt string `json:"updated_at"`
	UpdatedBy string `json:"updated_by"`
}

// GetRetentionPolicy loads the stored policy or returns documented defaults
// when the setting is absent. Stored malformed/out-of-range policy values fail
// closed instead of silently guessing.
func (s *Store) GetRetentionPolicy(ctx context.Context) (RetentionPolicyRecord, error) {
	defaults := domain.DefaultRetentionPolicy()
	raw, err := s.GetSetting(ctx, RetentionPolicySettingKey)
	if errors.Is(err, ErrNotFound) {
		return RetentionPolicyRecord{Policy: defaults, UpdatedAt: "", UpdatedBy: retentionDefaultUpdatedBy}, nil
	}
	if err != nil {
		return RetentionPolicyRecord{}, err
	}
	var wire retentionPolicyWire
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return RetentionPolicyRecord{}, fmt.Errorf("store: decode retention policy setting: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		return RetentionPolicyRecord{}, errors.New("store: retention policy setting has trailing data")
	}
	if err := wire.Validate(); err != nil {
		return RetentionPolicyRecord{}, fmt.Errorf("store: invalid stored retention policy: %w", err)
	}
	updatedBy := strings.TrimSpace(wire.UpdatedBy)
	if updatedBy == "" {
		updatedBy = retentionDefaultActor
	}
	return RetentionPolicyRecord{
		Policy:    wire.RetentionPolicy,
		UpdatedAt: strings.TrimSpace(wire.UpdatedAt),
		UpdatedBy: updatedBy,
	}, nil
}

// PutRetentionPolicy validates and stores the full retention policy object
// with update metadata. The settings table is the only persistence used.
func (s *Store) PutRetentionPolicy(ctx context.Context, policy domain.RetentionPolicy, updatedAt time.Time, updatedBy string) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	updatedBy = strings.TrimSpace(updatedBy)
	if updatedBy == "" {
		updatedBy = retentionDefaultActor
	}
	wire := retentionPolicyWire{
		RetentionPolicy: policy,
		UpdatedAt:       formatTime(updatedAt.UTC()),
		UpdatedBy:       updatedBy,
	}
	raw, err := json.Marshal(wire)
	if err != nil {
		return fmt.Errorf("store: encode retention policy: %w", err)
	}
	return s.PutSetting(ctx, RetentionPolicySettingKey, string(raw), updatedAt.UTC())
}

// GetRetentionLastRun returns the raw stored last-run summary JSON. Missing
// rows return ErrNotFound.
func (s *Store) GetRetentionLastRun(ctx context.Context) (string, error) {
	raw, err := s.GetSetting(ctx, RetentionLastRunSettingKey)
	if errors.Is(err, ErrNotFound) {
		return "", ErrNotFound
	}
	return raw, err
}

// PutRetentionLastRun stores the sanitized retention report summary JSON.
func (s *Store) PutRetentionLastRun(ctx context.Context, raw string, updatedAt time.Time) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		return errors.New("store: retention last_run must be valid JSON")
	}
	return s.PutSetting(ctx, RetentionLastRunSettingKey, trimmed, updatedAt.UTC())
}

// ArtifactReferenceColumn describes one table/column that may hold an artifact
// ID, blob SHA or JSON reference list scanned before any artifact deletion.
type ArtifactReferenceColumn struct {
	Table  string `json:"table"`
	Column string `json:"column"`
	JSON   bool   `json:"json"`
}

// artifactReferenceRegistry is the explicit fail-closed reference registry
// across every present schema phase: M1-M5 KB/tooling, V2 U1 findings/vault/
// sessions/attack/cleanup, U2 playbooks/campaigns, U3 sessions/services,
// U4 reports/PoC packages, U5 research (source/fuzz/patch/OAST/experiments),
// U7 trajectory/knowledge/dataset metadata, U8 finding chains, M7 lab/cloud
// evidence, and the V4/V5 evidence/crypto tables. The schema-audit test
// enumerates real table columns and fails when a new artifact-bearing column
// is not represented here.
var artifactReferenceRegistry = []ArtifactReferenceColumn{
	// M2/M3 core tooling, case items and graph snapshots (including JSON refs).
	{Table: "tool_invocations", Column: "stdout_artifact_id"},
	{Table: "tool_invocations", Column: "stderr_artifact_id"},
	{Table: "tool_invocations", Column: "args_json", JSON: true},
	{Table: "case_items", Column: "artifact_refs_json", JSON: true},
	{Table: "graph_snapshots", Column: "artifact_id"},
	{Table: "asset_edges", Column: "evidence_ref"},

	// M4 KB tables.
	{Table: "kb_sources", Column: "artifact_id"},
	{Table: "kb_writeups", Column: "artifact_id"},
	{Table: "kb_pocs", Column: "artifact_id"},

	// V2 U1 vault, loot, sessions, findings, attack, cleanup and experiments.
	{Table: "credentials", Column: "provenance_artifact_id"},
	{Table: "credentials", Column: "metadata_json", JSON: true},
	{Table: "loot_items", Column: "artifact_id"},
	{Table: "loot_items", Column: "metadata_json", JSON: true},
	{Table: "sessions", Column: "logs_artifact_id"},
	{Table: "sessions", Column: "metadata_json", JSON: true},
	{Table: "sessions", Column: "cleanup_spec_json", JSON: true},
	{Table: "session_actions", Column: "output_artifact_id"},
	{Table: "session_actions", Column: "input_json", JSON: true},
	{Table: "findings", Column: "metadata_json", JSON: true},
	{Table: "findings", Column: "verification_record_json", JSON: true},
	{Table: "evidence", Column: "artifact_id"},
	{Table: "evidence", Column: "provenance_json", JSON: true},
	{Table: "pocs", Column: "script_artifact_id"},
	{Table: "pocs", Column: "readme_artifact_id"},
	{Table: "pocs", Column: "last_run_json", JSON: true},
	{Table: "attack_steps", Column: "evidence_ref_json", JSON: true},
	{Table: "cleanup_actions", Column: "result_artifact_id"},
	{Table: "cleanup_actions", Column: "command_json", JSON: true},
	{Table: "cleanup_actions", Column: "attestation_json", JSON: true},
	{Table: "persistence_items", Column: "artifact_id"},
	{Table: "experiments", Column: "setup_json", JSON: true},
	{Table: "experiments", Column: "result_json", JSON: true},
	{Table: "experiments", Column: "evidence_ids_json", JSON: true},
	{Table: "approvals", Column: "proposed_action_json", JSON: true},
	{Table: "checkpoints", Column: "state_json", JSON: true},

	// V3 campaigns and labs.
	{Table: "campaign_coverage_items", Column: "evidence_refs_json", JSON: true},
	{Table: "campaign_labs", Column: "source_artifact_id"},
	{Table: "campaign_labs", Column: "credentials_refs_json", JSON: true},
	{Table: "campaign_labs", Column: "runtime_refs_json", JSON: true},
	{Table: "campaign_labs", Column: "evidence_refs_json", JSON: true},

	// M7 lab services and cloud evidence metadata.
	{Table: "lab_service_actions", Column: "output_artifact_id"},
	{Table: "lab_services", Column: "metadata_json", JSON: true},
	{Table: "lab_services", Column: "cleanup_spec_json", JSON: true},

	// V4 mobile/desktop/game evidence and platform artifacts.
	{Table: "app_artifacts", Column: "artifact_id"},
	{Table: "app_artifacts", Column: "metadata_json", JSON: true},
	{Table: "rea_analyses", Column: "artifact_id"},
	{Table: "rea_analyses", Column: "evidence_artifact_id"},
	{Table: "platform_targets", Column: "artifact_id"},
	{Table: "mobile_app_authorizations", Column: "artifact_id"},
	{Table: "mitm_sessions", Column: "app_artifact_id"},
	{Table: "mitm_sessions", Column: "capture_artifact_id"},
	{Table: "target_evidence", Column: "artifact_id"},
	{Table: "target_evidence", Column: "source_ref"},
	{Table: "target_evidence", Column: "provenance_json", JSON: true},
	{Table: "evidence_exemptions", Column: "artifact_id"},
	{Table: "evidence_custody_entries", Column: "artifact_id"},
	{Table: "evidence_custody_entries", Column: "artifact_sha256"},
	{Table: "evidence_custody_entries", Column: "metadata_json", JSON: true},

	// V5 crypto evidence/proof rows.
	{Table: "crypto_proof_runs", Column: "source_ref"},
	{Table: "crypto_proof_runs", Column: "evidence_refs_json", JSON: true},
	{Table: "crypto_wallet_findings", Column: "artifact_id"},
	{Table: "crypto_wallet_findings", Column: "source_ref"},
	{Table: "crypto_asset_transfers", Column: "raw_signed_artifact_id"},

	// U4 reports, exports and PoC packages.
	{Table: "report_runs", Column: "artifact_id"},
	{Table: "report_exports", Column: "artifact_id"},
	{Table: "poc_packages", Column: "package_artifact_id"},

	// U5 research static/fuzz/patch/OAST and CVE auto evidence.
	{Table: "source_assets", Column: "artifact_id"},
	{Table: "source_assets", Column: "metadata_json", JSON: true},
	{Table: "source_files", Column: "artifact_id"},
	{Table: "source_findings", Column: "provenance_json", JSON: true},
	{Table: "source_deps", Column: "advisory_refs_json", JSON: true},
	{Table: "kb_ttps", Column: "detection_refs_json", JSON: true},
	{Table: "fuzz_campaigns", Column: "harness_artifact_id"},
	{Table: "fuzz_campaigns", Column: "corpus_artifact_id"},
	{Table: "fuzz_campaigns", Column: "budget_json", JSON: true},
	{Table: "fuzz_campaigns", Column: "coverage_json", JSON: true},
	{Table: "fuzz_crashes", Column: "crash_input_artifact_id"},
	{Table: "fuzz_crashes", Column: "minimized_input_artifact_id"},
	{Table: "fuzz_crashes", Column: "triage_json", JSON: true},
	{Table: "kb_patches", Column: "diff_artifact_id"},
	{Table: "kb_patches", Column: "provenance_json", JSON: true},
	{Table: "oast_sessions", Column: "artifact_id"},
	{Table: "oast_interactions", Column: "raw_artifact_id"},
	{Table: "cve_auto_evidence", Column: "artifact_id"},
	{Table: "cve_auto_evidence", Column: "provenance_json", JSON: true},

	// U7 trajectory capture, knowledge lake and dataset export metadata.
	{Table: "llm_calls", Column: "request_artifact_id"},
	{Table: "llm_calls", Column: "response_artifact_id"},
	{Table: "llm_calls", Column: "reasoning_artifact_id"},
	{Table: "trajectory_steps", Column: "content_artifact_id"},
	{Table: "trajectory_steps", Column: "reasoning_artifact_id"},
	{Table: "knowledge_items", Column: "content_artifact_id"},
	{Table: "dataset_exports", Column: "manifest_artifact_id"},

	// U8 finding chains/steps. Notification channels/tokens/deliveries/chains
	// themselves are never pruned; chain artifact references are preserved.
	{Table: "finding_chains", Column: "verification_artifact_id"},
	{Table: "finding_chains", Column: "verification_record_json", JSON: true},
	{Table: "finding_chain_steps", Column: "evidence_ref_json", JSON: true},
}

// ArtifactReferenceRegistry returns a copy of the explicit artifact-reference
// registry used by safe deletion and the schema-audit test.
func ArtifactReferenceRegistry() []ArtifactReferenceColumn {
	out := make([]ArtifactReferenceColumn, len(artifactReferenceRegistry))
	copy(out, artifactReferenceRegistry)
	return out
}

var (
	artifactRefQueryOnce sync.Once
	artifactRefQuery     string
)

func artifactReferenceQuery() string {
	artifactRefQueryOnce.Do(func() {
		conds := make([]string, 0, len(artifactReferenceRegistry))
		for _, ref := range artifactReferenceRegistry {
			table := ref.Table
			col := ref.Column
			if ref.JSON {
				conds = append(conds, fmt.Sprintf(
					`EXISTS(SELECT 1 FROM %s t WHERE CASE WHEN json_valid(t.%s) THEN EXISTS(SELECT 1 FROM json_tree(t.%s) jt WHERE jt.type='text' AND jt.value=?) ELSE 0 END)`,
					table, col, col))
			} else {
				conds = append(conds, fmt.Sprintf(`EXISTS(SELECT 1 FROM %s WHERE %s=?)`, table, col))
			}
		}
		artifactRefQuery = `SELECT CASE WHEN (` + strings.Join(conds, " OR ") + `) THEN 1 ELSE 0 END`
	})
	return artifactRefQuery
}

// evidencePurgeExclusion returns the extra SQL predicate and argument that
// ignore references owned by the evidence capture being purged. Purged
// evidence intentionally detaches its own artifact metadata row/file while
// its metadata rows (target_evidence, canonical evidence, exemptions, custody
// entries, revoked/purged wallet findings) remain as audit metadata. Active
// wallet findings are never excluded so purge remains fail-closed. All other
// tables and other captures' rows remain reference blockers.
func evidencePurgeExclusion(table string) (string, bool) {
	switch table {
	case "target_evidence":
		return ` AND t.id <> ?`, true
	case "evidence_exemptions":
		return ` AND t.capture_id <> ?`, true
	case "evidence_custody_entries":
		return ` AND t.capture_id <> ?`, true
	case "crypto_wallet_findings":
		return ` AND NOT (t.evidence_id = ? AND t.purged_at <> '')`, true
	case "evidence":
		return ` AND NOT (CASE WHEN json_valid(t.provenance_json) THEN COALESCE(json_extract(t.provenance_json, '$.evidence_capture_id'), '') ELSE '' END = ?)`, true
	default:
		return "", false
	}
}

func artifactReferencedForEvidencePurgeQuery(captureID string, value string) (string, []any) {
	conds := make([]string, 0, len(artifactReferenceRegistry))
	args := make([]any, 0, len(artifactReferenceRegistry)*2)
	for _, ref := range artifactReferenceRegistry {
		excl, hasExcl := evidencePurgeExclusion(ref.Table)
		var base string
		if ref.JSON {
			base = fmt.Sprintf(
				`EXISTS(SELECT 1 FROM %s t WHERE CASE WHEN json_valid(t.%s) THEN EXISTS(SELECT 1 FROM json_tree(t.%s) jt WHERE jt.type='text' AND jt.value=?) ELSE 0 END%s)`,
				ref.Table, ref.Column, ref.Column, excl)
		} else {
			base = fmt.Sprintf(`EXISTS(SELECT 1 FROM %s t WHERE t.%s=?%s)`, ref.Table, ref.Column, excl)
		}
		conds = append(conds, base)
		args = append(args, value)
		if hasExcl {
			args = append(args, captureID)
		}
	}
	return `SELECT CASE WHEN (` + strings.Join(conds, " OR ") + `) THEN 1 ELSE 0 END`, args
}

func artifactReferencedForEvidencePurgeWith(ctx context.Context, q rowQueryer, value, captureID string) (bool, error) {
	value = strings.TrimSpace(value)
	captureID = strings.TrimSpace(captureID)
	if value == "" {
		return false, nil
	}
	if captureID == "" {
		return artifactReferencedWith(ctx, q, value)
	}
	query, args := artifactReferencedForEvidencePurgeQuery(captureID, value)
	var found int
	if err := q.QueryRowContext(ctx, query, args...).Scan(&found); err != nil {
		return false, err
	}
	return found != 0, nil
}

// ArtifactReferencedForEvidencePurge reports whether any registry owner other
// than the purge-owned rows for captureID references value. It is only used
// by the V5 evidence purge path; retention and all other deletion paths use
// the full strict registry.
func (s *Store) ArtifactReferencedForEvidencePurge(ctx context.Context, value, captureID string) (bool, error) {
	if s == nil || s.db == nil {
		return false, errors.New("store: not initialized")
	}
	return artifactReferencedForEvidencePurgeWith(ctx, s.db, value, captureID)
}

type rowQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func artifactReferencedWith(ctx context.Context, q rowQueryer, value string) (bool, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return false, nil
	}
	query := artifactReferenceQuery()
	args := make([]any, len(artifactReferenceRegistry))
	for i := range args {
		args[i] = value
	}
	var found int
	if err := q.QueryRowContext(ctx, query, args...).Scan(&found); err != nil {
		return false, err
	}
	return found != 0, nil
}

// artifactReferencedTx is the package-internal registry check shared by
// artifact-aware stores (KB delete, artifact delete, session cleanup).
func artifactReferencedTx(ctx context.Context, tx txQueryer, value string) (bool, error) {
	return artifactReferencedWith(ctx, tx, value)
}

// ArtifactReferenced reports whether any registered table/column references
// value (an artifact ID or content blob SHA). Dangling references count as
// references so deletion fails closed.
func (s *Store) ArtifactReferenced(ctx context.Context, value string) (bool, error) {
	if s == nil || s.db == nil {
		return false, errors.New("store: not initialized")
	}
	return artifactReferencedWith(ctx, s.db, value)
}

// ArtifactReferencedConn is the transaction-scoped reference check used by
// retention apply/dry-run on one connection.
func ArtifactReferencedConn(ctx context.Context, conn *sql.Conn, value string) (bool, error) {
	if conn == nil {
		return false, errors.New("store: connection is required")
	}
	return artifactReferencedWith(ctx, conn, value)
}

func artifactRowByID(ctx context.Context, q rowQueryer, id string) (*domain.Artifact, error) {
	row := q.QueryRowContext(ctx, `SELECT `+artifactCols+` FROM artifacts WHERE id=?`, id)
	a, err := scanArtifact(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func deleteUnreferencedArtifactRow(ctx context.Context, conn *sql.Conn, id string) (*domain.Artifact, bool, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, false, nil
	}
	rec, err := artifactRowByID(ctx, conn, id)
	if errors.Is(err, ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	referenced, err := ArtifactReferencedConn(ctx, conn, id)
	if err != nil {
		return nil, false, err
	}
	if referenced {
		return rec, false, nil
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM artifacts WHERE id=?`, id); err != nil {
		return nil, false, err
	}
	return rec, true, nil
}

// DeleteUnreferencedArtifactRow checks the complete reference registry on
// conn and deletes the artifact metadata row only when no registered owner
// references it. It returns the row (nil when missing) and whether it was
// deleted. Physical file cleanup remains the caller's responsibility.
func (s *Store) DeleteUnreferencedArtifactRow(ctx context.Context, conn *sql.Conn, id string) (*domain.Artifact, bool, error) {
	if conn == nil {
		return nil, false, errors.New("store: connection is required")
	}
	return deleteUnreferencedArtifactRow(ctx, conn, id)
}

// DeleteArtifactIfUnreferencedForEvidencePurge is the dedicated V5 evidence
// purge deletion path. It consults the full registry except for rows owned by
// captureID that intentionally remain as audit metadata after purge
// (target_evidence, canonical evidence, exemptions, custody entries, and
// already-purged wallet findings). Active wallet findings and every other
// table/capture still block deletion fail-closed.
func (s *Store) DeleteArtifactIfUnreferencedForEvidencePurge(ctx context.Context, artifactID, captureID string) (bool, error) {
	artifactID = strings.TrimSpace(artifactID)
	if artifactID == "" {
		return false, nil
	}
	if strings.TrimSpace(captureID) == "" {
		return s.DeleteArtifactIfUnreferenced(ctx, artifactID)
	}
	deleted := false
	err := s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := artifactRowByID(ctx, conn, artifactID)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		referenced, err := artifactReferencedForEvidencePurgeWith(ctx, conn, artifactID, captureID)
		if err != nil {
			return err
		}
		if referenced {
			return nil
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM artifacts WHERE id=?`, artifactID); err != nil {
			return err
		}
		deleted = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return deleted, nil
}
