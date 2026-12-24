package ops

import (
	"context"
	"fmt"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/retention"
	"pwnix/internal/store"
)

// RetentionVerifyOptions configures a retention-safety verification. It runs
// the U6 retention planner in dry-run mode (never deletes) and confirms it is
// reference-safe: every cited artifact/evidence/dataset/backup/log is preserved.
type RetentionVerifyOptions struct {
	Store             *store.Store
	Artifacts         *artifacts.Store
	DataDir           string
	LogDir            string
	BackupDir         string
	DatasetDir        string
	TrajectoryBlobDir string
	Now               time.Time
}

// RetentionReport summarizes the dry-run retention plan. SkippedReferenced is
// the count of candidates preserved because they are still referenced; OK is
// true when the planner reported no errors.
type RetentionReport struct {
	OK                   bool             `json:"ok"`
	DryRun               bool             `json:"dry_run"`
	SkippedReferenced    int              `json:"skipped_referenced"`
	WouldDeleteArtifacts int              `json:"would_delete_artifacts"`
	WouldDeleteBackups   int              `json:"would_delete_backups"`
	WouldDeleteLogs      int              `json:"would_delete_logs"`
	PlannerErrors        int              `json:"planner_errors"`
	Plan                 retention.Report `json:"plan"`
	Errors               []string         `json:"errors,omitempty"`
}

// VerifyRetention loads the stored retention policy and runs a dry-run plan,
// asserting it is reference-safe. It never mutates data. OK is false if the
// planner reported any error.
func VerifyRetention(ctx context.Context, opts RetentionVerifyOptions) (RetentionReport, error) {
	if opts.Store == nil {
		return RetentionReport{}, fmt.Errorf("ops: retention verify requires an open store")
	}
	nowFn := time.Now
	if !opts.Now.IsZero() {
		nowFn = func() time.Time { return opts.Now }
	}
	svc := &retention.Service{
		Store:             opts.Store,
		Artifacts:         opts.Artifacts,
		DataDir:           opts.DataDir,
		LogDir:            opts.LogDir,
		BackupDir:         opts.BackupDir,
		DatasetDir:        opts.DatasetDir,
		TrajectoryBlobDir: opts.TrajectoryBlobDir,
		Now:               nowFn,
	}
	policy, err := retention.LoadPolicy(ctx, opts.Store)
	if err != nil {
		return RetentionReport{}, fmt.Errorf("ops: load retention policy: %w", err)
	}
	plan, err := svc.Plan(ctx, policy)
	if err != nil {
		return RetentionReport{}, fmt.Errorf("ops: retention plan: %w", err)
	}
	rep := RetentionReport{
		DryRun:               plan.DryRun,
		SkippedReferenced:    plan.SkippedReferenced,
		WouldDeleteArtifacts: plan.ArtifactsRowsDeleted,
		WouldDeleteBackups:   plan.BackupsDeleted,
		WouldDeleteLogs:      plan.LogsDeleted,
		PlannerErrors:        plan.Errors,
		Plan:                 plan,
	}
	rep.OK = plan.Errors == 0
	if plan.Errors > 0 {
		rep.Errors = append(rep.Errors, "retention planner reported errors")
	}
	return rep, nil
}
