package retention

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func soakRetentionIterations(t *testing.T, defQuick, defFull, maxQuick, maxFull int) int {
	t.Helper()
	full := strings.TrimSpace(os.Getenv("PWNIX_SOAK_FULL")) == "1"
	def, max := defQuick, maxQuick
	if full {
		def, max = defFull, maxFull
	}
	if raw := strings.TrimSpace(os.Getenv("PWNIX_SOAK_ITER")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > max {
				n = max
			}
			return n
		}
	}
	return def
}

type soakRetentionSeed struct {
	artifactIDs []string
	files       []string
	backups     []string
	logs        []string
}

func seedSoakRetentionOldState(t *testing.T, fx *retentionFixture, prefix string, n int) soakRetentionSeed {
	t.Helper()
	old := fx.now.AddDate(0, 0, -60)
	seed := soakRetentionSeed{}
	for i := 0; i < n; i++ {
		data := []byte(fmt.Sprintf("%s-artifact-%d", prefix, i))
		id := fmt.Sprintf("%s-art-%d", prefix, i)
		sha := fx.seedArtifact(id, data, old)
		seed.artifactIDs = append(seed.artifactIDs, id)
		seed.files = append(seed.files, filepath.Join(fx.artifactsDir, sha))

		orphanData := []byte(fmt.Sprintf("%s-orphan-%d", prefix, i))
		orphanPath := filepath.Join(fx.artifactsDir, shaHex(orphanData))
		writeFixtureFile(t, orphanPath, orphanData, old, 0o600)
		seed.files = append(seed.files, orphanPath)

		blobData := []byte(fmt.Sprintf("%s-blob-%d", prefix, i))
		blobPath := filepath.Join(fx.datasetDir, "objects", shaHex(blobData))
		writeFixtureFile(t, blobPath, blobData, old, 0o600)
		seed.files = append(seed.files, blobPath)

		backupPath := filepath.Join(fx.backupsDir, fmt.Sprintf("rt-backup-%s-%d.rtbak", prefix, i))
		writeFixtureFile(t, backupPath, []byte(fmt.Sprintf("old-backup-%s-%d", prefix, i)), old, 0o600)
		seed.backups = append(seed.backups, backupPath)

		logPath := filepath.Join(fx.logsDir, fmt.Sprintf("rtd.jsonl.%d", 100+i))
		writeFixtureFile(t, logPath, []byte(fmt.Sprintf("old-log-%s-%d", prefix, i)), old, 0o600)
		seed.logs = append(seed.logs, logPath)
	}
	return seed
}

func TestSoakConcurrentRetentionIdempotentAuditChain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cycles := soakRetentionIterations(t, 2, 6, 4, 12)
	fx := newRetentionFixture(t)
	policy := domain.DefaultRetentionPolicy()
	policy.ReportDays = 0
	policy.KBPendingDays = 0
	policy.BackupKeepCount = 0
	policy.BackupMaxAgeDays = 30

	seedCount := 3
	seed := seedSoakRetentionOldState(t, fx, "soak-conc", seedCount)
	beforeEvents := fx.eventCounts()

	const concurrent = 4
	runWave := func(dry bool, wave int) []Report {
		t.Helper()
		reports := make([]Report, concurrent)
		errs := make([]error, concurrent)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < concurrent; i++ {
			i := i
			wg.Add(1)
			svc := *fx.svc
			if i%2 == 1 {
				svc.DataDir = fx.dataDir
				svc.LogDir = fx.logsDir
				svc.BackupDir = fx.backupsDir
				svc.DatasetDir = fx.datasetDir
			}
			go func() {
				defer wg.Done()
				<-start
				reports[i], errs[i] = svc.Run(ctx, policy, dry)
			}()
		}
		close(start)
		wg.Wait()
		for i := 0; i < concurrent; i++ {
			require.NoError(t, errs[i], "wave %d worker %d dry=%v", wave, i, dry)
			require.Equal(t, dry, reports[i].DryRun)
			require.Zero(t, reports[i].Errors, "wave %d worker %d retention errors", wave, i)
			require.NotContains(t, fmt.Sprintf("%+v", reports[i]), fx.dir)
		}
		return reports
	}

	// Concurrent dry runs see the same plan and mutate nothing.
	dryReports := runWave(true, 0)
	for _, rep := range dryReports {
		require.Equal(t, seedCount, rep.ArtifactsRowsDeleted)
		require.Equal(t, seedCount, rep.ArtifactFilesDeleted)
		require.Equal(t, seedCount, rep.OrphanFilesDeleted)
		require.Equal(t, seedCount, rep.DatasetBlobFilesDeleted)
		require.Equal(t, seedCount, rep.BackupsDeleted)
		require.Equal(t, seedCount, rep.LogsDeleted)
	}
	require.Equal(t, beforeEvents, fx.eventCounts(), "dry runs must not append audit events")
	for _, id := range seed.artifactIDs {
		_, err := fx.st.GetArtifact(ctx, id)
		require.NoError(t, err)
	}
	allPaths := append([]string{}, seed.files...)
	allPaths = append(allPaths, seed.backups...)
	allPaths = append(allPaths, seed.logs...)
	for _, p := range allPaths {
		_, err := os.Stat(p)
		require.NoError(t, err, "dry run removed %s", p)
	}

	// Concurrent apply runs must not report double-delete errors and must leave
	// one valid audit chain with exactly one event per apply call.
	applyReports := runWave(false, 1)
	totalRowsDeleted := 0
	for _, rep := range applyReports {
		totalRowsDeleted += rep.ArtifactsRowsDeleted
	}
	require.Equal(t, seedCount, totalRowsDeleted, "artifact metadata rows must delete exactly once")
	for _, id := range seed.artifactIDs {
		_, err := fx.st.GetArtifact(ctx, id)
		require.ErrorIs(t, err, store.ErrNotFound)
	}
	for _, p := range allPaths {
		_, err := os.Stat(p)
		require.True(t, os.IsNotExist(err), "apply left %s", p)
	}
	require.NoError(t, fx.st.VerifyEventChain(ctx))
	events, err := fx.st.ListEventsFiltered(ctx, store.EventFilter{Kind: EventRetentionCompleted, Limit: 1000})
	require.NoError(t, err)
	require.Len(t, events, concurrent)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, fx.dir)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Equal(t, false, payload["dry_run"])
	}

	// Subsequent repeated dry/apply waves on the cleaned state stay idempotent.
	for wave := 0; wave < cycles; wave++ {
		before := len(events)
		dry := runWave(true, 10+wave*2)
		for _, rep := range dry {
			require.Zero(t, rep.ArtifactsRowsDeleted)
			require.Zero(t, rep.ArtifactFilesDeleted)
			require.Zero(t, rep.OrphanFilesDeleted)
			require.Zero(t, rep.DatasetBlobFilesDeleted)
			require.Zero(t, rep.BackupsDeleted)
			require.Zero(t, rep.LogsDeleted)
		}
		apply := runWave(false, 11+wave*2)
		for _, rep := range apply {
			require.Zero(t, rep.ArtifactsRowsDeleted)
			require.Zero(t, rep.ArtifactFilesDeleted)
			require.Zero(t, rep.OrphanFilesDeleted)
			require.Zero(t, rep.DatasetBlobFilesDeleted)
			require.Zero(t, rep.BackupsDeleted)
			require.Zero(t, rep.LogsDeleted)
		}
		events, err = fx.st.ListEventsFiltered(ctx, store.EventFilter{Kind: EventRetentionCompleted, Limit: 10000})
		require.NoError(t, err)
		require.Len(t, events, before+concurrent)
		require.NoError(t, fx.st.VerifyEventChain(ctx))
	}
}

func TestSoakRetentionCandidateCapBounds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	capCount := soakRetentionIterations(t, 5, 20, 20, 100)
	if capCount > 12 {
		capCount = 12
	}
	fx := newRetentionFixture(t)
	fx.svc.MaxCandidates = capCount
	policy := domain.DefaultRetentionPolicy()
	policy.ReportDays = 0
	policy.KBPendingDays = 0
	policy.BackupKeepCount = 0
	policy.BackupMaxAgeDays = 30

	total := capCount + 4
	old := fx.now.AddDate(0, 0, -60)
	var artifactIDs, filePaths []string
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("soak-cap-art-%d", i)
		sha := fx.seedArtifact(id, []byte(fmt.Sprintf("cap-artifact-%d", i)), old)
		artifactIDs = append(artifactIDs, id)
		filePaths = append(filePaths, filepath.Join(fx.artifactsDir, sha))

		orphan := filepath.Join(fx.artifactsDir, shaHex([]byte(fmt.Sprintf("cap-orphan-%d", i))))
		writeFixtureFile(t, orphan, []byte(fmt.Sprintf("cap-orphan-%d", i)), old, 0o600)
		filePaths = append(filePaths, orphan)
	}
	var backups, logs []string
	for i := 0; i < total; i++ {
		b := filepath.Join(fx.backupsDir, fmt.Sprintf("rt-backup-soak-cap-%d.rtbak", i))
		writeFixtureFile(t, b, []byte(fmt.Sprintf("cap-backup-%d", i)), old, 0o600)
		backups = append(backups, b)
		l := filepath.Join(fx.logsDir, fmt.Sprintf("rtw.jsonl.%d", 200+i))
		writeFixtureFile(t, l, []byte(fmt.Sprintf("cap-log-%d", i)), old, 0o600)
		logs = append(logs, l)
	}

	plan, err := fx.svc.Plan(ctx, policy)
	require.NoError(t, err)
	require.True(t, plan.DryRun)
	require.Equal(t, capCount, plan.ArtifactsRowsDeleted)
	require.Equal(t, capCount, plan.ArtifactFilesDeleted)
	require.LessOrEqual(t, plan.OrphanFilesDeleted, capCount)
	require.Equal(t, capCount, plan.BackupsDeleted)
	require.Equal(t, capCount, plan.LogsDeleted)
	require.Zero(t, plan.Errors)
	// Dry plan made no mutations.
	for _, id := range artifactIDs {
		_, err := fx.st.GetArtifact(ctx, id)
		require.NoError(t, err)
	}
	for _, p := range append(append(append([]string{}, filePaths...), backups...), logs...) {
		_, err := os.Stat(p)
		require.NoError(t, err)
	}

	remaining := func() (artifacts, files, backupsLeft, logsLeft int) {
		for _, id := range artifactIDs {
			if _, err := fx.st.GetArtifact(ctx, id); err == nil {
				artifacts++
			} else {
				require.ErrorIs(t, err, store.ErrNotFound)
			}
		}
		for _, p := range filePaths {
			if _, err := os.Stat(p); err == nil {
				files++
			}
		}
		for _, p := range backups {
			if _, err := os.Stat(p); err == nil {
				backupsLeft++
			}
		}
		for _, p := range logs {
			if _, err := os.Stat(p); err == nil {
				logsLeft++
			}
		}
		return
	}
	seenDeletedArtifacts := 0
	runs := 0
	var lastReport Report
	for {
		rep, err := fx.svc.Run(ctx, policy, false)
		require.NoError(t, err)
		require.False(t, rep.DryRun)
		require.Zero(t, rep.Errors)
		require.LessOrEqual(t, rep.ArtifactsRowsDeleted, capCount)
		require.LessOrEqual(t, rep.ArtifactFilesDeleted, capCount)
		require.LessOrEqual(t, rep.OrphanFilesDeleted, capCount)
		require.LessOrEqual(t, rep.BackupsDeleted, capCount)
		require.LessOrEqual(t, rep.LogsDeleted, capCount)
		seenDeletedArtifacts += rep.ArtifactsRowsDeleted
		lastReport = rep
		runs++
		remArtifacts, remFiles, remBackups, remLogs := remaining()
		if remArtifacts == 0 && remFiles == 0 && remBackups == 0 && remLogs == 0 {
			break
		}
		require.Less(t, runs, total*3+3, "bounded candidate cap runs did not converge; last=%+v", lastReport)
	}
	require.GreaterOrEqual(t, runs, 2, "cap %d over %d seeded items should require multiple runs", capCount, total)
	require.Equal(t, total, seenDeletedArtifacts)
	remArtifacts, remFiles, remBackups, remLogs := remaining()
	require.Zero(t, remArtifacts)
	require.Zero(t, remFiles)
	require.Zero(t, remBackups)
	require.Zero(t, remLogs)
	require.NoError(t, fx.st.VerifyEventChain(ctx))
}
