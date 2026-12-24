package metrics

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
)

func soakMetricsIterations(t *testing.T, defQuick, defFull, maxQuick, maxFull int) int {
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

func TestSoakMetricsSnapshotWalkCapChainCache(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	iter := soakMetricsIterations(t, 5, 20, 20, 60)
	dir := t.TempDir()
	st := openMetricsTestStore(t, dir)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	const walkCap = 4
	writeMetricsFile(t, filepath.Join(dir, "logs", "rtd.jsonl"), 11)
	writeMetricsFile(t, filepath.Join(dir, "logs", "rtw.jsonl.1"), 13)
	for i := 1; i <= walkCap+4; i++ {
		writeMetricsFile(t, filepath.Join(dir, "artifacts", fmt.Sprintf("artifact-%02d", i)), i)
	}
	for i := 1; i <= 2; i++ {
		writeMetricsFile(t, filepath.Join(dir, "backups", fmt.Sprintf("rt-backup-soak-%d.rtbak", i)), 7)
		writeMetricsFile(t, filepath.Join(dir, "datasets", "objects", strings.Repeat(string(rune('a'+i)), 64)), 5)
	}
	secretToken := "METRICS_SOAK_TOKEN_SENTINEL_UNIQUE"
	t.Setenv("PWNIX_PROVIDER_KEY_METRICS_SOAK", secretToken)
	ev := appendMetricsEvent(t, st, now, "report_rendered", `{"secret":"`+secretToken+`"}`)

	svc := &Service{
		Store: st, DataDir: dir, Now: func() time.Time { return now },
		VerifyCacheTTL: 15 * time.Second, MaxWalkEntries: walkCap,
	}
	snap, err := svc.Snapshot(ctx)
	require.NoError(t, err)
	require.True(t, snap.Storage.Truncated)
	counted := snap.Storage.LogFiles + snap.Storage.ArtifactsFiles + snap.Storage.BackupsFiles + snap.Storage.DatasetBlobsFiles
	require.EqualValues(t, walkCap, counted, "walk cap must bound total inspected entries")
	require.EqualValues(t, 1, snap.Events.Total)
	require.EqualValues(t, 1, snap.Events.LastSeq)
	require.True(t, snap.Events.ChainOK)
	raw, err := json.Marshal(snap)
	require.NoError(t, err)
	require.NotContains(t, string(raw), dir)
	require.NotContains(t, string(raw), secretToken)

	// Raising the walk budget counts all matching files without truncation.
	svc.MaxWalkEntries = 10000
	snap, err = svc.Snapshot(ctx)
	require.NoError(t, err)
	require.False(t, snap.Storage.Truncated)
	require.EqualValues(t, 2, snap.Storage.LogFiles)
	require.EqualValues(t, walkCap+4, snap.Storage.ArtifactsFiles)
	require.EqualValues(t, 2, snap.Storage.BackupsFiles)
	require.EqualValues(t, 2, snap.Storage.DatasetBlobsFiles)

	// Concurrent snapshots share the bounded chain cache safely.
	workers := iter
	if workers > 16 {
		workers = 16
	}
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			s, err := svc.Snapshot(ctx)
			if err != nil {
				errCh <- err
				return
			}
			if !s.Events.ChainOK || s.Events.Total != 1 || s.Events.LastSeq != 1 {
				errCh <- fmt.Errorf("unexpected concurrent snapshot events: %+v", s.Events)
				return
			}
			if s.Storage.Truncated {
				errCh <- fmt.Errorf("unexpected truncation with high walk limit")
				return
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}

	// Tamper within the cache TTL: cached verification remains OK; after TTL
	// Snapshot re-verifies and reports a sanitized failure without leaking data.
	_, err = st.DB().ExecContext(ctx, `UPDATE events SET payload_json=? WHERE seq=?`, `{"tampered":"`+secretToken+`"}`, ev.Seq)
	require.NoError(t, err)
	now = now.Add(14 * time.Second)
	snap, err = svc.Snapshot(ctx)
	require.NoError(t, err)
	require.True(t, snap.Events.ChainOK, "chain verification must be cached within TTL")
	now = now.Add(time.Second)
	snap, err = svc.Snapshot(ctx)
	require.NoError(t, err)
	require.False(t, snap.Events.ChainOK)
	require.Equal(t, "event chain verification failed", snap.Events.ChainError)
	raw, err = json.Marshal(snap)
	require.NoError(t, err)
	require.NotContains(t, string(raw), secretToken)
	require.NotContains(t, string(raw), ev.Hash)
	require.NotContains(t, string(raw), "hash mismatch")
	require.NotContains(t, string(raw), dir)
}

func TestChaosMetricsSnapshotDuringConcurrentEventAppends(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	iter := soakMetricsIterations(t, 4, 12, 12, 40)
	dir := t.TempDir()
	st := openMetricsTestStore(t, dir)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	appendMetricsEvent(t, st, now, "base_event", `{"ok":true}`)

	const writers = 3
	const perWriter = 3
	var wg sync.WaitGroup
	start := make(chan struct{})
	writerErrs := make(chan error, writers)
	for w := 0; w < writers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < perWriter; j++ {
				if _, err := st.AppendEvent(ctx, domain.Event{
					Ts:          now.Add(time.Duration(w*perWriter+j) * time.Millisecond),
					Kind:        "concurrent_event",
					ActorType:   domain.EventActorSystem,
					ActorID:     fmt.Sprintf("writer-%d", w),
					PayloadJSON: fmt.Sprintf(`{"w":%d,"j":%d}`, w, j),
				}); err != nil {
					writerErrs <- err
					return
				}
			}
		}()
	}
	readers := iter
	if readers > 12 {
		readers = 12
	}
	readerErrs := make(chan error, readers)
	for r := 0; r < readers; r++ {
		r := r
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			local := &Service{
				Store: st, DataDir: dir, Now: func() time.Time { return now.Add(time.Duration(r) * time.Second) },
				MaxWalkEntries: 100,
			}
			snap, err := local.Snapshot(ctx)
			if err != nil {
				readerErrs <- err
				return
			}
			if !snap.Events.ChainOK {
				readerErrs <- fmt.Errorf("chain invalid during concurrent appends: %+v", snap.Events)
			}
			if snap.Storage.Truncated {
				readerErrs <- fmt.Errorf("unexpected storage truncation during concurrent appends")
			}
		}()
	}
	close(start)
	wg.Wait()
	close(writerErrs)
	close(readerErrs)
	for err := range writerErrs {
		require.NoError(t, err)
	}
	for err := range readerErrs {
		require.NoError(t, err)
	}
	require.NoError(t, st.VerifyEventChain(ctx))
	events, err := st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	require.Len(t, events, 1+writers*perWriter)
	var chainRaw string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT hash FROM events ORDER BY seq DESC LIMIT 1`).Scan(&chainRaw))
	_, statErr := os.Stat(filepath.Join(dir, "rt.db"))
	require.NoError(t, statErr)
}
