package store

import (
	"context"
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
	"pwnix/internal/queue"
)

func soakStoreIterations(t *testing.T, defQuick, defFull, maxQuick, maxFull int) int {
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

func TestSoakSQLiteConcurrentAppendEventsWAL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	iter := soakStoreIterations(t, 5, 20, 20, 100)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	st, err := Open(ctx, dbPath)
	require.NoError(t, err)

	var mode string
	require.NoError(t, st.DB().QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode))
	require.Equal(t, "wal", mode)
	var busyTimeout int
	require.NoError(t, st.DB().QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busyTimeout))
	require.GreaterOrEqual(t, busyTimeout, 5000)

	const perWorker = 4
	workers := iter
	totalEvents := workers * perWorker
	q := queue.NewSQLite(st.DB())
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sharedPayload := []byte(`{"kind":"soak-soak","target":"eng-1"}`)
	same := func(raw []byte) bool { return string(raw) == string(sharedPayload) }

	var wg sync.WaitGroup
	start := make(chan struct{})
	eventErrs := make([][]error, workers)
	eventSeqs := make([][]int64, workers)
	settingErrs := make([]error, workers)
	enqueueIDs := make([]string, workers)
	enqueueCreated := make([]bool, workers)
	enqueueErrs := make([]error, workers)
	readErrs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < perWorker; j++ {
				ev, err := st.AppendEvent(ctx, domain.Event{
					Ts:          now.Add(time.Duration(i*perWorker+j) * time.Millisecond),
					Kind:        "soak_event",
					ActorType:   domain.EventActorSystem,
					ActorID:     fmt.Sprintf("worker-%d", i),
					PayloadJSON: fmt.Sprintf(`{"worker":%d,"seq":%d}`, i, j),
				})
				if err != nil {
					eventErrs[i] = append(eventErrs[i], err)
					continue
				}
				eventSeqs[i] = append(eventSeqs[i], ev.Seq)
			}
			if err := st.PutSetting(ctx, fmt.Sprintf("soak-key-%d", i), fmt.Sprintf("v0-%d", i), now); err != nil {
				settingErrs[i] = err
				return
			}
			if err := st.PutSetting(ctx, fmt.Sprintf("soak-key-%d", i), fmt.Sprintf("v1-%d", i), now); err != nil {
				settingErrs[i] = err
				return
			}
			if err := st.PutSetting(ctx, "soak-shared", fmt.Sprintf("worker-%d", i), now); err != nil {
				settingErrs[i] = err
				return
			}
			if id, created, err := q.EnqueueIfAbsent(ctx, "soak_job", sharedPayload, now, same); err != nil {
				enqueueErrs[i] = err
			} else {
				enqueueIDs[i] = id
				enqueueCreated[i] = created
			}
			// Concurrent readers must see a consistent database while writers run.
			if _, err := st.ListEvents(ctx, nil, 0, 10000); err != nil {
				readErrs <- err
				return
			}
			if raw, err := st.GetSetting(ctx, fmt.Sprintf("soak-key-%d", i)); err != nil {
				readErrs <- err
				return
			} else if raw != fmt.Sprintf("v1-%d", i) {
				readErrs <- fmt.Errorf("setting soak-key-%d = %q, want v1-%d", i, raw, i)
				return
			}
		}()
	}
	close(start)
	wg.Wait()
	close(readErrs)
	for err := range readErrs {
		require.NoError(t, err)
	}
	for i := 0; i < workers; i++ {
		require.Empty(t, eventErrs[i], "worker %d event errors", i)
		require.Empty(t, settingErrs[i], "worker %d setting errors", i)
		require.NoError(t, enqueueErrs[i], "worker %d enqueue errors", i)
		require.Len(t, eventSeqs[i], perWorker)
	}
	for i := 1; i < workers; i++ {
		require.Equal(t, enqueueIDs[0], enqueueIDs[i])
	}
	createdCount := 0
	for _, created := range enqueueCreated {
		if created {
			createdCount++
		}
	}
	require.Equal(t, 1, createdCount, "EnqueueIfAbsent must create exactly one active job")

	// No lost events and a single valid chain.
	events, err := st.ListEvents(ctx, nil, 0, 100000)
	require.NoError(t, err)
	require.Len(t, events, totalEvents)
	seenSeq := map[int64]bool{}
	for i, ev := range events {
		require.EqualValues(t, i+1, ev.Seq)
		seenSeq[ev.Seq] = true
	}
	for i := 0; i < workers; i++ {
		for _, seq := range eventSeqs[i] {
			require.True(t, seenSeq[seq], "returned seq %d missing from durable events", seq)
		}
		raw, err := st.GetSetting(ctx, fmt.Sprintf("soak-key-%d", i))
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("v1-%d", i), raw)
	}
	shared, err := st.GetSetting(ctx, "soak-shared")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(shared, "worker-"))
	require.Equal(t, 1, st.JobCountByKind(ctx, "soak_job"))
	require.NoError(t, st.VerifyEventChain(ctx))

	// WAL checkpoint and reopen preserve committed state and chain validity.
	var walBusy, walLog, walCheckpointed int
	require.NoError(t, st.DB().QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&walBusy, &walLog, &walCheckpointed))
	require.Equal(t, 0, walBusy)
	require.NoError(t, st.DB().QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode))
	require.Equal(t, "wal", mode)
	require.NoError(t, st.Close())
	reopened, err := Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	require.NoError(t, reopened.VerifyEventChain(ctx))
	events, err = reopened.ListEvents(ctx, nil, 0, 100000)
	require.NoError(t, err)
	require.Len(t, events, totalEvents)
	require.Equal(t, 1, reopened.JobCountByKind(ctx, "soak_job"))
	raw, err := reopened.GetSetting(ctx, "soak-key-0")
	require.NoError(t, err)
	require.Equal(t, "v1-0", raw)
}

func TestChaosTwoStoresConcurrentEventChainAndReopen(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	iter := soakStoreIterations(t, 5, 20, 20, 60)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	stA, err := Open(ctx, dbPath)
	require.NoError(t, err)
	stB, err := Open(ctx, dbPath)
	require.NoError(t, err)

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	qA := queue.NewSQLite(stA.DB())
	qB := queue.NewSQLite(stB.DB())
	payload := []byte(`{"kind":"two-store-job"}`)
	same := func(raw []byte) bool { return string(raw) == string(payload) }

	const perWorker = 3
	workers := iter
	total := workers * perWorker
	type appendRes struct {
		seq int64
		err error
	}
	results := make([][]appendRes, workers)
	settingErrs := make([]error, workers)
	enqueueIDs := make([]string, workers)
	enqueueCreated := make([]bool, workers)
	enqueueErrs := make([]error, workers)

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			st := stA
			q := qA
			if i%2 == 1 {
				st = stB
				q = qB
			}
			for j := 0; j < perWorker; j++ {
				ev, err := st.AppendEvent(ctx, domain.Event{
					Ts:          now.Add(time.Duration(i*perWorker+j) * time.Millisecond),
					Kind:        "chaos_event",
					ActorType:   domain.EventActorSystem,
					ActorID:     fmt.Sprintf("process-%d", i%2),
					PayloadJSON: fmt.Sprintf(`{"i":%d,"j":%d}`, i, j),
				})
				results[i] = append(results[i], appendRes{seq: ev.Seq, err: err})
			}
			if err := st.PutSetting(ctx, fmt.Sprintf("chaos-key-%d", i), fmt.Sprintf("val-%d", i), now); err != nil {
				settingErrs[i] = err
				return
			}
			id, created, err := q.EnqueueIfAbsent(ctx, "chaos_job", payload, now, same)
			if err != nil {
				enqueueErrs[i] = err
				return
			}
			enqueueIDs[i] = id
			enqueueCreated[i] = created
			// Cross-store read while the other Store writes.
			other := stB
			if i%2 == 1 {
				other = stA
			}
			if _, err := other.ListEvents(ctx, nil, 0, 100000); err != nil {
				enqueueErrs[i] = err
			}
		}()
	}
	close(start)
	wg.Wait()

	for i := 0; i < workers; i++ {
		for _, res := range results[i] {
			require.NoError(t, res.err, "worker %d append", i)
		}
		require.NoError(t, settingErrs[i], "worker %d setting", i)
		require.NoError(t, enqueueErrs[i], "worker %d enqueue/read", i)
		require.Equal(t, enqueueIDs[0], enqueueIDs[i])
	}
	created := 0
	for _, c := range enqueueCreated {
		if c {
			created++
		}
	}
	require.Equal(t, 1, created)

	require.NoError(t, stA.VerifyEventChain(ctx))
	require.NoError(t, stB.VerifyEventChain(ctx))
	events, err := stA.ListEvents(ctx, nil, 0, 100000)
	require.NoError(t, err)
	require.Len(t, events, total)
	for i, ev := range events {
		require.EqualValues(t, i+1, ev.Seq)
	}
	require.Equal(t, 1, stA.JobCountByKind(ctx, "chaos_job"))
	require.NoError(t, stA.Close())
	require.NoError(t, stB.Close())

	reopened, err := Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	require.NoError(t, reopened.VerifyEventChain(ctx))
	events, err = reopened.ListEvents(ctx, nil, 0, 100000)
	require.NoError(t, err)
	require.Len(t, events, total)
	for i := 0; i < workers; i++ {
		raw, err := reopened.GetSetting(ctx, fmt.Sprintf("chaos-key-%d", i))
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("val-%d", i), raw)
	}
	require.Equal(t, 1, reopened.JobCountByKind(ctx, "chaos_job"))
}
