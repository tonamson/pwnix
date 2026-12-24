package engine

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestWorkerLoopOnStartRunsOnceBeforeWorkAndNotOnInvalidLoop(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	seedTerminalRun(t, h, "run-onstart")
	payload, err := json.Marshal(ReportJobPayload{RunID: "run-onstart"})
	require.NoError(t, err)
	jobID, err := h.q.Enqueue(h.ctx, JobKindReport, payload, *h.now)
	require.NoError(t, err)

	var calls atomic.Int32
	loop := NewWorkerLoop(h.eng, discardLogger())
	loop.PollInterval = 5 * time.Millisecond
	loop.ReclaimInterval = time.Hour
	loop.OnStart = func() { calls.Add(1) }
	ctx, cancel := context.WithCancel(h.ctx)
	errCh := make(chan error, 1)
	go func() { errCh <- loop.Run(ctx) }()
	waitForJobStatus(t, h, jobID, "done")
	cancel()
	require.NoError(t, waitForError(t, errCh, "worker loop stop"))
	require.Equal(t, int32(1), calls.Load())

	// Invalid loop configuration returns before OnStart is invoked.
	var invalidCalls atomic.Int32
	bad := &WorkerLoop{OnStart: func() { invalidCalls.Add(1) }}
	require.Error(t, bad.Run(context.Background()))
	require.Zero(t, invalidCalls.Load())
}
