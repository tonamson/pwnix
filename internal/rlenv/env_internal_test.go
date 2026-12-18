package rlenv

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// cancelAfterFirstCheckContext reports nil on the first Err call (before
// Step acquires Env.mu) and context.Canceled afterward, letting the test prove
// Step rechecks cancellation immediately after acquiring the mutex.
type cancelAfterFirstCheckContext struct {
	mu           sync.Mutex
	calls        int
	firstChecked chan struct{}
	once         sync.Once
}

func (c *cancelAfterFirstCheckContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *cancelAfterFirstCheckContext) Done() <-chan struct{}       { return nil }
func (c *cancelAfterFirstCheckContext) Value(any) any               { return nil }
func (c *cancelAfterFirstCheckContext) Err() error {
	c.mu.Lock()
	c.calls++
	n := c.calls
	c.mu.Unlock()
	if n == 1 {
		c.once.Do(func() { close(c.firstChecked) })
		return nil
	}
	return context.Canceled
}

func TestEnvStepCanceledWhileWaitingForLock(t *testing.T) {
	ep := episode{
		episodeID:    "run-1",
		runID:        "run-1",
		engagementID: "eng-1",
		maxSteps:     5,
		budgetTokens: 100,
		budgetLeft:   100,
		epoch:        1,
	}
	env := &Env{active: map[string]episode{"run-1": ep}, nextEpoch: 1}
	ctx := &cancelAfterFirstCheckContext{firstChecked: make(chan struct{})}

	env.mu.Lock()
	type result struct {
		obs Observation
		err error
	}
	done := make(chan result, 1)
	go func() {
		obs, err := env.Step(ctx, "run-1", Action{Kind: ActionKindStop})
		done <- result{obs: obs, err: err}
	}()

	// The goroutine has passed Step's initial ctx check and is blocked on
	// Env.mu while the test holds it.
	select {
	case <-ctx.firstChecked:
	case <-time.After(2 * time.Second):
		env.mu.Unlock()
		t.Fatal("Step never performed initial context check")
	}
	env.mu.Unlock()

	select {
	case res := <-done:
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("want context.Canceled, got %v", res.err)
		}
		if res.obs.OK || res.obs.Done || res.obs.StepsUsed != 0 {
			t.Fatalf("unexpected observation: %+v", res.obs)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Step did not return after lock release")
	}

	ctx.mu.Lock()
	calls := ctx.calls
	ctx.mu.Unlock()
	if calls < 2 {
		t.Fatalf("want context recheck after lock, got %d Err calls", calls)
	}
	env.mu.Lock()
	cur := env.active["run-1"]
	env.mu.Unlock()
	if cur.stepsUsed != 0 || cur.done || cur.budgetLeft != 100 {
		t.Fatalf("canceled waiter mutated episode state: %+v", cur)
	}
}
