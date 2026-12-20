package cveauto

import (
	"context"
	"errors"
	"strings"
	"sync"
)

// cveLockRegistry is the local fallback per-CVE lock registry used only when
// a Service has no Distiller wired (unit tests). Production wiring shares the
// Distiller's compile-lock registry through Distiller.AcquireCVELock so D1
// compile/promote/delete and automated research/verification on the same CVE
// serialize on the same lock.
type cveLockRegistry struct {
	mu      sync.Mutex
	entries map[string]*cveLock
}

type cveLock struct {
	sem  chan struct{}
	refs int
}

var cveLocksInit sync.Mutex

func (s *Service) acquireCVELock(ctx context.Context, cveID string) (func(), error) {
	if s == nil {
		return nil, ErrAutoVerifyUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := strings.ToUpper(strings.TrimSpace(cveID))
	if key == "" {
		return nil, errors.New("cveauto: cve_id is required for lock")
	}
	if s.Distiller != nil {
		return s.Distiller.AcquireCVELock(ctx, key)
	}
	cveLocksInit.Lock()
	if s.locks == nil {
		s.locks = &cveLockRegistry{entries: make(map[string]*cveLock)}
	}
	reg := s.locks
	cveLocksInit.Unlock()
	return reg.acquire(ctx, key)
}

// markCVELockHeld attaches the shared Distiller lock marker to ctx after
// acquireCVELock succeeds so nested D1 promotion calls on the same Service do
// not attempt to re-acquire the same per-CVE lock.
func (s *Service) markCVELockHeld(ctx context.Context, cveID string) context.Context {
	if s != nil && s.Distiller != nil {
		return s.Distiller.WithCVELockHeld(ctx, cveID)
	}
	return ctx
}

func (r *cveLockRegistry) acquire(ctx context.Context, key string) (func(), error) {
	r.mu.Lock()
	lock := r.entries[key]
	if lock == nil {
		lock = &cveLock{sem: make(chan struct{}, 1)}
		r.entries[key] = lock
	}
	lock.refs++
	r.mu.Unlock()
	select {
	case lock.sem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() {
				<-lock.sem
				r.release(key, lock)
			})
		}, nil
	case <-ctx.Done():
		r.release(key, lock)
		return nil, ctx.Err()
	}
}

func (r *cveLockRegistry) release(key string, lock *cveLock) {
	r.mu.Lock()
	lock.refs--
	if lock.refs == 0 {
		delete(r.entries, key)
	}
	r.mu.Unlock()
}
