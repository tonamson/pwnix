package persistence

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Module is one registered persistence definition monitored by SelfHeal.
type Module struct {
	RecordID string
	Spec     Spec
	Target   Target
}

type SelfHealResult struct {
	RecordID    string `json:"record_id"`
	Action      string `json:"action"`
	Reinstalled bool   `json:"reinstalled"`
	Cleaned     bool   `json:"cleaned"`
	Error       string `json:"error,omitempty"`
}

// SelfHealManager verifies persisted modules on reconnect/restart ticks,
// reinstalls missing/tampered definitions when spec.SelfHeal is enabled, and
// removes expired modules when their TTL elapses.
type SelfHealManager struct {
	mu      sync.Mutex
	svc     *Service
	modules map[string]Module
}

func NewSelfHealManager(svc *Service) *SelfHealManager {
	return &SelfHealManager{svc: svc, modules: map[string]Module{}}
}

func (m *SelfHealManager) Register(recordID string, spec Spec, target Target) error {
	if m == nil || m.svc == nil {
		return fmt.Errorf("%w: self-heal manager is not configured", ErrInvalidSpec)
	}
	if err := spec.Validate(); err != nil {
		return err
	}
	if err := target.Validate(); err != nil {
		return err
	}
	if spec.Platform != target.Platform || spec.TargetID != target.ID {
		return fmt.Errorf("%w: spec/target mismatch", ErrInvalidSpec)
	}
	if _, err := BuildPlan(spec); err != nil {
		return err
	}
	if recordID == "" {
		return fmt.Errorf("%w: record_id is required", ErrInvalidSpec)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.modules[recordID] = Module{RecordID: recordID, Spec: spec, Target: target}
	return nil
}

func (m *SelfHealManager) Unregister(recordID string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.modules, recordID)
}

// Check evaluates all registered modules against the durable record state.
func (m *SelfHealManager) Check(ctx context.Context) ([]SelfHealResult, error) {
	if m == nil || m.svc == nil || m.svc.Store == nil {
		return nil, fmt.Errorf("%w: self-heal manager is not configured", ErrInvalidSpec)
	}
	m.mu.Lock()
	modules := make([]Module, 0, len(m.modules))
	for _, mod := range m.modules {
		modules = append(modules, mod)
	}
	m.mu.Unlock()
	results := make([]SelfHealResult, 0, len(modules))
	var errs []error
	for _, mod := range modules {
		res := SelfHealResult{RecordID: mod.RecordID}
		record, err := m.svc.Store.GetAPTPersistenceRecord(ctx, mod.RecordID)
		if err != nil {
			res.Action = "record_missing"
			res.Error = err.Error()
			results = append(results, res)
			errs = append(errs, err)
			continue
		}
		if record.Status == "removed" {
			res.Action = "already_removed"
			results = append(results, res)
			continue
		}
		now := m.svc.now()
		if mod.Spec.TTLSeconds > 0 && !record.InstalledAt.IsZero() {
			expires := record.InstalledAt.Add(time.Duration(mod.Spec.TTLSeconds) * time.Second)
			if !now.Before(expires) {
				if rerr := m.svc.Remove(ctx, mod.Spec, mod.Target, mod.RecordID); rerr != nil {
					res.Action = "ttl_remove_failed"
					res.Error = rerr.Error()
					errs = append(errs, rerr)
				} else {
					res.Action = "expired_removed"
					res.Cleaned = true
				}
				results = append(results, res)
				continue
			}
		}
		ok, verr := m.svc.Verify(ctx, mod.Spec, mod.Target)
		if verr != nil {
			res.Action = "verify_failed"
			res.Error = verr.Error()
			errs = append(errs, verr)
			results = append(results, res)
			continue
		}
		if ok {
			res.Action = "ok"
			results = append(results, res)
			continue
		}
		if !mod.Spec.SelfHeal {
			res.Action = "missing_no_self_heal"
			results = append(results, res)
			continue
		}
		rec, ierr := m.svc.Install(ctx, mod.Spec, mod.Target)
		if ierr != nil {
			res.Action = "reinstall_failed"
			res.Error = ierr.Error()
			errs = append(errs, ierr)
		} else {
			res.Action = "reinstalled"
			res.Reinstalled = true
			res.RecordID = rec.ID
			_ = m.svc.appendEvent(ctx, mod.Spec, mod.Target, "m12_persistence_selfhealed", map[string]any{
				"record_id": rec.ID, "previous_status": record.Status,
			})
			m.mu.Lock()
			if _, ok := m.modules[mod.RecordID]; ok {
				delete(m.modules, mod.RecordID)
				m.modules[rec.ID] = Module{RecordID: rec.ID, Spec: mod.Spec, Target: mod.Target}
			}
			m.mu.Unlock()
		}
		results = append(results, res)
	}
	return results, errors.Join(errs...)
}
