package attack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"pwnix/internal/domain"
	"pwnix/internal/toolexec"
)

type M10StepMapping struct {
	Tool         string
	Action       string
	ScriptID     string
	Scenario     string
	TechniqueIDs []string
}

type m10Key struct {
	Tool, Action, ScriptID, Scenario string
}

var (
	m10Mu       sync.RWMutex
	m10Mappings = map[m10Key]M10StepMapping{}
)

func RegisterM10StepMapping(m M10StepMapping) error {
	m.Tool = strings.TrimSpace(m.Tool)
	m.Action = strings.TrimSpace(m.Action)
	m.ScriptID = strings.TrimSpace(m.ScriptID)
	m.Scenario = strings.TrimSpace(m.Scenario)
	if m.Tool == "" {
		return errors.New("attack: M10 mapping requires tool")
	}
	if len(m.TechniqueIDs) == 0 {
		return errors.New("attack: M10 mapping requires technique IDs")
	}
	for _, id := range m.TechniqueIDs {
		if !domain.ValidAttackTechniqueID(strings.ToUpper(strings.TrimSpace(id))) {
			return fmt.Errorf("attack: M10 mapping invalid technique id %q", id)
		}
	}
	key := m10Key{m.Tool, m.Action, m.ScriptID, m.Scenario}
	m10Mu.Lock()
	defer m10Mu.Unlock()
	if _, exists := m10Mappings[key]; exists {
		return fmt.Errorf("attack: duplicate M10 step mapping %v", key)
	}
	m10Mappings[key] = m
	return nil
}

func M10StepTechniques(tool, action, scriptID, scenario string) []string {
	key := m10Key{strings.TrimSpace(tool), strings.TrimSpace(action), strings.TrimSpace(scriptID), strings.TrimSpace(scenario)}
	m10Mu.RLock()
	defer m10Mu.RUnlock()
	if m, ok := m10Mappings[key]; ok {
		return append([]string(nil), m.TechniqueIDs...)
	}
	if key.Scenario != "" {
		key.Scenario = ""
		if m, ok := m10Mappings[key]; ok {
			return append([]string(nil), m.TechniqueIDs...)
		}
	}
	return nil
}

func M10Hooks(rec Recorder) toolexec.AttackStepHook {
	return func(ctx context.Context, in toolexec.AttackStepInput) error {
		ids := M10StepTechniques(in.Tool, in.Action, in.ScriptID, in.Scenario)
		if len(ids) == 0 {
			return nil
		}
		if len(in.TechniqueIDs) > 0 {
			ids = append([]string(nil), in.TechniqueIDs...)
		}
		outcome := OutcomeSuccess
		if in.Outcome != "" && in.Outcome != "success" {
			outcome = OutcomeFailure
		}
		ev, _ := json.Marshal(in.EvidenceArtifactIDs)
		for _, id := range ids {
			step := domain.AttackStep{
				EngagementID: in.EngagementID, RunID: in.RunID, NodeID: in.NodeID,
				InvocationID: in.InvocationID, TechniqueID: strings.ToUpper(strings.TrimSpace(id)),
				Target: in.Target, Outcome: outcome, EvidenceRefJSON: string(ev),
			}
			if err := rec.RecordStep(ctx, step); err != nil {
				return err
			}
		}
		return nil
	}
}
