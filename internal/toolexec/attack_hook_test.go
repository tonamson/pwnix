package toolexec

import (
	"context"
	"testing"
)

func TestM10AttackStepInputShape(t *testing.T) {
	in := AttackStepInput{
		EngagementID: "e", RunID: "r", Tool: "kubectl_action", Action: "apply_scenario",
		Scenario: "privileged_escape", TechniqueIDs: []string{"T1611"}, Outcome: "success",
	}
	if in.Tool == "" || in.Scenario == "" {
		t.Fatal("attack step input shape invalid")
	}
	var hook AttackStepHook = func(_ context.Context, _ AttackStepInput) error { return nil }
	if hook == nil {
		t.Fatal("hook type must be usable")
	}
}
