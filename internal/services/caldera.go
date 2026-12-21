package services

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/phase3"
)

// Curated Caldera adversaries/abilities pinned for the lab profile. Agents can
// only choose these IDs; arbitrary adversary, ability or planner values fail
// closed before approval.
var calderaAdversaries = map[string]string{
	"rt-lab-discovery":  "RT Lab Discovery",
	"rt-lab-credential": "RT Lab Credential Access",
}

type calderaAbility struct {
	ID        string
	Technique string
	Tactic    string
}

var calderaAbilities = map[string]calderaAbility{
	"rt-ability-whoami":   {ID: "rt-ability-whoami", Technique: "T1033", Tactic: "discovery"},
	"rt-ability-hostname": {ID: "rt-ability-hostname", Technique: "T1082", Tactic: "discovery"},
	"rt-ability-ps":       {ID: "rt-ability-ps", Technique: "T1057", Tactic: "discovery"},
	"rt-ability-netstat":  {ID: "rt-ability-netstat", Technique: "T1049", Tactic: "discovery"},
	"rt-ability-c2":       {ID: "rt-ability-c2", Technique: "T1071", Tactic: "command-and-control"},
}

func CalderaAdversaryIDs() []string {
	out := make([]string, 0, len(calderaAdversaries))
	for id := range calderaAdversaries {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func CalderaAbilityIDs() []string {
	out := make([]string, 0, len(calderaAbilities))
	for id := range calderaAbilities {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func calderaEnumSchema(ids []string) string {
	b, _ := json.Marshal(ids)
	return string(b)
}

func newCalderaProfile() domain.ServiceProfile {
	adv := calderaEnumSchema(CalderaAdversaryIDs())
	abilities := calderaEnumSchema(CalderaAbilityIDs())
	operationSchema := fmt.Sprintf(`{
  "type":"object","additionalProperties":false,
  "properties":{
    "adversary_id":{"type":"string","enum":%s},
    "ability_ids":{"type":"array","maxItems":20,"uniqueItems":true,"items":{"type":"string","enum":%s}},
    "planner":{"type":"string","enum":["atomic","batch"]},
    "group":{"type":"string","enum":["red"]}
  },"required":["adversary_id"]}`, adv, abilities)
	_ = abilities
	return domain.ServiceProfile{
		Name:               "caldera",
		Kind:               domain.ServiceKindC2,
		Provider:           domain.SessionProviderDind,
		ImageRef:           phase3.ImageCaldera,
		Cmd:                []string{"/usr/local/bin/caldera-server"},
		Env:                map[string]string{"PWNIX_SERVICE": "caldera"},
		HealthCheckJSON:    `{"kind":"api","path":"/api/v2/health"}`,
		TTLMinutes:         60,
		LabOnly:            false,
		RequiresLabDefault: true,
		StepUpClass:        "c2_listener",
		LabProfile:         "lab-isolated",
		AllowedActions: []string{
			"start", "health", "rotate", "stop", "start_operation", "stop_operation",
			"list_agents", "list_abilities",
		},
		Actions: []domain.ServiceActionSpec{
			{Name: "start", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "health", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "rotate", Risk: "medium", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "stop", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"reason":{"type":"string","maxLength":256}}}`)},
			{Name: "start_operation", Risk: "high", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(operationSchema)},
			{Name: "stop_operation", Risk: "medium", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"operation_id":{"type":"string","minLength":1,"maxLength":128}},"required":["operation_id"]}`)},
			{Name: "list_agents", Risk: "low", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "list_abilities", Risk: "low", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
		},
		RotationJSON: `{"kind":"api_key","rotate_seconds":3600}`,
		LicenseNote:  "Caldera upstream apache/caldera LICENSE (Apache-2.0); optional descriptor unavailable in M7 baseline; pin not verified",
	}
}

func handleCalderaAction(ctx context.Context, ac *actionContext) (map[string]any, error) {
	switch ac.action {
	case "start", "health":
		return map[string]any{"status": "running"}, nil
	case "rotate":
		ref, err := ac.m.rotateSessionToken(ctx, ac.session, ac.profile, ac.actionID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"rotated": true, "token_ref": ref}, nil
	case "stop":
		ac.stopAfter = true
		return map[string]any{"status": "stopping"}, nil
	case "start_operation":
		adversary, _ := ac.args["adversary_id"].(string)
		if _, ok := calderaAdversaries[adversary]; !ok {
			return nil, fmt.Errorf("services: caldera adversary %q is not allowlisted", adversary)
		}
		planner := "atomic"
		if p, ok := ac.args["planner"].(string); ok {
			switch p {
			case "atomic", "batch":
				planner = p
			default:
				return nil, fmt.Errorf("services: caldera planner %q is not allowlisted", p)
			}
		}
		group := "red"
		if g, ok := ac.args["group"].(string); ok && g != "" {
			if g != "red" {
				return nil, fmt.Errorf("services: caldera group %q is not allowlisted", g)
			}
			group = g
		}
		abilityIDs := []string{}
		if raw, ok := ac.args["ability_ids"]; ok && raw != nil {
			arr, ok := raw.([]any)
			if !ok || len(arr) > 20 {
				return nil, fmt.Errorf("services: caldera ability_ids must contain at most 20 entries")
			}
			for _, item := range arr {
				id, _ := item.(string)
				if _, ok := calderaAbilities[id]; !ok {
					return nil, fmt.Errorf("services: caldera ability %q is not allowlisted", id)
				}
				abilityIDs = append(abilityIDs, id)
			}
		}
		if len(abilityIDs) == 0 {
			for _, id := range CalderaAbilityIDs() {
				if calderaAbilities[id].Tactic == "discovery" {
					abilityIDs = append(abilityIDs, id)
					if len(abilityIDs) >= 4 {
						break
					}
				}
			}
		}
		argv := []string{"/usr/local/bin/caldera-server", "operation", "--adversary", adversary, "--planner", planner, "--group", group}
		for _, id := range abilityIDs {
			argv = append(argv, "--ability", id)
		}
		ac.execArgv = argv
		res, err := ac.exec(ctx, argv)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("services: caldera operation start exited %d", res.ExitCode)
		}
		operationID := fmt.Sprintf("op-%s", safeToken(adversary))
		ac.recordTechnique("T1219", "Remote Access Software", "success")
		for _, id := range abilityIDs {
			a := calderaAbilities[id]
			ac.recordTechnique(a.Technique, "", "success")
		}
		ac.setServiceField("operation", map[string]any{
			"operation_id": operationID, "adversary_id": adversary, "planner": planner,
			"ability_ids": abilityIDs, "group": group,
		})
		return map[string]any{"operation_id": operationID, "status": "started", "adversary_id": adversary, "planner": planner, "ability_ids": abilityIDs, "exit_code": res.ExitCode}, nil
	case "stop_operation":
		opID, _ := ac.args["operation_id"].(string)
		if strings.TrimSpace(opID) == "" {
			return nil, fmt.Errorf("services: operation_id is required")
		}
		argv := []string{"/usr/local/bin/caldera-server", "operation", "stop", "--id", safeToken(opID)}
		ac.execArgv = argv
		res, err := ac.exec(ctx, argv)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("services: caldera operation stop exited %d", res.ExitCode)
		}
		ac.setServiceField("operation", nil)
		return map[string]any{"operation_id": opID, "stopped": true, "exit_code": res.ExitCode}, nil
	case "list_agents":
		ac.execArgv = []string{"/usr/local/bin/caldera-server", "list", "agents"}
		res, err := ac.exec(ctx, ac.execArgv)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("services: caldera list_agents exited %d", res.ExitCode)
		}
		return map[string]any{"agents": []any{}, "exit_code": res.ExitCode}, nil
	case "list_abilities":
		return map[string]any{"abilities": CalderaAbilityIDs()}, nil
	default:
		return nil, fmt.Errorf("services: unsupported caldera action %q", ac.action)
	}
}
