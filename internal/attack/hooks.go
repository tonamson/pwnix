package attack

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"

	"rtresearch/internal/domain"
	"rtresearch/internal/playbooks"
	"rtresearch/internal/toolcatalog"
)

// invocationMapping maps one sandbox tool (and optionally one validated action
// value) to verified ATT&CK technique IDs. defaultIDs apply when the tool has
// no action discriminator or the action is not listed. scriptIDs are added when
// a non-empty script argument is present.
type invocationMapping struct {
	byAction   map[string][]string
	defaultIDs []string
	scriptIDs  []string
}

// invocationTechniques is the explicit U2 invocation hook table. Every ID is
// checked against the verified playbook ATT&CK map by tests and at runtime;
// unmapped tools record no ATT&CK step. evil_winrm_exec is intentionally absent
// because its manifest is omitted/fail-closed.
var invocationTechniques = map[string]invocationMapping{
	"nmap_scan": {
		defaultIDs: []string{"T1046"},
	},
	"netexec_action": {
		byAction: map[string][]string{
			"enum_shares":    {"T1021.002"},
			"enum_users":     {"T1087.002"},
			"enum_computers": {"T1087.002"},
			"enum_groups":    {"T1069.002"},
			"enum_pass_pol":  {"T1078"},
			"auth_check":     {"T1078"},
			"winrm_exec":     {"T1021.006"},
		},
	},
	"impacket_action": {
		byAction: map[string][]string{
			"secretsdump":  {"T1003.006"},
			"GetUserSPNs":  {"T1558.003"},
			"GetNPUsers":   {"T1558.004"},
			"lookupsid":    {"T1087.002"},
			"smbclient_ls": {"T1021.002"},
			"wmiexec":      {"T1047"},
		},
	},
	"bloodhound_collect": {
		defaultIDs: []string{"T1087.002"},
	},
	"certipy_action": {
		defaultIDs: []string{"T1649"},
	},
	"kerbrute_enum": {
		byAction: map[string][]string{
			"userenum":      {"T1087.002"},
			"passwordspray": {"T1110.003"},
		},
	},
	"winrm_powershell": {
		defaultIDs: []string{"T1021.006"},
		scriptIDs:  []string{"T1059.001"},
	},
}

// MappingTechniqueIDs returns every technique ID referenced by the invocation
// table (including per-action and script additions), sorted and de-duplicated.
func MappingTechniqueIDs() []string {
	seen := map[string]bool{}
	add := func(ids []string) {
		for _, id := range ids {
			seen[id] = true
		}
	}
	for _, m := range invocationTechniques {
		add(m.defaultIDs)
		add(m.scriptIDs)
		for _, ids := range m.byAction {
			add(ids)
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// TechniquesForInvocation resolves the ATT&CK techniques for one tool call.
// Unknown tools return no techniques; mapped tools with an unmapped action fail
// closed instead of silently recording the wrong technique.
func TechniquesForInvocation(tool string, args map[string]any) ([]string, error) {
	m, ok := invocationTechniques[strings.TrimSpace(tool)]
	if !ok {
		return nil, nil
	}
	ids := append([]string(nil), m.defaultIDs...)
	if len(m.byAction) > 0 {
		action := stringArg(args, "action")
		if action != "" {
			mapped, ok := m.byAction[action]
			if !ok {
				return nil, fmt.Errorf("attack: tool %q action %q has no verified ATT&CK mapping", tool, action)
			}
			ids = append([]string(nil), mapped...)
		}
	}
	if len(m.scriptIDs) > 0 && stringArg(args, "script") != "" {
		ids = append(ids, m.scriptIDs...)
	}
	return dedupeStrings(ids), nil
}

// InvocationOutcome maps an invocation/outcome status to an ATT&CK step
// outcome. Unknown statuses are recorded as unknown rather than invented.
func InvocationOutcome(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "done", "success", "completed":
		return OutcomeSuccess
	case "failed", "failure", "error":
		return OutcomeFailure
	case "denied", "blocked":
		return OutcomeDenied
	case "partial":
		return OutcomePartial
	default:
		return OutcomeUnknown
	}
}

// InvocationTarget returns the explicit host/domain target from validated tool
// arguments, preferring target, then targets, dc, hostname and domain. Values
// are bounded and never include secret fields.
func InvocationTarget(args map[string]any) string {
	if s := stringArg(args, "target"); s != "" {
		return s
	}
	if arr, ok := args["targets"].([]any); ok {
		parts := make([]string, 0, len(arr))
		for _, item := range arr {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				parts = append(parts, strings.TrimSpace(s))
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, ",")
		}
	}
	for _, key := range []string{"dc", "hostname", "domain"} {
		if s := stringArg(args, key); s != "" {
			return s
		}
	}
	return ""
}

// RecordForInvocation records the ATT&CK step(s) for one invocation. A playbook
// node technique ID overrides the table (the node is authoritative for its own
// technique). Returns nil for tools without an ATT&CK mapping.
func (r *Recorder) RecordForInvocation(
	ctx context.Context,
	inv domain.ToolInvocation,
	manifest toolcatalog.Manifest,
	args map[string]any,
	resolved toolcatalog.ResolvedActionPolicy,
	outcome string,
	evidenceRefs []string,
	playbookTechniqueID string,
) error {
	if r == nil || r.Store == nil {
		return fmt.Errorf("attack: store is not configured")
	}
	if args == nil && strings.TrimSpace(inv.ArgsJSON) != "" {
		_ = json.Unmarshal([]byte(inv.ArgsJSON), &args)
	}
	var ids []string
	override := strings.ToUpper(strings.TrimSpace(playbookTechniqueID))
	if override != "" {
		if !playbooks.IsVerifiedTechnique(override) {
			return fmt.Errorf("attack: unknown playbook ATT&CK technique %q", override)
		}
		ids = []string{override}
	} else {
		mapped, err := TechniquesForInvocation(manifest.Name, args)
		if err != nil {
			return err
		}
		ids = mapped
	}
	if len(ids) == 0 {
		return nil
	}
	run, err := r.Store.GetRun(ctx, inv.RunID)
	if err != nil {
		return fmt.Errorf("attack: load run for invocation: %w", err)
	}
	target := InvocationTarget(args)
	platform := strings.TrimSpace(manifest.Platform)
	if platform == "" {
		platform = "network"
	}
	refs := append([]string(nil), evidenceRefs...)
	if strings.TrimSpace(inv.StdoutArtifactID) != "" {
		refs = append(refs, inv.StdoutArtifactID)
	}
	if strings.TrimSpace(inv.StderrArtifactID) != "" {
		refs = append(refs, inv.StderrArtifactID)
	}
	refs = dedupeStrings(refs)
	refJSON, err := json.Marshal(refs)
	if err != nil {
		return fmt.Errorf("attack: encode evidence refs: %w", err)
	}
	stepOutcome := InvocationOutcome(outcome)
	for _, id := range ids {
		tech, ok := playbooks.LookupTechnique(id)
		if !ok {
			return fmt.Errorf("attack: mapped ATT&CK technique %q is not verified", id)
		}
		step := domain.AttackStep{
			ID:              uuid.NewString(),
			EngagementID:    run.EngagementID,
			RunID:           inv.RunID,
			NodeID:          inv.NodeID,
			InvocationID:    inv.ID,
			Tactic:          tech.Tactic,
			TechniqueID:     tech.ID,
			TechniqueName:   tech.Name,
			Platform:        platform,
			Target:          target,
			Outcome:         stepOutcome,
			EvidenceRefJSON: string(refJSON),
		}
		if err := r.RecordStep(ctx, step); err != nil {
			return err
		}
	}
	return nil
}

// CleanupDeclared reports whether a playbook technique declares at least one
// cleanup obligation.
func CleanupDeclared(playbookContext map[string]string) bool {
	return strings.TrimSpace(playbookContext["cleanup"]) != ""
}

// RequiresCleanupPlan reports whether an invocation must have a declared
// cleanup plan before it may execute: persistence techniques, persistence or
// destructive action classes, and explicit persistence/destructive step-up
// classes all require cleanup.
func RequiresCleanupPlan(playbookContext map[string]string, actionClass string) bool {
	if strings.EqualFold(strings.TrimSpace(playbookContext["tactic"]), "persistence") {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(actionClass)) {
	case "persistence", "destructive":
		return true
	}
	for _, class := range strings.Split(playbookContext["step_up_classes"], ",") {
		switch strings.ToLower(strings.TrimSpace(class)) {
		case "persistence", "destructive":
			return true
		}
	}
	return false
}

// CleanupEntries parses the compiler's "kind: description" cleanup context
// joined by "; ". Invalid entries are ignored; callers validate the primary
// kind when they register the cleanup action.
func CleanupEntries(playbookContext map[string]string) []playbooks.PlaybookCleanupEntry {
	raw := strings.TrimSpace(playbookContext["cleanup"])
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ";")
	out := make([]playbooks.PlaybookCleanupEntry, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kind, desc, ok := strings.Cut(part, ":")
		if !ok || strings.TrimSpace(desc) == "" {
			continue
		}
		out = append(out, playbooks.PlaybookCleanupEntry{
			Kind:        strings.TrimSpace(kind),
			Description: strings.TrimSpace(desc),
		})
	}
	return out
}

func stringArg(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	s, _ := args[key].(string)
	return strings.TrimSpace(s)
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
