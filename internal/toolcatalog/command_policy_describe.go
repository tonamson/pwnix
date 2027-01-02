package toolcatalog

// CommandGuardEntry is one row in the hard-block / dangerous-command policy
// surfaced to operators. The list is derived from the same classifier the
// engine uses (see ClassifyCommand), so the UI can never drift from the gate.
type CommandGuardEntry struct {
	Pattern     string `json:"pattern"`
	Category    string `json:"category"`
	Risk        string `json:"risk"`
	Scope       string `json:"scope,omitempty"`
	Description string `json:"description"`
	Source      string `json:"source"`
}

// CommandGuardPolicy is the part of the policy that is not editable data: the
// logic rules in code plus the two environment-variable lists.
type CommandGuardPolicy struct {
	Locked          []CommandGuardEntry `json:"locked"`
	OwnerAuthorized []CommandGuardEntry `json:"owner_authorized"`
}

// DescribeCommandGuard returns the read-only part of the command-guard policy.
func DescribeCommandGuard() CommandGuardPolicy {
	locked := make([]CommandGuardEntry, 0, len(logicRules)+len(sqlRules))
	add := func(pattern, category, scope, description string) {
		risk := "hard_block"
		if category == "persistence" {
			risk = "escalate_approval"
		}
		locked = append(locked, CommandGuardEntry{Pattern: pattern, Category: category, Risk: risk, Scope: scope, Description: description, Source: "code"})
	}
	for _, r := range logicRules {
		add(r.pattern, r.category, r.scope, r.desc)
	}
	for _, r := range sqlRules {
		add(r.pattern, "destructive", "all", r.desc)
	}
	return CommandGuardPolicy{Locked: append(locked, customEntries()...), OwnerAuthorized: ownerAuthorizedEntries()}
}

func customEntries() []CommandGuardEntry {
	customDestructiveMu.RLock()
	defer customDestructiveMu.RUnlock()
	out := make([]CommandGuardEntry, 0, len(customDestructivePatterns))
	for _, p := range customDestructivePatterns {
		out = append(out, CommandGuardEntry{
			Pattern:     p,
			Category:    "custom_destructive",
			Risk:        "hard_block",
			Description: "Operator-supplied destructive pattern (SetCustomDestructivePatterns).",
			Source:      "customDestructivePatterns",
		})
	}
	return out
}

func ownerAuthorizedEntries() []CommandGuardEntry {
	ownerAuthorizedMu.RLock()
	defer ownerAuthorizedMu.RUnlock()
	out := make([]CommandGuardEntry, 0, len(ownerAuthorizedPatterns))
	for _, p := range ownerAuthorizedPatterns {
		out = append(out, CommandGuardEntry{
			Pattern:     p,
			Category:    "owner_authorized",
			Risk:        "allow_autonomous",
			Description: "Owner standing pre-authorization — lets an otherwise-blocked destructive command run autonomously.",
			Source:      "ownerAuthorizedPatterns",
		})
	}
	return out
}
