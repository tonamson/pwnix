package agents

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Chain proposal schema limits. A worker may propose at most MaxChainMembers
// finding references and every chain text field is capped in runes so LLM
// output cannot bloat persisted findings/chains or notifications.
const (
	MaxChainMembers   = 10
	MaxChainTextRunes = 2000
)

// ChainStep is one ordered step in a proposed gadget/exploit chain. A step
// references a member finding by FindingID and/or FindingTitle and records the
// action and supporting evidence for that step.
type ChainStep struct {
	Order        int    `json:"order"`
	FindingID    string `json:"finding_id,omitempty"`
	FindingTitle string `json:"finding_title,omitempty"`
	Action       string `json:"action"`
	Evidence     string `json:"evidence"`
}

// ChainProposal is a worker-proposed gadget/exploit chain combining multiple
// findings into a higher-impact, evidence-backed sequence. ProposedSeverity is
// advisory only: the chain starts as a candidate and can only be verified and
// escalated through engine/verifier replay.
type ChainProposal struct {
	Title               string      `json:"title"`
	MemberFindingTitles []string    `json:"member_finding_titles"`
	MemberFindingIDs    []string    `json:"member_finding_ids"`
	Steps               []ChainStep `json:"steps"`
	Prerequisites       []string    `json:"prerequisites"`
	ProposedSeverity    string      `json:"proposed_severity"`
	Impact              string      `json:"impact"`
	Summary             string      `json:"summary"`
	Remediation         string      `json:"remediation"`
}

const workerChainGuidance = `Gadget and exploit chains (always consider):
- Always consider combining findings (even low/info) into gadget/exploit chains to reach maximum demonstrated impact instead of stopping at isolated low-impact findings.
- Propose chains in the optional "chains" array of the final AgentReport JSON with member finding titles/ids, prerequisites, ordered steps, proposed_severity and impact (plus summary and remediation).
- Every chains[].steps[].finding_title MUST be listed in that chain's member_finding_titles (and every steps[].finding_id in member_finding_ids); a step cannot reference a finding that is not listed as a member of that chain.
- Only claim chains supported by evidence from tool results or grounded observations; never invent capabilities, findings or missing evidence. Verify prerequisites before claiming a chain step is reachable.
- proposed_severity is advisory only and must reflect the demonstrated impact; never inflate severity by theoretical summation. Chain proposals are candidate-only and are verified later through evidence-backed end-to-end replay.
- Do not invent a chain_propose tool; chain proposals are part of the AgentReport JSON only.`

const plannerChainGuidance = `Gadget/exploit chain planning:
- Always consider whether findings (even low/info findings) can be combined into gadget/exploit chains for higher demonstrated impact.
- Prefer nodes that validate chain prerequisites and end-to-end chain verification; include a chain-building/verification task when multiple related findings exist (for example analyst/exploit chain mapping plus verifier or lab_replay end-to-end replay).
- Require evidence-backed chain severity that matches demonstrated impact, never theoretical summation; include lab-first replay of the maximal chain before proposing live promotion.`

const verifierChainGuidance = `Verifier gadget/exploit chain rules:
- Require end-to-end chain replay from a clean state for every proposed chain, replaying each member step and the combined chain rather than trusting theoretical composition.
- Reported chain severity must match the demonstrated impact from verified evidence; never theoretical summation, unverified severity or LLM-proposed severity without demonstrated end-to-end proof.
- If end-to-end replay fails or is blocked, keep the chain candidate/unverified and report the missing evidence; never mark an unreplayed chain verified.`

const reporterChainGuidance = `Gadget/Exploit Chains report section guidance:
- Include a Gadget/Exploit Chains section in the report using the subheading "Exploitation Results — Gadget & Exploit Chains" immediately after Findings and before Persistence, preserving every existing mandatory report heading and its order.
- For each chain include chain title, severity, status, ordered steps, member findings, evidence and remediation. Label proposed severity as advisory when it differs from demonstrated chain severity.
- If no chains are recorded in the grounded digest, state "none identified". Use only grounded facts from the digest; never invent chains, member findings, evidence or severity.
- Preserve the persistence/evasion rule: if persistence_not_performed is true, state that persistence and evasion activity was not performed; never infer or invent persistence or evasion.`

const supervisorChainGuidance = `Gadget/Exploit Chains oversight:
- When reviewing campaign progress, findings or reports, always consider whether findings (even low/info) can be combined into a gadget/exploit chain for maximum demonstrated impact, and surface missing chain prerequisites or verification gaps as impact gaps.
- Require end-to-end chain replay and evidence-backed chain severity before treating a chain as verified; never present theoretical summation or LLM-proposed severity as confirmed impact.
- Chain proposals come from worker AgentReport chains and engine verification; do not invent chains or a chain_propose tool.`

func normalizeChainLookupKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	for {
		s = strings.TrimSpace(s)
		idx := strings.LastIndex(s, " (")
		if idx <= 0 || !strings.HasSuffix(s, ")") {
			break
		}
		s = strings.TrimSpace(s[:idx])
	}
	for _, marker := range []string{" (independently ", " (confirmed", " (verified"} {
		if idx := strings.LastIndex(s, marker); idx > 0 {
			s = strings.TrimSpace(s[:idx])
		}
	}
	return strings.Join(strings.Fields(s), " ")
}

func validChainSeverity(s string) bool {
	switch s {
	case "low", "medium", "high", "critical":
		return true
	}
	return false
}

func validateChainTextField(field, value string, required bool) error {
	if strings.TrimSpace(value) == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		if !utf8.ValidString(value) {
			return fmt.Errorf("%s is not valid UTF-8", field)
		}
		return nil
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	if utf8.RuneCountInString(value) > MaxChainTextRunes {
		return fmt.Errorf("%s exceeds %d runes", field, MaxChainTextRunes)
	}
	return nil
}

// ValidateChainProposals validates all chain proposals in a worker
// AgentReport against the findings reported by the same worker. Findings
// referenced by title must match a reported finding title (case-insensitive);
// member finding IDs are opaque references validated against persisted run
// findings by the engine chain service.
func ValidateChainProposals(proposals []ChainProposal, findings []AgentFinding) error {
	return ValidateChainProposalsWithKnownFindingTitles(proposals, findings, nil)
}

// ValidateChainProposalsWithKnownFindingTitles validates chain proposals
// against findings reported by this worker plus titles of findings already
// persisted for the run (earlier nodes), which the engine's chain service
// resolves and verifies when persisting the proposal.
func ValidateChainProposalsWithKnownFindingTitles(proposals []ChainProposal, findings []AgentFinding, knownFindingTitles []string) error {
	if len(proposals) == 0 {
		return nil
	}
	knownTitles := make(map[string]struct{}, len(findings)+len(knownFindingTitles))
	for _, finding := range findings {
		if key := normalizeChainLookupKey(finding.Title); key != "" {
			knownTitles[key] = struct{}{}
		}
	}
	for _, title := range knownFindingTitles {
		if key := normalizeChainLookupKey(title); key != "" {
			knownTitles[key] = struct{}{}
		}
	}
	for i := range proposals {
		if err := validateChainProposal(i, proposals[i], knownTitles); err != nil {
			return err
		}
	}
	return nil
}

func validateChainProposal(index int, proposal ChainProposal, knownTitles map[string]struct{}) error {
	prefix := fmt.Sprintf("chains[%d]", index)

	if err := validateChainTextField(prefix+".title", proposal.Title, true); err != nil {
		return err
	}
	if err := validateChainTextField(prefix+".summary", proposal.Summary, true); err != nil {
		return err
	}
	if err := validateChainTextField(prefix+".impact", proposal.Impact, false); err != nil {
		return err
	}
	if err := validateChainTextField(prefix+".remediation", proposal.Remediation, false); err != nil {
		return err
	}
	if len(proposal.Steps) == 0 {
		return fmt.Errorf("%s: steps must not be empty", prefix)
	}
	if !validChainSeverity(proposal.ProposedSeverity) {
		return fmt.Errorf("%s: invalid proposed_severity %q; allowed values: low|medium|high|critical", prefix, proposal.ProposedSeverity)
	}

	totalMembers := len(proposal.MemberFindingTitles) + len(proposal.MemberFindingIDs)
	if totalMembers == 0 {
		return fmt.Errorf("%s: at least one member finding title or id is required", prefix)
	}
	if totalMembers > MaxChainMembers {
		return fmt.Errorf("%s: too many member findings (%d); maximum is %d", prefix, totalMembers, MaxChainMembers)
	}

	memberTitles := make(map[string]struct{}, len(proposal.MemberFindingTitles))
	for i, title := range proposal.MemberFindingTitles {
		field := fmt.Sprintf("%s.member_finding_titles[%d]", prefix, i)
		if err := validateChainTextField(field, title, true); err != nil {
			return err
		}
		key := normalizeChainLookupKey(title)
		if _, dup := memberTitles[key]; dup {
			return fmt.Errorf("%s: duplicate member finding title %q", prefix, title)
		}
		if _, ok := knownTitles[key]; !ok {
			return fmt.Errorf("%s: unknown member finding title %q", prefix, title)
		}
		memberTitles[key] = struct{}{}
	}

	memberIDs := make(map[string]struct{}, len(proposal.MemberFindingIDs))
	for i, rawID := range proposal.MemberFindingIDs {
		field := fmt.Sprintf("%s.member_finding_ids[%d]", prefix, i)
		if err := validateChainTextField(field, rawID, true); err != nil {
			return err
		}
		id := strings.TrimSpace(rawID)
		if _, dup := memberIDs[id]; dup {
			return fmt.Errorf("%s: duplicate member finding id %q", prefix, id)
		}
		memberIDs[id] = struct{}{}
	}

	for i, prerequisite := range proposal.Prerequisites {
		field := fmt.Sprintf("%s.prerequisites[%d]", prefix, i)
		if err := validateChainTextField(field, prerequisite, true); err != nil {
			return err
		}
	}

	for i, step := range proposal.Steps {
		stepPrefix := fmt.Sprintf("%s.steps[%d]", prefix, i)
		if step.Order != i+1 {
			return fmt.Errorf("%s: order must be %d (ordered, unique and contiguous starting at 1)", stepPrefix, i+1)
		}
		if err := validateChainTextField(stepPrefix+".finding_id", step.FindingID, false); err != nil {
			return err
		}
		if err := validateChainTextField(stepPrefix+".finding_title", step.FindingTitle, false); err != nil {
			return err
		}
		hasID := strings.TrimSpace(step.FindingID) != ""
		hasTitle := strings.TrimSpace(step.FindingTitle) != ""
		if !hasID && !hasTitle {
			return fmt.Errorf("%s: finding_id or finding_title is required", stepPrefix)
		}
		if hasTitle {
			key := normalizeChainLookupKey(step.FindingTitle)
			if _, ok := knownTitles[key]; !ok {
				return fmt.Errorf("%s: unknown member finding title %q", stepPrefix, step.FindingTitle)
			}
			if _, ok := memberTitles[key]; !ok {
				return fmt.Errorf("%s: finding_title %q is not a listed member finding", stepPrefix, step.FindingTitle)
			}
		}
		if hasID {
			id := strings.TrimSpace(step.FindingID)
			if _, ok := memberIDs[id]; !ok {
				return fmt.Errorf("%s: unknown member finding_id %q", stepPrefix, step.FindingID)
			}
		}
		if err := validateChainTextField(stepPrefix+".action", step.Action, true); err != nil {
			return err
		}
		if err := validateChainTextField(stepPrefix+".evidence", step.Evidence, true); err != nil {
			return err
		}
	}
	return nil
}
