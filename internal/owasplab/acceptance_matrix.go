package owasplab

import (
	"fmt"
	"sort"
	"strings"
)

// Workflow is one required or optional Phase 2 acceptance workflow.
type Workflow struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Required    bool   `json:"required"`
	Description string `json:"description"`
}

// AcceptanceMatrix is the canonical workflow checklist for OWASP Phase 2.
type AcceptanceMatrix struct {
	Workflows []Workflow `json:"workflows"`
}

// Has reports whether the matrix contains a workflow with id.
func (m AcceptanceMatrix) Has(id string) bool {
	id = strings.TrimSpace(id)
	for _, w := range m.Workflows {
		if w.ID == id {
			return true
		}
	}
	return false
}

// Workflow returns one workflow by id.
func (m AcceptanceMatrix) Workflow(id string) (Workflow, bool) {
	for _, w := range m.Workflows {
		if w.ID == id {
			return w, true
		}
	}
	return Workflow{}, false
}

// RequiredIDs returns required workflow ids in matrix order.
func (m AcceptanceMatrix) RequiredIDs() []string {
	out := []string{}
	for _, w := range m.Workflows {
		if w.Required {
			out = append(out, w.ID)
		}
	}
	return out
}

// AcceptanceMatrix returns the canonical Phase 2 workflow matrix.
func AcceptanceMatrixPlan() AcceptanceMatrix {
	return AcceptanceMatrix{Workflows: []Workflow{
		{ID: "lab", Title: "Lab lifecycle and isolation", Required: true, Description: "Pinned lab-owasp10 bring-up, health, localhost-only ports, lab-net isolation and cleanup."},
		{ID: "tools", Title: "Tool catalog availability", Required: true, Description: "Authenticated /api/v1/tools contains required app/OWASP tools with expected metadata."},
		{ID: "harness", Title: "Harness/sandbox/rtguard checks", Required: true, Description: "No host Docker socket, dind/rtguard/L3/rtnet readiness and sandbox cleanup hooks."},
		{ID: "agent", Title: "Supervisor/planner/worker loop", Required: true, Description: "V3 campaign confirmation, role-scoped DAG, policy/scope/approval-gated tool execution."},
		{ID: "negatives", Title: "Negative security cases", Required: true, Description: "Auth/scope/approval hash/replay/step-up/rate-limit denials create no side effects."},
		{ID: "poc", Title: "PoC package/replay/verification", Required: true, Description: "Approval-gated sandbox PoC replay, evidence and independent verification."},
		{ID: "report", Title: "Reports/exports/graph/Navigator", Required: true, Description: "U4 profiles EN/VI JSON/MD/HTML/ZIP, graph, Navigator and evidence grounding."},
		{ID: "runtime", Title: "Session/script runtime", Required: true, Description: "Approval-gated lab session and script execution with logs/cleanup."},
		{ID: "chain_map", Title: "Chain map CLI/tool", Required: true, Description: "labmap_query matches rtlabmap JSON for A01–A10/apps/chains."},
		{ID: "capture", Title: "U7 full capture + encrypted blobs", Required: true, Description: "trace_capture_mode=full, LLM call/trajectory rows, RTENC1 blobs and secret boundary."},
		{ID: "knowledge", Title: "Knowledge FTS ingestion", Required: true, Description: "Knowledge lake ingestion/search with provenance/ATEC boundary."},
		{ID: "datasets", Title: "rtexport datasets/manifests", Required: true, Description: "SFT/DPO/RL/raw JSONL.gz, manifest schema/hash/splits, target evidence boundary."},
		{ID: "atec", Title: "ATEC evidence custody boundary", Required: true, Description: "Operator secrets redacted; authorized target proof preserved as required evidence."},
		{ID: "cleanup", Title: "Cleanup and no leftovers", Required: true, Description: "Lab containers removed, no out-of-scope side effects or lingering test stacks."},
	}}
}

// RequiredToolsForApp returns the sorted existing tool names referenced by the
// map categories that contain a lab entry for app, plus the baseline web/PoC
// catalog required for every app. The list is derived from the embedded map
// rather than a second hand-maintained tool list.
func RequiredToolsForApp(app string) ([]string, error) {
	normalized := strings.ToLower(strings.TrimSpace(app))
	a, ok := FindApp(normalized)
	if !ok {
		return nil, fmt.Errorf("owasplab: unknown app %q", app)
	}
	want := strings.ToLower(a.Name)
	seen := map[string]bool{}
	for _, name := range []string{"http_fetch", "poc_runner", "payload_lookup"} {
		seen[name] = true
	}
	for _, c := range Categories() {
		hasApp := false
		for _, l := range c.Labs {
			if strings.EqualFold(l.App, want) {
				hasApp = true
				break
			}
		}
		if !hasApp {
			continue
		}
		for _, tr := range c.ExistingTools {
			if tr.Status == StatusExisting {
				seen[tr.Name] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

// AppExpectedDigests returns image digest pins from the map keyed by app name.
// AppExpectedDigests returns the pinned @sha256 image per app for acceptance
// verification. Only the reproducible lab-owasp10 apps are digest-pinned; the
// opt-in lab-bench apps (DVWA/bWAPP) track :latest and are omitted.
func AppExpectedDigests() map[string]string {
	out := map[string]string{}
	for _, a := range Apps() {
		if a.Profile == BenchProfileName {
			continue
		}
		out[strings.ToLower(a.Name)] = a.Image
	}
	return out
}

// CategoryIDs returns A01..A10 in order.
func CategoryIDs() []string {
	out := []string{}
	for _, c := range Categories() {
		out = append(out, c.ID)
	}
	return out
}
