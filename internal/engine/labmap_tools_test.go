package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"pwnix/internal/owasplab"
)

func TestLabmapQueryRegistrationAndValidation(t *testing.T) {
	spec, ok := LookupInternalTool(ToolLabmapQuery)
	if !ok {
		t.Fatal("labmap_query not registered")
	}
	if spec.GateMode != GateModeReadonlyLocal || spec.NetworkMode != "local" || spec.PlannerSelectable != true || spec.OperatorOnly {
		t.Fatalf("unexpected spec metadata: %+v", spec)
	}
	rationale, ok := ReadonlyLocalToolRationale(ToolLabmapQuery)
	if !ok || rationale == "" {
		t.Fatal("missing readonly_local rationale")
	}
	hasToolForRole := func(role string) bool {
		for _, listed := range ListInternalTools(role) {
			if listed.Name == ToolLabmapQuery {
				return true
			}
		}
		return false
	}
	if !hasToolForRole("planner") {
		t.Fatal("planner must see labmap_query")
	}
	for _, role := range []string{"supervisor", "assistant"} {
		if hasToolForRole(role) {
			t.Fatalf("role %s must not see labmap_query", role)
		}
	}
	// Strict validation.
	for _, bad := range []string{`{}`, `{"query":"category"}`, `{"query":"category","value":"A11"}`, `{"query":"bogus"}`, `{"query":"list","value":"x"}`, `{"query":"list","extra":1}`, `{"query":"list","value":null}`} {
		if _, err := validateLabmapQueryArgs(json.RawMessage(bad)); err == nil {
			t.Errorf("expected validation error for %s", bad)
		}
	}
	canonical, err := validateLabmapQueryArgs(json.RawMessage(`{"query":" Category ","value":" A03 "}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(canonical), `"query":"category"`) || !strings.Contains(string(canonical), `"value":"A03"`) {
		t.Fatalf("unexpected canonical: %s", canonical)
	}
	// Execute returns map-matching JSON and bounded output.
	out, err := spec.Execute(context.Background(), InternalToolRequest{CanonicalArgs: string(canonical)})
	if err != nil {
		t.Fatal(err)
	}
	var got owasplab.Category
	if err := json.Unmarshal([]byte(out.Output), &got); err != nil {
		t.Fatalf("invalid output JSON: %v", err)
	}
	if got.ID != "A03" {
		t.Fatalf("category=%s", got.ID)
	}
	listCanonical, err := validateLabmapQueryArgs(json.RawMessage(`{"query":"list"}`))
	if err != nil {
		t.Fatal(err)
	}
	listOut, err := spec.Execute(context.Background(), InternalToolRequest{CanonicalArgs: string(listCanonical)})
	if err != nil {
		t.Fatal(err)
	}
	if len(listOut.Output) > maxLabmapQueryOutputBytes {
		t.Fatalf("list output too large: %d", len(listOut.Output))
	}
	// Policy metadata is low risk local without approval.
	meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
	if err != nil || meta.Name != ToolLabmapQuery || meta.Risk != "low" || meta.RequiresApproval || meta.NetworkMode != "local" {
		t.Fatalf("meta=%+v err=%v", meta, err)
	}
}
