package owasplab

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestLabmapToolRejectsUnknownCategory(t *testing.T) {
	if _, err := QueryMap(Query{Mode: "category", Value: "A11"}); err == nil {
		t.Fatal("expected error")
	}
	if _, err := QueryMap(Query{Mode: "bogus", Value: "x"}); err == nil {
		t.Fatal("expected unknown mode error")
	}
	if _, err := QueryMap(Query{Mode: "list", Value: "x"}); err == nil {
		t.Fatal("expected list value error")
	}
	if _, err := QueryMap(Query{Mode: "app", Value: "no-such-app"}); err == nil {
		t.Fatal("expected unknown app error")
	}
	if _, err := QueryMap(Query{Mode: "chain", Value: "no-such-chain"}); err == nil {
		t.Fatal("expected unknown chain error")
	} else if !strings.Contains(err.Error(), "valid: ") {
		t.Fatalf("unknown chain error must list valid IDs: %v", err)
	}
	// Missing values must fail with an explicit non-empty-value error that
	// lists the valid chains so agents can self-correct.
	for _, mode := range []string{"category", "app", "chain"} {
		_, err := QueryMap(Query{Mode: mode})
		if err == nil || !strings.Contains(err.Error(), "requires a non-empty value") {
			t.Fatalf("mode %s: expected non-empty value error, got %v", mode, err)
		}
		if mode == "chain" && !strings.Contains(err.Error(), "non-empty value (valid: ") {
			t.Fatalf("chain error must list valid IDs: %v", err)
		}
	}
}

func TestLabmapToolMatchesCLIJSON(t *testing.T) {
	// Categories A01..A10 must match the embedded map exactly (same JSON as
	// the CLI's rtlabmap category <id> --json output).
	for _, c := range Categories() {
		got, err := QueryMap(Query{Mode: "category", Value: c.ID})
		if err != nil {
			t.Fatalf("category %s: %v", c.ID, err)
		}
		want, _ := json.Marshal(c)
		raw, _ := json.Marshal(got)
		if string(raw) != string(want) {
			t.Fatalf("category %s mismatch: got=%s want=%s", c.ID, raw, want)
		}
	}
	// All apps (canonical and lab-* service alias) and chains match the map.
	for _, a := range Apps() {
		for _, name := range []string{a.Name, a.Service} {
			got, err := QueryMap(Query{Mode: "app", Value: name})
			if err != nil {
				t.Fatalf("app %s: %v", name, err)
			}
			if !reflect.DeepEqual(got, a) {
				t.Fatalf("app %s mismatch: %+v", name, got)
			}
		}
	}
	for _, ch := range Chains() {
		got, err := QueryMap(Query{Mode: "chain", Value: ch.ID})
		if err != nil {
			t.Fatalf("chain %s: %v", ch.ID, err)
		}
		want, _ := json.Marshal(ch)
		raw, _ := json.Marshal(got)
		if string(raw) != string(want) {
			t.Fatalf("chain %s mismatch", ch.ID)
		}
	}
	// List mode returns a bounded summary with all IDs.
	got, err := QueryMap(Query{Mode: "list", JSON: true})
	if err != nil {
		t.Fatal(err)
	}
	summary, ok := got.(ListSummary)
	if !ok {
		t.Fatalf("list type = %T", got)
	}
	if summary.Profile != ProfileName || len(summary.Top10) != 10 || len(summary.Apps) != 3 || len(summary.Chains) != len(Chains()) {
		t.Fatalf("unexpected list summary: %+v", summary)
	}
	raw, _ := json.Marshal(summary)
	if len(raw) > 32*1024 {
		t.Fatalf("list summary exceeds bound: %d bytes", len(raw))
	}
}

func TestToolSpec(t *testing.T) {
	spec := ToolSpec()
	if spec["name"] != "labmap_query" || spec["read_only"] != true || spec["network"] != false {
		t.Fatalf("unexpected spec: %+v", spec)
	}
	schema, ok := spec["schema"].(map[string]any)
	if !ok || schema["additionalProperties"] != false {
		t.Fatalf("schema not strict: %+v", spec)
	}
	props := schema["properties"].(map[string]any)
	for _, key := range []string{"query", "value", "json"} {
		if _, ok := props[key]; !ok {
			t.Fatalf("schema missing %s", key)
		}
	}
	if _, ok := props["approval_id"]; ok {
		t.Fatal("schema must not accept approval_id")
	}
}
