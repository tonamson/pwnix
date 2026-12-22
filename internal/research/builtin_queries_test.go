package research

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBuiltinQueryPacksDeterministic(t *testing.T) {
	specs := DefaultBuiltinQueries()
	require.Len(t, specs, 6)
	expected := map[string]struct {
		cwe      string
		sink     string
		severity string
	}{
		"sql-injection":      {"CWE-89", "sql", "high"},
		"command-injection":  {"CWE-78", "command", "critical"},
		"path-traversal":     {"CWE-22", "path", "high"},
		"ssrf-unvalidated":   {"CWE-918", "ssrf", "high"},
		"unsafe-deserialize": {"CWE-502", "deserialize", "high"},
		"template-injection": {"CWE-1336", "template", "high"},
	}
	for _, spec := range specs {
		want, ok := expected[spec.ID]
		require.True(t, ok, "unexpected query id %q", spec.ID)
		require.Equal(t, want.cwe, spec.CWE)
		require.Equal(t, want.severity, spec.Severity)
		require.Contains(t, spec.Sinks, want.sink)
		require.NotEmpty(t, spec.Sources)
		require.NoError(t, ValidateQuerySpec(spec))
	}
	// Returned slice/specs are fresh copies: callers cannot mutate defaults.
	specs[0].Sources[0] = "mutated"
	again := DefaultBuiltinQueries()
	require.NotEqual(t, "mutated", again[0].Sources[0])
}

func TestTaintCustomQuerySpecAndNegativeCases(t *testing.T) {
	t.Run("all six default packs map indexed sinks", func(t *testing.T) {
		h := newStaticHarness(t)
		content := `from flask import Flask, request, render_template_string
import pickle
import subprocess
import requests

@app.get("/all")
def all_sinks():
    q = request.args.get("q")
    cursor.execute("SELECT " + q)
    subprocess.run("echo " + q, shell=True)
    open(q)
    requests.get(q)
    pickle.loads(q)
    render_template_string(q)
`
		asset := h.ingestFiles(map[string]string{"all_sinks.py": content})
		analyzer := &BuiltinAnalyzer{Store: h.env.st, Artifacts: h.env.arts, Redactor: h.redactor}
		report, err := analyzer.Analyze(h.env.ctx, AnalyzeRequest{
			EngagementID: h.env.engID, RunID: "run-all-six", SourceAssetID: asset.ID,
		})
		require.NoError(t, err)
		require.Equal(t, "2.1.0", report.Version)
		require.Len(t, report.Runs, 1)
		require.Len(t, report.Runs[0].Results, 6)
		expected := map[string]struct {
			cwe  string
			kind string
		}{
			"sql-injection":      {"CWE-89", "sql"},
			"command-injection":  {"CWE-78", "command"},
			"path-traversal":     {"CWE-22", "path"},
			"ssrf-unvalidated":   {"CWE-918", "ssrf"},
			"unsafe-deserialize": {"CWE-502", "deserialize"},
			"template-injection": {"CWE-1336", "template"},
		}
		seen := map[string]bool{}
		for _, result := range report.Runs[0].Results {
			want, ok := expected[result.RuleID]
			require.True(t, ok, "unexpected rule %q", result.RuleID)
			seen[result.RuleID] = true
			require.Equal(t, want.cwe, result.Properties["cwe"])
			require.Equal(t, want.kind, result.Properties["sink_kind"])
			require.Equal(t, "heuristic", result.Confidence)
			require.Equal(t, "heuristic", result.Properties["confidence"])
			require.Equal(t, "intraprocedural", result.Properties["taint_scope"])
			require.NotEmpty(t, result.Properties["snippet_hash"])
			require.Contains(t, result.Message.Text, want.cwe)
			require.NotContains(t, result.Message.Text, "request.args")
			require.NotContains(t, result.Message.Text, "<")
			require.Len(t, result.Locations, 1)
			require.Equal(t, "all_sinks.py", result.Locations[0].PhysicalLocation.ArtifactLocation.URI)
			require.Greater(t, result.Locations[0].PhysicalLocation.Region.StartLine, 0)
		}
		require.Len(t, seen, 6)
		// All matched sinks are persisted as source_sinks rows.
		sinks, err := h.env.st.ListSourceSinksByAsset(h.env.ctx, asset.ID)
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(sinks), 6)
	})

	t.Run("custom QuerySpec with source propagation and rule match", func(t *testing.T) {
		h := newStaticHarness(t)
		content := `def handler():
    raw = request.custom()
    value = raw
    custom_danger(value)

def safe():
    custom_danger("safe")
`
		asset := h.ingestFiles(map[string]string{"app.py": content})
		sinkLine := lineNumberContaining(content, "custom_danger(value)")
		safeLine := lineNumberContaining(content, `custom_danger("safe")`)
		require.NotZero(t, sinkLine)
		require.NotZero(t, safeLine)
		analyzer := &BuiltinAnalyzer{
			Store: h.env.st, Artifacts: h.env.arts, Redactor: h.redactor,
			Queries: []QuerySpec{{
				ID:       "custom-danger",
				CWE:      "CWE-78",
				Sources:  []string{"request.custom"},
				Sinks:    []string{"custom_danger"},
				Severity: "medium",
				Rules:    []string{`re:custom_danger\s*\(`},
			}},
		}
		require.NoError(t, analyzer.Available(h.env.ctx))
		report, err := analyzer.Analyze(h.env.ctx, AnalyzeRequest{
			EngagementID: h.env.engID, RunID: "run-custom", SourceAssetID: asset.ID,
		})
		require.NoError(t, err)
		require.Len(t, report.Runs, 1)
		require.Len(t, report.Runs[0].Results, 1)
		result := report.Runs[0].Results[0]
		require.Equal(t, "custom-danger", result.RuleID)
		require.Equal(t, "CWE-78", result.Properties["cwe"])
		require.Equal(t, "custom", result.Properties["sink_kind"])
		require.Equal(t, "heuristic", result.Confidence)
		require.Equal(t, "app.py", result.Locations[0].PhysicalLocation.ArtifactLocation.URI)
		require.Equal(t, sinkLine, result.Locations[0].PhysicalLocation.Region.StartLine)
		require.NotEqual(t, safeLine, result.Locations[0].PhysicalLocation.Region.StartLine)
		// Custom rule packs persist the matched SourceSink record.
		sinks, err := h.env.st.ListSourceSinksByAsset(h.env.ctx, asset.ID)
		require.NoError(t, err)
		foundCustomSink := false
		for _, sk := range sinks {
			if sk.Line == sinkLine && sk.Kind == "custom" {
				foundCustomSink = true
				require.Equal(t, "builtin", sk.Analyzer)
			}
		}
		require.True(t, foundCustomSink)
	})

	t.Run("no interprocedural claims", func(t *testing.T) {
		h := newStaticHarness(t)
		content := `package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	input := r.URL.Query().Get("q")
	helper(input)
}

func helper(q string) {
	db.Query(q)
}
`
		asset := h.ingestFiles(map[string]string{"inter.go": content})
		analyzer := &BuiltinAnalyzer{Store: h.env.st, Artifacts: h.env.arts, Redactor: h.redactor}
		report, err := analyzer.Analyze(h.env.ctx, AnalyzeRequest{
			EngagementID: h.env.engID, RunID: "run-inter", SourceAssetID: asset.ID,
		})
		require.NoError(t, err)
		require.Empty(t, report.Runs[0].Results, "taint must not cross function calls")
	})

	t.Run("safe parameterized and overwritten variables are not flagged", func(t *testing.T) {
		h := newStaticHarness(t)
		content := `package main

import "net/http"

func safe(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	id = "static"
	db.Query(id)
	rows, err := db.Query("SELECT * FROM t WHERE id = ?", id)
	_ = rows
	_ = err
}
`
		asset := h.ingestFiles(map[string]string{"safe.go": content})
		analyzer := &BuiltinAnalyzer{Store: h.env.st, Artifacts: h.env.arts, Redactor: h.redactor}
		report, err := analyzer.Analyze(h.env.ctx, AnalyzeRequest{
			EngagementID: h.env.engID, RunID: "run-safe", SourceAssetID: asset.ID,
		})
		require.NoError(t, err)
		require.Empty(t, report.Runs[0].Results)
	})

	t.Run("invalid query specs and disabled builtin fail closed", func(t *testing.T) {
		badSpecs := map[string]QuerySpec{
			"empty id":       {CWE: "CWE-89", Sources: []string{"req."}, Sinks: []string{"sql"}, Severity: "high"},
			"bad cwe":        {ID: "x", CWE: "89", Sources: []string{"req."}, Sinks: []string{"sql"}, Severity: "high"},
			"no sources":     {ID: "x", CWE: "CWE-89", Sinks: []string{"sql"}, Severity: "high"},
			"no sinks/rules": {ID: "x", CWE: "CWE-89", Sources: []string{"req."}, Severity: "high"},
			"bad severity":   {ID: "x", CWE: "CWE-89", Sources: []string{"req."}, Sinks: []string{"sql"}, Severity: "urgent"},
			"bad regex rule": {ID: "x", CWE: "CWE-89", Sources: []string{"req."}, Sinks: []string{"sql"}, Severity: "high", Rules: []string{"re:["}},
			"empty source":   {ID: "x", CWE: "CWE-89", Sources: []string{""}, Sinks: []string{"sql"}, Severity: "high"},
		}
		for name, spec := range badSpecs {
			require.Error(t, ValidateQuerySpec(spec), name)
		}
		h := newStaticHarness(t)
		asset := h.ingestFiles(map[string]string{"a.py": "def f():\n    pass\n"})
		bad := &BuiltinAnalyzer{
			Store: h.env.st, Artifacts: h.env.arts, Redactor: h.redactor,
			Queries: []QuerySpec{{ID: "bad", CWE: "CWE-89", Sources: []string{"req."}, Sinks: []string{"sql"}, Severity: "bogus"}},
		}
		_, err := bad.Analyze(h.env.ctx, AnalyzeRequest{
			EngagementID: h.env.engID, RunID: "run-bad", SourceAssetID: asset.ID,
		})
		require.Error(t, err)
		disabled := &BuiltinAnalyzer{Store: h.env.st, Artifacts: h.env.arts, Disabled: true}
		require.ErrorIs(t, disabled.Available(h.env.ctx), ErrToolUnavailable)
	})
}
