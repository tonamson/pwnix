package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pwnix/internal/owasplab"
)

func fakeRenderedReport(t *testing.T, profile, lang, missing string) renderedReport {
	t.Helper()
	spec, ok := owasplab.ReportProfileByID(profile)
	if !ok {
		t.Fatalf("unknown profile %s", profile)
	}
	sections := []string{}
	for _, h := range spec.Headings(lang) {
		if h != missing {
			sections = append(sections, h)
		}
	}
	nav := []byte(`{"techniques":[{"techniqueID":"T1190"}]}`)
	return renderedReport{
		Profile: profile, Language: lang, Markdown: "# Report\n", Sections: sections,
		JSON: []byte(`{"profile":"` + profile + `","language":"` + lang + `"}`),
		HTML: []byte("<html></html>"), Navigator: nav, HasZIP: true, HasGraph: true, InputHash: "abc123",
	}
}

func TestReportMissingSectionFails(t *testing.T) {
	rr := fakeRenderedReport(t, "bug_bounty", "en", "Evidence")
	c := checkRenderedReport(rr, "bug_bounty", "en")
	if c.Status != CheckFail {
		t.Fatalf("status=%s detail=%s", c.Status, c.Detail)
	}
	good := fakeRenderedReport(t, "bug_bounty", "en", "")
	if c := checkRenderedReport(good, "bug_bounty", "en"); c.Status != CheckPass {
		t.Fatalf("good report failed: %+v", c)
	}
	// VI headings differ from EN: an EN document checked as VI fails.
	if c := checkRenderedReport(good, "bug_bounty", "vi"); c.Status != CheckFail {
		t.Fatalf("language mismatch accepted: %+v", c)
	}
	vi := fakeRenderedReport(t, "bug_bounty", "vi", "")
	if c := checkRenderedReport(vi, "bug_bounty", "vi"); c.Status != CheckPass {
		t.Fatalf("vi report failed: %+v", c)
	}
	// Language/profile mismatch fails.
	if c := checkRenderedReport(good, "client_redteam", "en"); c.Status != CheckFail {
		t.Fatalf("profile mismatch accepted: %+v", c)
	}
	// Invalid JSON/HTML fails.
	badJSON := good
	badJSON.JSON = []byte("not-json")
	if c := checkRenderedReport(badJSON, "bug_bounty", "en"); c.Status != CheckFail {
		t.Fatalf("invalid JSON accepted: %+v", c)
	}
	badHTML := good
	badHTML.HTML = nil
	if c := checkRenderedReport(badHTML, "bug_bounty", "en"); c.Status != CheckFail {
		t.Fatalf("missing HTML accepted: %+v", c)
	}
	// Invalid navigator fails.
	badNav := good
	badNav.Navigator = []byte(`{"techniques":[{"techniqueID":"BAD"}]}`)
	if c := checkRenderedReport(badNav, "bug_bounty", "en"); c.Status != CheckFail {
		t.Fatalf("invalid navigator accepted: %+v", c)
	}
}

func TestNavigatorRejectsInvalidTechnique(t *testing.T) {
	layer := []byte(`{"techniques":[{"techniqueID":"NOT-A-TECHNIQUE"}]}`)
	if err := validateNavigator(layer); err == nil {
		t.Fatal("expected error")
	}
	if err := validateNavigator([]byte(`{"techniques":[{"techniqueID":"T1190"},{"techniqueID":"T1562.001"}]}`)); err != nil {
		t.Fatalf("valid navigator rejected: %v", err)
	}
	if err := validateNavigator([]byte(`{"techniques":[]}`)); err != nil {
		t.Fatalf("valid empty navigator rejected: %v", err)
	}
	if err := validateNavigator(nil); err == nil {
		t.Fatal("nil navigator accepted")
	}
}

func buildFakeReportZIP(t *testing.T, profile, lang string) []byte {
	t.Helper()
	files := map[string][]byte{
		"report.md":             []byte("# Report\n"),
		"report.html":           []byte("<!doctype html><html><body>report</body></html>"),
		"report.json":           []byte(`{"profile":"` + profile + `"}`),
		"graph.json":            []byte(`{"nodes":[],"edges":[]}`),
		"graph.mmd":             []byte("graph TD\n"),
		"attack-navigator.json": []byte(`{"techniques":[{"techniqueID":"T1190"}]}`),
	}
	type mf struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
		Kind   string `json:"kind"`
	}
	manifest := struct {
		SchemaVersion int    `json:"schema_version"`
		Kind          string `json:"kind"`
		Profile       string `json:"profile"`
		Language      string `json:"language"`
		InputHash     string `json:"input_hash"`
		Files         []mf   `json:"files"`
	}{SchemaVersion: 2, Kind: "profile_report", Profile: profile, Language: lang, InputHash: "hash-" + profile + "-" + lang}
	for _, name := range []string{"report.md", "report.html", "report.json", "graph.json", "graph.mmd", "attack-navigator.json"} {
		data := files[name]
		sum := sha256.Sum256(data)
		manifest.Files = append(manifest.Files, mf{Path: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)), Kind: "generated"})
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	files["manifest.json"] = raw
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"report.md", "report.html", "report.json", "graph.json", "graph.mmd", "attack-navigator.json", "manifest.json"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newFakeReportAPI(t *testing.T) *httptest.Server {
	t.Helper()
	approvals := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/runs/run-1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "run-1", "status": "completed"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/reports":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			profile, _ := body["profile"].(string)
			lang, _ := body["language"].(string)
			spec, _ := owasplab.ReportProfileByID(profile)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"report_run": map[string]any{"id": "rep-" + profile + "-" + lang, "profile": profile, "language": lang, "input_hash": "hash-" + profile + "-" + lang},
				"preview": map[string]any{
					"report_run_id": "rep-" + profile + "-" + lang, "profile": profile, "language": lang,
					"markdown": "# report", "headings": spec.Headings(lang),
					"blocks": []any{}, "summary": "s", "input_hash": "hash-" + profile + "-" + lang,
					"narrative_status": "deterministic_only",
				},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/reports/rep-") && !strings.Contains(r.URL.Path, "/export"):
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/reports/")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"report_run":       map[string]any{"id": id, "input_hash": "hash"},
				"input_fresh":      true,
				"narrative_status": "deterministic_only",
				"exports":          []any{},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/approvals":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := "appr-1"
			hash := "hash-1"
			approvals[id] = hash
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"approval_id": id, "approval_hash": hash, "status": "pending"})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/approvals/") && strings.HasSuffix(r.URL.Path, "/approve"):
			_ = json.NewEncoder(w).Encode(map[string]any{"approval_id": "appr-1", "status": "approved"})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/reports/") && strings.HasSuffix(r.URL.Path, "/export"):
			if r.Header.Get("X-RT-Approval-Id") == "" || r.Header.Get("X-RT-Approval-Hash") == "" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":{"code":"approval_required","message":"approval required"}}`))
				return
			}
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/reports/")
			id = strings.TrimSuffix(id, "/export")
			profile := "bug_bounty"
			lang := "en"
			if rest := strings.TrimPrefix(id, "rep-"); rest != id {
				if idx := strings.LastIndex(rest, "-"); idx > 0 {
					profile = rest[:idx]
					lang = rest[idx+1:]
				}
			}
			format := r.URL.Query().Get("format")
			switch format {
			case "zip":
				w.Header().Set("Content-Type", "application/zip")
				_, _ = w.Write(buildFakeReportZIP(t, profile, lang))
			case "md":
				w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
				_, _ = w.Write([]byte("# report\n"))
			case "json":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"report":"ok"}`))
			case "html":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte("<html><body>ok</body></html>"))
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"not found"}}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCheckPoCRequiresVerifiedReplayAndCheckReportExports(t *testing.T) {
	pocSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/pocs":
			_, _ = w.Write([]byte(`{"data":[{"id":"poc-1","finding_id":"finding-1"}]}`))
		case r.URL.Path == "/api/v1/pocs/poc-1/package":
			_, _ = w.Write([]byte(`{"package_id":"pkg-1","package":{"id":"pkg-1"},"manifest_metadata":{"manifest_sha256":"m1","entrypoint":"poc.py","language":"python"}}`))
		case r.URL.Path == "/api/v1/poc-runs":
			_, _ = w.Write([]byte(`{"data":[{"id":"run-1","poc_id":"poc-1","result":"pass","evidence_id":"ev-1","verification_hash":"vh-1"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer pocSrv.Close()
	r := &Runner{Client: newTestClient(t, pocSrv.URL)}
	ev := EngagementEvidence{EngagementID: "eng-1", FindingID: "finding-1"}
	if c := r.CheckPoC(context.Background(), ev); c.Status != CheckPass {
		t.Fatalf("poc check failed: %+v", c)
	}
	// A failed replay must fail closed (false-positive rejected).
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/pocs":
			_, _ = w.Write([]byte(`{"data":[{"id":"poc-1"}]}`))
		case "/api/v1/pocs/poc-1/package":
			_, _ = w.Write([]byte(`{"package_id":"pkg-1"}`))
		case "/api/v1/poc-runs":
			_, _ = w.Write([]byte(`{"data":[{"id":"run-1","poc_id":"poc-1","result":"fail","evidence_id":"ev-1","verification_hash":"vh-1"}]}`))
		}
	}))
	defer failSrv.Close()
	rf := &Runner{Client: newTestClient(t, failSrv.URL)}
	if c := rf.CheckPoC(context.Background(), ev); c.Status != CheckFail {
		t.Fatalf("failed replay should fail: %+v", c)
	}
	// No POC list -> truthful skip in non-live mode, fail under require-live.
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer empty.Close()
	re := &Runner{Client: newTestClient(t, empty.URL)}
	if c := re.CheckPoC(context.Background(), ev); c.Status != CheckSkip {
		t.Fatalf("expected skip: %+v", c)
	}
	re.RequireLive = true
	if c := re.CheckPoC(context.Background(), ev); c.Status != CheckFail {
		t.Fatalf("require-live should fail: %+v", c)
	}
	// Report check end-to-end against fake U4 API.
	repSrv := newFakeReportAPI(t)
	rr := &Runner{Client: newTestClient(t, repSrv.URL), IncludeTargetEvidence: true}
	if c := rr.CheckReport(context.Background(), EngagementEvidence{EngagementID: "eng-1", RunID: "run-1"}); c.Status != CheckPass {
		t.Fatalf("report check failed: %+v", c)
	}
}

func TestValidateReportZIPRejectsTamperAndTraversal(t *testing.T) {
	good := buildFakeReportZIP(t, "bug_bounty", "en")
	if _, err := validateReportZIP(good, "bug_bounty", "en"); err != nil {
		t.Fatalf("valid zip rejected: %v", err)
	}
	if _, err := validateReportZIP(good, "bug_bounty", "vi"); err == nil {
		t.Fatal("profile/lang mismatch accepted")
	}
	// Tampered content hash.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	zr, _ := zip.NewReader(bytes.NewReader(good), int64(len(good)))
	for _, f := range zr.File {
		rc, _ := f.Open()
		var b bytes.Buffer
		_, _ = b.ReadFrom(rc)
		rc.Close()
		w, _ := zw.Create(f.Name)
		if f.Name == "report.md" {
			_, _ = w.Write([]byte("tampered"))
		} else {
			_, _ = w.Write(b.Bytes())
		}
	}
	_ = zw.Close()
	if _, err := validateReportZIP(buf.Bytes(), "bug_bounty", "en"); err == nil {
		t.Fatal("tampered hash accepted")
	}
	// Path traversal.
	buf.Reset()
	zw = zip.NewWriter(&buf)
	w, _ := zw.Create("../evil.txt")
	_, _ = w.Write([]byte("x"))
	_ = zw.Close()
	if _, err := validateReportZIP(buf.Bytes(), "bug_bounty", "en"); err == nil {
		t.Fatal("traversal accepted")
	}
}
