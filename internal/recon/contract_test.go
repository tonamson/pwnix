package recon_test

import (
	"context"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/approvalhash"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/hardening"
	"pwnix/internal/intel"
	"pwnix/internal/l3policy"
	"pwnix/internal/policy"
	"pwnix/internal/recon"
	"pwnix/internal/research"
	"pwnix/internal/rtnet"
	"pwnix/internal/sandbox"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/toolexec"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// Compile-time contract assertions against the actual post-U6/post-hardening
// exported APIs. Any signature change breaks compilation here first.
var (
	_ func(toolcatalog.Manifest, map[string]any) (toolcatalog.ResolvedActionPolicy, error)                             = toolcatalog.ActionPolicyForManifest
	_ func(domain.Engagement, domain.EngagementPolicy, policy.ToolMeta, time.Time) policy.Decision                     = policy.Evaluate
	_ func(policy.ActionContext) policy.DecisionV2                                                                     = policy.EvaluateV2
	_ func(policy.ToolV2Context) policy.DecisionV2                                                                     = policy.EvaluateToolV2
	_ func(approvalhash.Binding) (string, error)                                                                       = approvalhash.Compute
	_ func(*store.Store, context.Context, string) (int64, error)                                                       = (*store.Store).SumUsageTokensByRun
	_ func(string) ([]hardening.PinViolation, error)                                                                   = hardening.CheckImagePins
	_ func(string, string, *http.Client) *rtnet.AdminClient                                                            = rtnet.NewAdminClient
	_ func(*rtnet.AdminClient, context.Context, string, rtnet.SegmentPolicy) (int64, error)                            = (*rtnet.AdminClient).PushSegmentPolicy
	_ func(*sandbox.Manager, context.Context, *store.Store, string, string, string, string) (sandbox.L3Segment, error) = (*sandbox.Manager).EnsureL3Segment
	_ func(*sandbox.Manager, context.Context, *store.Store, string, string) (sandbox.L3NetworkInfo, error)             = (*sandbox.Manager).EnsureL3Network
	_ func(sandbox.ToolImageSpec) error                                                                                = sandbox.RegisterToolImage
	_ func(string, toolcatalog.ArgBuilder) error                                                                       = toolcatalog.RegisterArgBuilder
	_ func(toolcatalog.Manifest, map[string]any, ...toolcatalog.ArgBuildContext) ([]string, error)                     = toolcatalog.BuildArgs
	_ func(string, toolexec.ParserFunc) error                                                                          = toolexec.RegisterParser
	_ func(string, toolexec.FileParserFunc) error                                                                      = toolexec.RegisterFileParser
	_ func(string, []toolexec.CollectedFile) (any, error)                                                              = toolexec.ParseToolOutputFiles
	_ func(engine.InternalToolSpec) error                                                                              = engine.RegisterInternalTool
	_ func(string) []engine.InternalToolSpec                                                                           = engine.ListInternalTools
	_ func(*approval.Service, context.Context, approval.RequestInput) (*domain.Approval, error)                        = (*approval.Service).Request
	_ func(*approval.Service, context.Context, string, domain.ApprovalStatus, string) (*domain.Approval, error)        = (*approval.Service).Decide
	_ func(*approval.Service, context.Context, string, string, string, string) (*domain.Approval, error)               = (*approval.Service).Consume
	_ toolexec.GatewayController                                                                                       = (*toolexec.L3Gateway)(nil)
	_                                                                                                                  = verify.Service{}
	_                                                                                                                  = vault.Service{}
	_                                                                                                                  = research.BenchmarkRunner{}
	_                                                                                                                  = research.BenchmarkRequest{}
	_                                                                                                                  = research.BenchmarkResult{}
	_                                                                                                                  = research.BenchmarkMetrics{}
	_                                                                                                                  = l3policy.Defaults()
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("resolve repo root from %s: %v", wd, err)
	}
	return root
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func assertFileExists(t *testing.T, root, rel string) {
	t.Helper()
	info, err := os.Stat(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("required post-U6 file missing: %s: %v", rel, err)
	}
	if info.IsDir() {
		t.Fatalf("expected file, got dir: %s", rel)
	}
}

func TestPostU6Contracts(t *testing.T) {
	root := repoRoot(t)
	required := []string{
		"internal/toolcatalog/catalog.go",
		"internal/toolcatalog/registry.go",
		"internal/toolcatalog/actionpolicy.go",
		"internal/toolcatalog/validators.go",
		"internal/sandbox/toolimages.go",
		"internal/toolexec/registry.go",
		"internal/toolexec/gateway.go",
		"internal/approvalhash/approvalhash.go",
		"internal/approval/service.go",
		"internal/engine/internal_tools.go",
		"internal/agents/agents.go",
		"internal/research/benchmark.go",
		"internal/hardening/pins.go",
		"internal/l3policy/l3policy.go",
		"internal/verify/service.go",
		"internal/vault/service.go",
		"internal/store/usage.go",
		"scripts/pwnix-lab-web.sh",
		"scripts/verify-image-pins.sh",
		"compose.yaml",
		"docker/gotool.Dockerfile",
	}
	for _, rel := range required {
		assertFileExists(t, root, rel)
	}

	// U6 pin scanner must already be green before M8 edits.
	violations, err := hardening.CheckImagePins(root)
	if err != nil {
		t.Fatalf("CheckImagePins: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("expected clean U6 pin scan before M8 edits, got %d violations: %+v", len(violations), violations)
	}

	// Every embedded manifest must validate.
	manifests, err := toolcatalog.Load()
	if err != nil {
		t.Fatalf("toolcatalog.Load: %v", err)
	}
	if len(manifests) == 0 {
		t.Fatal("expected embedded tool manifests")
	}
	for _, m := range manifests {
		if err := toolcatalog.Validate(m); err != nil {
			t.Fatalf("embedded manifest %q failed validation: %v", m.Name, err)
		}
	}

	// U5 lab-web profile and compose services exist.
	compose := mustRead(t, filepath.Join(root, "compose.yaml"))
	if !strings.Contains(compose, "lab-web") {
		t.Fatal("compose.yaml missing lab-web profile from U5")
	}

	// Docker-only gotool toolchain: pinned base digest + race toolchain.
	gotoolDF := mustRead(t, filepath.Join(root, "docker/gotool.Dockerfile"))
	baseLine := ""
	for _, line := range strings.Split(gotoolDF, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "FROM ") {
			baseLine = strings.TrimSpace(line)
			break
		}
	}
	if !regexp.MustCompile(`^FROM \S+@sha256:[0-9a-f]{64}$`).MatchString(baseLine) {
		t.Fatalf("gotool.Dockerfile FROM must be digest pinned, got %q", baseLine)
	}
	for _, pkg := range []string{"gcc=", "musl-dev="} {
		if !strings.Contains(gotoolDF, pkg) {
			t.Fatalf("gotool.Dockerfile missing pinned race toolchain package %q", pkg)
		}
	}

	// Browser harness presence (Task 8 adaptation rule): record the actual
	// harness dirs present at execution.
	var browserSpecs, e2eSpecs int
	for _, dir := range []string{"web/tests/browser", "web/e2e"} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if strings.HasSuffix(d.Name(), ".spec.mjs") || strings.HasSuffix(d.Name(), ".spec.ts") {
				if strings.Contains(path, "browser") {
					browserSpecs++
				} else {
					e2eSpecs++
				}
			}
			return nil
		})
	}
	if browserSpecs+e2eSpecs == 0 {
		t.Fatal("expected an existing browser/e2e spec harness (web/tests/browser or web/e2e)")
	}
	t.Logf("contract audit: manifests=%d browser_specs=%d e2e_specs=%d", len(manifests), browserSpecs, e2eSpecs)
}

func TestPostU6PolicyV2Contracts(t *testing.T) {
	// Post-U6 approval classes required by M8 must already be accepted.
	for _, class := range []string{"recon", "web_scan", "exploit", "scan", "research", "kb"} {
		if !policy.ValidApprovalClass(class) {
			t.Fatalf("expected approval class %q to be valid at post-U6 HEAD", class)
		}
	}
	if recon.PackWebMVP != "web-mvp" || recon.PackReconExt != "recon-ext" {
		t.Fatalf("recon pack constants drifted: web-mvp=%q recon-ext=%q", recon.PackWebMVP, recon.PackReconExt)
	}
	// Pack constants are expected to be added additively by Task 3; record the
	// current source state without hard-failing future additive work.
	src := mustRead(t, filepath.Join(repoRoot(t), "internal/policy/policy.go"))
	t.Logf("policy.go has PackWebMVP=%v PackReconExt=%v (Task 3 adds both additively)",
		strings.Contains(src, "PackWebMVP"), strings.Contains(src, "PackReconExt"))
}

func TestPostU6GatewayContracts(t *testing.T) {
	root := repoRoot(t)
	mig := mustRead(t, filepath.Join(root, "internal/store/migrations/00007_m6_l3.sql"))
	if !strings.Contains(mig, "rtnet_audit_cursors") {
		t.Fatal("00007_m6_l3.sql missing rtnet_audit_cursors contract")
	}
	assertFileExists(t, root, "internal/l3policy/l3policy.go")
	assertFileExists(t, root, "internal/rtnet/client.go")
	// PrepareGateway contract exists on the controller interface.
	var _ interface {
		PrepareGateway(context.Context, string, string, string, []int, []string) (toolexec.PreparedGateway, error)
	} = (*toolexec.L3Gateway)(nil)
}

func TestPostU6RolesAndRegistryContracts(t *testing.T) {
	requiredRoles := []string{
		"recon", "analyst", "exploit", "verifier", "lab_replay", "rea_analyst",
		"code_analyst", "vuln_researcher", "exploit_dev", "poc_verifier",
	}
	roles := agents.WorkerRoles()
	roleSet := map[string]bool{}
	for _, r := range roles {
		roleSet[r] = true
	}
	for _, r := range requiredRoles {
		if !agents.ValidWorkerRole(r) {
			t.Fatalf("expected ValidWorkerRole(%q) true at post-U6 HEAD", r)
		}
		if !roleSet[r] {
			t.Fatalf("expected agents.WorkerRoles() to include %q (got %v)", r, roles)
		}
	}

	tools := engine.ListInternalTools("")
	if len(tools) == 0 {
		t.Fatal("expected shared internal-tool registry populated by package init")
	}
	names := map[string]bool{}
	for _, spec := range tools {
		names[spec.Name] = true
	}
	for _, want := range []string{"tech_to_cve", "kb_search", "payload_lookup", "interactsh_poll", "run_playbook", "source_search", "session_create"} {
		if !names[want] {
			t.Fatalf("expected registered internal tool %q; registered=%v", want, sortedKeys(names))
		}
	}
	// recon/analyst specs resolve through the shared registry.
	if specs := engine.InternalToolSpecsForRole("recon"); len(specs) == 0 {
		t.Fatal("expected at least one internal tool spec for role recon")
	}
	t.Logf("contract audit: roles=%v internal_tools=%d", roles, len(tools))
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestPostU6ValidationAudit(t *testing.T) {
	// Core legacy manifests validate unchanged.
	for _, name := range []string{"http_fetch", "poc_runner"} {
		m, ok := toolcatalog.Get(name)
		if !ok {
			t.Fatalf("core manifest %q missing", name)
		}
		if err := toolcatalog.Validate(m); err != nil {
			t.Fatalf("core manifest %q failed validation: %v", name, err)
		}
		if m.Pack != recon.PackWebMVP {
			t.Logf("note: core manifest %q pack=%q (expected web-mvp; Task 3 reconciles)", name, m.Pack)
		}
	}
	// cve_bin_scan must remain a documented skip with no manifest.
	if _, ok := toolcatalog.Get(recon.ToolCVEBinScan); ok {
		t.Fatal("cve_bin_scan must not have a manifest")
	}
	// File-parser registry is keyed by tool name; verify a unique probe key
	// can be registered and dispatched without disturbing real keys.
	key := "recon-contract-probe-tool"
	if err := toolexec.RegisterFileParser(key, func(files []toolexec.CollectedFile) (any, error) {
		return map[string]any{"files": len(files)}, nil
	}); err != nil {
		t.Fatalf("RegisterFileParser(%q): %v", key, err)
	}
	got, err := toolexec.ParseToolOutputFiles(key, nil)
	if err != nil {
		t.Fatalf("ParseToolOutputFiles(%q): %v", key, err)
	}
	if got == nil {
		t.Fatal("expected file parser result for registered probe key")
	}
}

func TestIntelProviderSchemaSupportsOSINT(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "recon-contract.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	rows, err := st.DB().QueryContext(ctx, `PRAGMA table_info(intel_providers)`)
	if err != nil {
		t.Fatalf("PRAGMA table_info(intel_providers): %v", err)
	}
	defer rows.Close()
	cols := map[string]string{}
	for rows.Next() {
		var (
			cid       int
			name      string
			ctype     string
			notNull   int
			dfltValue any
			pk        int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dfltValue, &pk); err != nil {
			t.Fatalf("scan table_info: %v", err)
		}
		cols[name] = ctype
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("table_info rows: %v", err)
	}
	for _, want := range []string{"kind", "base_url", "api_key_encrypted", "enabled", "config_json"} {
		if _, ok := cols[want]; !ok {
			t.Fatalf("intel_providers missing column %q (have %v)", want, cols)
		}
	}
	if !strings.Contains(strings.ToUpper(cols["kind"]), "TEXT") {
		t.Fatalf("intel_providers.kind must accept arbitrary TEXT, got type %q", cols["kind"])
	}

	// Existing CVE intel provider kinds stay valid. OSINT kinds are added
	// additively by Task 6.
	for _, kind := range []domain.IntelProviderKind{
		domain.IntelProviderNVD, domain.IntelProviderOSV, domain.IntelProviderGitHub,
		domain.IntelProviderKEV, domain.IntelProviderEPSS, domain.IntelProviderExploitDB,
	} {
		if !kind.Valid() {
			t.Fatalf("expected existing intel provider kind %q valid", kind)
		}
	}
	if got := intel.DefaultResearchAllowlist(); len(got) == 0 {
		t.Fatal("expected non-empty default research allowlist")
	}
	// LoadResearchAllowlist exists and accepts a store.
	if _, err := intel.LoadResearchAllowlist(ctx, st); err != nil {
		t.Fatalf("intel.LoadResearchAllowlist: %v", err)
	}
	// SumUsageTokensByRun is the Task 12 live token source.
	if _, err := st.SumUsageTokensByRun(ctx, "no-such-run"); err != nil {
		t.Fatalf("store.SumUsageTokensByRun: %v", err)
	}
}

func TestPostU6MigrationBaseline(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "internal/store/migrations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	re := regexp.MustCompile(`^(\d{5})_[a-z0-9_]+\.sql$`)
	prefixes := []string{}
	names := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		m := re.FindStringSubmatch(e.Name())
		if m == nil {
			t.Fatalf("unexpected migration filename %q", e.Name())
		}
		prefixes = append(prefixes, m[1])
		names[e.Name()] = true
	}
	sort.Strings(prefixes)
	for i, p := range prefixes {
		want := strings.Join([]string{"000", ""}, "")
		want = zeroPad(i + 1)
		if p != want {
			t.Fatalf("migration sequence gap: expected %s got %s (all=%v)", want, p, prefixes)
		}
	}
	// Baseline migrations referenced by M8 tasks must exist unchanged.
	for _, base := range []string{
		"00001_init.sql", "00002_m2.sql", "00003_m3.sql", "00004_m3_run_lease.sql",
		"00005_m2b_intel.sql", "00006_m4_kb.sql", "00007_m6_l3.sql",
	} {
		if !names[base] {
			t.Fatalf("baseline migration %s missing", base)
		}
	}
	if len(prefixes) < 30 {
		t.Fatalf("expected at least 30 applied migrations on main, got %d", len(prefixes))
	}
	t.Logf("contract audit: migrations=%d latest=%s", len(prefixes), prefixes[len(prefixes)-1])
}

func zeroPad(n int) string {
	digits := []byte("00000")
	s := []byte{}
	for n > 0 {
		s = append([]byte{byte('0' + n%10)}, s...)
		n /= 10
	}
	if len(s) >= len(digits) {
		return string(s)
	}
	return string(digits[:len(digits)-len(s)]) + string(s)
}
