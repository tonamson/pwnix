package recon_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"pwnix/internal/recon"
)

const allowlistRelPath = "internal/sandbox/reconassets/nuclei-allowlist.json"

var curationScriptRelPath = filepath.Join("internal", "sandbox", "reconassets", "curate-nuclei-templates.sh")

type nucleiAllowlist struct {
	SourceRepo    string              `json:"source_repo"`
	SourceCommit  string              `json:"source_commit"`
	ArchiveSHA256 string              `json:"archive_sha256"`
	Groups        map[string][]string `json:"groups"`
}

func loadAllowlist(t *testing.T, path string) nucleiAllowlist {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read allowlist %s: %v", path, err)
	}
	var a nucleiAllowlist
	if err := json.Unmarshal(data, &a); err != nil {
		t.Fatalf("parse allowlist %s: %v", path, err)
	}
	return a
}

func validateAllowlist(t *testing.T, a nucleiAllowlist) {
	t.Helper()
	if a.SourceRepo != "projectdiscovery/nuclei-templates" {
		t.Fatalf("source_repo = %q", a.SourceRepo)
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(a.SourceCommit) {
		t.Fatalf("source_commit must be 40 lowercase hex, got %q", a.SourceCommit)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(a.ArchiveSHA256) {
		t.Fatalf("archive_sha256 must be 64 lowercase hex, got %q", a.ArchiveSHA256)
	}
	if len(a.Groups) != 4 {
		t.Fatalf("groups must be exactly takeover/exposures/misconfig/cves, got %d", len(a.Groups))
	}
	seen := map[string]string{}
	for _, g := range []string{"takeover", "exposures", "misconfig", "cves"} {
		paths, ok := a.Groups[g]
		if !ok {
			t.Fatalf("missing allowlist group %q", g)
		}
		if len(paths) == 0 {
			t.Fatalf("allowlist group %q must be non-empty", g)
		}
		for _, p := range paths {
			if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "..") ||
				strings.ContainsAny(p, "\\\" \t\r\n") {
				t.Fatalf("group %q has unsafe path %q", g, p)
			}
			if !strings.HasSuffix(p, ".yaml") {
				t.Fatalf("group %q path %q must end .yaml", g, p)
			}
			if prev, dup := seen[p]; dup {
				t.Fatalf("duplicate allowlist path %q in groups %q and %q", p, prev, g)
			}
			seen[p] = g
		}
	}
}

func TestNucleiTemplateCuration(t *testing.T) {
	root := repoRoot(t)
	allowlistPath := filepath.Join(root, filepath.FromSlash(allowlistRelPath))
	scriptPath := filepath.Join(root, curationScriptRelPath)

	// The real allowlist is well-formed and covers all four groups.
	real := loadAllowlist(t, allowlistPath)
	validateAllowlist(t, real)
	if real.SourceCommit != "e7a2f7f0267cc447568b0463bf398a85685e6793" {
		t.Fatalf("unexpected pinned nuclei-templates commit %q", real.SourceCommit)
	}
	if real.ArchiveSHA256 != "a589b1e440feedc24f824f4ad92ea1063253dfa379920d06d90689f2fbdf5a9f" {
		t.Fatalf("unexpected pinned nuclei-templates archive sha %q", real.ArchiveSHA256)
	}
	foundTakeover := false
	for _, p := range real.Groups["takeover"] {
		if p == "http/takeovers/aftership-takeover.yaml" {
			foundTakeover = true
		}
	}
	if !foundTakeover {
		t.Fatal("expected canonical takeover template in takeover allowlist group")
	}

	// Script is POSIX sh (not bash) and uses no jq/python.
	scriptBytes, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read curation script: %v", err)
	}
	script := string(scriptBytes)
	if !strings.HasPrefix(script, "#!/bin/sh\n") {
		t.Fatalf("curation script must start with #!/bin/sh")
	}
	for _, forbidden := range []string{"jq", "python", "bash"} {
		lower := strings.ToLower(script)
		if strings.Contains(lower, forbidden) && !strings.Contains(lower, "# "+forbidden) &&
			!strings.Contains(lower, "no "+forbidden) && !strings.Contains(lower, "-"+forbidden+"-") {
			// Heuristic: allow the word in comments; require no invocation.
			for _, line := range strings.Split(script, "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "#") {
					continue
				}
				if strings.Contains(strings.ToLower(trimmed), forbidden) {
					t.Fatalf("curation script must not invoke %q in executable line: %s", forbidden, trimmed)
				}
			}
		}
	}

	// Fixture helpers.
	writeFixture := func(t *testing.T, files map[string]string) (allowlistPath, archiveRoot, outRoot string) {
		t.Helper()
		dir := t.TempDir()
		archiveRoot = filepath.Join(dir, "archive")
		outRoot = filepath.Join(dir, "out")
		for rel, content := range files {
			p := filepath.Join(archiveRoot, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatalf("mkdir fixture: %v", err)
			}
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatalf("write fixture %s: %v", rel, err)
			}
		}
		groups := map[string][]string{}
		for _, g := range []string{"takeover", "exposures", "misconfig", "cves"} {
			for rel := range files {
				if strings.HasPrefix(rel, "http/"+gPrefix(g)+"/") {
					groups[g] = append(groups[g], rel)
				}
			}
		}
		doc := nucleiAllowlist{
			SourceRepo:    "projectdiscovery/nuclei-templates",
			SourceCommit:  strings.Repeat("a", 40),
			ArchiveSHA256: strings.Repeat("b", 64),
			Groups:        groups,
		}
		allowlistPath = filepath.Join(dir, "allowlist.json")
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatalf("marshal allowlist: %v", err)
		}
		if err := os.WriteFile(allowlistPath, append(raw, '\n'), 0o644); err != nil {
			t.Fatalf("write allowlist: %v", err)
		}
		return allowlistPath, archiveRoot, outRoot
	}

	runScript := func(t *testing.T, allowlist, archiveRoot, outRoot string) (string, error) {
		t.Helper()
		cmd := exec.Command("sh", scriptPath, allowlist, archiveRoot, outRoot)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	cleanTemplate := "id: fixture-template\ninfo:\n  name: Fixture\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n"
	validFiles := map[string]string{
		"http/takeovers/ok-takeover.yaml":         cleanTemplate,
		"http/exposures/ok-exposure.yaml":         cleanTemplate,
		"http/misconfiguration/ok-misconfig.yaml": cleanTemplate,
		"http/cves/2024/CVE-2024-0001.yaml":       cleanTemplate,
	}

	t.Run("valid tree curated with manifest", func(t *testing.T) {
		allowlistPath, archiveRoot, outRoot := writeFixture(t, validFiles)
		out, err := runScript(t, allowlistPath, archiveRoot, outRoot)
		if err != nil {
			t.Fatalf("curate valid fixture failed: %v\n%s", err, out)
		}
		manifestBytes, err := os.ReadFile(filepath.Join(outRoot, "checksums.sha256"))
		if err != nil {
			t.Fatalf("read checksums manifest: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(manifestBytes)), "\n")
		if len(lines) != len(validFiles) {
			t.Fatalf("expected %d manifest lines, got %d:\n%s", len(validFiles), len(lines), manifestBytes)
		}
		for _, g := range []string{"takeover", "exposures", "misconfig", "cves"} {
			if _, err := os.Stat(filepath.Join(outRoot, g)); err != nil {
				t.Fatalf("missing curated group dir %s: %v", g, err)
			}
		}
		// Verify every copied file matches its manifest sha256.
		for _, line := range lines {
			parts := strings.SplitN(line, "  ", 2)
			if len(parts) != 2 {
				t.Fatalf("malformed manifest line %q", line)
			}
			rel := parts[1]
			data, err := os.ReadFile(filepath.Join(outRoot, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatalf("manifest path %s missing: %v", rel, err)
			}
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) != parts[0] {
				t.Fatalf("manifest sha mismatch for %s", rel)
			}
		}
		// Copied bytes are identical to source fixture.
		got, err := os.ReadFile(filepath.Join(outRoot, "takeover", "http", "takeovers", "ok-takeover.yaml"))
		if err != nil || string(got) != cleanTemplate {
			t.Fatalf("curated template content mismatch: err=%v", err)
		}
	})

	t.Run("forbidden protocol keys rejected", func(t *testing.T) {
		for _, key := range []string{"code:", "file:", "headless:", "javascript:"} {
			files := map[string]string{}
			for k, v := range validFiles {
				files[k] = v
			}
			files["http/cves/2024/CVE-2024-0001.yaml"] = key + "\n  - engine: sh\n" + cleanTemplate
			allowlistPath, archiveRoot, outRoot := writeFixture(t, files)
			out, err := runScript(t, allowlistPath, archiveRoot, outRoot)
			if err == nil {
				t.Fatalf("expected %s template to be rejected, got success:\n%s", key, out)
			}
			if !strings.Contains(out, "forbidden protocol key") {
				t.Fatalf("expected forbidden protocol error for %s, got: %s", key, out)
			}
		}
	})

	t.Run("interactsh reference rejected", func(t *testing.T) {
		files := map[string]string{}
		for k, v := range validFiles {
			files[k] = v
		}
		files["http/exposures/ok-exposure.yaml"] = cleanTemplate + "    matchers:\n      - type: word\n        words: [\"{{interactsh-url}}\"]\n"
		allowlistPath, archiveRoot, outRoot := writeFixture(t, files)
		out, err := runScript(t, allowlistPath, archiveRoot, outRoot)
		if err == nil {
			t.Fatalf("expected interactsh template rejection, got success:\n%s", out)
		}
		if !strings.Contains(out, "interactsh") {
			t.Fatalf("expected interactsh error, got: %s", out)
		}
	})

	t.Run("missing allowlist fails", func(t *testing.T) {
		dir := t.TempDir()
		out, err := runScript(t, filepath.Join(dir, "missing.json"), dir, filepath.Join(dir, "out"))
		if err == nil {
			t.Fatalf("expected missing allowlist failure, got success:\n%s", out)
		}
		if !strings.Contains(out, "allowlist not found") {
			t.Fatalf("expected allowlist-not-found message, got: %s", out)
		}
	})

	t.Run("missing allowlisted template fails", func(t *testing.T) {
		files := map[string]string{}
		for k, v := range validFiles {
			files[k] = v
		}
		allowlistPath, archiveRoot, outRoot := writeFixture(t, files)
		if err := os.Remove(filepath.Join(archiveRoot, "http", "cves", "2024", "CVE-2024-0001.yaml")); err != nil {
			t.Fatalf("remove fixture: %v", err)
		}
		out, err := runScript(t, allowlistPath, archiveRoot, outRoot)
		if err == nil {
			t.Fatalf("expected missing template failure, got success:\n%s", out)
		}
		if !strings.Contains(out, "missing from archive") {
			t.Fatalf("expected missing-from-archive message, got: %s", out)
		}
	})

	t.Run("empty group fails", func(t *testing.T) {
		files := map[string]string{}
		for k, v := range validFiles {
			if strings.HasPrefix(k, "http/misconfiguration/") {
				continue
			}
			files[k] = v
		}
		allowlistPath, archiveRoot, outRoot := writeFixture(t, files)
		out, err := runScript(t, allowlistPath, archiveRoot, outRoot)
		if err == nil {
			t.Fatalf("expected empty group failure, got success:\n%s", out)
		}
		if !strings.Contains(out, "is empty") {
			t.Fatalf("expected empty-group message, got: %s", out)
		}
	})

	t.Run("duplicate path fails", func(t *testing.T) {
		allowlistPath, archiveRoot, outRoot := writeFixture(t, validFiles)
		raw, err := os.ReadFile(allowlistPath)
		if err != nil {
			t.Fatalf("read fixture allowlist: %v", err)
		}
		// Duplicate the takeover path into the cves group.
		dup := strings.Replace(string(raw), `"http/cves/2024/CVE-2024-0001.yaml"`,
			`"http/cves/2024/CVE-2024-0001.yaml",`+"\n      \"http/takeovers/ok-takeover.yaml\"", 1)
		if err := os.WriteFile(allowlistPath, []byte(dup), 0o644); err != nil {
			t.Fatalf("write duplicate allowlist: %v", err)
		}
		out, err := runScript(t, allowlistPath, archiveRoot, outRoot)
		if err == nil {
			t.Fatalf("expected duplicate path failure, got success:\n%s", out)
		}
		if !strings.Contains(out, "duplicate allowlist path") {
			t.Fatalf("expected duplicate message, got: %s", out)
		}
	})
}

func gPrefix(group string) string {
	switch group {
	case "takeover":
		return "takeovers"
	case "misconfig":
		return "misconfiguration"
	default:
		return group
	}
}

func TestReconNamesHelpers(t *testing.T) {
	core := recon.CoreManifestNames()
	if len(core) != 8 {
		t.Fatalf("expected 8 core manifests, got %d: %v", len(core), core)
	}
	for _, want := range []string{"dnsx", "ffuf", "gau", "httpx", "katana", "nuclei", "sqlmap", "subfinder"} {
		found := false
		for _, name := range core {
			if name == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("core manifest list missing %q: %v", want, core)
		}
	}
	ext := recon.ExtensionManifestNames()
	if len(ext) != 2 || ext[0] != "dns_axfr" || ext[1] != "pcap_analyze" {
		t.Fatalf("unexpected extension manifest names: %v", ext)
	}
	if got := recon.PassiveSourceToken("subfinder", ""); got != "subfinder" {
		t.Fatalf("PassiveSourceToken(subfinder) = %q", got)
	}
	if got := recon.PassiveSourceToken("", "crtsh"); got != "osint:crtsh" {
		t.Fatalf("PassiveSourceToken(osint crtsh) = %q", got)
	}
	if got := recon.PassiveSourceToken("", ""); got != "" {
		t.Fatalf("PassiveSourceToken(empty) = %q", got)
	}
}
