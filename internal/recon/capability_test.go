package recon_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pwnix/internal/recon"
	"pwnix/internal/toolcatalog"
)

func TestCapabilitySkips(t *testing.T) {
	root := repoRoot(t)
	skips := recon.DocumentedSkips()
	if len(skips) == 0 {
		t.Fatal("expected at least the cve_bin_scan documented skip")
	}
	seenCVE := false
	for _, skip := range skips {
		if strings.TrimSpace(skip.Name) == "" || strings.TrimSpace(skip.Reason) == "" ||
			strings.TrimSpace(skip.PlanOrigin) == "" {
			t.Fatalf("capability skip must carry name/reason/plan origin: %+v", skip)
		}
		switch skip.Kind {
		case "tool":
			if _, ok := toolcatalog.Get(skip.Name); ok {
				t.Fatalf("skipped tool %q must not have a manifest", skip.Name)
			}
			manifestPath := filepath.Join(root, "internal", "toolcatalog", "manifests", skip.Name+".json")
			if _, err := os.Stat(manifestPath); err == nil {
				t.Fatalf("skipped tool %q must not have manifest file %s", skip.Name, manifestPath)
			}
		case "image":
			if skip.Name != recon.ImagePCAP {
				t.Fatalf("unexpected skipped image %q", skip.Name)
			}
			// When the pcap image is skipped, the pcap_analyze manifest must
			// be absent.
			manifestPath := filepath.Join(root, "internal", "toolcatalog", "manifests", recon.ToolPCAPAnalyze+".json")
			if _, err := os.Stat(manifestPath); err == nil {
				t.Fatalf("skipped pcap image must not have a %s manifest", recon.ToolPCAPAnalyze)
			}
		default:
			t.Fatalf("capability skip %q has unknown kind %q", skip.Name, skip.Kind)
		}
		if strings.Contains(skip.Name, "cve_bin_scan") {
			seenCVE = true
			for _, want := range []string{"cve-bin-tool", "GPL-3.0", "tech_to_cve"} {
				if !strings.Contains(skip.Reason, want) {
					t.Fatalf("cve_bin_scan skip reason must mention %q: %s", want, skip.Reason)
				}
			}
		}
	}
	if !seenCVE {
		t.Fatal("DocumentedSkips must contain the cve_bin_scan M2b skip")
	}
}

func TestCVEBinScanSkipped(t *testing.T) {
	if _, ok := toolcatalog.Get(recon.ToolCVEBinScan); ok {
		t.Fatal("cve_bin_scan must not have a manifest")
	}
	root := repoRoot(t)
	manifestPath := filepath.Join(root, "internal", "toolcatalog", "manifests", recon.ToolCVEBinScan+".json")
	if _, err := os.Stat(manifestPath); err == nil {
		t.Fatalf("cve_bin_scan manifest file must not exist: %s", manifestPath)
	}
	found := false
	for _, skip := range recon.DocumentedSkips() {
		if skip.Name != recon.ToolCVEBinScan {
			continue
		}
		found = true
		for _, want := range []string{
			"cve-bin-tool", "GPL-3.0", "PyPI 3.4",
			"unpinned transitive Python dependency tree",
			"downloaded CVE database",
			"tech_to_cve/cve_search/cve_enrich or trivy_scan/osv_scanner",
		} {
			if !strings.Contains(skip.Reason, want) {
				t.Fatalf("cve_bin_scan skip reason must contain %q: %s", want, skip.Reason)
			}
		}
	}
	if !found {
		t.Fatal("DocumentedSkips must contain cve_bin_scan")
	}
}
