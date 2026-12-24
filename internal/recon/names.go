// Package recon holds the canonical M8 recon pack names, lazy image refs and
// documented capability skip records shared by the tool catalog, executor,
// harness and contract tests.
package recon

import (
	"sort"
	"strings"
)

const (
	// PackWebMVP is the M8 Web MVP recon pack.
	PackWebMVP = "web-mvp"
	// PackReconExt is the M8 recon extension pack.
	PackReconExt = "recon-ext"

	// ToolSubfinder is the passive subdomain discovery manifest.
	ToolSubfinder = "subfinder"
	// ToolDNSX is the passive/probe DNS resolution manifest.
	ToolDNSX = "dnsx"
	// ToolHTTPX is the HTTP probe manifest.
	ToolHTTPX = "httpx"
	// ToolKatana is the web crawler manifest.
	ToolKatana = "katana"
	// ToolGAU is the passive URL discovery manifest.
	ToolGAU = "gau"
	// ToolFFUF is the content discovery manifest.
	ToolFFUF = "ffuf"
	// ToolNuclei is the template scanner manifest.
	ToolNuclei = "nuclei"
	// ToolSQLMap is the detection-only SQL injection manifest (GPL image).
	ToolSQLMap = "sqlmap"
	// ToolDNSAXFR is the gateway DNS zone transfer manifest.
	ToolDNSAXFR = "dns_axfr"
	// ToolPCAPAnalyze is the offline PCAP analysis manifest.
	ToolPCAPAnalyze = "pcap_analyze"
	// ToolOSINTLookup is the control-plane OSINT provider internal tool.
	ToolOSINTLookup = "osint_lookup"
	// ToolCVEBinScan is the documented M2b skip (no manifest).
	ToolCVEBinScan = "cve_bin_scan"

	// ImageWeb is the lazy pinned web recon image.
	ImageWeb = "pwnix-tools-web:local"
	// ImageWebGPL is the lazy pinned GPL web recon image (sqlmap).
	ImageWebGPL = "pwnix-tools-web-gpl:local"
	// ImagePCAP is the lazy pinned offline PCAP analysis image.
	ImagePCAP = "pwnix-tools-pcap:local"
)

// CoreManifestNames returns the eight core Web MVP recon manifests sorted.
func CoreManifestNames() []string {
	names := []string{
		ToolSubfinder,
		ToolDNSX,
		ToolHTTPX,
		ToolKatana,
		ToolGAU,
		ToolFFUF,
		ToolNuclei,
		ToolSQLMap,
	}
	sort.Strings(names)
	return names
}

// ExtensionManifestNames returns the recon extension manifests sorted. The
// pcap_analyze manifest is subject to pcap image availability (documented
// skip in capabilities.go when the pinned image cannot be built).
func ExtensionManifestNames() []string {
	names := []string{ToolDNSAXFR, ToolPCAPAnalyze}
	sort.Strings(names)
	return names
}

// PassiveSourceToken returns the policy passive-source token for a tool or
// OSINT provider: the sandbox tool name itself, or "osint:<provider>" for
// OSINT provider lookups.
func PassiveSourceToken(tool, provider string) string {
	if t := strings.TrimSpace(tool); t != "" {
		return t
	}
	p := strings.TrimSpace(provider)
	if p == "" {
		return ""
	}
	return "osint:" + p
}
