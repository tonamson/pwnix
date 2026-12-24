package recon

// CapabilitySkip documents a canonical M8 tool or image that is intentionally
// omitted from manifests/lazy registration with an exact reason. Kind is
// "tool" or "image"; PlanOrigin names the task that recorded the skip.
type CapabilitySkip struct {
	Name       string
	Kind       string
	Reason     string
	PlanOrigin string
}

const (
	// cveBinScanSkipReason is the M2b documented skip reason from
	// docs/guides/cve-research.md (cve_bin_scan has no manifest).
	cveBinScanSkipReason = "cve_bin_scan (ossf/cve-bin-tool, GPL-3.0, PyPI 3.4) is not bundled or manifested: its installation pulls a large unpinned transitive Python dependency tree (aiohttp, plotly, gsutil, xmlschema, etc.) and requires a downloaded CVE database, so it cannot be built reproducibly from a digest-pinned base + pinned checksums; use tech_to_cve/cve_search/cve_enrich or trivy_scan/osv_scanner instead"

	// pcapImageSkippedReason is set when Task 2 skips the pcap image; empty
	// means the pcap image was pinned/registered (or not yet decided).
	pcapImageSkippedReason = ""
)

// DocumentedSkips returns the M8 capability skip records. cve_bin_scan is
// always present; the pcap image skip record is appended only when the pcap
// image is recorded as skipped.
func DocumentedSkips() []CapabilitySkip {
	out := []CapabilitySkip{{
		Name:       ToolCVEBinScan,
		Kind:       "tool",
		Reason:     cveBinScanSkipReason,
		PlanOrigin: "M2b",
	}}
	if pcapImageSkippedReason != "" {
		out = append(out, CapabilitySkip{
			Name:       ImagePCAP,
			Kind:       "image",
			Reason:     pcapImageSkippedReason,
			PlanOrigin: "M8 Task 2",
		})
	}
	return out
}
