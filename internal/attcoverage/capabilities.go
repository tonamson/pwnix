package attcoverage

// CapabilitySkip records one documented M9 capability skip with its exact
// reason and plan origin. Later M9 tasks append additional skip records only
// when their verification fails.
type CapabilitySkip struct {
	Name       string
	Kind       string
	Reason     string
	PlanOrigin string
}

func documentedSkips() []CapabilitySkip {
	return []CapabilitySkip{
		{
			Name:       "clipboard_capture",
			Kind:       "capability",
			Reason:     "T1115 Clipboard Data: interactive desktop sessions and a pinned capture agent are not available in the assigned-target contract",
			PlanOrigin: "M9 Task 1",
		},
		{
			Name:       "input_capture",
			Kind:       "capability",
			Reason:     "T1056/T1056.001 Input Capture/Keylogging: invasive input capture has no detection value and no pinned capture agent is available",
			PlanOrigin: "M9 Task 1",
		},
		{
			Name:       "m365_collection",
			Kind:       "capability",
			Reason:     "T1114/T1213 Email Collection and Data from Information Repositories: no M365/Entra pack or assigned-target scope exists",
			PlanOrigin: "M9 Task 1",
		},
		{
			Name:       "windows_vm_screenshot",
			Kind:       "capability",
			Reason:     "The assigned-target session contract has no screen-capture operation for Windows VM sessions",
			PlanOrigin: "M9 Task 1",
		},
		{
			Name:       "siem_container_profile",
			Kind:       "capability",
			Reason:     "No verified pinned Wazuh/Elastic SIEM image exists; file-based telemetry is the M9 detection contract",
			PlanOrigin: "M9 Task 1",
		},
		{
			Name:       "network_dos",
			Kind:       "excluded",
			Reason:     "T1498/T1499 network/endpoint denial of service is permanently excluded from M9 (irreversible destruction/DoS out of scope)",
			PlanOrigin: "M9 Task 1",
		},
		{
			Name:       "evilginx_proxy",
			Kind:       "capability",
			Reason:     "evilginx is not digest-pinnable or license-verified for the pinned tool image set; the operator-assigned landing page service is used instead",
			PlanOrigin: "M9 Task 1",
		},
		{
			Name:       "browser_screenshot",
			Kind:       "capability",
			Reason:     "optional pwnix-tools-browser:local image was not verified by M6 (no digest-pinned Chromium runtime + gowitness combination passed hardened non-root headless smoke; Chromium requires --no-sandbox); image is not registered, no gowitness_scan manifest exists and no M9 screenshot manifest/tool is added",
			PlanOrigin: "M9 Task 3",
		},
		{
			Name:       "rdp_client",
			Kind:       "capability",
			Reason:     "RDP client action in remote_access_check has no verified pinned client wrapper in the post-M8 inventory; the tool fails closed with ErrRDPClientUnavailable",
			PlanOrigin: "M9 Task 8",
		},
		{
			Name:       "vpn_appliance",
			Kind:       "capability",
			Reason:     "No assigned-target VPN service kind/client exists in the M9 target descriptor or pinned inventory; remote access check exposes ssh/smb/winrm only plus documented rdp skip",
			PlanOrigin: "M9 Task 8",
		},
		{
			Name:       "apt_cloud_chain",
			Kind:       "capability",
			Reason:     "T1078.004 cloud account valid-accounts chain is deferred: U3 cloud account/credential_ref + CloudEnabled are outside the assigned-target descriptor",
			PlanOrigin: "M9 Task 1",
		},
	}
}

// DocumentedSkips returns the M9 capability skip records.
func DocumentedSkips() []CapabilitySkip {
	return documentedSkips()
}
