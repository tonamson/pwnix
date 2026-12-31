package policy_test

import (
	"testing"

	"pwnix/internal/policy"
)

func TestAutoApproveEligible(t *testing.T) {
	cases := []struct {
		name string
		tool policy.ToolMeta
		want bool
	}{
		{
			name: "low-risk active tool is eligible",
			tool: policy.ToolMeta{Name: "poc_runner", Risk: "low", Class: policy.ClassActive},
			want: true,
		},
		{
			name: "low-risk intel tool is eligible",
			tool: policy.ToolMeta{Name: "intel_lookup", Risk: "low", Class: policy.ClassIntel},
			want: true,
		},
		{
			name: "low-risk internal tool is eligible",
			tool: policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			want: true,
		},
		{
			name: "risk is case-insensitive and trimmed",
			tool: policy.ToolMeta{Name: "poc_runner", Risk: "  LOW ", Class: policy.ClassActive},
			want: true,
		},
		{
			name: "medium risk is never eligible",
			tool: policy.ToolMeta{Name: "http_fetch", Risk: "medium", Class: policy.ClassActive},
			want: false,
		},
		{
			name: "high risk is never eligible",
			tool: policy.ToolMeta{Name: "poc_runner", Risk: "high", Class: policy.ClassActive},
			want: false,
		},
		{
			name: "critical risk is never eligible",
			tool: policy.ToolMeta{Name: "nuke", Risk: "critical", Class: policy.ClassActive},
			want: false,
		},
		{
			name: "unknown/empty risk is never eligible",
			tool: policy.ToolMeta{Name: "mystery", Risk: "", Class: policy.ClassActive},
			want: false,
		},
		{
			name: "dangerous approval class is never eligible even at low risk",
			tool: policy.ToolMeta{Name: "mimikatz", Risk: "low", Class: policy.ClassActive, ApprovalClass: "credential_access"},
			want: false,
		},
		{
			name: "remote_exec dangerous class is never eligible",
			tool: policy.ToolMeta{Name: "psexec", Risk: "low", Class: policy.ClassActive, ApprovalClass: "remote_exec"},
			want: false,
		},
		{
			name: "destructive dangerous class is never eligible",
			tool: policy.ToolMeta{Name: "wipe", Risk: "low", Class: policy.ClassActive, ApprovalClass: "destructive"},
			want: false,
		},
		{
			name: "crypto transfer approval class is never eligible",
			tool: policy.ToolMeta{Name: "send_funds", Risk: "low", ApprovalClass: policy.ApprovalClassCryptoTransfer},
			want: false,
		},
		{
			name: "crypto transfer tool class is never eligible",
			tool: policy.ToolMeta{Name: "send_funds", Risk: "low", Class: policy.ClassCryptoTransfer},
			want: false,
		},
		{
			name: "apt tool class is never eligible",
			tool: policy.ToolMeta{Name: "apt_stage", Risk: "low", Class: policy.ClassAPT},
			want: false,
		},
		{
			name: "dangerous approval class with surrounding whitespace is still rejected",
			tool: policy.ToolMeta{Name: "mimikatz", Risk: "low", Class: policy.ClassActive, ApprovalClass: " credential_access "},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := policy.AutoApproveEligible(tc.tool); got != tc.want {
				t.Fatalf("AutoApproveEligible(%+v) = %v, want %v", tc.tool, got, tc.want)
			}
		})
	}
}

func TestAutoApproveHTTPFetchEligible(t *testing.T) {
	cases := []struct {
		name string
		tool policy.ToolMeta
		want bool
	}{
		{
			name: "medium-risk http_fetch is eligible (unlike low-risk gate)",
			tool: policy.ToolMeta{Name: "http_fetch", Risk: "medium", Class: policy.ClassActive},
			want: true,
		},
		{
			name: "name is trimmed",
			tool: policy.ToolMeta{Name: "  http_fetch ", Risk: "medium", Class: policy.ClassActive},
			want: true,
		},
		{
			name: "any other tool is never eligible under this flag",
			tool: policy.ToolMeta{Name: "poc_runner", Risk: "low", Class: policy.ClassActive},
			want: false,
		},
		{
			name: "http_fetch with dangerous approval class is rejected",
			tool: policy.ToolMeta{Name: "http_fetch", Risk: "medium", Class: policy.ClassActive, ApprovalClass: "destructive"},
			want: false,
		},
		{
			name: "http_fetch in apt class is rejected",
			tool: policy.ToolMeta{Name: "http_fetch", Risk: "medium", Class: policy.ClassAPT},
			want: false,
		},
		{
			name: "http_fetch with crypto transfer approval class is rejected",
			tool: policy.ToolMeta{Name: "http_fetch", Risk: "medium", ApprovalClass: policy.ApprovalClassCryptoTransfer},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := policy.AutoApproveHTTPFetchEligible(tc.tool); got != tc.want {
				t.Fatalf("AutoApproveHTTPFetchEligible(%+v) = %v, want %v", tc.tool, got, tc.want)
			}
		})
	}
}

func TestAutoApproveLabToolEligible(t *testing.T) {
	cases := []struct {
		name string
		tool policy.ToolMeta
		want bool
	}{
		{
			name: "high-risk active scanner is eligible under trusted-lab",
			tool: policy.ToolMeta{Name: "nuclei", Risk: "high", Class: policy.ClassActive, ApprovalClass: "web_scan"},
			want: true,
		},
		{
			name: "sqlmap exploit scanner is eligible",
			tool: policy.ToolMeta{Name: "sqlmap", Risk: "high", Class: policy.ClassActive, ApprovalClass: "exploit"},
			want: true,
		},
		{
			name: "apt-class nmap_scan is eligible by name",
			tool: policy.ToolMeta{Name: "nmap_scan", Risk: "high", Class: policy.ClassAPT, ApprovalClass: "recon"},
			want: true,
		},
		{
			name: "http_request (write-capable exploit tool) is eligible under trusted-lab",
			tool: policy.ToolMeta{Name: "http_request", Risk: "medium", Class: policy.ClassActive, ApprovalClass: "exploit"},
			want: true,
		},
		{
			name: "http_request with dangerous approval class is rejected",
			tool: policy.ToolMeta{Name: "http_request", Risk: "high", Class: policy.ClassActive, ApprovalClass: policy.ApprovalClassExfiltration},
			want: false,
		},
		{
			name: "name is trimmed",
			tool: policy.ToolMeta{Name: "  ffuf ", Risk: "high", Class: policy.ClassActive, ApprovalClass: "web_scan"},
			want: true,
		},
		{
			name: "tool outside the curated set is not eligible",
			tool: policy.ToolMeta{Name: "pacu", Risk: "high", Class: policy.ClassActive},
			want: false,
		},
		{
			name: "http_fetch is handled by its own helper, not this one",
			tool: policy.ToolMeta{Name: "http_fetch", Risk: "medium", Class: policy.ClassActive},
			want: false,
		},
		{
			name: "curated tool with dangerous approval class is rejected",
			tool: policy.ToolMeta{Name: "nuclei", Risk: "high", Class: policy.ClassActive, ApprovalClass: policy.ApprovalClassExfiltration},
			want: false,
		},
		{
			name: "curated tool with crypto transfer approval class is rejected",
			tool: policy.ToolMeta{Name: "sqlmap", Risk: "high", ApprovalClass: policy.ApprovalClassCryptoTransfer},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := policy.AutoApproveLabToolEligible(tc.tool); got != tc.want {
				t.Fatalf("AutoApproveLabToolEligible(%+v) = %v, want %v", tc.tool, got, tc.want)
			}
		})
	}
}
