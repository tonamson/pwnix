package engine

import (
	"testing"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

// httpFetchProposedAction mirrors the proposed_action_json a sandboxed
// http_fetch invocation stores on its pending approval (medium risk, active
// class, no dangerous approval class).
const httpFetchProposedAction = `{"tool":"http_fetch","args":{"max_bytes":65536,"method":"GET","url":"http://172.31.240.10:3000/"},"image":"pwnix-sandbox-web:local","network_mode":"proxy","risk":"medium","class":"active","action_key":"_default","requires_approval":true}`

func TestSandboxApprovalToolMetaDrivesHTTPFetchEligibility(t *testing.T) {
	// http_fetch approval reconstructs to a meta the trusted-lab predicate accepts.
	appr := &domain.Approval{Risk: "medium", ProposedActionJSON: httpFetchProposedAction}
	meta, ok := sandboxApprovalToolMeta("http_fetch", appr)
	if !ok {
		t.Fatal("expected meta from http_fetch approval")
	}
	if meta.Name != "http_fetch" || meta.Risk != "medium" || meta.Class != policy.ClassActive {
		t.Fatalf("unexpected meta: %+v", meta)
	}
	if !policy.AutoApproveHTTPFetchEligible(meta) {
		t.Fatal("http_fetch meta should be auto-approve eligible")
	}

	// A different tool on the same approval shape must NOT be eligible: the
	// trusted-lab flag only ever auto-approves http_fetch.
	other, ok := sandboxApprovalToolMeta("nmap_scan", appr)
	if !ok {
		t.Fatal("expected meta for other tool")
	}
	if policy.AutoApproveHTTPFetchEligible(other) {
		t.Fatal("non-http_fetch tool must not be auto-approve eligible")
	}

	// Nil approval yields no meta.
	if _, ok := sandboxApprovalToolMeta("http_fetch", nil); ok {
		t.Fatal("nil approval should yield no meta")
	}
}
