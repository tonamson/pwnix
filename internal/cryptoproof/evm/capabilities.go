package evm

import "pwnix/internal/impactproof"

// Capabilities returns honest static capability records for this inspection
// adapter. Signing/sweep capabilities arrive in Task 7.
func (a *Adapter) Capabilities() []impactproof.Capability {
	return []impactproof.Capability{
		{Name: "rpc", Status: "available"},
		{Name: "erc20", Status: "available"},
		{Name: "token_enum", Status: "available", Reason: "bounded allowlist plus bounded Transfer logs"},
		{Name: "owner_read", Status: "available"},
		{Name: "allowance_read", Status: "available"},
		{Name: "erc721", Status: "skipped", Reason: "skipped:unsupported_token_standard"},
		{Name: "erc1155", Status: "skipped", Reason: "skipped:unsupported_token_standard"},
		{Name: "signer", Status: "unavailable", Reason: "not_implemented_in_inspection_adapter"},
	}
}
