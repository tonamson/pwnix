package solana

import "pwnix/internal/impactproof"

// Capabilities returns honest static capability records for this inspection
// adapter. Signing/sweep capabilities arrive in Task 7.
func (a *Adapter) Capabilities() []impactproof.Capability {
	return []impactproof.Capability{
		{Name: "rpc", Status: "available"},
		{Name: "spl", Status: "available"},
		{Name: "token_enum", Status: "available", Reason: "all discovered SPL token accounts union configured allowlist mints"},
		{Name: "solana_rent_exempt", Status: "available", Reason: "getMinimumBalanceForRentExemption(165) for token-account rent reserve"},
		{Name: "solana_token2022", Status: "skipped", Reason: "skipped:token2022_unsupported"},
		{Name: "signer", Status: "unavailable", Reason: "not_implemented_in_inspection_adapter"},
	}
}
