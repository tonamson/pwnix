package bitcoin

import "pwnix/internal/impactproof"

// Capabilities returns honest static capability records for this inspection
// adapter. Signing/sweep capabilities arrive in Task 7.
func (a *Adapter) Capabilities() []impactproof.Capability {
	return []impactproof.Capability{
		{Name: "rpc", Status: "available"},
		{Name: "utxo_enum", Status: "available"},
		{Name: "fee_estimate", Status: "available", Reason: "estimatesmartfee via configured RPC; application errors become capability skips"},
		{Name: "basic_auth", Status: "available", Reason: "injected BasicAuth provider attaches Authorization header; credentials never in URL or errors"},
		{Name: "bitcoin_non_bitcoin_assets", Status: "skipped", Reason: "skipped:non_bitcoin_asset"},
		{Name: "signer", Status: "unavailable", Reason: "not_implemented_in_inspection_adapter"},
	}
}
