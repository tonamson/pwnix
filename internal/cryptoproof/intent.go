package cryptoproof

import (
	"fmt"
	"strings"

	"pwnix/internal/impactproof"
)

// CopyKeyBytes validates the key format against the allowed list and returns a
// private copy that the caller must zero after use. Format checks are exact;
// empty allowed list accepts any non-empty format. Key bytes never appear in
// errors.
func CopyKeyBytes(material impactproof.KeyMaterial, allowedFormats ...string) ([]byte, error) {
	if len(material.Bytes) == 0 {
		return nil, fmt.Errorf("cryptoproof: key material is empty")
	}
	format := strings.TrimSpace(material.Format)
	if len(allowedFormats) > 0 {
		ok := false
		for _, allowed := range allowedFormats {
			if format == allowed {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("cryptoproof: unsupported key format %q", format)
		}
	}
	out := make([]byte, len(material.Bytes))
	copy(out, material.Bytes)
	return out, nil
}

// ZeroBytes wipes a byte slice best-effort.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// AllowedTransferMethod reports whether a decoded method is one of the V5
// permitted transfer operations (no approvals, arbitrary calls, swaps, stake,
// deploy or bridges).
func AllowedTransferMethod(method string) bool {
	switch method {
	case "native_transfer", "erc20_transfer", "spl_transfer_checked", "native_sol_transfer", "utxo_spend":
		return true
	}
	return false
}
