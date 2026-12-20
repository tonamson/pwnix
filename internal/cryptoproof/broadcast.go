package cryptoproof

import (
	"context"
	"fmt"
	"strings"
)

// BroadcastWithLookup performs a once-only broadcast submission and resolves
// the transaction hash strictly from the broadcast response or a chain lookup.
// If the transport drops the response after the node accepted the transaction,
// lookup confirms presence and returns the expected local hash; a response
// whose hash does not match the signed payload fails closed. It never invents
// a hash without either a successful response or chain lookup.
func BroadcastWithLookup(ctx context.Context, expected string, caseInsensitive bool, send func(context.Context) (string, error), lookup func(context.Context) (string, bool, error)) (string, error) {
	if expected == "" {
		return "", fmt.Errorf("cryptoproof: expected tx hash is required")
	}
	eq := func(a, b string) bool {
		a = strings.TrimSpace(a)
		b = strings.TrimSpace(b)
		if caseInsensitive {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	normalize := func(h string) string {
		h = strings.TrimSpace(h)
		if caseInsensitive {
			return strings.ToLower(h)
		}
		return h
	}
	got, sendErr := send(ctx)
	if sendErr == nil {
		if strings.TrimSpace(got) == "" {
			return "", fmt.Errorf("cryptoproof: broadcast returned empty tx hash")
		}
		if !eq(got, expected) {
			return "", fmt.Errorf("cryptoproof: broadcast returned mismatched tx hash")
		}
		return normalize(got), nil
	}
	if ctx != nil && ctx.Err() != nil {
		return "", sendErr
	}
	// Uncertain response: confirm via chain lookup before accepting.
	if lookup != nil {
		lookedUp, found, lerr := lookup(ctx)
		if lerr == nil && found && eq(lookedUp, expected) {
			return normalize(lookedUp), nil
		}
	}
	return "", sendErr
}
