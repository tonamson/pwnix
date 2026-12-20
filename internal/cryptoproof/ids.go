package cryptoproof

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"regexp"
	"strings"
)

var (
	atomicIDPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,77})$`)
	maxAtomicValue  = new(big.Int).Lsh(big.NewInt(1), 256)
)

// ParseAtomic parses a non-negative base-10 uint256 atomic integer string.
// Empty optional values return (nil, nil). Fractional, negative and
// overflowing values fail closed.
func ParseAtomic(field, value string, required bool) (*big.Int, error) {
	if value == "" {
		if required {
			return nil, fmt.Errorf("cryptoproof: %s is required", field)
		}
		return nil, nil
	}
	if strings.HasPrefix(value, "-") || !atomicIDPattern.MatchString(value) {
		return nil, fmt.Errorf("cryptoproof: %s must be a non-negative base-10 atomic integer", field)
	}
	n, ok := new(big.Int).SetString(value, 10)
	if !ok || n.Sign() < 0 || n.Cmp(maxAtomicValue) >= 0 {
		return nil, fmt.Errorf("cryptoproof: %s overflows uint256 atomic bounds", field)
	}
	return n, nil
}

// FormatAtomic renders a non-negative big.Int as a canonical decimal string.
func FormatAtomic(n *big.Int) string {
	if n == nil {
		return "0"
	}
	if n.Sign() < 0 {
		return "0"
	}
	return n.String()
}

// AddAtomic adds two canonical atomic strings.
func AddAtomic(field, a, b string) (string, error) {
	an, err := ParseAtomic(field+" a", a, true)
	if err != nil {
		return "", err
	}
	bn, err := ParseAtomic(field+" b", b, true)
	if err != nil {
		return "", err
	}
	sum := new(big.Int).Add(an, bn)
	if sum.Cmp(maxAtomicValue) >= 0 {
		return "", fmt.Errorf("cryptoproof: %s overflows uint256 atomic bounds", field)
	}
	return sum.String(), nil
}

// SubAtomicFloor subtracts b from a, returning 0 when b >= a (used for
// sweepable balance after reserve/fees).
func SubAtomicFloor(field, a, b string) (string, error) {
	an, err := ParseAtomic(field+" a", a, true)
	if err != nil {
		return "", err
	}
	bn, err := ParseAtomic(field+" b", b, true)
	if err != nil {
		return "", err
	}
	diff := new(big.Int).Sub(an, bn)
	if diff.Sign() <= 0 {
		return "0", nil
	}
	return diff.String(), nil
}

// SHA256Ref returns "sha256:" + lowercase hex sha256 of data.
func SHA256Ref(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// SHA256RefString returns "sha256:" + lowercase hex sha256 of s.
func SHA256RefString(s string) string {
	return SHA256Ref([]byte(s))
}
