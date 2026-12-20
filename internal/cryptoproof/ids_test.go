package cryptoproof_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/impactproof"
)

type impactReceiptType = impactproof.TxReceipt

func impactReceiptZero() impactproof.TxReceipt { return impactproof.TxReceipt{} }

func validReceipt() impactproof.TxReceipt {
	return impactproof.TxReceipt{
		TxHash: "tx1", BlockNumber: 1, BlockHash: "bh1", Confirmations: 1,
		Status: "success", FeeAtomic: "1", RawResponseSHA256: cryptoproof.SHA256RefString("x"),
	}
}

func mustStatus(t *testing.T, raw string) string {
	t.Helper()
	st, err := cryptoproof.NormalizeReceiptStatus(raw)
	require.NoError(t, err)
	return st
}

func TestAtomicParsingAndHashes(t *testing.T) {
	n, err := cryptoproof.ParseAtomic("amount", "12345", true)
	require.NoError(t, err)
	require.Equal(t, "12345", n.String())
	n, err = cryptoproof.ParseAtomic("optional", "", false)
	require.NoError(t, err)
	require.Nil(t, n)
	_, err = cryptoproof.ParseAtomic("required", "", true)
	require.Error(t, err)
	for _, bad := range []string{"-1", "0.5", "1e3", "0001", "abc", "115792089237316195423570985008687907853269984665640564039457584007913129639936"} {
		_, err = cryptoproof.ParseAtomic("amount", bad, true)
		require.Error(t, err, "bad atomic %q", bad)
	}
	require.Equal(t, "0", cryptoproof.FormatAtomic(nil))
	require.Equal(t, "0", cryptoproof.FormatAtomic(big.NewInt(-5)))
	require.Equal(t, "42", cryptoproof.FormatAtomic(big.NewInt(42)))

	sum, err := cryptoproof.AddAtomic("fee", "10", "32")
	require.NoError(t, err)
	require.Equal(t, "42", sum)
	_, err = cryptoproof.AddAtomic("fee", "-1", "2")
	require.Error(t, err)
	diff, err := cryptoproof.SubAtomicFloor("sweep", "100", "30")
	require.NoError(t, err)
	require.Equal(t, "70", diff)
	diff, err = cryptoproof.SubAtomicFloor("sweep", "30", "100")
	require.NoError(t, err)
	require.Equal(t, "0", diff)

	require.Equal(t, "sha256:"+hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("abc")); return s[:] }()), cryptoproof.SHA256RefString("abc"))
	require.Equal(t, cryptoproof.SHA256Ref([]byte("abc")), cryptoproof.SHA256RefString("abc"))
	require.True(t, strings.HasPrefix(cryptoproof.SHA256Ref([]byte("x")), "sha256:"))
}

func TestBroadcastLookupAndReceiptPolling(t *testing.T) {
	// Successful response must match the signed local hash.
	hash, err := cryptoproof.BroadcastWithLookup(t.Context(), "0xABCD", true,
		func(context.Context) (string, error) { return "0xabcd", nil }, nil)
	require.NoError(t, err)
	require.Equal(t, "0xabcd", hash)

	_, err = cryptoproof.BroadcastWithLookup(t.Context(), "0xabcd", true,
		func(context.Context) (string, error) { return "0xffff", nil }, nil)
	require.Error(t, err, "mismatched broadcast response rejected")

	_, err = cryptoproof.BroadcastWithLookup(t.Context(), "0xabcd", true,
		func(context.Context) (string, error) { return "", nil }, nil)
	require.Error(t, err)

	// Dropped response is confirmed only via chain lookup of the same hash.
	lookupCalled := false
	hash, err = cryptoproof.BroadcastWithLookup(t.Context(), "0xabcd", true,
		func(context.Context) (string, error) { return "", errors.New("connection reset") },
		func(context.Context) (string, bool, error) {
			lookupCalled = true
			return "0xABCD", true, nil
		})
	require.NoError(t, err)
	require.True(t, lookupCalled)
	require.Equal(t, "0xabcd", hash)

	// Lookup miss returns the original send error and never invents a hash.
	_, err = cryptoproof.BroadcastWithLookup(t.Context(), "0xabcd", true,
		func(context.Context) (string, error) { return "", errors.New("send failed") },
		func(context.Context) (string, bool, error) { return "", false, nil })
	require.Error(t, err)
	require.Contains(t, err.Error(), "send failed")

	// Receipt polling is bounded and rejects fabricated/default receipts.
	require.Error(t, cryptoproof.ValidateReceipt(impactReceiptZero()))
	calls := 0
	receipt, err := cryptoproof.PollReceipt(t.Context(), 3, 0, func(context.Context) (impactReceiptType, error) {
		calls++
		if calls < 3 {
			return impactReceiptZero(), impactproof.ErrReceiptNotFound
		}
		return validReceipt(), nil
	})
	require.NoError(t, err)
	require.Equal(t, 3, calls)
	require.Equal(t, 1, receipt.Confirmations)
	calls = 0
	_, err = cryptoproof.PollReceipt(t.Context(), 2, 0, func(context.Context) (impactReceiptType, error) {
		calls++
		return impactReceiptZero(), impactproof.ErrReceiptNotFound
	})
	require.ErrorIs(t, err, impactproof.ErrReceiptNotFound)
	require.Equal(t, 2, calls)

	require.Equal(t, "success", mustStatus(t, "0x1"))
	require.Equal(t, "success", mustStatus(t, "success"))
	require.Equal(t, "reverted", mustStatus(t, "0x0"))
	require.Equal(t, "reverted", mustStatus(t, "failed"))
	_, err = cryptoproof.NormalizeReceiptStatus("weird")
	require.Error(t, err)
}
