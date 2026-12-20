package cryptoproof

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBoundedDetectorAmplification(t *testing.T) {
	// A long contiguous run of BIP39 words must stay bounded (no unbounded
	// per-run slice accumulation) and must not produce mnemonic candidates.
	longRun := bytes.Repeat([]byte("abandon "), 20000)
	runs := scanBIP39Runs(longRun)
	require.Empty(t, runs)
	for _, run := range runs {
		require.LessOrEqual(t, len(run.words), maxBIP39WordRunWords)
	}

	// Repeated valid mnemonic-like runs are capped in count.
	manyRuns := []byte(strings.Repeat("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about !\n", 3000))
	runs = scanBIP39Runs(manyRuns)
	require.Len(t, runs, maxBIP39Runs)
	for _, run := range runs {
		require.LessOrEqual(t, len(run.words), maxBIP39WordRunWords)
	}

	// Repeated wallet.dat magic occurrences are capped and do not re-hash the
	// whole input per occurrence (hash/encryption marker computed once).
	block := []byte{0x61, 0x15, 0x06, 0x00, 0x09, 0x00, 0x00, 0x00}
	big := append(bytes.Repeat(block, 2000), bytes.Repeat([]byte("x"), 1<<19)...)
	cands := (walletDatDetector{}).Detect(big, "")
	require.Len(t, cands, maxCandidatesPerDetector)
	wantSHA := sha256HexBytes(big)
	for _, c := range cands {
		require.Equal(t, "bitcoin_wallet_dat", c.Format)
		require.Contains(t, string(c.RawBytes), wantSHA)
		require.Contains(t, string(c.RawBytes), `"parser_verified":false`)
	}
}
