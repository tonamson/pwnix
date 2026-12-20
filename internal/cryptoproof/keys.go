package cryptoproof

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"sync"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/gagliardetto/solana-go"
	"github.com/mr-tron/base58"
	"github.com/tyler-smith/go-bip32"
	"github.com/tyler-smith/go-bip39"
)

var (
	secp256k1N = mustBigHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")

	xprvVersion = []byte{0x04, 0x88, 0xAD, 0xE4}
	yprvVersion = []byte{0x04, 0x9D, 0x78, 0x78}
	zprvVersion = []byte{0x04, 0xB2, 0x43, 0x0C}

	solanaKeypairArrayRegex = regexp.MustCompile(`\[(?:\s*[0-9]{1,3}\s*,){63}\s*[0-9]{1,3}\s*\]`)
	ctfFlagRegex            = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])((?:flag|ctf)\{[^{}\r\n]{1,512}\})`)
)

func mustBigHex(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("cryptoproof: invalid big integer constant")
	}
	return n
}

func hardened(i uint32) uint32 { return i | bip32.FirstHardenedChild }

var (
	pathEthereum        = []uint32{hardened(44), hardened(60), hardened(0), 0, 0}
	pathBitcoinLegacy   = []uint32{hardened(44), hardened(0), hardened(0), 0, 0}
	pathBitcoinSegwit   = []uint32{hardened(84), hardened(0), hardened(0), 0, 0}
	pathBitcoinP2SHWit  = []uint32{hardened(49), hardened(0), hardened(0), 0, 0}
	pathRelativeAccount = []uint32{0, 0}
)

// --- EVM private key ---

type evmPrivateKeyDetector struct{}

func (evmPrivateKeyDetector) Detect(data []byte, hint string) []Candidate {
	var out []Candidate
	for _, loc := range evmKeyRegex.FindAllIndex(data, maxCandidatesPerDetector) {
		raw := data[loc[0]:loc[1]]
		token := string(raw)
		hexPart := token
		if strings.HasPrefix(hexPart, "0x") || strings.HasPrefix(hexPart, "0X") {
			hexPart = hexPart[2:]
		}
		if len(hexPart) != 64 {
			continue
		}
		privBytes, err := hex.DecodeString(hexPart)
		if err != nil || len(privBytes) != 32 {
			continue
		}
		d := new(big.Int).SetBytes(privBytes)
		if d.Sign() == 0 || d.Cmp(secp256k1N) >= 0 {
			continue
		}
		key, err := gethcrypto.ToECDSA(privBytes)
		if err != nil {
			continue
		}
		addr := gethcrypto.PubkeyToAddress(key.PublicKey).Hex()
		out = append(out, Candidate{
			Format:     "evm_private_key",
			Chain:      "evm",
			Address:    addr,
			Masked:     maskedPreview("evm_private_key", raw),
			RawBytes:   append([]byte(nil), raw...),
			Confidence: 0.99,
			Validated:  true,
			Line:       lineAt(data, loc[0]),
			Offset:     loc[0],
			End:        loc[1],
			Provenance: map[string]any{
				"curve":            "secp256k1",
				"address_standard": "eip55",
			},
		})
		if len(out) >= maxCandidatesPerDetector {
			break
		}
	}
	return out
}

// --- BIP39 mnemonic ---

const (
	maxBIP39WordRunWords = 25
	maxBIP39Runs         = maxCandidatesPerDetector * 4
)

type lowerWordRun struct {
	words    []string
	start    int
	end      int
	overflow bool
}

var (
	bip39WordSetOnce sync.Once
	bip39WordSet     map[string]struct{}
)

func isBIP39Word(word string) bool {
	bip39WordSetOnce.Do(func() {
		bip39WordSet = make(map[string]struct{}, 2048)
		for _, w := range bip39.GetWordList() {
			bip39WordSet[w] = struct{}{}
		}
	})
	_, ok := bip39WordSet[word]
	return ok
}

func isAllWhitespace(b []byte) bool {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\n', '\r':
		default:
			return false
		}
	}
	return true
}

func scanBIP39Runs(data []byte) []lowerWordRun {
	var runs []lowerWordRun
	var cur lowerWordRun
	haveCur := false
	flush := func() {
		if haveCur && !cur.overflow && len(cur.words) > 0 && len(runs) < maxBIP39Runs {
			runs = append(runs, cur)
		}
		cur = lowerWordRun{}
		haveCur = false
	}
	for i := 0; i < len(data); {
		if len(runs) >= maxBIP39Runs {
			return runs
		}
		if data[i] < 'a' || data[i] > 'z' {
			i++
			continue
		}
		if i > 0 && isWordByte(data[i-1]) {
			for i < len(data) && isWordByte(data[i]) {
				i++
			}
			continue
		}
		start := i
		for i < len(data) && data[i] >= 'a' && data[i] <= 'z' {
			i++
		}
		if i < len(data) && isWordByte(data[i]) {
			for i < len(data) && isWordByte(data[i]) {
				i++
			}
			flush()
			continue
		}
		word := string(data[start:i])
		if !isBIP39Word(word) {
			flush()
			continue
		}
		if haveCur && !isAllWhitespace(data[cur.end:start]) {
			flush()
		}
		if !haveCur {
			cur = lowerWordRun{start: start}
			haveCur = true
		}
		if len(cur.words) < maxBIP39WordRunWords {
			cur.words = append(cur.words, word)
		} else {
			cur.overflow = true
		}
		cur.end = i
	}
	flush()
	return runs
}

type mnemonicDetector struct {
	passphrase string
}

func validMnemonicLength(n int) bool {
	switch n {
	case 12, 15, 18, 21, 24:
		return true
	}
	return false
}

func (d mnemonicDetector) Detect(data []byte, hint string) []Candidate {
	var out []Candidate
	for _, run := range scanBIP39Runs(data) {
		if !validMnemonicLength(len(run.words)) {
			continue
		}
		phrase := strings.Join(run.words, " ")
		if !bip39.IsMnemonicValid(phrase) {
			continue
		}
		seed := bip39.NewSeed(phrase, d.passphrase)
		master, err := bip32.NewMasterKey(seed)
		if err != nil {
			continue
		}
		evmKey, err := deriveKeyPath(master, pathEthereum)
		if err != nil {
			continue
		}
		evmAddr, err := evmAddressFromBIP32Key(evmKey)
		if err != nil {
			continue
		}
		derivations := map[string]string{
			"evm":        evmAddr,
			"derivation": "m/44'/60'/0'/0/0",
		}
		if legacyKey, err := deriveKeyPath(master, pathBitcoinLegacy); err == nil {
			if addr, err := bitcoinP2PKHFromBIP32Key(legacyKey); err == nil {
				derivations["bitcoin_p2pkh"] = addr
			}
		}
		if segwitKey, err := deriveKeyPath(master, pathBitcoinSegwit); err == nil {
			if addr, err := bitcoinP2WPKHFromBIP32Key(segwitKey); err == nil {
				derivations["bitcoin_p2wpkh"] = addr
			}
		}
		prov := map[string]any{
			"word_count":      len(run.words),
			"derivations":     derivations,
			"passphrase_used": d.passphrase != "",
			"standard_path":   "m/44'/60'/0'/0/0",
		}
		if d.passphrase != "" {
			prov["passphrase_sha256"] = "sha256:" + sha256HexBytes([]byte(d.passphrase))
		}
		raw := []byte(phrase)
		out = append(out, Candidate{
			Format:         "bip39_mnemonic",
			Chain:          "evm",
			Address:        evmAddr,
			DerivationPath: "m/44'/60'/0'/0/0",
			Masked:         maskedPreview("bip39_mnemonic", raw),
			RawBytes:       raw,
			Confidence:     0.99,
			Validated:      true,
			Line:           lineAt(data, run.start),
			Offset:         run.start,
			End:            run.end,
			Provenance:     prov,
		})
		if len(out) >= maxCandidatesPerDetector {
			break
		}
	}
	return out
}

func deriveKeyPath(parent *bip32.Key, path []uint32) (*bip32.Key, error) {
	key := parent
	for _, idx := range path {
		next, err := key.NewChildKey(idx)
		if err != nil {
			return nil, err
		}
		key = next
	}
	return key, nil
}

func evmAddressFromBIP32Key(key *bip32.Key) (string, error) {
	if key == nil || len(key.Key) != 32 {
		return "", fmt.Errorf("invalid bip32 private key length")
	}
	priv, err := gethcrypto.ToECDSA(key.Key)
	if err != nil {
		return "", err
	}
	return gethcrypto.PubkeyToAddress(priv.PublicKey).Hex(), nil
}

func compressedPubFromBIP32Key(key *bip32.Key) ([]byte, error) {
	if key == nil || len(key.Key) != 32 {
		return nil, fmt.Errorf("invalid bip32 private key length")
	}
	priv, err := gethcrypto.ToECDSA(key.Key)
	if err != nil {
		return nil, err
	}
	return gethcrypto.CompressPubkey(&priv.PublicKey), nil
}

func bitcoinP2PKHFromBIP32Key(key *bip32.Key) (string, error) {
	pub, err := compressedPubFromBIP32Key(key)
	if err != nil {
		return "", err
	}
	addr, err := btcutil.NewAddressPubKeyHash(btcutil.Hash160(pub), &chaincfg.MainNetParams)
	if err != nil {
		return "", err
	}
	return addr.EncodeAddress(), nil
}

func bitcoinP2WPKHFromBIP32Key(key *bip32.Key) (string, error) {
	pub, err := compressedPubFromBIP32Key(key)
	if err != nil {
		return "", err
	}
	addr, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(pub), &chaincfg.MainNetParams)
	if err != nil {
		return "", err
	}
	return addr.EncodeAddress(), nil
}

func bitcoinP2SHP2WPKHFromBIP32Key(key *bip32.Key) (string, error) {
	pub, err := compressedPubFromBIP32Key(key)
	if err != nil {
		return "", err
	}
	redeem := append([]byte{0x00, 0x14}, btcutil.Hash160(pub)...)
	addr, err := btcutil.NewAddressScriptHash(redeem, &chaincfg.MainNetParams)
	if err != nil {
		return "", err
	}
	return addr.EncodeAddress(), nil
}

// --- BIP32 extended private keys ---

type bip32Detector struct{}

func (bip32Detector) Detect(data []byte, hint string) []Candidate {
	var out []Candidate
	forEachBase58Token(data, 100, 120, func(start, end int, tokenBytes []byte) {
		if len(out) >= maxCandidatesPerDetector {
			return
		}
		token := string(tokenBytes)
		if !strings.HasPrefix(token, "xprv") && !strings.HasPrefix(token, "yprv") && !strings.HasPrefix(token, "zprv") {
			return
		}
		decoded, err := base58.Decode(token)
		if err != nil || len(decoded) != 82 {
			return
		}
		version := decoded[:4]
		kind := ""
		switch {
		case bytes.Equal(version, xprvVersion):
			kind = "xprv"
		case bytes.Equal(version, yprvVersion):
			kind = "yprv"
		case bytes.Equal(version, zprvVersion):
			kind = "zprv"
		default:
			return
		}
		key, err := bip32.Deserialize(decoded)
		if err != nil || !key.IsPrivate || len(key.Key) != 32 {
			return
		}
		var cand Candidate
		switch kind {
		case "xprv":
			path := pathEthereum
			pathLabel := "m/44'/60'/0'/0/0"
			if key.Depth != 0 {
				path = pathRelativeAccount
				pathLabel = "relative/0/0"
			}
			child, err := deriveKeyPath(key, path)
			if err != nil {
				return
			}
			addr, err := evmAddressFromBIP32Key(child)
			if err != nil {
				return
			}
			derivations := map[string]string{
				"evm":        addr,
				"derivation": pathLabel,
			}
			if key.Depth == 0 {
				if legKey, err := deriveKeyPath(key, pathBitcoinLegacy); err == nil {
					if a, err := bitcoinP2PKHFromBIP32Key(legKey); err == nil {
						derivations["bitcoin_p2pkh"] = a
					}
				}
				if swKey, err := deriveKeyPath(key, pathBitcoinSegwit); err == nil {
					if a, err := bitcoinP2WPKHFromBIP32Key(swKey); err == nil {
						derivations["bitcoin_p2wpkh"] = a
					}
				}
			}
			cand = Candidate{
				Format:         "bip32_xprv",
				Chain:          "evm",
				Address:        addr,
				DerivationPath: pathLabel,
				Provenance: map[string]any{
					"version":     kind,
					"depth":       int(key.Depth),
					"derivations": derivations,
				},
			}
		case "yprv":
			path := pathBitcoinP2SHWit
			pathLabel := "m/49'/0'/0'/0/0"
			if key.Depth != 0 {
				path = pathRelativeAccount
				pathLabel = "relative/0/0"
			}
			child, err := deriveKeyPath(key, path)
			if err != nil {
				return
			}
			addr, err := bitcoinP2SHP2WPKHFromBIP32Key(child)
			if err != nil {
				return
			}
			cand = Candidate{
				Format:         "bip32_xprv",
				Chain:          "bitcoin",
				Address:        addr,
				DerivationPath: pathLabel,
				Provenance: map[string]any{
					"version":     kind,
					"depth":       int(key.Depth),
					"derivations": map[string]string{"bitcoin_p2sh_p2wpkh": addr, "derivation": pathLabel},
				},
			}
		case "zprv":
			path := pathBitcoinSegwit
			pathLabel := "m/84'/0'/0'/0/0"
			if key.Depth != 0 {
				path = pathRelativeAccount
				pathLabel = "relative/0/0"
			}
			child, err := deriveKeyPath(key, path)
			if err != nil {
				return
			}
			addr, err := bitcoinP2WPKHFromBIP32Key(child)
			if err != nil {
				return
			}
			cand = Candidate{
				Format:         "bip32_xprv",
				Chain:          "bitcoin",
				Address:        addr,
				DerivationPath: pathLabel,
				Provenance: map[string]any{
					"version":     kind,
					"depth":       int(key.Depth),
					"derivations": map[string]string{"bitcoin_p2wpkh": addr, "derivation": pathLabel},
				},
			}
		}
		cand.Masked = maskedPreview("bip32_xprv", tokenBytes)
		cand.RawBytes = append([]byte(nil), tokenBytes...)
		cand.Confidence = 0.99
		cand.Validated = true
		cand.Line = lineAt(data, start)
		cand.Offset = start
		cand.End = end
		out = append(out, cand)
	})
	return out
}

// --- Bitcoin WIF ---

type wifDetector struct{}

func (wifDetector) Detect(data []byte, hint string) []Candidate {
	var out []Candidate
	forEachBase58Token(data, 50, 54, func(start, end int, tokenBytes []byte) {
		if len(out) >= maxCandidatesPerDetector {
			return
		}
		token := string(tokenBytes)
		wif, err := btcutil.DecodeWIF(token)
		if err != nil {
			return
		}
		var params *chaincfg.Params
		netName := ""
		switch {
		case wif.IsForNet(&chaincfg.MainNetParams):
			params = &chaincfg.MainNetParams
			netName = "mainnet"
		case wif.IsForNet(&chaincfg.TestNet3Params):
			params = &chaincfg.TestNet3Params
			netName = "testnet"
		default:
			return
		}
		var pubBytes []byte
		if wif.CompressPubKey {
			pubBytes = wif.PrivKey.PubKey().SerializeCompressed()
		} else {
			pubBytes = wif.PrivKey.PubKey().SerializeUncompressed()
		}
		h160 := btcutil.Hash160(pubBytes)
		p2pkh, err := btcutil.NewAddressPubKeyHash(h160, params)
		if err != nil {
			return
		}
		addr := p2pkh.EncodeAddress()
		prov := map[string]any{
			"compressed": wif.CompressPubKey,
			"network":    netName,
			"p2pkh":      addr,
		}
		if wif.CompressPubKey {
			wpkh, err := btcutil.NewAddressWitnessPubKeyHash(h160, params)
			if err == nil {
				prov["p2wpkh"] = wpkh.EncodeAddress()
			}
		}
		out = append(out, Candidate{
			Format:         "bitcoin_wif",
			Chain:          "bitcoin",
			Address:        addr,
			DerivationPath: "p2pkh",
			Masked:         maskedPreview("bitcoin_wif", tokenBytes),
			RawBytes:       append([]byte(nil), tokenBytes...),
			Confidence:     0.99,
			Validated:      true,
			Line:           lineAt(data, start),
			Offset:         start,
			End:            end,
			Provenance:     prov,
		})
	})
	return out
}

// --- Solana keypair ---

type solanaKeypairDetector struct{}

func (solanaKeypairDetector) Detect(data []byte, hint string) []Candidate {
	var out []Candidate
	for _, loc := range solanaKeypairArrayRegex.FindAllIndex(data, maxCandidatesPerDetector) {
		raw := append([]byte(nil), data[loc[0]:loc[1]]...)
		key, err := solana.PrivateKeyFromSolanaKeygenFileBytes(raw)
		if err != nil {
			continue
		}
		pub := key.PublicKey().String()
		out = append(out, Candidate{
			Format:         "solana_keypair",
			Chain:          "solana",
			Address:        pub,
			DerivationPath: "ed25519",
			Masked:         maskedPreview("solana_keypair", raw),
			RawBytes:       raw,
			Confidence:     0.99,
			Validated:      true,
			Line:           lineAt(data, loc[0]),
			Offset:         loc[0],
			End:            loc[1],
			Provenance: map[string]any{
				"encoding":   "json_array",
				"public_key": pub,
				"signature":  "ed25519",
			},
		})
	}
	forEachBase58Token(data, 80, 96, func(start, end int, tokenBytes []byte) {
		if len(out) >= maxCandidatesPerDetector {
			return
		}
		decoded, err := base58.Decode(string(tokenBytes))
		if err != nil || len(decoded) != 64 {
			return
		}
		key, err := solana.PrivateKeyFromBase58(string(tokenBytes))
		if err != nil {
			return
		}
		pub := key.PublicKey().String()
		out = append(out, Candidate{
			Format:         "solana_keypair",
			Chain:          "solana",
			Address:        pub,
			DerivationPath: "ed25519",
			Masked:         maskedPreview("solana_keypair", tokenBytes),
			RawBytes:       append([]byte(nil), tokenBytes...),
			Confidence:     0.99,
			Validated:      true,
			Line:           lineAt(data, start),
			Offset:         start,
			End:            end,
			Provenance: map[string]any{
				"encoding":   "base58",
				"public_key": pub,
				"signature":  "ed25519",
			},
		})
	})
	return out
}

// --- Flags ---

type flagDetector struct {
	prefixes []string
}

func parseFlagHintPrefixes(hint string) []string {
	trimmed := strings.TrimSpace(hint)
	lower := strings.ToLower(trimmed)
	var rest string
	switch {
	case strings.HasPrefix(lower, "flag:"):
		rest = trimmed[len("flag:"):]
	case strings.HasPrefix(lower, "product_flag:"):
		rest = trimmed[len("product_flag:"):]
	default:
		return nil
	}
	var out []string
	for _, p := range strings.Split(rest, ",") {
		p = strings.TrimSpace(p)
		if p == "" || len(p) > 64 {
			continue
		}
		out = append(out, p)
	}
	return out
}

func addFlagMatches(data []byte, re *regexp.Regexp, format, prefixLabel string, out []Candidate) []Candidate {
	for _, loc := range re.FindAllSubmatchIndex(data, maxCandidatesPerDetector) {
		if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
			continue
		}
		raw := append([]byte(nil), data[loc[2]:loc[3]]...)
		if len(raw) == 0 {
			continue
		}
		out = append(out, Candidate{
			Format:     format,
			Masked:     maskedPreview(format, raw),
			RawBytes:   raw,
			Confidence: 1.0,
			Validated:  true,
			Line:       lineAt(data, loc[2]),
			Offset:     loc[2],
			End:        loc[3],
			Provenance: map[string]any{"prefix": prefixLabel},
		})
		if len(out) >= maxCandidatesPerDetector {
			break
		}
	}
	return out
}

func (d flagDetector) Detect(data []byte, hint string) []Candidate {
	var out []Candidate
	out = addFlagMatches(data, ctfFlagRegex, "ctf_flag", "flag/ctf", out)
	seen := map[string]struct{}{}
	allPrefixes := append([]string(nil), d.prefixes...)
	allPrefixes = append(allPrefixes, parseFlagHintPrefixes(hint)...)
	for _, prefix := range allPrefixes {
		prefix = strings.TrimSpace(prefix)
		if prefix == "" || len(prefix) > 64 {
			continue
		}
		if strings.EqualFold(prefix, "flag") || strings.EqualFold(prefix, "ctf") {
			continue
		}
		key := strings.ToLower(prefix)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		re, err := regexp.Compile(`(?i)(?:^|[^A-Za-z0-9_])(` + regexp.QuoteMeta(prefix) + `\{[^{}\r\n]{1,512}\})`)
		if err != nil {
			continue
		}
		out = addFlagMatches(data, re, "product_flag", prefix, out)
		if len(out) >= maxCandidatesPerDetector {
			break
		}
	}
	return out
}

// --- Generic secrets (explicit hint/rule only) ---

type genericSecretDetector struct {
	rules []GenericSecretRule
}

func (d genericSecretDetector) Detect(data []byte, hint string) []Candidate {
	trimmed := strings.TrimSpace(hint)
	if trimmed == "" {
		return nil
	}
	lower := strings.ToLower(trimmed)
	type compiledRule struct {
		name string
		re   *regexp.Regexp
	}
	var compiled []compiledRule
	addRule := func(name, pattern string) {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" || len(pattern) > 512 {
			return
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return
		}
		compiled = append(compiled, compiledRule{name: name, re: re})
	}
	findRuleByName := func(name string) (GenericSecretRule, bool) {
		for _, r := range d.rules {
			if strings.EqualFold(r.Name, name) {
				return r, true
			}
		}
		return GenericSecretRule{}, false
	}
	switch {
	case lower == "generic_secret" || lower == "credential":
		for _, r := range d.rules {
			addRule(r.Name, r.Pattern)
		}
	case strings.HasPrefix(lower, "generic_secret:"):
		arg := strings.TrimSpace(trimmed[len("generic_secret:"):])
		if r, ok := findRuleByName(arg); ok {
			addRule(r.Name, r.Pattern)
		} else if arg != "" {
			addRule("inline", arg)
		}
	default:
		if r, ok := findRuleByName(trimmed); ok {
			addRule(r.Name, r.Pattern)
		}
	}
	if len(compiled) == 0 {
		return nil
	}
	var out []Candidate
	seen := map[[2]int]struct{}{}
	for _, rule := range compiled {
		for _, loc := range rule.re.FindAllIndex(data, maxCandidatesPerDetector) {
			start, end := loc[0], loc[1]
			if end <= start || end-start > 1024 {
				continue
			}
			key := [2]int{start, end}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			raw := append([]byte(nil), data[start:end]...)
			out = append(out, Candidate{
				Format:     "generic_secret",
				Masked:     maskedPreview("generic_secret", raw),
				RawBytes:   raw,
				Confidence: 0.8,
				Validated:  true,
				Line:       lineAt(data, start),
				Offset:     start,
				End:        end,
				Provenance: map[string]any{
					"rule":          rule.name,
					"explicit_hint": true,
				},
			})
			if len(out) >= maxCandidatesPerDetector {
				return out
			}
		}
	}
	return out
}
