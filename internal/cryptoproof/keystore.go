package cryptoproof

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/keystore"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
)

const (
	defaultKeystoreMaxN          = 1 << 19 // 524288; standard geth keystore uses 262144
	defaultKeystoreMaxR          = 32
	defaultKeystoreMaxP          = 16
	defaultKeystoreMaxPBKDF2Iter = 1_000_000
	maxKeystoreScryptMemoryBytes = int64(512) << 20
)

type keystoreMeta struct {
	address    string
	cipher     string
	ciphertext string
	kdf        string
	kdfParams  map[string]any
	version    int
}

type keystoreDetector struct {
	password  string
	maxN      int
	maxR      int
	maxP      int
	maxPBKDF2 int
}

func (d keystoreDetector) effectiveMaxN() int {
	if d.maxN > 0 {
		return d.maxN
	}
	return defaultKeystoreMaxN
}

func (d keystoreDetector) effectiveMaxR() int {
	if d.maxR > 0 {
		return d.maxR
	}
	return defaultKeystoreMaxR
}

func (d keystoreDetector) effectiveMaxP() int {
	if d.maxP > 0 {
		return d.maxP
	}
	return defaultKeystoreMaxP
}

func (d keystoreDetector) effectiveMaxPBKDF2() int {
	if d.maxPBKDF2 > 0 {
		return d.maxPBKDF2
	}
	return defaultKeystoreMaxPBKDF2Iter
}

func lookupFold(m map[string]any, key string) (any, bool) {
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asInt64(v any) (int64, bool) {
	switch t := v.(type) {
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i, true
		}
		if f, err := t.Float64(); err == nil && f == math.Trunc(f) {
			return int64(f), true
		}
	case float64:
		if t == math.Trunc(t) {
			return int64(t), true
		}
	case int:
		return int64(t), true
	case int64:
		return t, true
	}
	return 0, false
}

func parseKeystoreObject(raw []byte) (keystoreMeta, bool) {
	var meta keystoreMeta
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return meta, false
	}
	cryptoVal, ok := lookupFold(obj, "crypto")
	if !ok {
		return meta, false
	}
	cryptoObj, ok := cryptoVal.(map[string]any)
	if !ok {
		return meta, false
	}
	cipherVal, ok := lookupFold(cryptoObj, "cipher")
	if !ok {
		return meta, false
	}
	ciphertextVal, ok := lookupFold(cryptoObj, "ciphertext")
	if !ok {
		return meta, false
	}
	kdfVal, ok := lookupFold(cryptoObj, "kdf")
	if !ok {
		return meta, false
	}
	meta.cipher = asString(cipherVal)
	meta.ciphertext = asString(ciphertextVal)
	meta.kdf = asString(kdfVal)
	if meta.cipher == "" || meta.ciphertext == "" || meta.kdf == "" {
		return meta, false
	}
	if paramsVal, ok := lookupFold(cryptoObj, "kdfparams"); ok {
		if params, ok := paramsVal.(map[string]any); ok {
			meta.kdfParams = params
		}
	}
	if addrVal, ok := lookupFold(obj, "address"); ok {
		meta.address = asString(addrVal)
	}
	if verVal, ok := lookupFold(obj, "version"); ok {
		if verStr, ok := verVal.(string); ok {
			if verStr == "1" {
				// Legacy keystore v1 is handled by go-ethereum DecryptKey.
				meta.version = 1
			} else {
				return meta, false
			}
		} else if ver, ok := asInt64(verVal); ok {
			if ver != 3 {
				return meta, false
			}
			meta.version = int(ver)
		} else {
			return meta, false
		}
	} else {
		meta.version = 3
	}
	return meta, true
}

func isPowerOfTwo(n int64) bool {
	return n > 0 && (n&(n-1)) == 0
}

func (d keystoreDetector) validateKDF(kdf string, params map[string]any) string {
	switch strings.ToLower(strings.TrimSpace(kdf)) {
	case "scrypt":
		if params == nil {
			return "blocked:kdf_parameters_out_of_bounds"
		}
		nVal, okN := lookupFold(params, "n")
		rVal, okR := lookupFold(params, "r")
		pVal, okP := lookupFold(params, "p")
		dkVal, okDK := lookupFold(params, "dklen")
		if !okN || !okR || !okP || !okDK {
			return "blocked:kdf_parameters_out_of_bounds"
		}
		n, ok1 := asInt64(nVal)
		r, ok2 := asInt64(rVal)
		p, ok3 := asInt64(pVal)
		dklen, ok4 := asInt64(dkVal)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return "blocked:kdf_parameters_out_of_bounds"
		}
		if n < 2 || n > int64(d.effectiveMaxN()) || !isPowerOfTwo(n) {
			return "blocked:kdf_parameters_out_of_bounds"
		}
		if r < 1 || r > int64(d.effectiveMaxR()) {
			return "blocked:kdf_parameters_out_of_bounds"
		}
		if p < 1 || p > int64(d.effectiveMaxP()) {
			return "blocked:kdf_parameters_out_of_bounds"
		}
		if dklen < 16 || dklen > 64 {
			return "blocked:kdf_parameters_out_of_bounds"
		}
		if n*r*128 > maxKeystoreScryptMemoryBytes {
			return "blocked:kdf_parameters_out_of_bounds"
		}
		return ""
	case "pbkdf2":
		if params == nil {
			return "blocked:kdf_parameters_out_of_bounds"
		}
		cVal, okC := lookupFold(params, "c")
		dkVal, okDK := lookupFold(params, "dklen")
		if !okC || !okDK {
			return "blocked:kdf_parameters_out_of_bounds"
		}
		c, ok1 := asInt64(cVal)
		dklen, ok2 := asInt64(dkVal)
		if !ok1 || !ok2 || c < 1 || c > int64(d.effectiveMaxPBKDF2()) || dklen < 16 || dklen > 64 {
			return "blocked:kdf_parameters_out_of_bounds"
		}
		return ""
	default:
		return "blocked:unsupported_kdf"
	}
}

func keystoreAddressMatches(embedded, derived string) bool {
	embedded = strings.TrimSpace(embedded)
	if embedded == "" {
		return true
	}
	embedded = strings.TrimPrefix(strings.TrimPrefix(embedded, "0x"), "0X")
	b, err := hex.DecodeString(embedded)
	if err != nil || len(b) != 20 {
		return false
	}
	return strings.EqualFold("0x"+hex.EncodeToString(b), derived)
}

func (d keystoreDetector) Detect(data []byte, hint string) []Candidate {
	var out []Candidate
	for _, span := range findJSONObjects(data) {
		raw := data[span.start:span.end]
		meta, ok := parseKeystoreObject(raw)
		if !ok {
			continue
		}
		cand := Candidate{
			Format:         "evm_keystore",
			Chain:          "evm",
			DerivationPath: "keystore",
			Masked:         maskedPreview("evm_keystore", raw),
			RawBytes:       append([]byte(nil), raw...),
			Confidence:     0.95,
			Line:           lineAt(data, span.start),
			Offset:         span.start,
			End:            span.end,
			Provenance: map[string]any{
				"keystore_version": meta.version,
				"kdf":              meta.kdf,
				"cipher":           meta.cipher,
			},
		}
		if d.password == "" {
			cand.Validated = false
			cand.ValidationError = "blocked"
			cand.Confidence = 0.9
			cand.Provenance["validation_detail"] = "passphrase_required"
			cand.Provenance["validation_reason"] = "blocked:passphrase_required"
			cand.Provenance["passphrase_used"] = false
		} else {
			cand.Provenance["passphrase_used"] = true
			cand.Provenance["passphrase_sha256"] = "sha256:" + sha256HexBytes([]byte(d.password))
			switch {
			case !strings.EqualFold(meta.cipher, "aes-128-ctr"):
				cand.ValidationError = "blocked:unsupported_cipher"
			default:
				if kdfErr := d.validateKDF(meta.kdf, meta.kdfParams); kdfErr != "" {
					cand.ValidationError = kdfErr
				} else {
					key, err := keystore.DecryptKey(raw, d.password)
					if err != nil {
						if errors.Is(err, keystore.ErrDecrypt) || strings.Contains(strings.ToLower(err.Error()), "could not decrypt key") {
							cand.ValidationError = "blocked:invalid_password"
						} else {
							cand.ValidationError = "blocked:decrypt_failed"
						}
					} else {
						derived := gethcrypto.PubkeyToAddress(key.PrivateKey.PublicKey).Hex()
						if keystoreAddressMatches(meta.address, derived) {
							cand.Validated = true
							cand.Address = derived
							cand.Confidence = 0.99
						} else {
							cand.ValidationError = "blocked:address_mismatch"
						}
						if key != nil && key.PrivateKey != nil && key.PrivateKey.D != nil {
							key.PrivateKey.D.SetInt64(0)
						}
					}
				}
			}
			if cand.ValidationError != "" {
				cand.Provenance["validation_detail"] = strings.TrimPrefix(cand.ValidationError, "blocked:")
			}
		}
		out = append(out, cand)
		if len(out) >= maxCandidatesPerDetector {
			break
		}
	}
	return out
}

// --- Bitcoin Core wallet.dat (Berkeley DB magic/version) ---

var walletDatMagic = []byte{0x61, 0x15, 0x06, 0x00} // 0x00061561 little-endian BDB BTree magic

type walletDatMetadata struct {
	Format          string `json:"format"`
	OriginalSHA256  string `json:"original_sha256"`
	OriginalSize    int    `json:"original_size"`
	BerkeleyMagic   string `json:"berkeley_magic"`
	BerkeleyVersion uint32 `json:"berkeley_version"`
	MagicOffset     int    `json:"magic_offset"`
	Encrypted       bool   `json:"encrypted"`
	ParserVerified  bool   `json:"parser_verified"`
}

type walletDatDetector struct{}

func walletDatHasEncryptionMarker(data []byte) bool {
	for i := 0; i+4 <= len(data); i++ {
		if (data[i] == 'm' || data[i] == 'M') &&
			(data[i+1] == 'k' || data[i+1] == 'K') &&
			(data[i+2] == 'e' || data[i+2] == 'E') &&
			(data[i+3] == 'y' || data[i+3] == 'Y') {
			return true
		}
	}
	return false
}

func (walletDatDetector) Detect(data []byte, hint string) []Candidate {
	var out []Candidate
	searchOffset := 0
	var originalSHA string
	var encrypted bool
	prepared := false
	for len(out) < maxCandidatesPerDetector {
		idx := bytes.Index(data[searchOffset:], walletDatMagic)
		if idx < 0 {
			break
		}
		match := searchOffset + idx
		searchOffset = match + len(walletDatMagic)
		if match+8 > len(data) {
			break
		}
		version := binary.LittleEndian.Uint32(data[match+4 : match+8])
		if version == 0 || version > 64 {
			continue
		}
		if !prepared {
			// Hash and encryption-marker scan are computed at most once per
			// input regardless of how many magic occurrences are crafted.
			originalSHA = sha256HexBytes(data)
			encrypted = walletDatHasEncryptionMarker(data)
			prepared = true
		}
		meta := walletDatMetadata{
			Format:          "bitcoin_wallet_dat",
			OriginalSHA256:  originalSHA,
			OriginalSize:    len(data),
			BerkeleyMagic:   "0x00061561",
			BerkeleyVersion: version,
			MagicOffset:     match,
			Encrypted:       encrypted,
			ParserVerified:  false,
		}
		metaJSON, err := json.Marshal(meta)
		if err != nil {
			continue
		}
		// Without a verified unencrypted BDB wallet parser no key extraction is
		// attempted; the spec §7.1 blocked reason is wallet_dat_encrypted and
		// provenance records whether an mkey encryption marker was observed.
		validationError := "blocked:wallet_dat_encrypted"
		prov := map[string]any{
			"format":            "bitcoin_wallet_dat",
			"original_sha256":   originalSHA,
			"original_size":     len(data),
			"berkeley_magic":    "0x00061561",
			"berkeley_version":  int(version),
			"magic_offset":      match,
			"encrypted":         encrypted,
			"parser_verified":   false,
			"validation_detail": "wallet_dat_encrypted",
		}
		out = append(out, Candidate{
			Format:          "bitcoin_wallet_dat",
			Chain:           "bitcoin",
			Masked:          maskedPreview("bitcoin_wallet_dat", metaJSON),
			RawBytes:        metaJSON,
			Confidence:      0.9,
			Validated:       false,
			ValidationError: validationError,
			Line:            lineAt(data, match),
			Offset:          match,
			End:             match + 8,
			Provenance:      prov,
		})
	}
	return out
}
