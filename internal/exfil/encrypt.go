package exfil

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	exfilKeySize      = 32
	exfilNonceSize    = 12
	MaxRealFileBytes  = int64(16 << 20)
	MaxRealTotalBytes = int64(64 << 20)
	DefaultChunkBytes = 64 << 10
	MaxChunkBytesReal = 256 << 10
	MaxRealChunks     = 4096
)

var (
	ErrExfilCrypto = errors.New("exfil: crypto failure")
	ErrExfilTamper = errors.New("exfil: tamper or hash mismatch")
	ErrExfilSize   = errors.New("exfil: size bound exceeded")
)

// EncryptedBlob is one compressed + AEAD-encrypted blob. Ciphertext is
// nonce||sealed-bytes (ciphertext-at-rest form).
type EncryptedBlob struct {
	KeyID            string
	PlaintextSHA256  string
	CiphertextSHA256 string
	PlaintextBytes   int64
	CompressedBytes  int64
	CiphertextBytes  int64
	Ciphertext       []byte
}

func exfilAAD(keyID string) []byte {
	return []byte("pwnix-m12-exfil-v1|" + keyID)
}

func compressDeterministic(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	zw.Header.ModTime = time.Unix(0, 0).UTC()
	zw.Header.OS = 255
	if _, err := zw.Write(data); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncryptBlob compresses plaintext and encrypts it with AES-256-GCM using a
// random nonce and key-id AAD. The key must never be logged or persisted raw.
func EncryptBlob(key []byte, keyID string, plaintext []byte) (EncryptedBlob, error) {
	var zero EncryptedBlob
	if len(key) != exfilKeySize {
		return zero, fmt.Errorf("%w: key must be 32 bytes", ErrExfilCrypto)
	}
	if keyID == "" || len(keyID) > 128 {
		return zero, fmt.Errorf("%w: key_id is required", ErrExfilCrypto)
	}
	plainSum := sha256.Sum256(plaintext)
	compressed, err := compressDeterministic(plaintext)
	if err != nil {
		return zero, fmt.Errorf("%w: compress: %v", ErrExfilCrypto, err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return zero, fmt.Errorf("%w: cipher: %v", ErrExfilCrypto, err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return zero, fmt.Errorf("%w: gcm: %v", ErrExfilCrypto, err)
	}
	nonce := make([]byte, exfilNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return zero, fmt.Errorf("%w: nonce: %v", ErrExfilCrypto, err)
	}
	sealed := gcm.Seal(nil, nonce, compressed, exfilAAD(keyID))
	ciphertext := make([]byte, 0, len(nonce)+len(sealed))
	ciphertext = append(ciphertext, nonce...)
	ciphertext = append(ciphertext, sealed...)
	ctSum := sha256.Sum256(ciphertext)
	return EncryptedBlob{
		KeyID: keyID, PlaintextSHA256: hex.EncodeToString(plainSum[:]),
		CiphertextSHA256: hex.EncodeToString(ctSum[:]), PlaintextBytes: int64(len(plaintext)),
		CompressedBytes: int64(len(compressed)), CiphertextBytes: int64(len(ciphertext)),
		Ciphertext: ciphertext,
	}, nil
}

// DecryptBlob authenticates and decrypts nonce||ciphertext, decompresses with
// a bounded reader and verifies plaintext hash/length.
func DecryptBlob(key []byte, keyID string, ciphertext []byte, wantPlainSHA256 string, maxBytes int64) ([]byte, error) {
	if len(key) != exfilKeySize {
		return nil, fmt.Errorf("%w: key must be 32 bytes", ErrExfilCrypto)
	}
	if keyID == "" || len(ciphertext) < exfilNonceSize+16 {
		return nil, fmt.Errorf("%w: invalid ciphertext metadata", ErrExfilCrypto)
	}
	if maxBytes <= 0 || maxBytes > MaxRealTotalBytes {
		maxBytes = MaxRealTotalBytes
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w: cipher", ErrExfilCrypto)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: gcm", ErrExfilCrypto)
	}
	nonce := ciphertext[:exfilNonceSize]
	payload := ciphertext[exfilNonceSize:]
	compressed, err := gcm.Open(nil, nonce, payload, exfilAAD(keyID))
	if err != nil {
		return nil, fmt.Errorf("%w: authentication failed", ErrExfilTamper)
	}
	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("%w: decompress failed", ErrExfilTamper)
	}
	defer zr.Close()
	plain, err := io.ReadAll(io.LimitReader(zr, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: decompress read failed", ErrExfilTamper)
	}
	if int64(len(plain)) > maxBytes {
		return nil, ErrExfilSize
	}
	if wantPlainSHA256 != "" {
		sum := sha256.Sum256(plain)
		if !stringsEqualHex(hex.EncodeToString(sum[:]), wantPlainSHA256) {
			return nil, fmt.Errorf("%w: plaintext sha256 mismatch", ErrExfilTamper)
		}
	}
	return plain, nil
}

func stringsEqualHex(a, b string) bool {
	a = stringsToLower(a)
	b = stringsToLower(b)
	if len(a) != len(b) || len(a) != 64 {
		return false
	}
	return subtleCompare([]byte(a), []byte(b))
}

func stringsToLower(s string) string {
	out := []byte(s)
	for i, c := range out {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + 32
		}
	}
	return string(out)
}

func subtleCompare(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

func encodeCiphertextForDebug(c []byte) string { return base64.StdEncoding.EncodeToString(c) }
