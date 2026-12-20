package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var ErrInvalidCiphertext = errors.New("invalid ciphertext")

type Sealer struct {
	aead       cipher.AEAD
	keyVersion string
}

func New(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead, keyVersion: deriveKeyVersion(key)}, nil
}

// deriveKeyVersion returns a stable, non-reversible fingerprint for a sealing
// key so persisted ciphertext metadata can record which key encrypted it
// without exposing the key itself. The domain-separated hash is derived from a
// full 256-bit random key and reveals no key material.
func deriveKeyVersion(key []byte) string {
	h := sha256.New()
	h.Write([]byte("pwnix-secrets-key-version:"))
	h.Write(key)
	return "kv-" + hex.EncodeToString(h.Sum(nil)[:16])
}

// KeyVersion returns the stable version identifier for the sealer key. It is
// safe to persist in evidence metadata and cleared when ciphertext is purged.
func (s *Sealer) KeyVersion() string {
	if s == nil {
		return ""
	}
	return s.keyVersion
}

func LoadOrCreate(path string) (*Sealer, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		key, err = createKeyFile(path)
		if err != nil {
			return nil, err
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("master key file %s has insecure permissions %o", path, info.Mode().Perm())
	}
	return New(key)
}

// createKeyFile generates a new master key and atomically publishes it at
// path. If another process created the file first, the existing key is read
// instead of overwriting it.
func createKeyFile(path string) ([]byte, error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".master.key-*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(key); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return os.ReadFile(path)
		}
		return nil, err
	}
	return key, nil
}

func (s *Sealer) Seal(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plaintext, nil), nil
}

func (s *Sealer) Open(sealed []byte) ([]byte, error) {
	ns := s.aead.NonceSize()
	if len(sealed) < ns {
		return nil, ErrInvalidCiphertext
	}
	plaintext, err := s.aead.Open(nil, sealed[:ns], sealed[ns:], nil)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	return plaintext, nil
}
