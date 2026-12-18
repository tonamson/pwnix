package trajectory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"rtresearch/internal/secrets"
)

const (
	// DefaultMaxBlobBytes is the default plaintext size limit (before the
	// truncation marker) for encrypted capture blobs: 2 MiB.
	DefaultMaxBlobBytes int64 = 2 << 20
	// TruncationMarker is appended to content truncated at the configured
	// capture size limit.
	TruncationMarker = "\n[TRUNCATED]"

	blobHeader     = "RTENC1"
	blobObjectsDir = "objects"
)

var (
	// ErrInvalidBlobID is returned when a blob ID is not a SHA-256 hex digest.
	ErrInvalidBlobID = errors.New("trajectory: invalid blob id")
	// ErrBlobCorrupt is returned when an encrypted blob fails header, AEAD or
	// plaintext-hash verification.
	ErrBlobCorrupt = errors.New("trajectory: corrupt blob")
)

// BlobRef describes one encrypted, content-addressed capture blob. ID and
// SHA256 are both the lowercase hex SHA-256 of the stored plaintext, which is
// also the filename under Dir/objects/.
type BlobRef struct {
	ID        string `json:"id"`
	SHA256    string `json:"sha256"`
	MediaType string `json:"media_type"`
	Size      int    `json:"size"`
	Truncated bool   `json:"truncated"`
}

// BlobStore persists capture artifacts as AES-256-GCM encrypted,
// content-addressed files at Dir/objects/<sha256> (0600 files, 0700 dirs;
// on-disk layout RTENC1 header + nonce + ciphertext). It never logs content.
type BlobStore struct {
	Dir      string
	Sealer   *secrets.Sealer
	MaxBytes int64
}

func (b *BlobStore) validate() error {
	if b == nil {
		return errors.New("trajectory: blob store is required")
	}
	if err := b.validateDir(); err != nil {
		return err
	}
	if b.Sealer == nil {
		return errors.New("trajectory: blob sealer is required")
	}
	return nil
}

func (b *BlobStore) validateDir() error {
	if b == nil {
		return errors.New("trajectory: blob store is required")
	}
	if strings.TrimSpace(b.Dir) == "" {
		return errors.New("trajectory: blob store dir is required")
	}
	if strings.ContainsRune(b.Dir, 0) {
		return errors.New("trajectory: blob store dir must not contain NUL")
	}
	return nil
}

func (b *BlobStore) objectsDir() string {
	return filepath.Join(b.Dir, blobObjectsDir)
}

func (b *BlobStore) maxBytes() int64 {
	if b.MaxBytes <= 0 {
		return DefaultMaxBlobBytes
	}
	return b.MaxBytes
}

func validateMediaType(mediaType string) error {
	if strings.TrimSpace(mediaType) == "" {
		return errors.New("trajectory: blob media type is required")
	}
	if strings.ContainsAny(mediaType, "\x00\r\n") {
		return errors.New("trajectory: blob media type contains control characters")
	}
	return nil
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("trajectory: context is required")
	}
	return ctx.Err()
}

// Put redacts nothing itself: callers must sanitize before Put. It truncates
// oversized input to MaxBytes (default 2 MiB), appends TruncationMarker,
// encrypts the stored plaintext and atomically writes it under
// Dir/objects/<sha256>. Identical stored plaintext deduplicates by hash.
func (b *BlobStore) Put(ctx context.Context, data []byte, mediaType string) (BlobRef, error) {
	if err := checkContext(ctx); err != nil {
		return BlobRef{}, err
	}
	if err := b.validate(); err != nil {
		return BlobRef{}, err
	}
	if err := validateMediaType(mediaType); err != nil {
		return BlobRef{}, err
	}

	stored := data
	truncated := false
	if limit := b.maxBytes(); int64(len(data)) > limit {
		stored = make([]byte, 0, int(limit)+len(TruncationMarker))
		stored = append(stored, data[:int(limit)]...)
		stored = append(stored, TruncationMarker...)
		truncated = true
	}

	sum := sha256.Sum256(stored)
	id := hex.EncodeToString(sum[:])
	ref := BlobRef{
		ID:        id,
		SHA256:    id,
		MediaType: mediaType,
		Size:      len(stored),
		Truncated: truncated,
	}

	if err := checkContext(ctx); err != nil {
		return BlobRef{}, err
	}
	sealed, err := b.Sealer.Seal(stored)
	if err != nil {
		return BlobRef{}, fmt.Errorf("trajectory: seal blob %s: %w", id, err)
	}
	payload := make([]byte, 0, len(blobHeader)+len(sealed))
	payload = append(payload, blobHeader...)
	payload = append(payload, sealed...)

	dir := b.objectsDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return BlobRef{}, fmt.Errorf("trajectory: create blob dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return BlobRef{}, fmt.Errorf("trajectory: secure blob dir: %w", err)
	}
	if err := checkContext(ctx); err != nil {
		return BlobRef{}, err
	}

	dest := filepath.Join(dir, id)
	if _, err := os.Stat(dest); err == nil {
		if err := os.Chmod(dest, 0o600); err != nil {
			return BlobRef{}, fmt.Errorf("trajectory: secure blob %s: %w", id, err)
		}
		return ref, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return BlobRef{}, fmt.Errorf("trajectory: stat blob %s: %w", id, err)
	}

	tmp, err := os.CreateTemp(dir, ".blob-*")
	if err != nil {
		return BlobRef{}, fmt.Errorf("trajectory: create temp blob: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return BlobRef{}, fmt.Errorf("trajectory: chmod temp blob: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return BlobRef{}, fmt.Errorf("trajectory: write temp blob: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return BlobRef{}, fmt.Errorf("trajectory: sync temp blob: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return BlobRef{}, fmt.Errorf("trajectory: close temp blob: %w", err)
	}
	if err := checkContext(ctx); err != nil {
		return BlobRef{}, err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return BlobRef{}, fmt.Errorf("trajectory: publish blob %s: %w", id, err)
	}
	cleanup = false
	if err := os.Chmod(dest, 0o600); err != nil {
		return BlobRef{}, fmt.Errorf("trajectory: secure blob %s: %w", id, err)
	}
	return ref, nil
}

func normalizeBlobID(id string) (string, error) {
	if len(id) != sha256.Size*2 {
		return "", fmt.Errorf("%w: must be %d hex characters", ErrInvalidBlobID, sha256.Size*2)
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", fmt.Errorf("%w: must be hex", ErrInvalidBlobID)
	}
	return strings.ToLower(id), nil
}

// Get opens and authenticates the blob for id, then verifies that the
// decrypted plaintext hashes to id. Invalid IDs, missing files, wrong keys,
// tampered ciphertext and mismatched hashes all return errors.
func (b *BlobStore) Get(ctx context.Context, id string) ([]byte, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	if err := b.validate(); err != nil {
		return nil, err
	}
	normalized, err := normalizeBlobID(id)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(b.objectsDir(), normalized))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("trajectory: blob %s not found: %w", normalized, os.ErrNotExist)
		}
		return nil, fmt.Errorf("trajectory: read blob %s: %w", normalized, err)
	}
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(raw, []byte(blobHeader)) {
		return nil, fmt.Errorf("%w: %s has invalid header", ErrBlobCorrupt, normalized)
	}
	plaintext, err := b.Sealer.Open(raw[len(blobHeader):])
	if err != nil {
		return nil, fmt.Errorf("%w: %s decrypt failed: %v", ErrBlobCorrupt, normalized, err)
	}
	sum := sha256.Sum256(plaintext)
	if got := hex.EncodeToString(sum[:]); got != normalized {
		return nil, fmt.Errorf("%w: %s plaintext hash mismatch", ErrBlobCorrupt, normalized)
	}
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	return plaintext, nil
}

// Delete removes the encrypted blob for id. Deleting an already-missing blob
// succeeds; an invalid ID or filesystem error is returned.
func (b *BlobStore) Delete(id string) error {
	if err := b.validateDir(); err != nil {
		return err
	}
	normalized, err := normalizeBlobID(id)
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(b.objectsDir(), normalized)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("trajectory: delete blob %s: %w", normalized, err)
	}
	return nil
}
