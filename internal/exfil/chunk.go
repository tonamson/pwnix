package exfil

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// StagedChunk is one encrypted chunk of a collected file. SHA256 is the
// plaintext chunk hash; EncryptedSHA256 is the hash of the stored
// nonce||ciphertext blob.
type StagedChunk struct {
	Index           int
	Path            string
	Offset          int64
	Length          int64
	SHA256          string
	EncryptedSHA256 string
	KeyID           string
	Encrypted       []byte
}

// ManifestChunk returns the exact chunk-manifest descriptor (no ciphertext).
func (c StagedChunk) ManifestChunk() ChunkManifest {
	return ChunkManifest{
		Path: c.Path, Offset: c.Offset, Length: c.Length,
		SHA256: c.SHA256, EncryptedSHA256: c.EncryptedSHA256, KeyID: c.KeyID,
	}
}

func validateManifestPath(p string) error {
	if p == "" || len(p) > 1024 || strings.ContainsAny(p, "\x00\r\n") || strings.Contains(p, "..") {
		return fmt.Errorf("%w: invalid manifest path", ErrExfilTamper)
	}
	return nil
}

// EncryptFileChunks splits data into bounded chunks, compresses+encrypts each
// chunk with the per-job key and returns ordered staged chunks.
func EncryptFileChunks(key []byte, keyID, path string, data []byte, chunkSize, maxChunks int) ([]StagedChunk, error) {
	if err := validateManifestPath(path); err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("exfil: cannot chunk empty real file")
	}
	if int64(len(data)) > MaxRealFileBytes {
		return nil, ErrExfilSize
	}
	if chunkSize <= 0 {
		chunkSize = DefaultChunkBytes
	}
	if chunkSize < 1024 || chunkSize > MaxChunkBytesReal {
		return nil, errors.New("exfil: chunk size out of range")
	}
	if maxChunks <= 0 || maxChunks > MaxRealChunks {
		maxChunks = MaxRealChunks
	}
	total := (len(data) + chunkSize - 1) / chunkSize
	if total > maxChunks {
		return nil, ErrExfilSize
	}
	out := make([]StagedChunk, 0, total)
	for i := 0; i < total; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(data) {
			end = len(data)
		}
		plain := data[start:end]
		blob, err := EncryptBlob(key, keyID, plain)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(plain)
		out = append(out, StagedChunk{
			Index: i, Path: path, Offset: int64(start), Length: int64(len(plain)),
			SHA256: hex.EncodeToString(sum[:]), EncryptedSHA256: blob.CiphertextSHA256,
			KeyID: keyID, Encrypted: blob.Ciphertext,
		})
	}
	return out, nil
}

// ResumeChunking validates already-staged chunks against the planned chunk
// descriptors and returns the missing descriptors that still need staging.
func ResumeChunking(existing, planned []StagedChunk) ([]StagedChunk, error) {
	byIndex := map[int]StagedChunk{}
	for _, c := range existing {
		if c.Index < 0 || c.Index >= len(planned) {
			return nil, fmt.Errorf("%w: unexpected existing chunk index %d", ErrExfilTamper, c.Index)
		}
		if _, dup := byIndex[c.Index]; dup {
			return nil, fmt.Errorf("%w: duplicate existing chunk index %d", ErrExfilTamper, c.Index)
		}
		p := planned[c.Index]
		if c.Path != p.Path || c.Offset != p.Offset || c.Length != p.Length || c.SHA256 != p.SHA256 || c.EncryptedSHA256 != p.EncryptedSHA256 || c.KeyID != p.KeyID {
			return nil, fmt.Errorf("%w: existing chunk %d does not match plan", ErrExfilTamper, c.Index)
		}
		byIndex[c.Index] = c
	}
	var missing []StagedChunk
	for i, p := range planned {
		if _, ok := byIndex[i]; !ok {
			missing = append(missing, p)
		}
	}
	return missing, nil
}

// DecryptFileChunks verifies chunk ordering/hashes, decrypts and reassembles
// one file, and validates its final SHA-256 and size when supplied.
func DecryptFileChunks(key []byte, chunks []StagedChunk, wantFileSHA256 string, wantSize int64, maxBytes int64) ([]byte, error) {
	if len(chunks) == 0 {
		return nil, errors.New("exfil: no chunks to decrypt")
	}
	if maxBytes <= 0 || maxBytes > MaxRealTotalBytes {
		maxBytes = MaxRealTotalBytes
	}
	var out []byte
	expectedOffset := int64(0)
	path := chunks[0].Path
	for _, c := range chunks {
		if c.Path != path {
			return nil, fmt.Errorf("%w: mixed chunk paths", ErrExfilTamper)
		}
		if c.Offset != expectedOffset {
			return nil, fmt.Errorf("%w: chunk offset gap/overlap", ErrExfilTamper)
		}
		if len(c.Encrypted) == 0 {
			return nil, fmt.Errorf("%w: missing ciphertext", ErrExfilTamper)
		}
		ctSum := sha256.Sum256(c.Encrypted)
		if !stringsEqualHex(hex.EncodeToString(ctSum[:]), c.EncryptedSHA256) {
			return nil, fmt.Errorf("%w: encrypted sha256 mismatch", ErrExfilTamper)
		}
		plain, err := DecryptBlob(key, c.KeyID, c.Encrypted, c.SHA256, maxBytes)
		if err != nil {
			return nil, err
		}
		if int64(len(plain)) != c.Length {
			return nil, fmt.Errorf("%w: chunk length mismatch", ErrExfilTamper)
		}
		if int64(len(out))+int64(len(plain)) > maxBytes {
			return nil, ErrExfilSize
		}
		out = append(out, plain...)
		expectedOffset += c.Length
	}
	if wantSize >= 0 && int64(len(out)) != wantSize {
		return nil, fmt.Errorf("%w: file size mismatch", ErrExfilTamper)
	}
	if wantFileSHA256 != "" {
		sum := sha256.Sum256(out)
		if !stringsEqualHex(hex.EncodeToString(sum[:]), wantFileSHA256) {
			return nil, fmt.Errorf("%w: file sha256 mismatch", ErrExfilTamper)
		}
	}
	return out, nil
}

var _ = bytes.Equal
