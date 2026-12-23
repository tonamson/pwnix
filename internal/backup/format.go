// Package backup implements the encrypted .rtbak backup archive format,
// manifest validation, snapshot/restore schema validation and restore drills.
//
// The archive is a fixed binary header followed by length-prefixed
// AES-256-GCM chunks whose AAD binds the header, chunk index and final-chunk
// flag. The plaintext stream is gzip(tar). No network egress is performed by
// this package.
package backup

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// archiveMagic is the versioned archive format prefix.
	archiveMagic = "RTBAKV1"

	saltSize       = 32
	keySize        = 32
	nonceSize      = 12
	headerSize     = len(archiveMagic) + saltSize + 4 + 4 + nonceSize
	chunkLenPrefix = 4

	// DefaultKDFIterations is the production PBKDF2-HMAC-SHA256 iteration
	// count used when Options.KDFIterations is left zero.
	DefaultKDFIterations = 210000
	// MinKDFIterations is the validated lower bound; tests may use this floor.
	MinKDFIterations = 10000
	// MaxKDFIterations bounds hostile headers from forcing unbounded work.
	MaxKDFIterations = 10_000_000

	// DefaultChunkSize is the default plaintext bytes per encrypted chunk (1 MiB).
	DefaultChunkSize = 1 << 20
	// MinChunkSize and MaxChunkSize bound header chunk-size values.
	MinChunkSize = 1024
	MaxChunkSize = 16 << 20
)

var (
	// ErrInvalidPassphrase covers empty/missing/too-short passphrases.
	ErrInvalidPassphrase = errors.New("backup: passphrase is required and must be at least 12 bytes")
	// ErrInvalidArchive indicates malformed header or archive framing.
	ErrInvalidArchive = errors.New("backup: invalid archive")
	// ErrCorruptArchive indicates authentication failure, truncation or trailing data.
	ErrCorruptArchive = errors.New("backup: archive integrity check failed")
	// ErrArchiveExists means the output path already exists.
	ErrArchiveExists = errors.New("backup: archive already exists")
	// ErrInvalidPath indicates an unsafe or disallowed archive entry path.
	ErrInvalidPath = errors.New("backup: invalid archive entry path")
	// ErrManifestInvalid indicates a malformed/inconsistent manifest.
	ErrManifestInvalid = errors.New("backup: invalid archive manifest")
	// ErrUnexpectedEntry indicates a tar entry absent from the manifest.
	ErrUnexpectedEntry = errors.New("backup: unexpected archive entry")
	// ErrDuplicateEntry indicates a repeated tar or manifest entry path.
	ErrDuplicateEntry = errors.New("backup: duplicate archive entry")
	// ErrSymlinkEntry rejects symlinks, hardlinks, devices and other non-regular entries.
	ErrSymlinkEntry = errors.New("backup: link or special archive entry rejected")
	// ErrEntryTooLarge rejects entries or archives above configured caps.
	ErrEntryTooLarge = errors.New("backup: archive entry exceeds size cap")
	// ErrHashMismatch indicates an entry content hash mismatch.
	ErrHashMismatch = errors.New("backup: archive entry hash mismatch")
	// ErrSizeMismatch indicates a declared/actual entry size mismatch.
	ErrSizeMismatch = errors.New("backup: archive entry size mismatch")
	// ErrTargetExists indicates restore target already contains managed entries.
	ErrTargetExists = errors.New("backup: restore target has managed entries")
)

func validatePassphrase(passphrase []byte) error {
	if len(passphrase) == 0 {
		return fmt.Errorf("%w: missing passphrase", ErrInvalidPassphrase)
	}
	if len(passphrase) < 12 {
		return fmt.Errorf("%w: passphrase shorter than 12 bytes", ErrInvalidPassphrase)
	}
	if len(passphrase) > 1<<20 {
		return fmt.Errorf("%w: passphrase too long", ErrInvalidPassphrase)
	}
	return nil
}

func validateKDFIterations(iterations int) error {
	if iterations < MinKDFIterations || iterations > MaxKDFIterations {
		return fmt.Errorf("%w: KDF iterations out of range", ErrInvalidArchive)
	}
	return nil
}

func validateChunkSize(chunkSize int) error {
	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		return fmt.Errorf("%w: chunk size out of range", ErrInvalidArchive)
	}
	return nil
}

// archiveHeader is the fixed archive header:
// magic[8] | salt[32] | iterations[4] | chunkSize[4] | baseNonce[12].
type archiveHeader struct {
	Salt       [saltSize]byte
	Iterations uint32
	ChunkSize  uint32
	BaseNonce  [nonceSize]byte
}

func (h archiveHeader) marshal() []byte {
	raw := make([]byte, headerSize)
	off := 0
	copy(raw[off:], archiveMagic)
	off += len(archiveMagic)
	copy(raw[off:], h.Salt[:])
	off += saltSize
	binary.BigEndian.PutUint32(raw[off:], h.Iterations)
	off += 4
	binary.BigEndian.PutUint32(raw[off:], h.ChunkSize)
	off += 4
	copy(raw[off:], h.BaseNonce[:])
	return raw
}

func parseHeader(raw []byte) (archiveHeader, error) {
	var h archiveHeader
	if len(raw) != headerSize {
		return h, fmt.Errorf("%w: header length", ErrInvalidArchive)
	}
	if string(raw[:len(archiveMagic)]) != archiveMagic {
		return h, fmt.Errorf("%w: bad magic", ErrInvalidArchive)
	}
	off := len(archiveMagic)
	copy(h.Salt[:], raw[off:off+saltSize])
	off += saltSize
	h.Iterations = binary.BigEndian.Uint32(raw[off:])
	off += 4
	h.ChunkSize = binary.BigEndian.Uint32(raw[off:])
	off += 4
	copy(h.BaseNonce[:], raw[off:off+nonceSize])
	if err := validateKDFIterations(int(h.Iterations)); err != nil {
		return h, err
	}
	if err := validateChunkSize(int(h.ChunkSize)); err != nil {
		return h, err
	}
	return h, nil
}

func deriveArchiveKey(passphrase, salt []byte, iterations int) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, ErrInvalidPassphrase
	}
	if len(salt) != saltSize {
		return nil, fmt.Errorf("%w: bad salt length", ErrInvalidArchive)
	}
	if err := validateKDFIterations(iterations); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(sha256.New, string(passphrase), salt, iterations, keySize)
	if err != nil {
		return nil, fmt.Errorf("backup: derive key failed")
	}
	return key, nil
}

func chunkNonce(base []byte, index uint64) []byte {
	nonce := append([]byte(nil), base...)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], index)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-8+i] ^= counter[i]
	}
	return nonce
}

func chunkAAD(headerRaw []byte, index uint64, final bool) []byte {
	aad := make([]byte, len(headerRaw)+8+1)
	copy(aad, headerRaw)
	binary.BigEndian.PutUint64(aad[len(headerRaw):len(headerRaw)+8], index)
	if final {
		aad[len(aad)-1] = 1
	}
	return aad
}

type chunkWriter struct {
	dst       io.Writer
	aead      cipher.AEAD
	headerRaw []byte
	baseNonce []byte
	chunkSize int
	buf       []byte
	index     uint64
	closed    bool
}

func newChunkWriter(dst io.Writer, key, headerRaw []byte, chunkSize int) (*chunkWriter, error) {
	if dst == nil {
		return nil, errors.New("backup: archive writer is required")
	}
	if len(key) != keySize {
		return nil, fmt.Errorf("%w: bad key length", ErrInvalidArchive)
	}
	if err := validateChunkSize(chunkSize); err != nil {
		return nil, err
	}
	if len(headerRaw) != headerSize {
		return nil, fmt.Errorf("%w: bad header length", ErrInvalidArchive)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("backup: initialize cipher")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("backup: initialize AEAD")
	}
	h, err := parseHeader(headerRaw)
	if err != nil {
		return nil, err
	}
	return &chunkWriter{
		dst: dst, aead: aead, headerRaw: append([]byte(nil), headerRaw...),
		baseNonce: append([]byte(nil), h.BaseNonce[:]...), chunkSize: chunkSize,
		buf: make([]byte, 0, chunkSize),
	}, nil
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("backup: write after archive close")
	}
	total := len(p)
	for len(p) > 0 {
		space := w.chunkSize - len(w.buf)
		if space > len(p) {
			space = len(p)
		}
		w.buf = append(w.buf, p[:space]...)
		p = p[space:]
		if len(w.buf) == w.chunkSize {
			if err := w.flush(false); err != nil {
				return total - len(p), err
			}
		}
	}
	return total, nil
}

func (w *chunkWriter) flush(final bool) error {
	plain := w.buf
	nonce := chunkNonce(w.baseNonce, w.index)
	aad := chunkAAD(w.headerRaw, w.index, final)
	ct := w.aead.Seal(nil, nonce, plain, aad)
	if len(ct) > w.chunkSize+w.aead.Overhead() || len(ct) > int(^uint32(0)) {
		return errors.New("backup: encrypted chunk too large")
	}
	var lenBuf [chunkLenPrefix]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct)))
	if err := writeFull(w.dst, lenBuf[:]); err != nil {
		return fmt.Errorf("backup: write chunk length: %w", err)
	}
	if err := writeFull(w.dst, ct); err != nil {
		return fmt.Errorf("backup: write chunk: %w", err)
	}
	for i := range plain {
		plain[i] = 0
	}
	w.buf = w.buf[:0]
	w.index++
	return nil
}

func (w *chunkWriter) Close() error {
	if w.closed {
		return nil
	}
	if err := w.flush(true); err != nil {
		return err
	}
	w.closed = true
	return nil
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

type chunkReader struct {
	src       *bufio.Reader
	aead      cipher.AEAD
	headerRaw []byte
	baseNonce []byte
	chunkSize int
	index     uint64
	pending   []byte
	done      bool
	err       error
}

func newChunkReader(src io.Reader, key, headerRaw []byte, chunkSize int) (*chunkReader, error) {
	if src == nil {
		return nil, errors.New("backup: archive reader is required")
	}
	if len(key) != keySize {
		return nil, fmt.Errorf("%w: bad key length", ErrInvalidArchive)
	}
	if err := validateChunkSize(chunkSize); err != nil {
		return nil, err
	}
	if len(headerRaw) != headerSize {
		return nil, fmt.Errorf("%w: bad header length", ErrInvalidArchive)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("backup: initialize cipher")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("backup: initialize AEAD")
	}
	h, err := parseHeader(headerRaw)
	if err != nil {
		return nil, err
	}
	return &chunkReader{
		src: bufio.NewReaderSize(src, 64*1024), aead: aead,
		headerRaw: append([]byte(nil), headerRaw...),
		baseNonce: append([]byte(nil), h.BaseNonce[:]...), chunkSize: chunkSize,
	}, nil
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.err != nil {
		return 0, r.err
	}
	for len(r.pending) == 0 && !r.done {
		if err := r.loadNext(); err != nil {
			r.err = err
			return 0, err
		}
	}
	if len(r.pending) > 0 {
		n := copy(p, r.pending)
		r.pending = r.pending[n:]
		return n, nil
	}
	return 0, io.EOF
}

func (r *chunkReader) loadNext() error {
	var lenBuf [chunkLenPrefix]byte
	if _, err := io.ReadFull(r.src, lenBuf[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("%w: truncated chunk stream", ErrCorruptArchive)
		}
		return fmt.Errorf("%w: read chunk length", ErrCorruptArchive)
	}
	n := int(binary.BigEndian.Uint32(lenBuf[:]))
	maxCipher := r.chunkSize + r.aead.Overhead()
	if n < r.aead.Overhead() || n > maxCipher {
		return fmt.Errorf("%w: invalid chunk length", ErrCorruptArchive)
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(r.src, ct); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("%w: truncated chunk", ErrCorruptArchive)
		}
		return fmt.Errorf("%w: read chunk", ErrCorruptArchive)
	}
	nonce := chunkNonce(r.baseNonce, r.index)
	plain, err := r.aead.Open(nil, nonce, ct, chunkAAD(r.headerRaw, r.index, false))
	final := false
	if err != nil {
		plain, err = r.aead.Open(nil, nonce, ct, chunkAAD(r.headerRaw, r.index, true))
		if err != nil {
			return fmt.Errorf("%w: chunk authentication failed", ErrCorruptArchive)
		}
		final = true
	}
	if final {
		r.done = true
		if _, peekErr := r.src.Peek(1); peekErr == nil {
			return fmt.Errorf("%w: trailing data after final chunk", ErrCorruptArchive)
		} else if !errors.Is(peekErr, io.EOF) {
			return fmt.Errorf("%w: trailing data check failed", ErrCorruptArchive)
		}
	}
	r.pending = plain
	r.index++
	return nil
}
