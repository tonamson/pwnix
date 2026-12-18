package trajectory_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/secrets"
	"rtresearch/internal/trajectory"
)

func testSealer(t *testing.T, fill byte) *secrets.Sealer {
	t.Helper()
	sealer, err := secrets.New(bytes.Repeat([]byte{fill}, 32))
	require.NoError(t, err)
	return sealer
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestBlobStoreEncryptedAtRestAndRoundTrip(t *testing.T) {
	ctx := context.Background()
	bs := &trajectory.BlobStore{Dir: t.TempDir(), Sealer: testSealer(t, 3), MaxBytes: 1024}
	plaintext := []byte("secret like text")

	ref, err := bs.Put(ctx, plaintext, "text/plain")
	require.NoError(t, err)
	require.Equal(t, sha256Hex(plaintext), ref.ID)
	require.Equal(t, ref.ID, ref.SHA256)
	require.Len(t, ref.ID, 64)
	require.Equal(t, "text/plain", ref.MediaType)
	require.Equal(t, len(plaintext), ref.Size)
	require.False(t, ref.Truncated)

	// Layout is Dir/objects/<sha256>.
	objectPath := filepath.Join(bs.Dir, "objects", ref.SHA256)
	raw, err := os.ReadFile(objectPath)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(raw, []byte("RTENC1")), "blob must start with RTENC1 header")
	require.Greater(t, len(raw), len("RTENC1")+len(plaintext))
	require.NotContains(t, string(raw), "secret like text")
	require.False(t, bytes.Equal(raw, plaintext))

	// Files 0600, objects dir 0700.
	fileInfo, err := os.Stat(objectPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fileInfo.Mode().Perm())
	dirInfo, err := os.Stat(filepath.Join(bs.Dir, "objects"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())

	got, err := bs.Get(ctx, ref.ID)
	require.NoError(t, err)
	require.Equal(t, "secret like text", string(got))

	// A different master key must not decrypt the blob.
	other := &trajectory.BlobStore{Dir: bs.Dir, Sealer: testSealer(t, 9), MaxBytes: 1024}
	_, err = other.Get(ctx, ref.ID)
	require.Error(t, err)
	require.ErrorIs(t, err, trajectory.ErrBlobCorrupt)
}

func TestBlobStoreTruncation(t *testing.T) {
	ctx := context.Background()
	sealer := testSealer(t, 4)

	t.Run("oversized input truncated with marker", func(t *testing.T) {
		bs := &trajectory.BlobStore{Dir: t.TempDir(), Sealer: sealer, MaxBytes: 16}
		input := []byte("0123456789abcdef-extra-data")
		ref, err := bs.Put(ctx, input, "text/plain")
		require.NoError(t, err)

		want := append([]byte("0123456789abcdef"), []byte(trajectory.TruncationMarker)...)
		require.True(t, ref.Truncated)
		require.Equal(t, len(want), ref.Size)
		require.Equal(t, sha256Hex(want), ref.SHA256)
		require.Equal(t, ref.SHA256, ref.ID)

		got, err := bs.Get(ctx, ref.ID)
		require.NoError(t, err)
		require.Equal(t, string(want), string(got))
		require.True(t, strings.HasSuffix(string(got), "\n[TRUNCATED]"))
	})

	t.Run("exact limit is not truncated", func(t *testing.T) {
		bs := &trajectory.BlobStore{Dir: t.TempDir(), Sealer: sealer, MaxBytes: 16}
		input := []byte("0123456789abcdef")
		ref, err := bs.Put(ctx, input, "text/plain")
		require.NoError(t, err)
		require.False(t, ref.Truncated)
		require.Equal(t, len(input), ref.Size)
		got, err := bs.Get(ctx, ref.ID)
		require.NoError(t, err)
		require.Equal(t, input, got)
	})

	t.Run("default limit is 2MiB when MaxBytes <= 0", func(t *testing.T) {
		for _, maxBytes := range []int64{0, -1} {
			bs := &trajectory.BlobStore{Dir: t.TempDir(), Sealer: sealer, MaxBytes: maxBytes}
			input := bytes.Repeat([]byte("a"), int(trajectory.DefaultMaxBlobBytes)+1)
			ref, err := bs.Put(ctx, input, "text/plain")
			require.NoError(t, err)
			require.True(t, ref.Truncated)
			wantSize := int(trajectory.DefaultMaxBlobBytes) + len(trajectory.TruncationMarker)
			require.Equal(t, wantSize, ref.Size)
			got, err := bs.Get(ctx, ref.ID)
			require.NoError(t, err)
			require.Len(t, got, wantSize)
			require.True(t, strings.HasSuffix(string(got), trajectory.TruncationMarker))
		}
	})
}

func TestBlobStoreDedupeAndDelete(t *testing.T) {
	ctx := context.Background()
	bs := &trajectory.BlobStore{Dir: t.TempDir(), Sealer: testSealer(t, 5), MaxBytes: 1024}
	plaintext := []byte("same content")

	ref1, err := bs.Put(ctx, plaintext, "text/plain")
	require.NoError(t, err)
	objectPath := filepath.Join(bs.Dir, "objects", ref1.SHA256)
	firstRaw, err := os.ReadFile(objectPath)
	require.NoError(t, err)

	ref2, err := bs.Put(ctx, plaintext, "application/json")
	require.NoError(t, err)
	require.Equal(t, ref1.ID, ref2.ID)
	require.Equal(t, ref1.SHA256, ref2.SHA256)
	require.Equal(t, "application/json", ref2.MediaType)
	secondRaw, err := os.ReadFile(objectPath)
	require.NoError(t, err)
	// Dedupe skips re-encryption: a rewrite would use a fresh random nonce.
	require.True(t, bytes.Equal(firstRaw, secondRaw))

	other, err := bs.Put(ctx, []byte("different content"), "text/plain")
	require.NoError(t, err)
	require.NotEqual(t, ref1.ID, other.ID)

	require.NoError(t, bs.Delete(ref1.ID))
	_, err = os.Stat(objectPath)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = bs.Get(ctx, ref1.ID)
	require.ErrorIs(t, err, os.ErrNotExist)
	// Delete is idempotent for missing blobs.
	require.NoError(t, bs.Delete(ref1.ID))

	// The other blob is unaffected.
	got, err := bs.Get(ctx, other.ID)
	require.NoError(t, err)
	require.Equal(t, "different content", string(got))

	require.ErrorIs(t, bs.Delete("not-a-valid-id"), trajectory.ErrInvalidBlobID)
}

func TestBlobStoreGetRejectsInvalidAndTampered(t *testing.T) {
	ctx := context.Background()

	t.Run("invalid and missing ids", func(t *testing.T) {
		bs := &trajectory.BlobStore{Dir: t.TempDir(), Sealer: testSealer(t, 6), MaxBytes: 1024}
		ref, err := bs.Put(ctx, []byte("alpha"), "text/plain")
		require.NoError(t, err)

		for _, id := range []string{
			"",
			"zz",
			"not-a-hash",
			"../objects",
			strings.Repeat("a", 63),
			strings.Repeat("a", 65),
			strings.Repeat("g", 64),
			filepath.Join(bs.Dir, "objects", ref.SHA256),
		} {
			_, err := bs.Get(ctx, id)
			require.ErrorIs(t, err, trajectory.ErrInvalidBlobID, "id %q", id)
			require.ErrorIs(t, bs.Delete(id), trajectory.ErrInvalidBlobID, "id %q", id)
		}

		missing := strings.Repeat("0", 64)
		_, err = bs.Get(ctx, missing)
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("tampered ciphertext rejected", func(t *testing.T) {
		bs := &trajectory.BlobStore{Dir: t.TempDir(), Sealer: testSealer(t, 6), MaxBytes: 1024}
		ref, err := bs.Put(ctx, []byte("alpha"), "text/plain")
		require.NoError(t, err)
		path := filepath.Join(bs.Dir, "objects", ref.SHA256)
		raw, err := os.ReadFile(path)
		require.NoError(t, err)

		tampered := append([]byte(nil), raw...)
		tampered[len(tampered)-1] ^= 0xff
		require.NoError(t, os.WriteFile(path, tampered, 0o600))

		_, err = bs.Get(ctx, ref.ID)
		require.ErrorIs(t, err, trajectory.ErrBlobCorrupt)
	})

	t.Run("invalid header rejected", func(t *testing.T) {
		bs := &trajectory.BlobStore{Dir: t.TempDir(), Sealer: testSealer(t, 6), MaxBytes: 1024}
		ref, err := bs.Put(ctx, []byte("alpha"), "text/plain")
		require.NoError(t, err)
		path := filepath.Join(bs.Dir, "objects", ref.SHA256)
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		bad := append([]byte("RTENC2"), raw[len("RTENC1"):]...)
		require.NoError(t, os.WriteFile(path, bad, 0o600))

		_, err = bs.Get(ctx, ref.ID)
		require.ErrorIs(t, err, trajectory.ErrBlobCorrupt)
	})

	t.Run("plaintext hash mismatch rejected", func(t *testing.T) {
		bs := &trajectory.BlobStore{Dir: t.TempDir(), Sealer: testSealer(t, 6), MaxBytes: 1024}
		alpha, err := bs.Put(ctx, []byte("alpha"), "text/plain")
		require.NoError(t, err)
		beta, err := bs.Put(ctx, []byte("beta"), "text/plain")
		require.NoError(t, err)
		require.NotEqual(t, alpha.ID, beta.ID)

		alphaRaw, err := os.ReadFile(filepath.Join(bs.Dir, "objects", alpha.SHA256))
		require.NoError(t, err)
		// Valid ciphertext for alpha stored under beta's filename: GCM opens
		// but the plaintext hash must not match the requested id.
		require.NoError(t, os.WriteFile(filepath.Join(bs.Dir, "objects", beta.SHA256), alphaRaw, 0o600))

		_, err = bs.Get(ctx, beta.ID)
		require.ErrorIs(t, err, trajectory.ErrBlobCorrupt)
	})
}

func TestBlobStoreValidationAndContext(t *testing.T) {
	ctx := context.Background()
	sealer := testSealer(t, 7)
	dir := t.TempDir()
	valid := &trajectory.BlobStore{Dir: dir, Sealer: sealer, MaxBytes: 1024}

	t.Run("nil sealer and empty dir rejected", func(t *testing.T) {
		_, err := (&trajectory.BlobStore{Dir: t.TempDir(), MaxBytes: 1024}).Put(ctx, []byte("x"), "text/plain")
		require.Error(t, err)

		for _, d := range []string{"", "   "} {
			_, err := (&trajectory.BlobStore{Dir: d, Sealer: sealer}).Put(ctx, []byte("x"), "text/plain")
			require.Error(t, err)
		}
		_, err = valid.Get(ctx, strings.Repeat("0", 64))
		require.ErrorIs(t, err, os.ErrNotExist)
		_, err = (&trajectory.BlobStore{Dir: t.TempDir()}).Get(ctx, strings.Repeat("0", 64))
		require.Error(t, err)
	})

	t.Run("invalid media type rejected", func(t *testing.T) {
		for _, mt := range []string{"", "   ", "text/plain\r\nX: y", "text/\x00plain"} {
			_, err := valid.Put(ctx, []byte("x"), mt)
			require.Error(t, err, "media type %q", mt)
		}
		_, err := os.Stat(filepath.Join(valid.Dir, "objects"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("nested dirs created 0700", func(t *testing.T) {
		bs := &trajectory.BlobStore{
			Dir:      filepath.Join(t.TempDir(), "blobs"),
			Sealer:   sealer,
			MaxBytes: 1024,
		}
		ref, err := bs.Put(ctx, []byte("nested"), "text/plain")
		require.NoError(t, err)
		info, err := os.Stat(filepath.Join(bs.Dir, "objects"))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
		fileInfo, err := os.Stat(filepath.Join(bs.Dir, "objects", ref.SHA256))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), fileInfo.Mode().Perm())
	})

	t.Run("context cancellation and nil context rejected", func(t *testing.T) {
		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := valid.Put(canceled, []byte("x"), "text/plain")
		require.ErrorIs(t, err, context.Canceled)

		bs := &trajectory.BlobStore{Dir: filepath.Join(t.TempDir(), "blobs"), Sealer: sealer}
		_, err = bs.Put(canceled, []byte("x"), "text/plain")
		require.ErrorIs(t, err, context.Canceled)
		_, err = os.Stat(filepath.Join(bs.Dir, "objects"))
		require.ErrorIs(t, err, os.ErrNotExist, "canceled Put must not write blobs")

		_, err = valid.Put(nil, []byte("x"), "text/plain")
		require.Error(t, err)
		_, err = valid.Get(canceled, strings.Repeat("0", 64))
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("nil store receiver rejected", func(t *testing.T) {
		var nilStore *trajectory.BlobStore
		_, err := nilStore.Put(ctx, []byte("x"), "text/plain")
		require.Error(t, err)
		_, err = nilStore.Get(ctx, strings.Repeat("0", 64))
		require.Error(t, err)
		require.Error(t, nilStore.Delete(strings.Repeat("0", 64)))
	})
}
