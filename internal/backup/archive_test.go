package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/store"
)

type rawTarEntry struct {
	Name     string
	Typeflag byte
	Linkname string
	Body     []byte
}

func newTestHeader(iterations, chunkSize int) archiveHeader {
	var h archiveHeader
	for i := range h.Salt {
		h.Salt[i] = byte(i + 1)
	}
	for i := range h.BaseNonce {
		h.BaseNonce[i] = byte(i + 0x40)
	}
	h.Iterations = uint32(iterations)
	h.ChunkSize = uint32(chunkSize)
	return h
}

func writeRawTestArchive(t *testing.T, path string, passphrase []byte, header archiveHeader, manifestJSON []byte, entries []rawTarEntry, manifestFirst bool) {
	t.Helper()
	writeRawTestArchiveWithOpts(t, path, passphrase, header, manifestJSON, entries, manifestFirst, true)
}

func writeRawTestArchiveWithOpts(t *testing.T, path string, passphrase []byte, header archiveHeader, manifestJSON []byte, entries []rawTarEntry, manifestFirst, finalChunk bool) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	headerRaw := header.marshal()
	key, err := deriveArchiveKey(passphrase, header.Salt[:], int(header.Iterations))
	require.NoError(t, err)
	_, err = f.Write(headerRaw)
	require.NoError(t, err)
	cw, err := newChunkWriter(f, key, headerRaw, int(header.ChunkSize))
	require.NoError(t, err)
	gz := gzip.NewWriter(cw)
	tw := tar.NewWriter(gz)
	writeTar := func(name string, typeflag byte, linkname string, body []byte) {
		hdr := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), ModTime: time.Unix(0, 0).UTC()}
		if typeflag == 0 {
			hdr.Typeflag = tar.TypeReg
		} else {
			hdr.Typeflag = typeflag
			hdr.Linkname = linkname
			if typeflag != tar.TypeReg && typeflag != tar.TypeRegA {
				hdr.Size = 0
			}
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if hdr.Size > 0 {
			_, err := tw.Write(body)
			require.NoError(t, err)
		}
	}
	if manifestFirst {
		writeTar("manifest.json", tar.TypeReg, "", manifestJSON)
	}
	for _, e := range entries {
		writeTar(e.Name, e.Typeflag, e.Linkname, e.Body)
	}
	if !manifestFirst {
		writeTar("manifest.json", tar.TypeReg, "", manifestJSON)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	if finalChunk {
		require.NoError(t, cw.Close())
	} else {
		// Deliberately omit the final authenticated chunk by bypassing Close
		// while still flushing buffered bytes for the truncation simulation.
		require.NoError(t, f.Close())
		return
	}
	require.NoError(t, f.Close())
}

func requiredRawEntries(masterKey []byte) []rawTarEntry {
	key := make([]byte, 32)
	copy(key, masterKey)
	if len(key) < 32 {
		for i := len(key); i < 32; i++ {
			key[i] = byte(i)
		}
	}
	return []rawTarEntry{
		{Name: "rt.db", Body: []byte("dummy database bytes")},
		{Name: "master.key", Body: key},
		{Name: "auth.token", Body: []byte("auth-token-dummy")},
	}
}

func manifestForRawEntries(t *testing.T, entries []rawTarEntry) Manifest {
	t.Helper()
	m := Manifest{
		SchemaVersion:   ManifestSchemaVersion,
		DBSchemaVersion: store.ExpectedSchemaVersion(),
		CreatedAt:       time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
		ToolVersion:     ToolVersion,
	}
	for _, e := range entries {
		kind := kindForPath(e.Name)
		m.Entries = append(m.Entries, Entry{
			Path:   e.Name,
			Size:   int64(len(e.Body)),
			SHA256: shaHex(e.Body),
			Kind:   kind,
		})
		m.TotalBytes += int64(len(e.Body))
	}
	return m
}

func mustMarshalManifest(t *testing.T, m Manifest) []byte {
	t.Helper()
	data, err := json.Marshal(m)
	require.NoError(t, err)
	return data
}

func buildValidRawTestArchive(t *testing.T, path string, entries []rawTarEntry) {
	t.Helper()
	m := manifestForRawEntries(t, entries)
	writeRawTestArchive(t, path, []byte(testPassphrase), newTestHeader(MinKDFIterations, 1024), mustMarshalManifest(t, m), entries, true)
}

func TestArchiveVerifyFailClosed(t *testing.T) {
	ctx := context.Background()
	fx := newBackupFixture(t)
	valid := filepath.Join(fx.Dir, "valid.rtbak")
	_, err := Create(ctx, Options{
		DataDir: fx.DataDir, OutPath: valid, Passphrase: fx.Passphrase,
		KDFIterations: 10000, IncludeLogs: true, Now: func() time.Time { return fx.Now },
	})
	require.NoError(t, err)
	original, err := os.ReadFile(valid)
	require.NoError(t, err)

	t.Run("wrong_passphrase", func(t *testing.T) {
		err := Verify(ctx, valid, []byte("wrong-passphrase-but-long-enough"), VerifyOptions{})
		require.Error(t, err)
		require.NotContains(t, err.Error(), "wrong-passphrase-but-long-enough")
	})
	t.Run("empty_passphrase", func(t *testing.T) {
		err := Verify(ctx, valid, nil, VerifyOptions{})
		require.ErrorIs(t, err, ErrInvalidPassphrase)
	})
	t.Run("truncated", func(t *testing.T) {
		path := filepath.Join(fx.Dir, "truncated.rtbak")
		require.NoError(t, os.WriteFile(path, original[:len(original)-10], 0o600))
		require.Error(t, Verify(ctx, path, fx.Passphrase, VerifyOptions{}))
	})
	t.Run("flipped_ciphertext", func(t *testing.T) {
		path := filepath.Join(fx.Dir, "flipped.rtbak")
		mutated := append([]byte(nil), original...)
		mutated[len(mutated)/2] ^= 0x01
		require.NoError(t, os.WriteFile(path, mutated, 0o600))
		require.Error(t, Verify(ctx, path, fx.Passphrase, VerifyOptions{}))
	})
	t.Run("tampered_header_magic", func(t *testing.T) {
		path := filepath.Join(fx.Dir, "bad-magic.rtbak")
		mutated := append([]byte(nil), original...)
		mutated[0] = 'X'
		require.NoError(t, os.WriteFile(path, mutated, 0o600))
		require.Error(t, Verify(ctx, path, fx.Passphrase, VerifyOptions{}))
	})
	t.Run("tampered_header_salt", func(t *testing.T) {
		path := filepath.Join(fx.Dir, "bad-salt.rtbak")
		mutated := append([]byte(nil), original...)
		mutated[8] ^= 0x01
		require.NoError(t, os.WriteFile(path, mutated, 0o600))
		require.Error(t, Verify(ctx, path, fx.Passphrase, VerifyOptions{}))
	})
	t.Run("tampered_header_iterations", func(t *testing.T) {
		path := filepath.Join(fx.Dir, "bad-iter.rtbak")
		mutated := append([]byte(nil), original...)
		iterOff := len(archiveMagic) + saltSize
		mutated[iterOff], mutated[iterOff+1], mutated[iterOff+2], mutated[iterOff+3] = 0, 0, 0x10, 0
		require.NoError(t, os.WriteFile(path, mutated, 0o600))
		require.Error(t, Verify(ctx, path, fx.Passphrase, VerifyOptions{}))
	})
	t.Run("trailing_bytes", func(t *testing.T) {
		path := filepath.Join(fx.Dir, "trailing.rtbak")
		require.NoError(t, os.WriteFile(path, append(append([]byte(nil), original...), 0x00), 0o600))
		require.Error(t, Verify(ctx, path, fx.Passphrase, VerifyOptions{}))
	})
	t.Run("reordered_chunks", func(t *testing.T) {
		// Build a payload larger than one chunk, then swap two ciphertext chunks.
		fx2 := newBackupFixture(t)
		large := make([]byte, 3*1024*1024)
		_, err := cryptorand.Read(large)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(fx2.DataDir, "custom", "large.bin"), large, 0o600))
		big := filepath.Join(fx2.Dir, "big.rtbak")
		_, err = Create(ctx, Options{DataDir: fx2.DataDir, OutPath: big, Passphrase: fx2.Passphrase, KDFIterations: 10000, IncludeLogs: false})
		require.NoError(t, err)
		require.NoError(t, Verify(ctx, big, fx2.Passphrase, VerifyOptions{}))
		data, err := os.ReadFile(big)
		require.NoError(t, err)
		// Split after header: chunk 0 length then ciphertext, chunk 1 length then ciphertext.
		pos := headerSize
		require.Greater(t, len(data), pos+8)
		l0 := int(data[pos])<<24 | int(data[pos+1])<<16 | int(data[pos+2])<<8 | int(data[pos+3])
		pos += 4 + l0
		require.Greater(t, len(data), pos+4)
		l1 := int(data[pos])<<24 | int(data[pos+1])<<16 | int(data[pos+2])<<8 | int(data[pos+3])
		pos += 4
		if l0 == l1 && pos+l1 <= len(data) {
			chunk0 := data[headerSize+4 : headerSize+4+l0]
			chunk1 := data[pos : pos+l1]
			// Rebuild swapped archive with same header and chunk records.
			swapped := append([]byte(nil), data[:headerSize]...)
			putLen := func(n int) []byte { return []byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)} }
			swapped = append(swapped, putLen(l1)...)
			swapped = append(swapped, chunk1...)
			swapped = append(swapped, putLen(l0)...)
			swapped = append(swapped, chunk0...)
			swapped = append(swapped, data[pos+l1:]...)
			swappedPath := filepath.Join(fx2.Dir, "swapped.rtbak")
			require.NoError(t, os.WriteFile(swappedPath, swapped, 0o600))
			require.Error(t, Verify(ctx, swappedPath, fx2.Passphrase, VerifyOptions{}))
		}
	})
}

func TestArchiveHeaderValidation(t *testing.T) {
	good := newTestHeader(MinKDFIterations, 1024)
	raw := good.marshal()
	parsed, err := parseHeader(raw)
	require.NoError(t, err)
	require.Equal(t, good.Iterations, parsed.Iterations)
	require.Equal(t, good.ChunkSize, parsed.ChunkSize)
	require.Less(t, len(raw), headerSize+1)

	iterOff := len(archiveMagic) + saltSize
	chunkOff := iterOff + 4
	for name, mutate := range map[string]func([]byte){
		"bad_magic":  func(b []byte) { b[0] = 'Z' },
		"low_iter":   func(b []byte) { b[iterOff], b[iterOff+1], b[iterOff+2], b[iterOff+3] = 0, 0, 0x10, 0 },
		"high_iter":  func(b []byte) { b[iterOff], b[iterOff+1], b[iterOff+2], b[iterOff+3] = 0, 0xff, 0xff, 0xff },
		"low_chunk":  func(b []byte) { b[chunkOff], b[chunkOff+1], b[chunkOff+2], b[chunkOff+3] = 0, 0, 0x00, 0x10 },
		"high_chunk": func(b []byte) { b[chunkOff], b[chunkOff+1], b[chunkOff+2], b[chunkOff+3] = 0x7f, 0xff, 0xff, 0xff },
	} {
		t.Run(name, func(t *testing.T) {
			b := append([]byte(nil), raw...)
			mutate(b)
			_, err := parseHeader(b)
			require.Error(t, err)
		})
	}
	_, err = parseHeader(raw[:headerSize-1])
	require.Error(t, err)
}

func TestArchiveManifestAndEntryFailClosed(t *testing.T) {
	ctx := context.Background()
	pass := []byte(testPassphrase)
	baseDir := t.TempDir()
	keyBytes := testKeyBytes(7)

	archiveWith := func(t *testing.T, name string, mutate func(*Manifest, *[]rawTarEntry)) string {
		t.Helper()
		entries := append(requiredRawEntries(keyBytes), rawTarEntry{Name: "reports/a.md", Body: []byte("report body")})
		m := manifestForRawEntries(t, entries)
		copyEntries := append([]rawTarEntry(nil), entries...)
		mutate(&m, &copyEntries)
		path := filepath.Join(baseDir, name+".rtbak")
		writeRawTestArchive(t, path, pass, newTestHeader(MinKDFIterations, 1024), mustMarshalManifest(t, m), copyEntries, true)
		return path
	}
	restoreErr := func(t *testing.T, path string) error {
		t.Helper()
		return Verify(ctx, path, pass, VerifyOptions{})
	}

	t.Run("modified_manifest_entry_hash", func(t *testing.T) {
		path := archiveWith(t, "bad-hash", func(m *Manifest, entries *[]rawTarEntry) {
			for i := range m.Entries {
				if m.Entries[i].Path == "reports/a.md" {
					m.Entries[i].SHA256 = strings.Repeat("0", 64)
				}
			}
		})
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrHashMismatch)
	})

	t.Run("extra_archive_entry", func(t *testing.T) {
		path := archiveWith(t, "extra", func(m *Manifest, entries *[]rawTarEntry) {
			*entries = append(*entries, rawTarEntry{Name: "reports/extra.md", Body: []byte("extra")})
		})
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrUnexpectedEntry)
	})

	t.Run("duplicate_archive_entry", func(t *testing.T) {
		path := archiveWith(t, "duplicate", func(m *Manifest, entries *[]rawTarEntry) {
			*entries = append(*entries, rawTarEntry{Name: "reports/a.md", Body: []byte("report body")})
		})
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrDuplicateEntry)
	})

	t.Run("missing_archive_entry", func(t *testing.T) {
		path := archiveWith(t, "missing", func(m *Manifest, entries *[]rawTarEntry) {
			*entries = (*entries)[:len(*entries)-1]
		})
		err := restoreErr(t, path)
		require.Error(t, err)
	})

	for i, badPath := range []string{"../escape.txt", "/abs/escape.txt", `reports\escape.txt`, ".", "reports//x", "reports/\x00x"} {
		t.Run("bad_manifest_path_"+strings.ReplaceAll(badPath, "/", "_"), func(t *testing.T) {
			entries := requiredRawEntries(keyBytes)
			m := manifestForRawEntries(t, entries)
			m.Entries = append(m.Entries, Entry{Path: badPath, Size: 0, SHA256: shaHex(nil), Kind: kindForPath(badPath)})
			path := filepath.Join(baseDir, fmt.Sprintf("badpath-%d.rtbak", i))
			writeRawTestArchive(t, path, pass, newTestHeader(MinKDFIterations, 1024), mustMarshalManifest(t, m), entries, true)
			err := restoreErr(t, path)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrInvalidPath)
		})
	}

	t.Run("duplicate_manifest_entry", func(t *testing.T) {
		path := archiveWith(t, "dup-manifest", func(m *Manifest, entries *[]rawTarEntry) {
			var dup Entry
			for _, e := range m.Entries {
				if e.Path == "reports/a.md" {
					dup = e
				}
			}
			m.Entries = append(m.Entries, dup)
			m.TotalBytes += dup.Size
		})
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrManifestInvalid)
	})

	t.Run("unknown_kind", func(t *testing.T) {
		path := archiveWith(t, "unknown-kind", func(m *Manifest, entries *[]rawTarEntry) {
			for i := range m.Entries {
				if m.Entries[i].Path == "reports/a.md" {
					m.Entries[i].Kind = "mystery"
				}
			}
		})
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrManifestInvalid)
	})

	t.Run("oversized_entry", func(t *testing.T) {
		entries := requiredRawEntries(keyBytes)
		m := manifestForRawEntries(t, entries)
		m.Entries = append(m.Entries, Entry{Path: "reports/huge", Size: MaxEntryBytes + 1, SHA256: shaHex(nil), Kind: KindReport})
		path := filepath.Join(baseDir, "oversized.rtbak")
		writeRawTestArchive(t, path, pass, newTestHeader(MinKDFIterations, 1024), mustMarshalManifest(t, m), entries, true)
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrEntryTooLarge)
	})

	t.Run("tar_size_mismatch", func(t *testing.T) {
		path := archiveWith(t, "size-mismatch", func(m *Manifest, entries *[]rawTarEntry) {
			for i := range m.Entries {
				if m.Entries[i].Path == "reports/a.md" {
					m.Entries[i].Size--
					m.TotalBytes--
				}
			}
		})
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrSizeMismatch)
	})

	t.Run("manifest_total_mismatch", func(t *testing.T) {
		path := archiveWith(t, "total-mismatch", func(m *Manifest, entries *[]rawTarEntry) {
			m.TotalBytes++
		})
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrManifestInvalid)
	})

	t.Run("manifest_schema_version", func(t *testing.T) {
		path := archiveWith(t, "schema-version", func(m *Manifest, entries *[]rawTarEntry) {
			m.SchemaVersion = 99
		})
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrManifestInvalid)
	})

	t.Run("missing_required_entry", func(t *testing.T) {
		path := archiveWith(t, "missing-required", func(m *Manifest, entries *[]rawTarEntry) {
			var kept []Entry
			for _, e := range m.Entries {
				if e.Path != "rt.db" {
					kept = append(kept, e)
				}
			}
			m.Entries = kept
		})
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrManifestInvalid)
	})

	t.Run("symlink_entry", func(t *testing.T) {
		entries := append(requiredRawEntries(keyBytes), rawTarEntry{Name: "reports/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
		m := manifestForRawEntries(t, entries)
		// manifestForRawEntries uses len(body)=0 and kindForPath.
		path := filepath.Join(baseDir, "symlink.rtbak")
		writeRawTestArchive(t, path, pass, newTestHeader(MinKDFIterations, 1024), mustMarshalManifest(t, m), entries, true)
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrSymlinkEntry)
	})

	t.Run("hardlink_entry", func(t *testing.T) {
		entries := append(requiredRawEntries(keyBytes), rawTarEntry{Name: "reports/hard", Typeflag: tar.TypeLink, Linkname: "reports/a"})
		m := manifestForRawEntries(t, entries)
		path := filepath.Join(baseDir, "hardlink.rtbak")
		writeRawTestArchive(t, path, pass, newTestHeader(MinKDFIterations, 1024), mustMarshalManifest(t, m), entries, true)
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrSymlinkEntry)
	})

	t.Run("device_entry", func(t *testing.T) {
		entries := append(requiredRawEntries(keyBytes), rawTarEntry{Name: "reports/dev", Typeflag: tar.TypeChar})
		m := manifestForRawEntries(t, entries)
		path := filepath.Join(baseDir, "device.rtbak")
		writeRawTestArchive(t, path, pass, newTestHeader(MinKDFIterations, 1024), mustMarshalManifest(t, m), entries, true)
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrSymlinkEntry)
	})

	t.Run("manifest_not_first", func(t *testing.T) {
		entries := requiredRawEntries(keyBytes)
		m := manifestForRawEntries(t, entries)
		path := filepath.Join(baseDir, "manifest-not-first.rtbak")
		writeRawTestArchive(t, path, pass, newTestHeader(MinKDFIterations, 1024), mustMarshalManifest(t, m), entries, false)
		err := restoreErr(t, path)
		require.Error(t, err)
	})

	t.Run("invalid_manifest_json", func(t *testing.T) {
		entries := requiredRawEntries(keyBytes)
		path := filepath.Join(baseDir, "bad-json.rtbak")
		writeRawTestArchive(t, path, pass, newTestHeader(MinKDFIterations, 1024), []byte("{not-json"), entries, true)
		err := restoreErr(t, path)
		require.ErrorIs(t, err, ErrManifestInvalid)
	})
}
