package artifacts_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func newRecordsStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	return st
}

func TestPutWritesContentAddressedFileAndRecord(t *testing.T) {
	ctx := context.Background()
	records := newRecordsStore(t)
	dir := filepath.Join(t.TempDir(), "artifacts")
	fixed := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	s := &artifacts.Store{Records: records, Dir: dir, Now: func() time.Time { return fixed }}
	data := []byte("hello\x00world")
	rec, err := s.Put(ctx, "run-1", "tool:http_fetch", domain.ArtifactUntrusted, "text/plain", data)
	require.NoError(t, err)
	require.NotNil(t, rec)

	sum := sha256.Sum256(data)
	wantSHA := hex.EncodeToString(sum[:])
	require.NotEmpty(t, rec.ID)
	require.Equal(t, "run-1", rec.RunID)
	require.Equal(t, wantSHA, rec.SHA256)
	require.Equal(t, wantSHA, filepath.Base(rec.Path))
	require.Equal(t, int64(len(data)), rec.Size)
	require.Equal(t, "tool:http_fetch", rec.Provenance)
	require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
	require.Equal(t, "text/plain", rec.MediaType)
	require.True(t, rec.CreatedAt.Equal(fixed))
	require.True(t, filepath.IsAbs(rec.Path))

	info, err := os.Stat(rec.Path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	got, err := os.ReadFile(rec.Path)
	require.NoError(t, err)
	require.Equal(t, data, got)

	dirInfo, err := os.Stat(dir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())

	stored, err := records.GetArtifact(ctx, rec.ID)
	require.NoError(t, err)
	require.Equal(t, rec.ID, stored.ID)
	require.Equal(t, rec.Path, stored.Path)
	require.Equal(t, rec.SHA256, stored.SHA256)
	require.Equal(t, rec.Size, stored.Size)
	require.Equal(t, rec.Trust, stored.Trust)
	require.True(t, stored.CreatedAt.Equal(rec.CreatedAt))

	// Same content is stored at the same content-addressed path but gets a
	// distinct artifact record; runID is optional.
	rec2, err := s.Put(ctx, "", "other", domain.ArtifactGenerated, "text/plain", data)
	require.NoError(t, err)
	require.NotEqual(t, rec.ID, rec2.ID)
	require.Equal(t, rec.Path, rec2.Path)
	require.Equal(t, "", rec2.RunID)
	require.Equal(t, domain.ArtifactGenerated, rec2.Trust)

	// Multiple artifacts can share one content file.
	var count int
	require.NoError(t, records.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM artifacts WHERE sha256=?`, wantSHA).Scan(&count))
	require.Equal(t, 2, count)
}

func TestPutDefaultsNowAndRejectsInvalidInputs(t *testing.T) {
	ctx := context.Background()
	records := newRecordsStore(t)
	dir := filepath.Join(t.TempDir(), "artifacts")
	s := &artifacts.Store{Records: records, Dir: dir}

	before := time.Now().UTC().Add(-time.Second)
	rec, err := s.Put(ctx, "", "provenance", domain.ArtifactTrusted, "application/json", []byte("{}"))
	require.NoError(t, err)
	after := time.Now().UTC().Add(time.Second)
	require.False(t, rec.CreatedAt.IsZero())
	require.False(t, rec.CreatedAt.Before(before))
	require.False(t, rec.CreatedAt.After(after))

	_, err = s.Put(ctx, "run", "prov", "bogus", "text/plain", []byte("x"))
	require.Error(t, err)
	require.ErrorIs(t, err, artifacts.ErrInvalidTrust)

	_, err = (&artifacts.Store{Dir: dir}).Put(ctx, "", "prov", domain.ArtifactUntrusted, "text/plain", []byte("x"))
	require.Error(t, err)

	_, err = (&artifacts.Store{Records: records}).Put(ctx, "", "prov", domain.ArtifactUntrusted, "text/plain", []byte("x"))
	require.Error(t, err)
}

func TestReadReturnsBytesAndCapsAtMaxBytes(t *testing.T) {
	ctx := context.Background()
	records := newRecordsStore(t)
	dir := filepath.Join(t.TempDir(), "artifacts")
	s := &artifacts.Store{Records: records, Dir: dir}

	data := []byte("0123456789")
	rec, err := s.Put(ctx, "run-1", "prov", domain.ArtifactUntrusted, "text/plain", data)
	require.NoError(t, err)

	got, gotRec, err := s.Read(ctx, rec.ID, 0)
	require.NoError(t, err)
	require.Equal(t, data, got)
	require.Equal(t, rec.ID, gotRec.ID)

	got, gotRec, err = s.Read(ctx, rec.ID, -1)
	require.NoError(t, err)
	require.Equal(t, data, got)
	require.Equal(t, int64(len(data)), gotRec.Size)

	got, gotRec, err = s.Read(ctx, rec.ID, 4)
	require.NoError(t, err)
	require.Equal(t, []byte("0123"), got)
	require.Equal(t, int64(len(data)), gotRec.Size)

	_, _, err = s.Read(ctx, "does-not-exist", 0)
	require.Error(t, err)
	require.True(t, errors.Is(err, store.ErrNotFound))

	_, _, err = (&artifacts.Store{Records: records}).Read(ctx, rec.ID, 0)
	require.Error(t, err)
}

func TestReadRejectsPathTraversalAndSymlinkEscape(t *testing.T) {
	ctx := context.Background()
	records := newRecordsStore(t)
	base := t.TempDir()
	dir := filepath.Join(base, "artifacts")
	require.NoError(t, os.MkdirAll(dir, 0o700))

	outside := filepath.Join(base, "secret.txt")
	require.NoError(t, os.WriteFile(outside, []byte("top-secret"), 0o600))

	s := &artifacts.Store{Records: records, Dir: dir}
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	writeEvil := func(id, path string) {
		err := records.CreateArtifact(ctx, domain.Artifact{
			ID: id, RunID: "run-1", Path: path, MediaType: "text/plain",
			Size: 10, SHA256: strings.Repeat("0", 64), Provenance: "test",
			Trust: domain.ArtifactUntrusted, CreatedAt: now,
		})
		require.NoError(t, err)
	}

	cases := map[string]string{
		"absolute-outside": outside,
		"dotdot-relative":  filepath.Join("..", "secret.txt"),
		"dotdot-absolute":  filepath.Join(dir, "..", "secret.txt"),
		"dir-itself":       dir,
		"empty-path":       "",
	}
	for name, path := range cases {
		t.Run(name, func(t *testing.T) {
			id := "evil-" + name
			writeEvil(id, path)
			data, _, err := s.Read(ctx, id, 0)
			require.Error(t, err)
			require.ErrorIs(t, err, artifacts.ErrPathOutsideDir)
			require.NotContains(t, string(data), "top-secret")
		})
	}

	t.Run("symlink-escape", func(t *testing.T) {
		link := filepath.Join(dir, "link")
		require.NoError(t, os.Symlink(outside, link))
		writeEvil("evil-symlink", link)
		data, _, err := s.Read(ctx, "evil-symlink", 0)
		require.Error(t, err)
		require.ErrorIs(t, err, artifacts.ErrPathOutsideDir)
		require.NotContains(t, string(data), "top-secret")
	})

	t.Run("relative-inside-path-allowed", func(t *testing.T) {
		data := []byte("inside")
		rec, err := (&artifacts.Store{Records: records, Dir: dir}).Put(ctx, "", "p", domain.ArtifactUntrusted, "text/plain", data)
		require.NoError(t, err)
		require.NoError(t, records.CreateArtifact(ctx, domain.Artifact{
			ID: "relative-inside", RunID: "", Path: filepath.Base(rec.Path), MediaType: "text/plain",
			Size: int64(len(data)), SHA256: rec.SHA256, Provenance: "p",
			Trust: domain.ArtifactUntrusted, CreatedAt: now,
		}))
		got, _, err := s.Read(ctx, "relative-inside", 0)
		require.NoError(t, err)
		require.Equal(t, data, got)
	})
}

func TestRemoveArtifactFileConfinedAndMissingIgnored(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	records := newRecordsStore(t)
	s := &artifacts.Store{Records: records, Dir: filepath.Join(dir, "artifacts")}
	rec, err := s.Put(ctx, "", "test", domain.ArtifactUntrusted, "text/plain", []byte("remove me"))
	require.NoError(t, err)
	require.FileExists(t, rec.Path)
	require.NoError(t, s.RemoveArtifactFile(*rec))
	_, err = os.Stat(rec.Path)
	require.True(t, os.IsNotExist(err))
	// Missing files are ignored.
	require.NoError(t, s.RemoveArtifactFile(*rec))

	// Paths outside the artifact directory are refused and never removed.
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "keep.txt")
	require.NoError(t, os.WriteFile(outsideFile, []byte("keep"), 0o600))
	require.ErrorIs(t, s.RemoveArtifactFile(domain.Artifact{Path: outsideFile}), artifacts.ErrPathOutsideDir)
	require.ErrorIs(t, s.RemoveArtifactFile(domain.Artifact{Path: filepath.Join("..", "keep.txt")}), artifacts.ErrPathOutsideDir)
	_, err = os.Stat(outsideFile)
	require.NoError(t, err)
}

func TestSanitizeSnippet(t *testing.T) {
	cases := []struct {
		name  string
		input []byte
		max   int
		want  string
	}{
		{name: "empty", input: nil, max: 10, want: ""},
		{name: "zero-max", input: []byte("abc"), max: 0, want: ""},
		{name: "negative-max", input: []byte("abc"), max: -3, want: ""},
		{name: "strips-nul-and-control", input: []byte("hello\x00world\x07!"), max: 100, want: "helloworld!"},
		{name: "normalizes-crlf-and-cr", input: []byte("a\r\nb\rc"), max: 100, want: "a\nb\nc"},
		{name: "keeps-newline-and-tab", input: []byte("a\tb\nc"), max: 100, want: "a\tb\nc"},
		{name: "invalid-utf8-replaced", input: []byte{'a', 0xff, 0xfe, 0x80, 'b'}, max: 100, want: "a\uFFFDb"},
		{name: "strips-del-and-c1", input: []byte("\x7f\xc2\x85x"), max: 100, want: "x"},
		{name: "keeps-html-as-text", input: []byte("<b>x</b>"), max: 100, want: "<b>x</b>"},
		{name: "truncate-ascii", input: []byte("abcdefghij"), max: 5, want: "abcd…"},
		{name: "truncate-multibyte", input: []byte("héllo wörld"), max: 6, want: "héllo…"},
		{name: "truncate-one-char", input: []byte("abc"), max: 1, want: "…"},
		{name: "exact-fit-not-truncated", input: []byte("abcd"), max: 4, want: "abcd"},
		{name: "control-stripped-before-truncate", input: []byte("a\x00b\x00c\x00d"), max: 3, want: "ab…"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := artifacts.SanitizeSnippet(tc.input, tc.max)
			require.Equal(t, tc.want, got)
			if tc.max <= 0 {
				require.Empty(t, got)
			} else {
				require.LessOrEqual(t, len([]rune(got)), tc.max)
			}
			require.True(t, utf8.ValidString(got))
		})
	}
}

func TestDeleteIfUnreferencedForEvidencePurgeEmptyCaptureChecksContentHashRegistry(t *testing.T) {
	ctx := context.Background()
	records := newRecordsStore(t)
	dir := filepath.Join(t.TempDir(), "artifacts")
	s := &artifacts.Store{Records: records, Dir: dir}
	rec, err := s.Put(ctx, "run-1", "test", domain.ArtifactGenerated, "text/plain", []byte("hash-referenced-file"))
	require.NoError(t, err)
	_, err = records.DB().ExecContext(ctx, `INSERT INTO llm_calls (id, kind, request_artifact_id, created_at)
		VALUES ('llm-hash-ref','chat',?,'2026-12-20T00:00:00.000000000Z')`, rec.SHA256)
	require.NoError(t, err)

	deleted, err := s.DeleteIfUnreferencedForEvidencePurge(ctx, rec.ID, "")
	require.NoError(t, err)
	require.True(t, deleted)
	_, err = records.GetArtifact(ctx, rec.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr := os.Stat(rec.Path)
	require.NoError(t, statErr, "empty captureID purge path must preserve file referenced by content-hash registry entry")

	// Without the external content-hash reference, the same path removes the file.
	_, err = records.DB().ExecContext(ctx, `DELETE FROM llm_calls WHERE id='llm-hash-ref'`)
	require.NoError(t, err)
	rec2, err := s.Put(ctx, "run-1", "test", domain.ArtifactGenerated, "text/plain", []byte("unreferenced-file"))
	require.NoError(t, err)
	deleted, err = s.DeleteIfUnreferencedForEvidencePurge(ctx, rec2.ID, "")
	require.NoError(t, err)
	require.True(t, deleted)
	_, statErr = os.Stat(rec2.Path)
	require.True(t, os.IsNotExist(statErr))
}
