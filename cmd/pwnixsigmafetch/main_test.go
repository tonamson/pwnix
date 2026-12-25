package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const winRule = `title: PowerShell Encoded Command
id: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: \powershell.exe
  condition: selection
tags:
  - attack.t1059.001
license: DRL-1.1
`

const netRule = `title: Service Scanning
id: bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb
level: medium
logsource:
  product: network
  category: firewall
detection:
  selection:
    action: denied
  condition: selection
tags:
  - attack.t1046
license: DRL-1.1
`

type tarEntry struct {
	name    string
	body    string
	symlink bool
}

func buildArchive(t *testing.T, entries []tarEntry) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body))}
		if e.symlink {
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = "/etc/passwd"
			hdr.Size = 0
		} else {
			hdr.Typeflag = tar.TypeReg
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if !e.symlink {
			_, err := tw.Write([]byte(e.body))
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func writeArchive(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sigma.tar.gz")
	require.NoError(t, os.WriteFile(p, data, 0o600))
	return p
}

func TestExtractSigmaArchiveAllowlistAndDigest(t *testing.T) {
	data, sha := buildArchive(t, []tarEntry{
		{name: "sigma-main/rules/windows/process_creation/ps.yml", body: winRule},
		{name: "sigma-main/rules/network/firewall/scan.yaml", body: netRule},
		{name: "sigma-main/rules/cloud/aws/other.yml", body: winRule}, // not allowlisted
		{name: "sigma-main/README.md", body: "# readme"},              // not yaml
	})
	archive := writeArchive(t, data)
	out := t.TempDir()

	n, err := extractSigmaArchive(archive, sha, out)
	require.NoError(t, err)
	require.Equal(t, 2, n) // only windows + network YAML
	files, _ := os.ReadDir(out)
	require.Len(t, files, 2)
}

func TestExtractSigmaArchiveRejectsUnpinned(t *testing.T) {
	data, _ := buildArchive(t, []tarEntry{{name: "sigma/rules/windows/a.yml", body: winRule}})
	_, err := extractSigmaArchive(writeArchive(t, data), "", t.TempDir())
	require.Error(t, err)
	require.Contains(t, err.Error(), "unpinned")
}

func TestExtractSigmaArchiveDigestMismatch(t *testing.T) {
	data, _ := buildArchive(t, []tarEntry{{name: "sigma/rules/windows/a.yml", body: winRule}})
	bad := "0000000000000000000000000000000000000000000000000000000000000000"
	out := t.TempDir()
	_, err := extractSigmaArchive(writeArchive(t, data), bad, out)
	require.Error(t, err)
	require.Contains(t, err.Error(), "mismatch")

	// On digest mismatch, nothing is promoted: outDir is left empty so a later
	// --ingest cannot pick up unpinned files.
	entries, rerr := os.ReadDir(out)
	require.NoError(t, rerr)
	require.Empty(t, entries)
}

func TestExtractSigmaArchiveRejectsSymlink(t *testing.T) {
	data, sha := buildArchive(t, []tarEntry{
		{name: "sigma/rules/windows/evil.yml", symlink: true},
	})
	_, err := extractSigmaArchive(writeArchive(t, data), sha, t.TempDir())
	require.Error(t, err)
	require.Contains(t, err.Error(), "link entry")
}

func TestRunExtractAndIngest(t *testing.T) {
	data, sha := buildArchive(t, []tarEntry{
		{name: "sigma-main/rules/windows/process_creation/ps.yml", body: winRule},
		{name: "sigma-main/rules/network/firewall/scan.yaml", body: netRule},
	})
	archive := writeArchive(t, data)
	out := filepath.Join(t.TempDir(), "packs")
	require.NoError(t, os.MkdirAll(out, 0o755))
	dataDir := t.TempDir()

	t.Setenv("PWNIX_SIGMA_ARCHIVE_SHA256", sha)
	var stdout, stderr bytes.Buffer
	code := run([]string{"--out", out, "--archive", archive, "--data-dir", dataDir, "--ingest"}, &stdout, &stderr)
	require.Equal(t, 0, code, "stderr: %s", stderr.String())
	require.Contains(t, stdout.String(), "created=2")
	require.FileExists(t, filepath.Join(out, "sigma-ingest-manifest.json"))
}

func TestRunRequiresOut(t *testing.T) {
	t.Setenv("PWNIX_SIGMA_PACKS_DIR", "")
	var stdout, stderr bytes.Buffer
	code := run([]string{}, &stdout, &stderr)
	require.Equal(t, 2, code)
	require.Contains(t, stderr.String(), "--out")
}

func TestRunRejectsRelativeOut(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--out", "relative/dir"}, &stdout, &stderr)
	require.Equal(t, 2, code)
	require.Contains(t, stderr.String(), "absolute")
}
