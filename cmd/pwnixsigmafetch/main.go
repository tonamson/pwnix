// Command pwnixsigmafetch extracts pinned SigmaHQ detection rules into the
// Sigma packs directory and, with --ingest, loads them into the knowledge base
// through the existing U2 offline pack store.
//
// Egress policy: this command performs no network fetch itself. The pinned
// SigmaHQ archive is fetched out of band through the operator's approved egress
// and passed with --archive; the command verifies it against
// PWNIX_SIGMA_ARCHIVE_SHA256 before extracting. Live fetch fails closed until an
// egress path is wired, so no direct, unpinned Internet download is introduced.
package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/curator"
	"pwnix/internal/detection"
	"pwnix/internal/playbooks"
	"pwnix/internal/store"
)

// maxArchiveBytes caps the archive and the number of extracted files to bound
// resource use on a malicious archive.
const (
	maxArchiveBytes = 256 << 20 // 256 MiB compressed+read cap
	maxFiles        = 50000
)

// sigmaRulePath matches an allowlisted SigmaHQ rule path (Windows/Linux/network
// YAML), ignoring the archive's top-level directory.
var sigmaRulePath = regexp.MustCompile(`(?:^|/)rules(?:-[a-z0-9]+)?/(?:windows|linux|network)/.+\.ya?ml$`)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pwnixsigmafetch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", strings.TrimSpace(os.Getenv("PWNIX_SIGMA_PACKS_DIR")), "Sigma packs output directory (default $PWNIX_SIGMA_PACKS_DIR)")
	archive := fs.String("archive", "", "path to a pre-fetched, SHA-256-pinned SigmaHQ archive (.tar.gz)")
	dataDir := fs.String("data-dir", strings.TrimSpace(os.Getenv("PWNIX_DATA_DIR")), "data directory holding rt.db (default $PWNIX_DATA_DIR)")
	ingest := fs.Bool("ingest", false, "ingest the extracted rules into the knowledge base")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if strings.TrimSpace(*out) == "" {
		fmt.Fprintln(stderr, "error: --out (or PWNIX_SIGMA_PACKS_DIR) is required")
		return 2
	}
	if !filepath.IsAbs(*out) {
		fmt.Fprintln(stderr, "error: --out must be an absolute path")
		return 2
	}

	if strings.TrimSpace(*archive) != "" {
		wantSHA := strings.ToLower(strings.TrimSpace(os.Getenv("PWNIX_SIGMA_ARCHIVE_SHA256")))
		n, err := extractSigmaArchive(*archive, wantSHA, *out)
		if err != nil {
			fmt.Fprintf(stderr, "error: extract archive: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "extracted %d sigma rule file(s) into %s\n", n, *out)
	} else if !hasYAML(*out) {
		fmt.Fprintln(stderr, "error: no --archive given and no rules found in --out; fetch the pinned SigmaHQ archive through the approved egress and pass it with --archive")
		return 1
	}

	if !*ingest {
		fmt.Fprintln(stdout, "fetch complete (ingest not requested)")
		return 0
	}

	if strings.TrimSpace(*dataDir) == "" {
		fmt.Fprintln(stderr, "error: --ingest requires --data-dir (or PWNIX_DATA_DIR)")
		return 2
	}
	res, err := ingestDir(context.Background(), *dataDir, *out)
	if err != nil {
		fmt.Fprintf(stderr, "error: ingest: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "ingested sigma rules: created=%d updated=%d skipped=%d packs=%d manifest=%s\n",
		res.Created, res.Updated, res.Skipped, res.Manifest.Packs, res.ManifestPath)
	return 0
}

// extractSigmaArchive verifies the archive digest, then safely extracts the
// allowlisted Sigma rule files into outDir. It rejects path traversal,
// symlinks, oversize entries and unpinned archives.
func extractSigmaArchive(archivePath, wantSHA, outDir string) (int, error) {
	if wantSHA == "" {
		return 0, errors.New("PWNIX_SIGMA_ARCHIVE_SHA256 is not set; refusing to extract an unpinned archive")
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	h := sha256.New()
	limited := io.LimitReader(f, maxArchiveBytes+1)
	tee := io.TeeReader(limited, h)
	gz, err := gzip.NewReader(tee)
	if err != nil {
		return 0, fmt.Errorf("gzip: %w", err)
	}
	defer gz.Close()

	// Extract into a temp dir first; promote into outDir only after the whole
	// archive digest verifies, so a mismatch never leaves unpinned files behind
	// for a later --ingest to pick up.
	parent := filepath.Dir(outDir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return 0, err
	}
	tmp, err := os.MkdirTemp(parent, ".sigmafetch-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(tmp)

	tr := tar.NewReader(gz)
	seen := map[string]bool{}
	var names []string
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("tar: %w", err)
		}
		if len(names) >= maxFiles {
			return 0, fmt.Errorf("archive exceeds %d files", maxFiles)
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return 0, fmt.Errorf("archive contains a link entry %q (refused)", hdr.Name)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := filepath.ToSlash(hdr.Name)
		if !sigmaRulePath.MatchString(name) {
			continue
		}
		if hdr.Size > detection.MaxSigmaBytes {
			return 0, fmt.Errorf("rule %q exceeds %d bytes", name, detection.MaxSigmaBytes)
		}
		// Flatten to a traversal-safe file name derived from the allowlisted path.
		dest, err := safeDest(tmp, name)
		if err != nil {
			return 0, err
		}
		data, err := io.ReadAll(io.LimitReader(tr, detection.MaxSigmaBytes+1))
		if err != nil {
			return 0, err
		}
		if int64(len(data)) > detection.MaxSigmaBytes {
			return 0, fmt.Errorf("rule %q exceeds %d bytes", name, detection.MaxSigmaBytes)
		}
		if err := os.WriteFile(dest, data, 0o600); err != nil {
			return 0, err
		}
		base := filepath.Base(dest)
		if !seen[base] {
			seen[base] = true
			names = append(names, base)
		}
	}

	// Drain any trailing bytes through the tee so the digest covers the whole
	// file, then verify before promoting anything.
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return 0, err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != wantSHA {
		return 0, fmt.Errorf("archive sha256 mismatch: got %s want %s", got, wantSHA)
	}

	// Digest verified: promote the extracted files into outDir.
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return 0, err
	}
	for _, base := range names {
		if err := os.Rename(filepath.Join(tmp, base), filepath.Join(outDir, base)); err != nil {
			return 0, fmt.Errorf("promote %s: %w", base, err)
		}
	}
	return len(names), nil
}

// safeDest maps an allowlisted archive path to a flat, traversal-safe file in
// outDir. The segment components are sanitized and joined with '__'.
func safeDest(outDir, name string) (string, error) {
	cleaned := filepath.ToSlash(filepath.Clean("/" + name))
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "" || strings.Contains(cleaned, "..") {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	flat := strings.ReplaceAll(cleaned, "/", "__")
	flat = sanitizeFileName(flat)
	dest := filepath.Join(outDir, flat)
	rel, err := filepath.Rel(outDir, dest)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", fmt.Errorf("unsafe destination for %q", name)
	}
	return dest, nil
}

func sanitizeFileName(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			return r
		default:
			return '_'
		}
	}, s)
}

func ingestDir(ctx context.Context, dataDir, outDir string) (detection.IngestResult, error) {
	dbPath := filepath.Join(dataDir, "rt.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return detection.IngestResult{}, fmt.Errorf("open store %s: %w", dbPath, err)
	}
	defer func() { _ = st.Close() }()

	o := &curator.OfflinePackStore{Store: st, Dir: outDir}
	meta := detection.PackMeta{
		PackID:      "sigmahq",
		Name:        "SigmaHQ detection rules",
		Version:     "1",
		License:     "Detection Rule License 1.1",
		LicenseNote: "SigmaHQ community rules, licensed under the Detection Rule License (DRL) 1.1",
		SourceURL:   strings.TrimSpace(os.Getenv("PWNIX_SIGMA_ARCHIVE_URL")),
		FetchedAt:   time.Now().UTC(),
	}
	return detection.IngestSigmaDir(ctx, o, outDir, meta, knownTechniques())
}

func knownTechniques() map[string]bool {
	ids := playbooks.VerifiedTechniqueIDs()
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

func hasYAML(dir string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".yml" || ext == ".yaml" {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}
