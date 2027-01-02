// Command regen-iap-context rewrites internal/sandbox/iapbuild/context.tar.gz
// from the IAP lazy-build closure roots, deterministically: sorted entries,
// uid/gid 0, zero mtime, gzip header mtime 0, no _test.go files. Run it after
// touching any file in the closure (internal/store migrations, internal/agents,
// internal/domain, …) so TestIAPDockerfileSyncPinsAndLabels stays green.
//
//	go run ./tools/regen-iap-context
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var roots = []string{
	"internal/agents", "internal/approval", "internal/artifacts", "internal/domain",
	"internal/evidence", "internal/gateway", "internal/iaplab", "internal/l3policy",
	"internal/platform", "internal/policy", "internal/providers", "internal/rtnet",
	"internal/scope", "internal/secrets", "internal/store", "internal/vault", "internal/verify",
}

var extraFiles = []string{"go.mod", "go.sum", "docker/lab-iap/main.go", "docker/lab-iap/seed.sql"}

const outPath = "internal/sandbox/iapbuild/context.tar.gz"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "regen-iap-context:", err)
		os.Exit(1)
	}
}

func run() error {
	var names []string
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			names = append(names, filepath.ToSlash(p))
			return nil
		})
		if err != nil {
			return err
		}
	}
	names = append(names, extraFiles...)
	sort.Strings(names)

	var raw bytes.Buffer
	gz, err := gzip.NewWriterLevel(&raw, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
			Format:   tar.FormatGNU,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(outPath, raw.Bytes(), 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s with %d entries\n", outPath, len(names))
	return nil
}
