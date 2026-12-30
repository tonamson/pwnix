// Command pwnixreport renders a findings-only, printable HTML catalogue from a
// report document JSON (as produced by the rtd report export in "json"
// format). It is offline and stateless: it never touches the running stack,
// the database or the engine. Convert the HTML to PDF with
// scripts/pwnix-report-pdf.sh (headless Chrome print-to-PDF).
//
// Usage:
//
//	pwnixreport -in report.json -out findings.html -lang vi
//	cat report.json | pwnixreport > findings.html
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"pwnix/internal/report"
)

func main() {
	in := flag.String("in", "", "report document JSON path (default: stdin)")
	out := flag.String("out", "", "output HTML path (default: stdout)")
	lang := flag.String("lang", "vi", "report language: vi|en")
	flag.Parse()

	if err := run(*in, *out, *lang); err != nil {
		fmt.Fprintln(os.Stderr, "pwnixreport:", err)
		os.Exit(1)
	}
}

func run(in, out, lang string) error {
	var raw []byte
	var err error
	if in == "" || in == "-" {
		raw, err = io.ReadAll(os.Stdin)
	} else {
		raw, err = os.ReadFile(in)
	}
	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}

	var doc report.Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parse report json: %w", err)
	}

	html, err := report.RenderFindingsHTML(&doc, lang)
	if err != nil {
		return fmt.Errorf("render: %w", err)
	}

	if out == "" || out == "-" {
		_, err = os.Stdout.Write(html)
		return err
	}
	if err := os.WriteFile(out, html, 0o644); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	fmt.Fprintf(os.Stderr, "pwnixreport: wrote %s (%d bytes)\n", out, len(html))
	return nil
}
