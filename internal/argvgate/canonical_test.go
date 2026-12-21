package argvgate

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestCanonicalizeDeterministicAndQuotingEquivalent(t *testing.T) {
	inputs := []string{
		"curl -s https://example.com",
		"curl    -s    https://example.com",
		`curl "-s" 'https://example.com'`,
		"curl -s 'https://example.com'",
	}
	var want []byte
	var wantSHA string
	for _, input := range inputs {
		cmd := mustParse(t, input)
		got, err := Canonicalize(cmd)
		if err != nil {
			t.Fatalf("Canonicalize(%q): %v", input, err)
		}
		if want == nil {
			want = got
			_, wantSHA, err = CanonicalSHA256(cmd)
			if err != nil {
				t.Fatalf("CanonicalSHA256: %v", err)
			}
			continue
		}
		if string(got) != string(want) {
			t.Fatalf("canonical bytes differ for %q:\n got %s\nwant %s", input, got, want)
		}
		_, gotSHA, err := CanonicalSHA256(cmd)
		if err != nil {
			t.Fatalf("CanonicalSHA256: %v", err)
		}
		if gotSHA != wantSHA {
			t.Fatalf("canonical hash differs for %q: %s vs %s", input, gotSHA, wantSHA)
		}
	}

	wantJSON := `{"kind":"simple","segments":[{"argv":["curl","-s","https://example.com"],"env":[],"redirects":[]}],"ops":[],"redirects":[]}`
	if string(want) != wantJSON {
		t.Fatalf("canonical JSON = %s, want %s", want, wantJSON)
	}
	sum := sha256.Sum256([]byte(wantJSON))
	if wantSHA != hex.EncodeToString(sum[:]) {
		t.Fatalf("canonical SHA = %s, want %x", wantSHA, sum)
	}
	if wantSHA != "68fe15284ff988b6ad4572bf5b248245be8f17a884b81430427e0ed3c640dbde" {
		t.Fatalf("unexpected canonical vector SHA: %s", wantSHA)
	}
}

func TestCanonicalizePipelineVectorAndSemanticDifferences(t *testing.T) {
	cmd := mustParse(t, "curl -s https://example.com | openssl x509 -noout")
	got, sha, err := CanonicalSHA256(cmd)
	if err != nil {
		t.Fatalf("CanonicalSHA256: %v", err)
	}
	wantJSON := `{"kind":"pipeline","segments":[{"argv":["curl","-s","https://example.com"],"env":[],"redirects":[]},{"argv":["openssl","x509","-noout"],"env":[],"redirects":[]}],"ops":["|"],"redirects":[]}`
	if string(got) != wantJSON {
		t.Fatalf("canonical JSON = %s, want %s", got, wantJSON)
	}
	if sha != "4f26a1ea6f4797c4452fce6090844991cfe7d8e3250f0f046503f51d26df2bc8" {
		t.Fatalf("unexpected pipeline SHA: %s", sha)
	}

	different := []struct {
		a, b string
	}{
		{"curl https://a.test; curl https://b.test", "curl https://b.test; curl https://a.test"},
		{"curl https://a.test && curl https://b.test", "curl https://a.test ; curl https://b.test"},
		{"curl https://a.test || curl https://b.test", "curl https://a.test && curl https://b.test"},
		{"curl https://example.com > /work/out/a", "curl https://example.com >> /work/out/a"},
		{"curl https://example.com > /work/out/a", "curl https://example.com > /work/out/b"},
		{"curl https://example.com", "curl -s https://example.com"},
		{"LC_ALL=C curl https://example.com", "LANG=C curl https://example.com"},
		{"LC_ALL=C LANG=C curl https://example.com", "LANG=C LC_ALL=C curl https://example.com"},
	}
	for _, tc := range different {
		a := mustParse(t, tc.a)
		b := mustParse(t, tc.b)
		ab, err := Canonicalize(a)
		if err != nil {
			t.Fatalf("Canonicalize(%q): %v", tc.a, err)
		}
		bb, err := Canonicalize(b)
		if err != nil {
			t.Fatalf("Canonicalize(%q): %v", tc.b, err)
		}
		if string(ab) == string(bb) {
			t.Fatalf("semantically different commands canonicalized identically:\n%s\n%s", ab, bb)
		}
	}
}

func TestCanonicalizeNormalizesNilSlicesAndValidatesAST(t *testing.T) {
	cmd := Command{
		Kind: NodeSimple,
		Segments: []Segment{{
			Argv: []string{"curl", "https://example.com"},
		}},
	}
	got, err := Canonicalize(cmd)
	if err != nil {
		t.Fatalf("Canonicalize nil slices: %v", err)
	}
	if strings.Contains(string(got), "null") {
		t.Fatalf("canonical JSON must normalize nil slices, got %s", got)
	}
	if !strings.Contains(string(got), `"env":[]`) || !strings.Contains(string(got), `"redirects":[]`) || !strings.Contains(string(got), `"ops":[]`) {
		t.Fatalf("canonical JSON missing empty arrays: %s", got)
	}

	// A simple command may supply redirects only at the top level.
	topOnly := Command{
		Kind:      NodeSimple,
		Segments:  []Segment{{Argv: []string{"curl", "https://example.com"}}},
		Redirects: []Redirect{{Fd: 1, Op: ">", Target: "/work/out/a"}},
	}
	fromTop, err := Canonicalize(topOnly)
	if err != nil {
		t.Fatalf("Canonicalize top-only redirect: %v", err)
	}
	parsed := mustParse(t, "curl https://example.com > /work/out/a")
	fromParse, err := Canonicalize(parsed)
	if err != nil {
		t.Fatalf("Canonicalize parsed: %v", err)
	}
	if string(fromTop) != string(fromParse) {
		t.Fatalf("top-only redirect canonicalization differs:\n%s\n%s", fromTop, fromParse)
	}

	bad := []Command{
		{},
		{Kind: NodeSimple, Segments: nil},
		{Kind: NodeSimple, Segments: []Segment{{}}},
		{Kind: NodeSimple, Segments: []Segment{{Argv: []string{""}}}},
		{Kind: NodePipeline, Segments: []Segment{{Argv: []string{"curl"}}}},
		{Kind: NodeSimple, Segments: []Segment{{Argv: []string{"curl"}}}, Ops: []Operator{OpPipe}},
		{Kind: NodeSimple, Segments: []Segment{{Argv: []string{"curl"}}, {Argv: []string{"openssl"}}}, Ops: []Operator{OpPipe}},
		{Kind: NodeSequence, Segments: []Segment{{Argv: []string{"curl"}}, {Argv: []string{"openssl"}}}, Ops: []Operator{OpPipe}},
		{Kind: NodeSimple, Segments: []Segment{{Argv: []string{"curl"}}}, Redirects: []Redirect{{Fd: 2, Op: ">", Target: "/dev/null"}}},
		{Kind: NodeSimple, Segments: []Segment{{Argv: []string{"curl"}}}, Redirects: []Redirect{{Fd: 1, Op: "<", Target: "/dev/null"}}},
		{Kind: NodeSimple, Segments: []Segment{{Argv: []string{"curl"}}}, Redirects: []Redirect{{Fd: 1, Op: ">", Target: ""}}},
		{Kind: NodeSimple, Segments: []Segment{{Argv: []string{"curl"}}, {Argv: []string{"openssl"}}}, Ops: []Operator{OpSeq}, Redirects: []Redirect{{Fd: 1, Op: ">", Target: "/dev/null"}}},
		{Kind: NodeSimple, Segments: []Segment{{Argv: []string{"curl"}, Env: []EnvAssignment{{Name: "", Value: "C"}}}}},
	}
	for i, c := range bad {
		if _, err := Canonicalize(c); err == nil {
			t.Fatalf("bad command #%d canonicalized without error: %#v", i, c)
		}
	}
}
