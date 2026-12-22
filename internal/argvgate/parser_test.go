package argvgate

import (
	"errors"
	"strings"
	"testing"
)

func mustParse(t *testing.T, input string) Command {
	t.Helper()
	cmd, err := Parse(input, DefaultParseOptions())
	if err != nil {
		t.Fatalf("Parse(%q) unexpected error: %v", input, err)
	}
	return cmd
}

func requireParseKind(t *testing.T, input string, want ErrorKind) {
	t.Helper()
	_, err := Parse(input, DefaultParseOptions())
	if err == nil {
		t.Fatalf("Parse(%q) succeeded, want error kind %q", input, want)
	}
	if !errors.Is(err, ErrParse) {
		t.Fatalf("Parse(%q) error %v does not wrap ErrParse", input, err)
	}
	var pe *ParseError
	if !errors.As(err, &pe) {
		t.Fatalf("Parse(%q) error %T is not *ParseError: %v", input, err, err)
	}
	if pe.Kind != want {
		t.Fatalf("Parse(%q) error kind = %q, want %q (err: %v)", input, pe.Kind, want, err)
	}
	if strings.Contains(err.Error(), "TOP-SECRET") {
		t.Fatalf("Parse error leaked input secret: %v", err)
	}
}

func TestParseSimpleCommandsAndQuoting(t *testing.T) {
	cases := []struct {
		name  string
		input string
		argv  []string
	}{
		{name: "simple", input: "curl -s https://example.com", argv: []string{"curl", "-s", "https://example.com"}},
		{name: "single quoted space", input: "curl 'https://example.com/a b'", argv: []string{"curl", "https://example.com/a b"}},
		{name: "double quoted query", input: `curl "https://example.com/?a=1&b=2"`, argv: []string{"curl", "https://example.com/?a=1&b=2"}},
		{name: "single quoted metacharacters", input: `curl 'https://example.com/?a=1&b=2#frag;x|y<z>w*[?]~'`, argv: []string{"curl", "https://example.com/?a=1&b=2#frag;x|y<z>w*[?]~"}},
		{name: "double quote escapes", input: `curl "a\"b\\c"`, argv: []string{"curl", `a"b\c`}},
		{name: "empty args", input: `curl "" '' x`, argv: []string{"curl", "", "", "x"}},
		{name: "adjacent quoting", input: `curl foo"bar"'baz'`, argv: []string{"curl", "foobarbaz"}},
		{name: "keyword as argument", input: `curl 'if'`, argv: []string{"curl", "if"}},
		{name: "placeholder quoted", input: `curl -H "X: {{PWNIX_CRED_USER}}" https://example.com`, argv: []string{"curl", "-H", "X: {{PWNIX_CRED_USER}}", "https://example.com"}},
		{name: "placeholder unquoted", input: `curl {{PWNIX_CRED_USER}}`, argv: []string{"curl", "{{PWNIX_CRED_USER}}"}},
		{name: "multiple spaces", input: "  curl    -s   https://example.com  ", argv: []string{"curl", "-s", "https://example.com"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := mustParse(t, tc.input)
			if cmd.Kind != NodeSimple {
				t.Fatalf("Kind = %q, want %q", cmd.Kind, NodeSimple)
			}
			if len(cmd.Segments) != 1 {
				t.Fatalf("segments = %d, want 1", len(cmd.Segments))
			}
			got := cmd.Segments[0].Argv
			if len(got) != len(tc.argv) {
				t.Fatalf("argv = %#v, want %#v", got, tc.argv)
			}
			for i := range got {
				if got[i] != tc.argv[i] {
					t.Fatalf("argv[%d] = %q, want %q (all: %#v)", i, got[i], tc.argv[i], got)
				}
			}
		})
	}
}

func TestParseEnvAssignments(t *testing.T) {
	cmd := mustParse(t, "LC_ALL=C LANG=C curl -s https://example.com")
	seg := cmd.Segments[0]
	if len(seg.Env) != 2 {
		t.Fatalf("env = %#v, want 2 assignments", seg.Env)
	}
	if seg.Env[0] != (EnvAssignment{Name: "LC_ALL", Value: "C"}) {
		t.Fatalf("env[0] = %#v", seg.Env[0])
	}
	if seg.Env[1] != (EnvAssignment{Name: "LANG", Value: "C"}) {
		t.Fatalf("env[1] = %#v", seg.Env[1])
	}
	if len(seg.Argv) != 3 || seg.Argv[0] != "curl" {
		t.Fatalf("argv = %#v", seg.Argv)
	}

	// Assignment after the command is an ordinary argument, not env.
	cmd = mustParse(t, "curl X=1")
	if len(cmd.Segments[0].Env) != 0 {
		t.Fatalf("env after command parsed as env: %#v", cmd.Segments[0].Env)
	}
	if len(cmd.Segments[0].Argv) != 2 || cmd.Segments[0].Argv[1] != "X=1" {
		t.Fatalf("argv = %#v", cmd.Segments[0].Argv)
	}

	// Empty value is parsed; validation is deferred to rules/Gate.
	cmd = mustParse(t, "LC_ALL= curl x")
	if len(cmd.Segments[0].Env) != 1 || cmd.Segments[0].Env[0].Value != "" {
		t.Fatalf("env = %#v", cmd.Segments[0].Env)
	}
}

func TestParseOperatorsAndRedirects(t *testing.T) {
	pipeline := mustParse(t, "curl -s https://a.test | openssl x509 -noout")
	if pipeline.Kind != NodePipeline {
		t.Fatalf("pipeline Kind = %q", pipeline.Kind)
	}
	if len(pipeline.Segments) != 2 || len(pipeline.Ops) != 1 || pipeline.Ops[0] != OpPipe {
		t.Fatalf("pipeline = %#v", pipeline)
	}

	seq := mustParse(t, "curl https://a.test; curl https://b.test && curl https://c.test || curl https://d.test")
	if seq.Kind != NodeSequence {
		t.Fatalf("sequence Kind = %q", seq.Kind)
	}
	if len(seq.Segments) != 4 {
		t.Fatalf("segments = %d, want 4", len(seq.Segments))
	}
	wantOps := []Operator{OpSeq, OpAnd, OpOr}
	if len(seq.Ops) != len(wantOps) {
		t.Fatalf("ops = %#v", seq.Ops)
	}
	for i := range wantOps {
		if seq.Ops[i] != wantOps[i] {
			t.Fatalf("ops[%d] = %q, want %q", i, seq.Ops[i], wantOps[i])
		}
	}

	mixed := mustParse(t, "curl https://a.test | openssl x509 -noout && curl https://b.test")
	if mixed.Kind != NodeSequence {
		t.Fatalf("mixed Kind = %q", mixed.Kind)
	}
	if len(mixed.Ops) != 2 || mixed.Ops[0] != OpPipe || mixed.Ops[1] != OpAnd {
		t.Fatalf("mixed ops = %#v", mixed.Ops)
	}

	redir := mustParse(t, "curl -s https://example.com > /work/out/body.txt")
	if len(redir.Redirects) != 1 {
		t.Fatalf("redirects = %#v", redir.Redirects)
	}
	want := Redirect{Fd: 1, Op: ">", Target: "/work/out/body.txt"}
	if redir.Redirects[0] != want {
		t.Fatalf("redirect = %#v, want %#v", redir.Redirects[0], want)
	}
	if len(redir.Segments[0].Redirects) != 1 || redir.Segments[0].Redirects[0] != want {
		t.Fatalf("segment redirects = %#v", redir.Segments[0].Redirects)
	}

	appendRedir := mustParse(t, "curl -s https://example.com >> /dev/null")
	if len(appendRedir.Redirects) != 1 || appendRedir.Redirects[0].Op != ">>" || appendRedir.Redirects[0].Target != "/dev/null" {
		t.Fatalf("append redirect = %#v", appendRedir.Redirects)
	}

	quotedTarget := mustParse(t, `curl -s https://example.com > "/work/out/a b"`)
	if len(quotedTarget.Redirects) != 1 || quotedTarget.Redirects[0].Target != "/work/out/a b" {
		t.Fatalf("quoted redirect = %#v", quotedTarget.Redirects)
	}

	// Redirects are per-segment and aggregate in order.
	multi := mustParse(t, "curl -s https://a.test > /work/out/a; curl -s https://b.test >> /work/out/b")
	if len(multi.Segments[0].Redirects) != 1 || len(multi.Segments[1].Redirects) != 1 {
		t.Fatalf("multi redirects = %#v", multi.Segments)
	}
	if len(multi.Redirects) != 2 || multi.Redirects[0].Target != "/work/out/a" || multi.Redirects[1].Target != "/work/out/b" {
		t.Fatalf("aggregate redirects = %#v", multi.Redirects)
	}
}

func TestParseRejectsUnsupportedSyntax(t *testing.T) {
	cases := []struct {
		name  string
		input string
		kind  ErrorKind
	}{
		{"empty", "", ErrorEmpty},
		{"whitespace only", "   ", ErrorEmpty},
		{"nul", "curl\x00x", ErrorControl},
		{"tab", "curl\tx", ErrorControl},
		{"newline", "curl\nx", ErrorControl},
		{"cr", "curl\rx", ErrorControl},
		{"crlf quoted", "curl \"a\r\nb\"", ErrorControl},
		{"vertical tab", "curl\vx", ErrorControl},
		{"form feed", "curl\fx", ErrorControl},
		{"del", "curl\x7fx", ErrorControl},
		{"c1 control", "curl\u0085x", ErrorControl},
		{"zero width space", "curl\u200bx", ErrorUnicode},
		{"bidi override", "curl\u202ex", ErrorUnicode},
		{"bom", "curl\ufeffx", ErrorUnicode},
		{"unicode space", "curl\u00a0x", ErrorUnicode},
		{"line separator", "curl\u2028x", ErrorUnicode},
		{"invalid utf8", "curl \xff", ErrorUnicode},
		{"command substitution", "curl $(id)", ErrorExpansion},
		{"backtick", "curl `id`", ErrorExpansion},
		{"backtick single quoted", "curl '`id`'", ErrorExpansion},
		{"parameter expansion", "curl $HOME", ErrorExpansion},
		{"braced expansion", "curl ${HOME}", ErrorExpansion},
		{"arithmetic expansion", "curl $((1+1))", ErrorExpansion},
		{"dollar single quoted", "curl 'x$y'", ErrorExpansion},
		{"process substitution in", "curl <(id)", ErrorUnsupported},
		{"process substitution out", "curl >(id)", ErrorUnsupported},
		{"subshell", "curl (id)", ErrorUnsupported},
		{"brace group", "curl { id; }", ErrorUnsupported},
		{"brace expansion", "curl {a,b}", ErrorUnsupported},
		{"heredoc", "curl <<EOF", ErrorRedirect},
		{"herestring", "curl <<< x", ErrorRedirect},
		{"input redirect", "curl < /work/input/x", ErrorRedirect},
		{"background amp", "curl x &", ErrorUnsupported},
		{"glob star", "curl *", ErrorUnsupported},
		{"glob question", "curl ?", ErrorUnsupported},
		{"glob bracket", "curl [a]", ErrorUnsupported},
		{"tilde", "curl ~/x", ErrorUnsupported},
		{"history bang", "curl !x", ErrorUnsupported},
		{"history bang quoted", "curl \"!x\"", ErrorUnsupported},
		{"comment", "curl x # comment", ErrorUnsupported},
		{"line continuation", "curl \\\nx", ErrorUnsupported},
		{"backslash unquoted", "curl a\\ b", ErrorUnsupported},
		{"unknown double quote escape", `curl "a\xb"`, ErrorQuote},
		{"unterminated single quote", "curl 'abc", ErrorQuote},
		{"unterminated double quote", `curl "abc`, ErrorQuote},
		{"trailing backslash in double quote", `curl "abc\`, ErrorQuote},
		{"keyword if", "if true; then curl x; fi", ErrorKeyword},
		{"keyword for", "for x in a; do curl x; done", ErrorKeyword},
		{"keyword while", "while true; do curl x; done", ErrorKeyword},
		{"keyword until", "until false; do curl x; done", ErrorKeyword},
		{"keyword case", "case x in esac", ErrorKeyword},
		{"keyword function", "function f", ErrorKeyword},
		{"keyword select", "select x in a; do curl x; done", ErrorKeyword},
		{"keyword time", "time curl x", ErrorKeyword},
		{"keyword coproc", "coproc curl x", ErrorKeyword},
		{"keyword then", "then curl x", ErrorKeyword},
		{"keyword else", "else curl x", ErrorKeyword},
		{"keyword fi", "fi", ErrorKeyword},
		{"keyword do", "do curl x", ErrorKeyword},
		{"keyword done", "done", ErrorKeyword},
		{"keyword in", "in x", ErrorKeyword},
		{"bash c", "bash -c 'id'", ErrorUnsupported},
		{"sh c", "sh -c id", ErrorUnsupported},
		{"dash c", "dash -c id", ErrorUnsupported},
		{"eval", "eval id", ErrorUnsupported},
		{"exec", "exec id", ErrorUnsupported},
		{"source", "source /work/input/x", ErrorUnsupported},
		{"sudo", "sudo id", ErrorUnsupported},
		{"env command", "env curl x", ErrorUnsupported},
		{"xargs command", "xargs curl", ErrorUnsupported},
		{"fd redirect stdout", "curl 1> /work/out/x", ErrorRedirect},
		{"fd redirect stderr", "curl 2> /work/out/x", ErrorRedirect},
		{"fd redirect stderr attached", "curl 2>/work/out/x", ErrorRedirect},
		{"fd redirect dup", "curl 2>&1", ErrorRedirect},
		{"redirect both", "curl &> /work/out/x", ErrorRedirect},
		{"redirect clobber", "curl >| /work/out/x", ErrorRedirect},
		{"redirect missing target", "curl >", ErrorRedirect},
		{"redirect target operator", "curl > ; id", ErrorRedirect},
		{"redirect append missing target", "curl >>", ErrorRedirect},
		{"multiple redirects", "curl > /work/out/a > /work/out/b", ErrorRedirect},
		{"leading pipe", "| curl", ErrorSyntax},
		{"trailing pipe", "curl |", ErrorSyntax},
		{"empty pipeline segment", "curl | | openssl", ErrorSyntax},
		{"trailing and", "curl &&", ErrorSyntax},
		{"double semicolon", "curl ;; id", ErrorSyntax},
		{"pipe amp", "curl |& openssl", ErrorSyntax},
		{"triple pipe", "curl ||| id", ErrorSyntax},
		{"single pipe background", "curl |&", ErrorSyntax},
		{"leading semicolon", "; curl", ErrorSyntax},
		{"empty command between seq", "curl ; ; id", ErrorSyntax},
		{"invalid env name", "1FOO=bar curl x", ErrorEnv},
		{"invalid env name dash", "FOO-BAR=1 curl x", ErrorEnv},
		{"empty command name", "'' x", ErrorSyntax},
		{"double dash rejected later not parser", "curl -- x", ""},
		{"placeholder unknown brace", "curl {{NOPE}}", ErrorUnsupported},
	}
	for _, tc := range cases {
		if tc.kind == "" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			requireParseKind(t, tc.input, tc.kind)
		})
	}
}

func TestParseLimits(t *testing.T) {
	opts := ParseOptions{MaxCommandBytes: 32, MaxSegments: 2, MaxArgv: 3, MaxArgLen: 8}
	if _, err := Parse("curl -s https://example.com", opts); err == nil {
		t.Fatal("expected command byte limit error")
	} else if pe, ok := err.(*ParseError); !ok || pe.Kind != ErrorLimit {
		t.Fatalf("expected limit error, got %v", err)
	}
	opts = ParseOptions{MaxCommandBytes: 256, MaxSegments: 2, MaxArgv: 3, MaxArgLen: 64}
	if _, err := Parse("curl a; curl b; curl c", opts); err == nil {
		t.Fatal("expected segment limit error")
	} else if pe, ok := err.(*ParseError); !ok || pe.Kind != ErrorLimit {
		t.Fatalf("expected limit error, got %v", err)
	}
	if _, err := Parse("curl a b c", ParseOptions{MaxCommandBytes: 256, MaxSegments: 4, MaxArgv: 3, MaxArgLen: 64}); err == nil {
		t.Fatal("expected argv limit error")
	} else if pe, ok := err.(*ParseError); !ok || pe.Kind != ErrorLimit {
		t.Fatalf("expected limit error, got %v", err)
	}
	if _, err := Parse("curl abcdefghij", ParseOptions{MaxCommandBytes: 256, MaxSegments: 4, MaxArgv: 4, MaxArgLen: 8}); err == nil {
		t.Fatal("expected arg length limit error")
	} else if pe, ok := err.(*ParseError); !ok || pe.Kind != ErrorLimit {
		t.Fatalf("expected limit error, got %v", err)
	}
	if _, err := Parse("curl x", ParseOptions{MaxCommandBytes: 256, MaxSegments: -1, MaxArgv: 4, MaxArgLen: 8}); err == nil {
		t.Fatal("expected negative option error")
	}
}
