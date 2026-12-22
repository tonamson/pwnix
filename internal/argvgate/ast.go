// Package argvgate implements a strict, fail-closed shell-like command parser,
// closed command rule registry, and approval-bound execution plan for the
// optional gated_bash tool. It never invokes a shell and never performs any
// expansion, globbing, or variable substitution.
package argvgate

import (
	"errors"
	"fmt"
)

// ToolName is the manifest/tool name gated by this package.
const ToolName = "gated_bash"

// NodeKind identifies the top-level shape of a parsed command.
type NodeKind string

const (
	NodeSimple   NodeKind = "simple"
	NodePipeline NodeKind = "pipeline"
	NodeSequence NodeKind = "sequence"
	NodeRedirect NodeKind = "redirect"
)

// Operator is a shell control operator supported by the strict grammar.
type Operator string

const (
	OpPipe Operator = "|"
	OpSeq  Operator = ";"
	OpAnd  Operator = "&&"
	OpOr   Operator = "||"
)

// EnvAssignment is one leading NAME=VALUE assignment. Values are literal; no
// expansion is ever performed and the rule validator allowlists names/values.
type EnvAssignment struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Redirect is one output redirect. Only stdout (Fd 1) with ">" or ">>" is
// representable; target validation is performed by rule redirect policy.
type Redirect struct {
	Fd     int    `json:"fd"`
	Op     string `json:"op"`
	Target string `json:"target"`
}

// Segment is one simple command: literal argv, leading env assignments, and
// any per-segment output redirects.
type Segment struct {
	Argv      []string        `json:"argv"`
	Env       []EnvAssignment `json:"env"`
	Redirects []Redirect      `json:"redirects"`
}

// Command is a flat sequence/pipeline of simple segments. Ops has length
// len(Segments)-1 for pipelines/sequences and is empty for a simple command.
// Consecutive "|" operators group tighter than ";", "&&", "||" per shell
// precedence; the flat representation preserves source order exactly.
type Command struct {
	Kind      NodeKind   `json:"kind"`
	Segments  []Segment  `json:"segments"`
	Ops       []Operator `json:"ops"`
	Redirects []Redirect `json:"redirects"`
}

// ParseOptions bounds parser resource usage. Zero values use the defaults from
// DefaultParseOptions; negative values are rejected.
type ParseOptions struct {
	MaxCommandBytes int
	MaxSegments     int
	MaxArgv         int
	MaxArgLen       int
}

// DefaultParseOptions returns conservative parser bounds matching the
// gated_bash manifest command limit (2048 bytes) and small argv/segment caps.
func DefaultParseOptions() ParseOptions {
	return ParseOptions{
		MaxCommandBytes: 2048,
		MaxSegments:     8,
		MaxArgv:         64,
		MaxArgLen:       2048,
	}
}

// ErrorKind classifies fail-closed parser errors.
type ErrorKind string

const (
	ErrorSyntax      ErrorKind = "syntax"
	ErrorUnsupported ErrorKind = "unsupported"
	ErrorExpansion   ErrorKind = "expansion"
	ErrorControl     ErrorKind = "control"
	ErrorUnicode     ErrorKind = "unicode"
	ErrorQuote       ErrorKind = "quote"
	ErrorRedirect    ErrorKind = "redirect"
	ErrorLimit       ErrorKind = "limit"
	ErrorKeyword     ErrorKind = "keyword"
	ErrorEnv         ErrorKind = "env"
	ErrorEmpty       ErrorKind = "empty"
)

// ErrParse is wrapped by every parser error.
var ErrParse = errors.New("argvgate: parse error")

// ParseError is a typed fail-closed parse error. It never includes the full
// input command, only a byte offset and a safe reason string.
type ParseError struct {
	Kind   ErrorKind
	Offset int
	Reason string
}

func (e *ParseError) Error() string {
	if e == nil {
		return "argvgate: parse error"
	}
	if e.Offset > 0 {
		return fmt.Sprintf("argvgate: parse error at byte %d (%s): %s", e.Offset, e.Kind, e.Reason)
	}
	return fmt.Sprintf("argvgate: parse error (%s): %s", e.Kind, e.Reason)
}

// Unwrap supports errors.Is(err, ErrParse).
func (e *ParseError) Unwrap() error { return ErrParse }
