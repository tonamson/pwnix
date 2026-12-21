package argvgate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

type canonicalCommand struct {
	Kind      NodeKind           `json:"kind"`
	Segments  []canonicalSegment `json:"segments"`
	Ops       []Operator         `json:"ops"`
	Redirects []Redirect         `json:"redirects"`
}

type canonicalSegment struct {
	Argv      []string        `json:"argv"`
	Env       []EnvAssignment `json:"env"`
	Redirects []Redirect      `json:"redirects"`
}

func validRedirect(r Redirect) error {
	if r.Fd != 1 {
		return fmt.Errorf("redirect fd %d is not supported", r.Fd)
	}
	if r.Op != ">" && r.Op != ">>" {
		return fmt.Errorf("redirect operator %q is not supported", r.Op)
	}
	if r.Target == "" {
		return fmt.Errorf("redirect target is empty")
	}
	return nil
}

func redirectsEqual(a, b []Redirect) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func computeCommandKind(segments []Segment, ops []Operator) NodeKind {
	if len(segments) <= 1 {
		return NodeSimple
	}
	for _, op := range ops {
		if op != OpPipe {
			return NodeSequence
		}
	}
	return NodePipeline
}

// Canonicalize validates AST consistency and returns deterministic canonical
// JSON bytes. Nil and empty slices encode identically as [].
func Canonicalize(cmd Command) ([]byte, error) {
	if len(cmd.Segments) == 0 {
		return nil, fmt.Errorf("argvgate: canonicalize: command has no segments")
	}
	if len(cmd.Ops) != 0 && len(cmd.Ops) != len(cmd.Segments)-1 {
		return nil, fmt.Errorf("argvgate: canonicalize: operator count does not match segments")
	}
	if len(cmd.Segments) == 1 && len(cmd.Ops) != 0 {
		return nil, fmt.Errorf("argvgate: canonicalize: simple command must not have operators")
	}
	if len(cmd.Segments) > 1 && len(cmd.Ops) != len(cmd.Segments)-1 {
		return nil, fmt.Errorf("argvgate: canonicalize: missing operators")
	}
	for _, op := range cmd.Ops {
		switch op {
		case OpPipe, OpSeq, OpAnd, OpOr:
		default:
			return nil, fmt.Errorf("argvgate: canonicalize: unsupported operator %q", op)
		}
	}
	wantKind := computeCommandKind(cmd.Segments, cmd.Ops)
	if cmd.Kind != wantKind {
		return nil, fmt.Errorf("argvgate: canonicalize: kind %q does not match structure (want %q)", cmd.Kind, wantKind)
	}

	out := canonicalCommand{
		Kind:      wantKind,
		Segments:  make([]canonicalSegment, 0, len(cmd.Segments)),
		Ops:       make([]Operator, 0, len(cmd.Ops)),
		Redirects: make([]Redirect, 0, len(cmd.Redirects)),
	}
	seenRedirectTargets := map[string]bool{}
	var flattened []Redirect
	for si, seg := range cmd.Segments {
		if len(seg.Argv) == 0 {
			return nil, fmt.Errorf("argvgate: canonicalize: segment %d has empty argv", si)
		}
		if seg.Argv[0] == "" {
			return nil, fmt.Errorf("argvgate: canonicalize: segment %d has empty command name", si)
		}
		env := make([]EnvAssignment, 0, len(seg.Env))
		for _, e := range seg.Env {
			if !isValidEnvName(e.Name) {
				return nil, fmt.Errorf("argvgate: canonicalize: segment %d has invalid env name", si)
			}
			env = append(env, e)
		}
		segRedirs := append([]Redirect(nil), seg.Redirects...)
		if len(cmd.Segments) == 1 && len(segRedirs) == 0 && len(cmd.Redirects) > 0 {
			segRedirs = append([]Redirect(nil), cmd.Redirects...)
		}
		redirs := make([]Redirect, 0, len(segRedirs))
		for _, r := range segRedirs {
			if err := validRedirect(r); err != nil {
				return nil, fmt.Errorf("argvgate: canonicalize: segment %d: %w", si, err)
			}
			if seenRedirectTargets[r.Target] {
				return nil, fmt.Errorf("argvgate: canonicalize: duplicate redirect target %q", r.Target)
			}
			seenRedirectTargets[r.Target] = true
			redirs = append(redirs, r)
			flattened = append(flattened, r)
		}
		argv := append([]string(nil), seg.Argv...)
		out.Segments = append(out.Segments, canonicalSegment{
			Argv:      argv,
			Env:       env,
			Redirects: redirs,
		})
	}
	out.Ops = append(out.Ops, cmd.Ops...)
	if len(cmd.Redirects) > 0 && !redirectsEqual(cmd.Redirects, flattened) {
		return nil, fmt.Errorf("argvgate: canonicalize: top-level redirects do not match segment redirects")
	}
	for _, r := range flattened {
		out.Redirects = append(out.Redirects, r)
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return nil, fmt.Errorf("argvgate: canonicalize: encode: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// CanonicalSHA256 returns canonical JSON bytes and their lowercase hex SHA-256.
func CanonicalSHA256(cmd Command) ([]byte, string, error) {
	canonical, err := Canonicalize(cmd)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(canonical)
	return canonical, hex.EncodeToString(sum[:]), nil
}

// SHA256Hex returns the lowercase hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
