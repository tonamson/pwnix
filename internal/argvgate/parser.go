package argvgate

import "strings"

var shellKeywords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "fi": true,
	"for": true, "while": true, "until": true, "do": true, "done": true,
	"case": true, "esac": true, "function": true, "select": true,
	"time": true, "coproc": true, "in": true, "[[": true, "]]": true,
}

var deniedParserCommands = map[string]bool{
	"bash": true, "sh": true, "dash": true, "zsh": true, "ksh": true,
	"csh": true, "tcsh": true, "fish": true, "ash": true, "busybox": true,
	"eval": true, "exec": true, "source": true, ".": true, "command": true,
	"builtin": true, "export": true, "unset": true, "alias": true, "cd": true,
	"set": true, "shopt": true, "trap": true, "umask": true, "declare": true,
	"typeset": true, "read": true, "sudo": true, "doas": true, "su": true,
	"env": true, "xargs": true,
}

func normalizeParseOptions(opts ParseOptions) (ParseOptions, error) {
	defaults := DefaultParseOptions()
	if opts.MaxCommandBytes < 0 || opts.MaxSegments < 0 || opts.MaxArgv < 0 || opts.MaxArgLen < 0 {
		return ParseOptions{}, parseErr(ErrorLimit, 0, "parse limits must not be negative")
	}
	if opts.MaxCommandBytes == 0 {
		opts.MaxCommandBytes = defaults.MaxCommandBytes
	}
	if opts.MaxSegments == 0 {
		opts.MaxSegments = defaults.MaxSegments
	}
	if opts.MaxArgv == 0 {
		opts.MaxArgv = defaults.MaxArgv
	}
	if opts.MaxArgLen == 0 {
		opts.MaxArgLen = defaults.MaxArgLen
	}
	return opts, nil
}

func isValidEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_') {
				return false
			}
			continue
		}
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func splitEnvAssignment(word string) (EnvAssignment, bool, error) {
	idx := strings.IndexByte(word, '=')
	if idx < 0 {
		return EnvAssignment{}, false, nil
	}
	name := word[:idx]
	if !isValidEnvName(name) {
		return EnvAssignment{}, true, parseErr(ErrorEnv, 0, "invalid environment assignment name")
	}
	return EnvAssignment{Name: name, Value: word[idx+1:]}, true, nil
}

func validateCommandName(name string, offset int) error {
	if name == "" {
		return parseErr(ErrorSyntax, offset, "empty command name is not allowed")
	}
	if shellKeywords[name] {
		return parseErr(ErrorKeyword, offset, "shell keywords are not supported")
	}
	if deniedParserCommands[name] {
		return parseErr(ErrorUnsupported, offset, "shell builtins and interpreters are not allowed")
	}
	return nil
}

// Parse parses input into a strict Command AST. Any unsupported shell syntax,
// expansion, control character, keyword, or limit violation fails closed with
// a typed *ParseError.
func Parse(input string, opts ParseOptions) (Command, error) {
	opts, err := normalizeParseOptions(opts)
	if err != nil {
		return Command{}, err
	}
	if len(input) > opts.MaxCommandBytes {
		return Command{}, parseErr(ErrorLimit, len(input), "command exceeds maximum byte length")
	}
	tokens, err := lex(input)
	if err != nil {
		return Command{}, err
	}
	if len(tokens) == 0 {
		return Command{}, parseErr(ErrorEmpty, 0, "empty command")
	}

	var (
		segments  []Segment
		ops       []Operator
		curArgv   []string
		curEnv    []EnvAssignment
		curRedirs []Redirect
		seenArgv  bool
		pendingOp string
		pendingAt int
	)
	reset := func() {
		curArgv = nil
		curEnv = nil
		curRedirs = nil
		seenArgv = false
	}
	finalize := func(at int) error {
		if pendingOp != "" {
			return parseErr(ErrorRedirect, pendingAt, "redirect missing target")
		}
		if len(curArgv) == 0 && len(curEnv) == 0 && len(curRedirs) == 0 {
			return parseErr(ErrorSyntax, at, "empty command segment")
		}
		if len(curArgv) == 0 {
			return parseErr(ErrorSyntax, at, "segment requires a command")
		}
		if err := validateCommandName(curArgv[0], at); err != nil {
			return err
		}
		if len(curRedirs) > 1 {
			return parseErr(ErrorRedirect, at, "multiple redirects on one command are not supported")
		}
		if len(segments)+1 > opts.MaxSegments {
			return parseErr(ErrorLimit, at, "segment limit exceeded")
		}
		segments = append(segments, Segment{
			Argv:      append([]string(nil), curArgv...),
			Env:       append([]EnvAssignment(nil), curEnv...),
			Redirects: append([]Redirect(nil), curRedirs...),
		})
		return nil
	}

	for _, tok := range tokens {
		if pendingOp != "" {
			if tok.kind != tokWord {
				return Command{}, parseErr(ErrorRedirect, pendingAt, "redirect missing target")
			}
			if tok.value == "" {
				return Command{}, parseErr(ErrorRedirect, tok.offset, "redirect target must not be empty")
			}
			if len(tok.value) > opts.MaxArgLen {
				return Command{}, parseErr(ErrorLimit, tok.offset, "redirect target exceeds maximum length")
			}
			curRedirs = append(curRedirs, Redirect{Fd: 1, Op: pendingOp, Target: tok.value})
			pendingOp = ""
			continue
		}
		switch tok.kind {
		case tokWord:
			if len(tok.value) > opts.MaxArgLen {
				return Command{}, parseErr(ErrorLimit, tok.offset, "argument exceeds maximum length")
			}
			if !seenArgv {
				env, isAssign, envErr := splitEnvAssignment(tok.value)
				if envErr != nil {
					envErr.(*ParseError).Offset = tok.offset
					return Command{}, envErr
				}
				if isAssign {
					if len(curEnv)+1 > opts.MaxArgv {
						return Command{}, parseErr(ErrorLimit, tok.offset, "environment assignment limit exceeded")
					}
					curEnv = append(curEnv, env)
					continue
				}
				seenArgv = true
			}
			if len(curArgv)+1 > opts.MaxArgv {
				return Command{}, parseErr(ErrorLimit, tok.offset, "argv limit exceeded")
			}
			curArgv = append(curArgv, tok.value)
		case tokRedirectOut, tokRedirectAppend:
			if pendingOp != "" {
				return Command{}, parseErr(ErrorRedirect, pendingAt, "redirect missing target")
			}
			if len(curRedirs) >= 1 {
				return Command{}, parseErr(ErrorRedirect, tok.offset, "multiple redirects on one command are not supported")
			}
			if tok.kind == tokRedirectAppend {
				pendingOp = ">>"
			} else {
				pendingOp = ">"
			}
			pendingAt = tok.offset
		case tokPipe, tokSeq, tokAnd, tokOr:
			if err := finalize(tok.offset); err != nil {
				return Command{}, err
			}
			switch tok.kind {
			case tokPipe:
				ops = append(ops, OpPipe)
			case tokSeq:
				ops = append(ops, OpSeq)
			case tokAnd:
				ops = append(ops, OpAnd)
			case tokOr:
				ops = append(ops, OpOr)
			}
			reset()
		default:
			return Command{}, parseErr(ErrorSyntax, tok.offset, "unsupported token")
		}
	}
	if pendingOp != "" {
		return Command{}, parseErr(ErrorRedirect, pendingAt, "redirect missing target")
	}
	if err := finalize(len(input)); err != nil {
		return Command{}, err
	}

	kind := NodeSimple
	if len(segments) > 1 {
		kind = NodePipeline
		for _, op := range ops {
			if op != OpPipe {
				kind = NodeSequence
				break
			}
		}
	}
	var aggregate []Redirect
	for _, seg := range segments {
		aggregate = append(aggregate, seg.Redirects...)
	}
	if ops == nil {
		ops = []Operator{}
	}
	if aggregate == nil {
		aggregate = []Redirect{}
	}
	return Command{
		Kind:      kind,
		Segments:  segments,
		Ops:       ops,
		Redirects: aggregate,
	}, nil
}
