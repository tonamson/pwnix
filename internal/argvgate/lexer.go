package argvgate

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokenKind int

const (
	tokWord tokenKind = iota
	tokPipe
	tokSeq
	tokAnd
	tokOr
	tokRedirectOut
	tokRedirectAppend
)

type token struct {
	kind   tokenKind
	value  string
	offset int
}

var allowlistedPlaceholders = []string{
	"{{PWNIX_CRED_USER}}",
	"{{PWNIX_CRED_DOMAIN}}",
	"{{PWNIX_CRED_PASSWORD}}",
	"{{PWNIX_CRED_NTHASH}}",
	"{{PWNIX_PROXY_URL}}",
}

func matchPlaceholder(s string, i int) (string, bool) {
	if i >= len(s) || s[i] != '{' {
		return "", false
	}
	for _, token := range allowlistedPlaceholders {
		if strings.HasPrefix(s[i:], token) {
			return token, true
		}
	}
	return "", false
}

func parseErr(kind ErrorKind, offset int, reason string) *ParseError {
	return &ParseError{Kind: kind, Offset: offset, Reason: reason}
}

func validatePlainRune(r rune, offset int, allowSpace bool) error {
	if r == ' ' {
		if allowSpace {
			return nil
		}
		return parseErr(ErrorSyntax, offset, "unexpected space")
	}
	if r == 0 || unicode.IsControl(r) {
		return parseErr(ErrorControl, offset, "control characters are not allowed")
	}
	if unicode.Is(unicode.Cf, r) {
		return parseErr(ErrorUnicode, offset, "Unicode format/zero-width/bidi characters are not allowed")
	}
	if unicode.IsSpace(r) {
		return parseErr(ErrorUnicode, offset, "Unicode whitespace is not allowed")
	}
	if !utf8.ValidRune(r) || r == utf8.RuneError {
		return parseErr(ErrorUnicode, offset, "invalid Unicode rune")
	}
	return nil
}

func isUnquotedWordBreaker(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', '|', ';', '&', '<', '>':
		return true
	}
	return false
}

// lex tokenizes input into words and the small set of supported operators.
// Everything outside that grammar fails closed with a typed ParseError.
func lex(input string) ([]token, error) {
	if !utf8.ValidString(input) {
		offset := 0
		for offset < len(input) {
			_, size := utf8.DecodeRuneInString(input[offset:])
			if size == 1 && input[offset] >= 0x80 {
				break
			}
			offset += size
		}
		return nil, parseErr(ErrorUnicode, offset, "input is not valid UTF-8")
	}
	var tokens []token
	i := 0
	for i < len(input) {
		r, size := utf8.DecodeRuneInString(input[i:])
		if r == ' ' {
			i += size
			continue
		}
		if err := validatePlainRune(r, i, false); err != nil {
			return nil, err
		}
		switch r {
		case '&':
			if i+1 < len(input) && input[i+1] == '&' {
				tokens = append(tokens, token{kind: tokAnd, offset: i})
				i += 2
				continue
			}
			if i+1 < len(input) && input[i+1] == '>' {
				return nil, parseErr(ErrorRedirect, i, "combined stdout/stderr redirect is not supported")
			}
			return nil, parseErr(ErrorUnsupported, i, "background jobs (&) are not supported")
		case '|':
			if i+1 < len(input) && input[i+1] == '|' {
				tokens = append(tokens, token{kind: tokOr, offset: i})
				i += 2
				continue
			}
			if i+1 < len(input) && input[i+1] == '&' {
				return nil, parseErr(ErrorSyntax, i, "pipe-stderr (|&) is not supported")
			}
			tokens = append(tokens, token{kind: tokPipe, offset: i})
			i++
			continue
		case ';':
			if i+1 < len(input) && (input[i+1] == ';' || input[i+1] == '&') {
				return nil, parseErr(ErrorSyntax, i, "unsupported control operator")
			}
			tokens = append(tokens, token{kind: tokSeq, offset: i})
			i++
			continue
		case '<':
			if i+1 < len(input) && input[i+1] == '(' {
				return nil, parseErr(ErrorUnsupported, i, "process substitution is not supported")
			}
			return nil, parseErr(ErrorRedirect, i, "input redirects and here-docs are not supported")
		case '>':
			if i+1 < len(input) && input[i+1] == '(' {
				return nil, parseErr(ErrorUnsupported, i, "process substitution is not supported")
			}
			if i+1 < len(input) && input[i+1] == '>' {
				tokens = append(tokens, token{kind: tokRedirectAppend, offset: i})
				i += 2
				continue
			}
			if i+1 < len(input) && (input[i+1] == '&' || input[i+1] == '|') {
				return nil, parseErr(ErrorRedirect, i, "unsupported redirect operator")
			}
			tokens = append(tokens, token{kind: tokRedirectOut, offset: i})
			i++
			continue
		}
		// Reject numeric file-descriptor redirects such as 2> or 1>> even
		// when attached to the operator with no separating whitespace.
		if r >= '0' && r <= '9' {
			j := i
			for j < len(input) && input[j] >= '0' && input[j] <= '9' {
				j++
			}
			if j < len(input) && (input[j] == '>' || input[j] == '<') {
				return nil, parseErr(ErrorRedirect, i, "file descriptor redirects are not supported")
			}
		}
		// Word scan.
		word, next, err := scanWord(input, i)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, token{kind: tokWord, value: word, offset: i})
		i = next
	}
	return tokens, nil
}

func scanWord(input string, start int) (string, int, error) {
	var b strings.Builder
	i := start
	started := false
	for i < len(input) {
		r, size := utf8.DecodeRuneInString(input[i:])
		if r != ' ' && isUnquotedWordBreaker(r) && r != '\'' && r != '"' {
			break
		}
		if r == ' ' {
			break
		}
		switch r {
		case '\'':
			started = true
			i++
			closed := false
			for i < len(input) {
				qr, qsize := utf8.DecodeRuneInString(input[i:])
				if qr == '\'' {
					i += qsize
					closed = true
					break
				}
				if qr == '$' || qr == '`' {
					return "", 0, parseErr(ErrorExpansion, i, "parameter/command expansion is not allowed")
				}
				if qr == '!' {
					return "", 0, parseErr(ErrorUnsupported, i, "history expansion (!) is not allowed")
				}
				if err := validatePlainRune(qr, i, true); err != nil {
					return "", 0, err
				}
				b.WriteRune(qr)
				i += qsize
			}
			if !closed {
				return "", 0, parseErr(ErrorQuote, start, "unterminated single quote")
			}
			continue
		case '"':
			started = true
			i++
			closed := false
			for i < len(input) {
				qr, qsize := utf8.DecodeRuneInString(input[i:])
				if qr == '"' {
					i += qsize
					closed = true
					break
				}
				if qr == '\\' {
					escOffset := i
					i += qsize
					if i >= len(input) {
						return "", 0, parseErr(ErrorQuote, escOffset, "unterminated escape in double quote")
					}
					er, esize := utf8.DecodeRuneInString(input[i:])
					if er != '"' && er != '\\' {
						return "", 0, parseErr(ErrorQuote, escOffset, "only \\\" and \\\\ escapes are allowed in double quotes")
					}
					b.WriteRune(er)
					i += esize
					continue
				}
				if qr == '$' || qr == '`' {
					return "", 0, parseErr(ErrorExpansion, i, "parameter/command expansion is not allowed")
				}
				if qr == '!' {
					return "", 0, parseErr(ErrorUnsupported, i, "history expansion (!) is not allowed")
				}
				if err := validatePlainRune(qr, i, true); err != nil {
					return "", 0, err
				}
				b.WriteRune(qr)
				i += qsize
			}
			if !closed {
				return "", 0, parseErr(ErrorQuote, start, "unterminated double quote")
			}
			continue
		case '\\':
			return "", 0, parseErr(ErrorUnsupported, i, "backslash escapes/line continuation are not allowed")
		case '$', '`':
			return "", 0, parseErr(ErrorExpansion, i, "parameter/command expansion is not allowed")
		case '!':
			return "", 0, parseErr(ErrorUnsupported, i, "history expansion (!) is not allowed")
		case '#':
			return "", 0, parseErr(ErrorUnsupported, i, "comments (#) are not allowed")
		case '*', '?', '[', ']':
			return "", 0, parseErr(ErrorUnsupported, i, "globbing characters are not allowed")
		case '~':
			return "", 0, parseErr(ErrorUnsupported, i, "tilde expansion is not allowed")
		case '(', ')':
			return "", 0, parseErr(ErrorUnsupported, i, "subshells/grouping are not allowed")
		case '{':
			if token, ok := matchPlaceholder(input, i); ok {
				started = true
				b.WriteString(token)
				i += len(token)
				continue
			}
			return "", 0, parseErr(ErrorUnsupported, i, "brace expansion/grouping is not allowed")
		case '}':
			return "", 0, parseErr(ErrorUnsupported, i, "brace expansion/grouping is not allowed")
		}
		if r == '\'' || r == '"' {
			continue
		}
		if err := validatePlainRune(r, i, true); err != nil {
			return "", 0, err
		}
		started = true
		b.WriteRune(r)
		i += size
	}
	if !started {
		return "", 0, parseErr(ErrorSyntax, start, "expected word")
	}
	return b.String(), i, nil
}
