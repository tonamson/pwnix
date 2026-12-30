package agents

import (
	"strings"
	"unicode/utf16"

	"pwnix/internal/gateway"
)

// StreamSink receives progressive assistant output during a turn. kind is
// "thinking" for reasoning deltas and "answer" for user-facing answer deltas.
// text is the newly produced suffix (never the full accumulated value). The
// sink must be safe for sequential calls from the gateway stream goroutine.
type StreamSink func(kind string, text string)

const (
	// StreamKindThinking carries reasoning/thinking deltas.
	StreamKindThinking = "thinking"
	// StreamKindAnswer carries user-facing answer deltas.
	StreamKindAnswer = "answer"
	// StreamKindToolCall carries the name of a tool the model is invoking this
	// turn, emitted as the call is dispatched so the UI can show live activity
	// instead of the turn running silently. text is the tool name (never a
	// delta).
	StreamKindToolCall = "tool_call"
)

// emitToolCall reports a dispatched tool call to the stream sink, if any. Safe
// to call with a nil sink or empty name.
func emitToolCall(sink StreamSink, name string) {
	if sink == nil || name == "" {
		return
	}
	sink(StreamKindToolCall, name)
}

// replyStreamer adapts raw provider deltas into user-facing "answer"/"thinking"
// deltas for one assistant turn. The assistant answer is a JSON object
// ({"text":...,"citations":...}), so answer text is extracted incrementally
// from the growing raw buffer via the "text" field; the supervisor answer is
// plain text and is forwarded as-is (extractText=false). Reasoning is always
// forwarded directly. State is reset per provider stream so retried attempts do
// not corrupt extraction, while emitted lengths stay monotonic so already-shown
// text is never re-sent.
type replyStreamer struct {
	sink        StreamSink
	extractText bool

	rawAnswer     strings.Builder
	emittedAnswer int
	rawReasoning  strings.Builder
	emittedReason int
}

func newReplyStreamer(sink StreamSink, extractText bool) *replyStreamer {
	if sink == nil {
		return nil
	}
	return &replyStreamer{sink: sink, extractText: extractText}
}

// resetTurn clears all state for a new turn (a new tool-calling iteration). It
// is safe to call on a nil streamer. Unlike the per-attempt DeltaStreamStart
// reset, this also resets the emitted lengths so the next turn's output streams
// from the beginning.
func (r *replyStreamer) resetTurn() {
	if r == nil {
		return
	}
	r.rawAnswer.Reset()
	r.rawReasoning.Reset()
	r.emittedAnswer = 0
	r.emittedReason = 0
}

// deltaSink returns a gateway.DeltaSink bound to this streamer, or nil when the
// streamer is nil (streaming disabled).
func (r *replyStreamer) deltaSink() gateway.DeltaSink {
	if r == nil {
		return nil
	}
	return func(kind gateway.DeltaKind, text string) {
		switch kind {
		case gateway.DeltaStreamStart:
			r.rawAnswer.Reset()
			r.rawReasoning.Reset()
		case gateway.DeltaText:
			r.onAnswer(text)
		case gateway.DeltaReasoning:
			r.onReasoning(text)
		}
	}
}

func (r *replyStreamer) onReasoning(delta string) {
	if delta == "" {
		return
	}
	r.rawReasoning.WriteString(delta)
	full := r.rawReasoning.String()
	if len(full) <= r.emittedReason {
		return
	}
	r.emit(StreamKindThinking, full[r.emittedReason:])
	r.emittedReason = len(full)
}

func (r *replyStreamer) onAnswer(delta string) {
	if delta == "" {
		return
	}
	r.rawAnswer.WriteString(delta)
	var full string
	if r.extractText {
		full = extractJSONTextField(r.rawAnswer.String())
	} else {
		full = r.rawAnswer.String()
	}
	if len(full) <= r.emittedAnswer {
		return
	}
	r.emit(StreamKindAnswer, full[r.emittedAnswer:])
	r.emittedAnswer = len(full)
}

func (r *replyStreamer) emit(kind, text string) {
	if text == "" {
		return
	}
	r.sink(kind, text)
}

// extractJSONTextField decodes the value of the first top-level "text" string
// field from raw, which may be a truncated JSON object streamed so far. It
// returns the longest safely decodable prefix of that value: characters up to
// (but not including) any trailing incomplete escape sequence or the unescaped
// closing quote. It returns "" when the "text" field has not started yet.
func extractJSONTextField(raw string) string {
	idx := strings.Index(raw, `"text"`)
	if idx < 0 {
		return ""
	}
	i := idx + len(`"text"`)
	// Skip whitespace, then a single ':', then whitespace, then the opening '"'.
	i = skipJSONSpace(raw, i)
	if i >= len(raw) || raw[i] != ':' {
		return ""
	}
	i++
	i = skipJSONSpace(raw, i)
	if i >= len(raw) || raw[i] != '"' {
		return ""
	}
	i++ // past opening quote
	return decodeJSONStringPrefix(raw[i:])
}

func skipJSONSpace(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

// decodeJSONStringPrefix decodes body (the bytes after a JSON string's opening
// quote) up to the first unescaped closing quote or the end of the buffer,
// stopping before any trailing incomplete escape so no malformed character is
// emitted. Invalid escapes terminate decoding at that point.
func decodeJSONStringPrefix(body string) string {
	var out strings.Builder
	i := 0
	for i < len(body) {
		c := body[i]
		if c == '"' {
			return out.String()
		}
		if c != '\\' {
			out.WriteByte(c)
			i++
			continue
		}
		// Escape sequence: need at least one more byte.
		if i+1 >= len(body) {
			return out.String() // incomplete '\' at end
		}
		esc := body[i+1]
		switch esc {
		case '"':
			out.WriteByte('"')
			i += 2
		case '\\':
			out.WriteByte('\\')
			i += 2
		case '/':
			out.WriteByte('/')
			i += 2
		case 'b':
			out.WriteByte('\b')
			i += 2
		case 'f':
			out.WriteByte('\f')
			i += 2
		case 'n':
			out.WriteByte('\n')
			i += 2
		case 'r':
			out.WriteByte('\r')
			i += 2
		case 't':
			out.WriteByte('\t')
			i += 2
		case 'u':
			r, consumed, ok := decodeUnicodeEscape(body[i:])
			if !ok {
				return out.String() // incomplete or invalid \u escape
			}
			out.WriteRune(r)
			i += consumed
		default:
			return out.String() // unknown escape: stop safely
		}
	}
	return out.String()
}

// decodeUnicodeEscape decodes a \uXXXX escape (optionally a surrogate pair) at
// the start of s. It returns the rune, the number of bytes consumed, and ok. ok
// is false when the escape is incomplete (needs more buffered input) or invalid.
func decodeUnicodeEscape(s string) (rune, int, bool) {
	// s starts with "\u".
	if len(s) < 6 {
		return 0, 0, false
	}
	hi, ok := parseHex4(s[2:6])
	if !ok {
		return 0, 0, false
	}
	if utf16.IsSurrogate(rune(hi)) {
		// Expect a following \uXXXX low surrogate.
		if len(s) < 12 {
			return 0, 0, false
		}
		if s[6] != '\\' || s[7] != 'u' {
			return 0, 0, false
		}
		lo, ok := parseHex4(s[8:12])
		if !ok {
			return 0, 0, false
		}
		r := utf16.DecodeRune(rune(hi), rune(lo))
		if r == '\uFFFD' {
			return 0, 0, false
		}
		return r, 12, true
	}
	return rune(hi), 6, true
}

func parseHex4(s string) (int, bool) {
	if len(s) < 4 {
		return 0, false
	}
	v := 0
	for k := 0; k < 4; k++ {
		c := s[k]
		var d int
		switch {
		case c >= '0' && c <= '9':
			d = int(c - '0')
		case c >= 'a' && c <= 'f':
			d = int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = int(c-'A') + 10
		default:
			return 0, false
		}
		v = v*16 + d
	}
	return v, true
}
