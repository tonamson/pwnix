package agents

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pwnix/internal/gateway"
)

func TestExtractJSONTextField(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"empty", "", ""},
		{"no field yet", `{"te`, ""},
		{"key only", `{"text"`, ""},
		{"colon only", `{"text":`, ""},
		{"open quote only", `{"text":"`, ""},
		{"partial value", `{"text":"hel`, "hel"},
		{"with space after colon", `{"text": "hello`, "hello"},
		{"complete value", `{"text":"hello","citations":[]}`, "hello"},
		{"escaped quote", `{"text":"say \"hi\"`, `say "hi"`},
		{"escaped newline", `{"text":"line1\nline2`, "line1\nline2"},
		{"escaped backslash", `{"text":"a\\b`, `a\b`},
		{"trailing lone backslash is held back", `{"text":"abc\`, "abc"},
		{"unicode escape", `{"text":"caf\u00e9`, "café"},
		{"incomplete unicode escape held back", `{"text":"caf\u00e`, "caf"},
		{"surrogate pair", `{"text":"\ud83d\ude00 hi`, "\U0001F600 hi"},
		{"incomplete surrogate held back", `{"text":"\ud83d`, ""},
		{"full with reasoning field present", `{"text":"done","reasoning":"x"}`, "done"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, extractJSONTextField(tc.raw))
		})
	}
}

// collectSink records streamed deltas for assertions.
type collectSink struct {
	answer   string
	thinking string
}

func (c *collectSink) sink() StreamSink {
	return func(kind, text string) {
		switch kind {
		case StreamKindAnswer:
			c.answer += text
		case StreamKindThinking:
			c.thinking += text
		}
	}
}

func TestReplyStreamerAnswerExtractionProgressive(t *testing.T) {
	cs := &collectSink{}
	r := newReplyStreamer(cs.sink(), true)
	sink := r.deltaSink()
	require.NotNil(t, sink)

	sink(gateway.DeltaStreamStart, "")
	sink(gateway.DeltaReasoning, "let me think")
	sink(gateway.DeltaReasoning, " more")
	sink(gateway.DeltaText, `{"text":"Hel`)
	sink(gateway.DeltaText, `lo wor`)
	sink(gateway.DeltaText, `ld","citations":[]}`)

	assert.Equal(t, "Hello world", cs.answer)
	assert.Equal(t, "let me think more", cs.thinking)
}

func TestReplyStreamerPlainTextForwarded(t *testing.T) {
	cs := &collectSink{}
	r := newReplyStreamer(cs.sink(), false)
	sink := r.deltaSink()

	sink(gateway.DeltaStreamStart, "")
	sink(gateway.DeltaText, "Hello ")
	sink(gateway.DeltaText, "there")

	assert.Equal(t, "Hello there", cs.answer)
}

func TestReplyStreamerResetTurnBetweenIterations(t *testing.T) {
	cs := &collectSink{}
	r := newReplyStreamer(cs.sink(), true)
	sink := r.deltaSink()

	// Iteration 1: tool-call turn preamble (non-JSON) yields no answer.
	sink(gateway.DeltaStreamStart, "")
	sink(gateway.DeltaReasoning, "step 1")
	sink(gateway.DeltaText, "calling a tool")
	assert.Equal(t, "", cs.answer)

	// New iteration: reset emitted+raw, then the final JSON answer streams.
	r.resetTurn()
	sink(gateway.DeltaStreamStart, "")
	sink(gateway.DeltaReasoning, "step 2")
	sink(gateway.DeltaText, `{"text":"final","citations":[]}`)

	assert.Equal(t, "final", cs.answer)
	assert.Equal(t, "step 1step 2", cs.thinking)
}

func TestReplyStreamerRetrySafeNoDuplicate(t *testing.T) {
	cs := &collectSink{}
	r := newReplyStreamer(cs.sink(), false)
	sink := r.deltaSink()

	sink(gateway.DeltaStreamStart, "")
	sink(gateway.DeltaText, "Hello wor")
	// A committed-error retry re-streams from the start of the attempt.
	sink(gateway.DeltaStreamStart, "")
	sink(gateway.DeltaText, "Hello wor")
	sink(gateway.DeltaText, "ld")

	assert.Equal(t, "Hello world", cs.answer)
}

func TestNewReplyStreamerNilSink(t *testing.T) {
	assert.Nil(t, newReplyStreamer(nil, true))
	var r *replyStreamer
	assert.Nil(t, r.deltaSink())
	r.resetTurn() // must not panic
}
