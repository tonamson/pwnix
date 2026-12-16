package providers

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadSSEHandlesEventDataCommentsCRLF(t *testing.T) {
	input := ": comment\r\nevent: message_start\r\ndata: line1\r\ndata: line2\r\n\r\ndata: plain\n\n"
	var got []SSEEvent
	err := ReadSSE(strings.NewReader(input), func(ev SSEEvent) error {
		got = append(got, ev)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []SSEEvent{
		{Event: "message_start", Data: "line1\nline2"},
		{Event: "", Data: "plain"},
	}, got)
}

func collectEvents(ch <-chan StreamEvent) []StreamEvent {
	var events []StreamEvent
	for ev := range ch {
		events = append(events, ev)
	}
	return events
}
