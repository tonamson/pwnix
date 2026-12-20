package mitm

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// WSFrame is one bounded WebSocket frame capture record. Payload is the text
// payload (or base64 for binary frames) capped at MaxWSFrameBytes; Truncated is
// set whenever the original frame exceeded that bound.
type WSFrame struct {
	URL       string `json:"url"`
	SNI       string `json:"sni,omitempty"`
	Opcode    string `json:"opcode,omitempty"`
	Direction string `json:"direction,omitempty"`
	Payload   string `json:"payload,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// BoundWSFrames enforces the V4 WebSocket frame count and per-frame byte
// bounds, marking oversized frames as truncated and returning explicit
// limitation strings. The input slice is not mutated.
func BoundWSFrames(frames []WSFrame) ([]WSFrame, []string) {
	if len(frames) == 0 {
		return nil, nil
	}
	out := make([]WSFrame, 0, min(len(frames), MaxWSFrames))
	var limitations []string
	seen := map[string]struct{}{}
	countTruncated := false
	for i, frame := range frames {
		if i >= MaxWSFrames {
			countTruncated = true
			break
		}
		cp := frame
		if len(cp.Payload) > MaxWSFrameBytes {
			cut := MaxWSFrameBytes
			for cut > 0 && !utf8.ValidString(cp.Payload[:cut]) {
				cut--
			}
			cp.Payload = cp.Payload[:cut]
			cp.Truncated = true
			appendLimitation(&limitations, seen, fmt.Sprintf("ws_frame_truncated: frame %d exceeded %d bytes", i, MaxWSFrameBytes))
		}
		out = append(out, cp)
	}
	if countTruncated {
		appendLimitation(&limitations, seen, fmt.Sprintf("ws_frames_truncated: limit %d frames reached", MaxWSFrames))
	}
	return out, limitations
}

func opcodeName(raw any) (string, error) {
	switch v := raw.(type) {
	case nil:
		return "text", nil
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		if s == "" {
			return "text", nil
		}
		switch s {
		case "text", "binary", "close", "ping", "pong", "continuation":
			return s, nil
		}
		if n, err := strconv.Atoi(s); err == nil {
			return opcodeNumberName(n)
		}
		return "", fmt.Errorf("unknown websocket opcode %q", v)
	case float64:
		if v != float64(int64(v)) {
			return "", fmt.Errorf("invalid websocket opcode %v", v)
		}
		return opcodeNumberName(int(v))
	default:
		return "", fmt.Errorf("invalid websocket opcode type")
	}
}

func opcodeNumberName(n int) (string, error) {
	switch n {
	case 0:
		return "continuation", nil
	case 1:
		return "text", nil
	case 2:
		return "binary", nil
	case 8:
		return "close", nil
	case 9:
		return "ping", nil
	case 10:
		return "pong", nil
	default:
		return "", fmt.Errorf("unknown websocket opcode %d", n)
	}
}

func wsDirection(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "send", "sent", "client", "client_to_server", "outgoing":
		return "client_to_server"
	case "receive", "received", "server", "server_to_client", "incoming":
		return "server_to_client"
	default:
		return "unknown"
	}
}
