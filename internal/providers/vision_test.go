package providers

import (
	"encoding/json"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestAssistantVisionFormats(t *testing.T) {
	const src = "data:image/png;base64,AAAA"
	req := Request{Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "Photo"}, {Type: "image", ImageURL: src}}}}}
	check := func(value any, expect string) {
		t.Helper()
		data, err := json.Marshal(value)
		require.NoError(t, err)
		require.JSONEq(t, expect, string(data))
	}
	check(buildChatRequest(req).Messages[0].Content, `[{"type":"text","text":"Photo"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]`)
	check(buildResponsesRequest(req).Input[0], `{"role":"user","content":[{"type":"input_text","text":"Photo"},{"type":"input_image","image_url":"data:image/png;base64,AAAA"}]}`)
	check(buildAnthropicRequest(req).Messages[0].Content, `[{"type":"text","text":"Photo"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]`)
}
