package providers

import "strings"

// Retain the text-only wire format for non-vision models and existing clients.
func openAIContent(m Message, responses bool) any {
	var texts []string
	var images []string
	for _, part := range m.Content {
		switch part.Type {
		case "text":
			texts = append(texts, part.Text)
		case "image":
			if m.Role == RoleUser {
				images = append(images, part.ImageURL)
			}
		}
	}
	if len(images) == 0 {
		if responses && len(texts) == 0 {
			return nil
		}
		return strings.Join(texts, "\n")
	}
	textType := "text"
	if responses {
		textType = "input_text"
	}
	parts := []map[string]any{}
	if len(texts) > 0 {
		parts = append(parts, map[string]any{"type": textType, "text": strings.Join(texts, "\n")})
	}
	for _, src := range images {
		if responses {
			parts = append(parts, map[string]any{"type": "input_image", "image_url": src})
		} else {
			parts = append(parts, map[string]any{"type": "image_url", "image_url": map[string]string{"url": src}})
		}
	}
	return parts
}
