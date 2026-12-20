package api

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"strings"
)

// Inline attachments stay within the existing 1 MiB JSON request limit.
// Only accept local raster data, never a URL for the provider to fetch.
func validateAssistantImages(images []string) error {
	if len(images) > 3 {
		return errors.New("at most 3 images per message")
	}
	total := 0
	for _, src := range images {
		total += len(src)
		if total > 900000 {
			return errors.New("encoded images exceed 900000 bytes")
		}
		prefix, payload, ok := strings.Cut(src, ",")
		if !ok || (prefix != "data:image/jpeg;base64" && prefix != "data:image/png;base64") {
			return errors.New("expected a JPEG or PNG attachment")
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(payload)
		if err != nil || strings.ContainsAny(payload, "\r\n") {
			return errors.New("invalid image encoding")
		}
		cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
		if err != nil || prefix != "data:image/"+format+";base64" || cfg.Width > 2048 || cfg.Height > 2048 {
			return errors.New("invalid image or dimensions exceed 2048 pixels")
		}
		if _, _, err := image.Decode(bytes.NewReader(raw)); err != nil {
			return errors.New("invalid image data")
		}
	}
	return nil
}
