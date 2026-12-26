package store

// SanitizeText applies the configured neutral text sanitizer. It is nil-safe
// and never mutates the receiver when no sanitizer is installed.
func (s *Store) SanitizeText(v string) string {
	if s == nil || s.TextSanitizer == nil {
		return v
	}
	return s.TextSanitizer(v)
}
