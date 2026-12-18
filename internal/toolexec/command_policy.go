package toolexec

import "rtresearch/internal/toolcatalog"

// ClassifyCommand is the toolexec compatibility wrapper around the shared
// toolcatalog command classifier. Policy resolution always uses the shared
// implementation so there is one classification source of truth.
func ClassifyCommand(s string) string {
	return toolcatalog.ClassifyCommand(s)
}
