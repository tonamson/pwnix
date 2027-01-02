package toolcatalog

import (
	"log/slog"
	"os"
	"strings"
)

// LoadEnvOverrides applies the two operator environment lists. Every daemon that
// runs the classifier must call it.
func LoadEnvOverrides(logger *slog.Logger) {
	// Extra dangerous patterns on top of the database rules.
	if extra := strings.TrimSpace(os.Getenv("PWNIX_EXTRA_DESTRUCTIVE_PATTERNS")); extra != "" {
		pats := strings.Split(extra, ",")
		SetCustomDestructivePatterns(pats)
		logger.Info("loaded extra destructive command patterns", "count", len(pats))
	}
	// Owner standing pre-authorization: everything outside it stays denied.
	if allow := strings.TrimSpace(os.Getenv("PWNIX_OWNER_AUTHORIZED_DESTRUCTIVE")); allow != "" {
		pats := strings.Split(allow, ",")
		SetOwnerAuthorizedDestructive(pats)
		logger.Info("loaded owner-authorized destructive commands", "count", len(pats))
	}
}
