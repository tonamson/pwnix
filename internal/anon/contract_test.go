package anon_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAnonDoesNotImportDomainOrDeclareApprovalKinds(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		require.NotContains(t, string(src), "pwnix/internal/domain", f)
		require.NotContains(t, string(src), "ApprovalKind", f, "approval kinds are single-owner in domain/security.go")
		fset := token.NewFileSet()
		_, perr := parser.ParseFile(fset, f, src, 0)
		require.NoError(t, perr)
	}
}
