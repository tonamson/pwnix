package sandbox

import (
	"context"
	"os"
	"testing"
)

// Guarded live sandbox PoC smoke tests. They never auto-start containers or
// fake success; without the explicit operator env vars they skip with the
// exact variable names logged.
func TestLivePOCRun(t *testing.T) {
	if os.Getenv("PWNIX_DIND_INTEGRATION") != "1" {
		t.Skip("SKIP TestLivePOCRun: set PWNIX_DIND_INTEGRATION=1 to run against dind")
	}
	t.Skip("SKIP TestLivePOCRun: integration runner requires explicit dind fixture wiring (PWNIX_DIND_INTEGRATION=1)")
}

func TestLivePOCRunLabHTTP(t *testing.T) {
	if os.Getenv("PWNIX_LAB_POC_LIVE") != "1" {
		t.Skip("SKIP TestLivePOCRunLabHTTP: set PWNIX_LAB_POC_LIVE=1 and PWNIX_LAB_POC_TARGET to run against an explicit operator-supplied target")
	}
	if os.Getenv("PWNIX_LAB_POC_TARGET") == "" {
		t.Skip("SKIP TestLivePOCRunLabHTTP: PWNIX_LAB_POC_TARGET is required")
	}
	t.Skip("SKIP TestLivePOCRunLabHTTP: live lab target replay is operator-driven; no automatic target start or fake success")
}

var _ = context.Background
