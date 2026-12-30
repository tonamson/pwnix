package engine

import (
	"context"
	"testing"

	"pwnix/internal/domain"
)

func TestTrustedLabReplayTargetFromGoal(t *testing.T) {
	e := &Engine{}
	run := &domain.Run{
		EngagementID: "e1",
		Goal:         "Pentest the OWASP Juice Shop lab at http://172.31.240.10:3000/ using ONLY http_fetch.",
	}
	// Non-loopback URL in the goal is used directly, trailing slash trimmed,
	// without touching the store.
	if got := e.trustedLabReplayTarget(context.Background(), run); got != "http://172.31.240.10:3000" {
		t.Fatalf("got %q, want http://172.31.240.10:3000", got)
	}
}

func TestIsLoopbackURL(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1:3000", "http://localhost:3000/x", "http://[::1]:3000"} {
		if !isLoopbackURL(u) {
			t.Fatalf("expected loopback for %q", u)
		}
	}
	if isLoopbackURL("http://172.31.240.10:3000") {
		t.Fatal("false positive loopback for lab IP")
	}
}
