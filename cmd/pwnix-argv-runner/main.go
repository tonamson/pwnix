// Command pwnix-argv-runner is the no-shell structured plan runner for the
// gated_bash tool. It verifies a canonical plan file hash and executes its
// Simple/Pipeline/Sequence segments directly via os/exec.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"pwnix/internal/argvrunner"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(argvrunner.Main(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
