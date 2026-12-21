package main

import (
	"context"

	"pwnix/internal/services"
	"pwnix/internal/toolexec"
)

// windowsNativeRunnerAdapter bridges toolexec.WindowsNativeRunner to the U3
// services.WindowsRunner without creating a services <-> toolexec import cycle.
type windowsNativeRunnerAdapter struct {
	runner *services.WindowsRunner
}

func (a windowsNativeRunnerAdapter) RunApproved(ctx context.Context, tool string, in toolexec.WindowsNativeInput) (*toolexec.WindowsNativeResult, error) {
	if a.runner == nil {
		return nil, services.ErrWindowsNativeUnavailable
	}
	res, err := a.runner.RunApproved(ctx, tool, services.WindowsToolInput{
		EngagementID: in.EngagementID, RunID: in.RunID, NodeID: in.NodeID, SessionID: in.SessionID,
		Target: in.Target, Action: in.Action, Domain: in.Domain, DC: in.DC, Service: in.Service,
		Username: in.Username, User: in.User, TicketRef: in.TicketRef, CredentialRef: in.CredentialRef,
		WinRMCredentialRef: in.WinRMCredentialRef,
		Collection:         in.Collection, Zip: in.Zip, TimeoutS: in.TimeoutS, ImageDigest: in.ImageDigest,
	})
	if res == nil {
		return nil, err
	}
	return &toolexec.WindowsNativeResult{
		Tool: res.Tool, Action: res.Action, ExitCode: res.ExitCode, Output: res.Output,
		Stderr: res.Stderr, Files: res.Files, VaultRefs: res.VaultRefs,
		CleanupDone: res.CleanupDone, VMReset: res.VMReset,
	}, err
}
