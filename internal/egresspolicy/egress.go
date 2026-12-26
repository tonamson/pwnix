// Package egresspolicy holds neutral M11 egress policy interfaces shared by
// engine and partner without either importing the other.
package egresspolicy

import "context"

type InternalToolPolicy interface {
	AllowInternalTool(ctx context.Context, engagementID, toolName, networkMode string) error
}

type SessionRequest struct {
	EngagementID string
	RunID        string
	SessionID    string
	Kind         string
	SegmentID    string
	Gateway      bool
	L3           bool
}

type SessionGrant struct {
	RequireAnonymity bool
	NetworkName      string
	ProxyURL         string
}

type SessionPolicy interface {
	ApproveSessionEgress(ctx context.Context, req SessionRequest) (SessionGrant, error)
}
