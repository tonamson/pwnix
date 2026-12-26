// Package exfil implements the M9 synthetic-canary exfiltration contract:
// a closed code-level destination allowlist, deterministic canary generation
// and bounded local staging. There is no caller-supplied payload and no
// caller-supplied URL/host anywhere in this package.
package exfil

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/assignedtarget"
)

// Channel is one supported exfiltration channel.
type Channel string

const (
	ChannelHTTP Channel = "http"
	ChannelDNS  Channel = "dns"
	ChannelSMB  Channel = "smb"
	ChannelC2   Channel = "c2"
)

// Valid reports whether c is one of the four M9 channels.
func (c Channel) Valid() bool {
	switch c {
	case ChannelHTTP, ChannelDNS, ChannelSMB, ChannelC2:
		return true
	}
	return false
}

// Destination is one closed-allowlist exfiltration destination.
type Destination struct {
	ID                 string
	Channel            Channel
	HarnessControlled  bool
	AssignedTarget     bool
	RequiresCredential bool
	HostRef            string
	Port               int
	MaxBytes           int64
	Path               string
	Description        string
}

const (
	DestinationOASTHTTP  = "oast-http"
	DestinationOASTDNS   = "oast-dns"
	DestinationTargetSMB = "target-smb"
	DestinationTargetC2  = "target-c2"

	DefaultMaxBytes = int64(64 << 10) // 64 KiB
	MaxMaxBytes     = int64(1 << 20)  // 1 MiB
	MaxDNSBytes     = int64(64 << 10) // 64 KiB
	SMBPort         = 445
)

// Sentinel errors returned by destination validation.
var (
	ErrUnknownDestination     = errors.New("exfil: unknown destination")
	ErrDestinationNotAllowed  = errors.New("exfil: destination is not harness-controlled or assigned-target")
	ErrDestinationUnavailable = errors.New("exfil: destination service is unavailable on the assigned target")
	ErrDestinationOutOfScope  = errors.New("exfil: destination endpoint is out of scope")
	ErrDestinationNeedsCred   = errors.New("exfil: destination requires an assigned credential_ref")
)

// Destinations returns the closed code-level M9 destination allowlist.
func Destinations() []Destination {
	return []Destination{
		{
			ID:                DestinationOASTHTTP,
			Channel:           ChannelHTTP,
			HarnessControlled: true,
			HostRef:           "oast_http",
			MaxBytes:          MaxMaxBytes,
			Path:              "/rt-canary",
			Description:       "harness-controlled U5 OAST HTTP endpoint",
		},
		{
			ID:                DestinationOASTDNS,
			Channel:           ChannelDNS,
			HarnessControlled: true,
			HostRef:           "oast_dns",
			MaxBytes:          MaxDNSBytes,
			Description:       "harness-controlled U5 OAST DNS correlation endpoint",
		},
		{
			ID:                 DestinationTargetSMB,
			Channel:            ChannelSMB,
			AssignedTarget:     true,
			RequiresCredential: true,
			HostRef:            "smb",
			Port:               SMBPort,
			MaxBytes:           MaxMaxBytes,
			Path:               "rt-exfil/canary.bin",
			Description:        "assigned target SMB service",
		},
		{
			ID:             DestinationTargetC2,
			Channel:        ChannelC2,
			AssignedTarget: true,
			HostRef:        "c2",
			MaxBytes:       MaxMaxBytes,
			Path:           "/tmp/rt-exfil/canary.bin",
			Description:    "assigned target C2 service/session",
		},
	}
}

// LookupDestination resolves one allowlisted destination ID.
func LookupDestination(id string) (Destination, bool) {
	id = strings.TrimSpace(id)
	for _, d := range Destinations() {
		if d.ID == id {
			return d, true
		}
	}
	return Destination{}, false
}

// ValidateDestination verifies that id is a harness-controlled or
// assigned-target destination and that any required assigned-target service,
// port and credential_ref exists in the resolved active target descriptor.
// It never accepts a free-form host or URL.
func ValidateDestination(id string, resolved assignedtarget.Resolved) error {
	dest, ok := LookupDestination(id)
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownDestination, id)
	}
	if !dest.HarnessControlled && !dest.AssignedTarget {
		return fmt.Errorf("%w: %q", ErrDestinationNotAllowed, dest.ID)
	}
	if dest.HarnessControlled {
		return nil
	}
	if strings.TrimSpace(resolved.Target.ID) == "" {
		return fmt.Errorf("%w: assigned target is required for destination %q", ErrDestinationUnavailable, dest.ID)
	}
	if !resolved.Engagement.Authorized(time.Now().UTC()) && resolved.Engagement.ID != "" {
		return fmt.Errorf("%w: engagement is not active", ErrDestinationOutOfScope)
	}
	if dest.RequiresCredential && len(resolved.Target.CredentialRefs) == 0 {
		return fmt.Errorf("%w: destination %q", ErrDestinationNeedsCred, dest.ID)
	}
	switch dest.ID {
	case DestinationTargetSMB:
		// Require an explicit assigned SMB service bound to an in-scope
		// endpoint on the canonical SMB port.
		matched := false
		for _, s := range resolved.Target.Services {
			if s.Kind != "smb" {
				continue
			}
			ep, ok := resolved.Target.Endpoint(s.EndpointRef)
			if !ok {
				continue
			}
			if ep.Protocol != "smb" || ep.Port != dest.Port {
				continue
			}
			matched = true
			break
		}
		if !matched {
			return fmt.Errorf("%w: no assigned smb service on port %d for destination %q", ErrDestinationUnavailable, dest.Port, dest.ID)
		}
	case DestinationTargetC2:
		matched := false
		for _, s := range resolved.Target.Services {
			if s.Kind != "c2" {
				continue
			}
			ep, ok := resolved.Target.Endpoint(s.EndpointRef)
			if !ok {
				continue
			}
			if ep.Protocol != "tcp" && ep.Protocol != "https" {
				continue
			}
			matched = true
			break
		}
		if !matched {
			return fmt.Errorf("%w: no assigned c2 service for destination %q", ErrDestinationUnavailable, dest.ID)
		}
	default:
		return fmt.Errorf("%w: %q", ErrUnknownDestination, dest.ID)
	}
	return nil
}
