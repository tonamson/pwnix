// Package l3policy holds the neutral L3 gateway rate cap math: defaults,
// bounds validation, and effective cap clamping. It intentionally depends
// only on the standard library so domain and rtnet stay decoupled.
package l3policy

import (
	"fmt"
)

const (
	defaultPacketsPerSecond     = 100
	defaultPacketBurst          = 200
	defaultConnectionsPerMinute = 60
	defaultConnectionBurst      = 10
	defaultMaxConcurrent        = 2
	defaultDNSQueriesPerMinute  = 60
	defaultDNSBurst             = 10

	// Bounds shared by global defaults, engagement overrides and the rtnet
	// policy snapshot validation.
	MaxPacketsPerSecond     = 100000
	MaxPacketBurst          = 100000
	MaxConnectionsPerMinute = 10000
	MaxConnectionBurst      = 10000
	MaxMaxConcurrent        = 256
	MaxDNSQueriesPerMinute  = 10000
	MaxDNSBurst             = 10000
)

// RatePolicy is the neutral name for the L3 rate caps used at the M6 boundary.
// RateCaps is retained as the canonical struct name used by existing M6 code.
type RatePolicy = RateCaps

// RateCaps mirrors the packet, connection and DNS rate caps enforced by the
// L3 gateway. Override structs use zero fields to mean "inherit global".
type RateCaps struct {
	PacketsPerSecond     int `json:"packets_per_second"`
	PacketBurst          int `json:"packet_burst"`
	ConnectionsPerMinute int `json:"connections_per_minute"`
	ConnectionBurst      int `json:"connection_burst"`
	MaxConcurrent        int `json:"max_concurrent"`
	DNSQueriesPerMinute  int `json:"dns_queries_per_minute"`
	DNSBurst             int `json:"dns_burst"`
}

// Defaults returns the documented conservative L3 gateway caps.
func Defaults() RateCaps {
	return RateCaps{
		PacketsPerSecond:     defaultPacketsPerSecond,
		PacketBurst:          defaultPacketBurst,
		ConnectionsPerMinute: defaultConnectionsPerMinute,
		ConnectionBurst:      defaultConnectionBurst,
		MaxConcurrent:        defaultMaxConcurrent,
		DNSQueriesPerMinute:  defaultDNSQueriesPerMinute,
		DNSBurst:             defaultDNSBurst,
	}
}

// ValidateGlobalCaps validates global defaults. The DNS pair may be both zero
// (normalized to the conservative 60/10 defaults) or both within bounds; a
// half-zero DNS pair is rejected.
func ValidateGlobalCaps(c RateCaps) error {
	if err := validateField("packets_per_second", c.PacketsPerSecond, MaxPacketsPerSecond, false); err != nil {
		return err
	}
	if err := validateField("packet_burst", c.PacketBurst, MaxPacketBurst, false); err != nil {
		return err
	}
	if err := validateField("connections_per_minute", c.ConnectionsPerMinute, MaxConnectionsPerMinute, false); err != nil {
		return err
	}
	if err := validateField("connection_burst", c.ConnectionBurst, MaxConnectionBurst, false); err != nil {
		return err
	}
	if err := validateField("max_concurrent", c.MaxConcurrent, MaxMaxConcurrent, false); err != nil {
		return err
	}
	if c.DNSQueriesPerMinute == 0 && c.DNSBurst == 0 {
		return nil
	}
	if err := validateField("dns_queries_per_minute", c.DNSQueriesPerMinute, MaxDNSQueriesPerMinute, false); err != nil {
		return err
	}
	return validateField("dns_burst", c.DNSBurst, MaxDNSBurst, false)
}

// ValidateOverrideCaps validates engagement overrides. Zero means inherit, so
// every field must be between 0 and its maximum.
func ValidateOverrideCaps(c RateCaps) error {
	if err := validateField("packets_per_second", c.PacketsPerSecond, MaxPacketsPerSecond, true); err != nil {
		return err
	}
	if err := validateField("packet_burst", c.PacketBurst, MaxPacketBurst, true); err != nil {
		return err
	}
	if err := validateField("connections_per_minute", c.ConnectionsPerMinute, MaxConnectionsPerMinute, true); err != nil {
		return err
	}
	if err := validateField("connection_burst", c.ConnectionBurst, MaxConnectionBurst, true); err != nil {
		return err
	}
	if err := validateField("max_concurrent", c.MaxConcurrent, MaxMaxConcurrent, true); err != nil {
		return err
	}
	if err := validateField("dns_queries_per_minute", c.DNSQueriesPerMinute, MaxDNSQueriesPerMinute, true); err != nil {
		return err
	}
	return validateField("dns_burst", c.DNSBurst, MaxDNSBurst, true)
}

func validateField(name string, value, max int, allowZero bool) error {
	if allowZero {
		if value < 0 || value > max {
			return fmt.Errorf("%s must be between 0 and %d", name, max)
		}
		return nil
	}
	if value < 1 || value > max {
		return fmt.Errorf("%s must be between 1 and %d", name, max)
	}
	return nil
}

// EffectiveL3Rate computes the effective caps for an engagement. Global caps
// must be valid (a zero DNS pair is normalized to 60/10); zero override fields
// inherit the global value; positive overrides are clamped to
// min(override, global) so lowering global defaults later clamps effective
// values and never widens them.
func EffectiveL3Rate(global, override RateCaps) (RateCaps, error) {
	if err := ValidateGlobalCaps(global); err != nil {
		return RateCaps{}, fmt.Errorf("global L3 caps: %w", err)
	}
	if err := ValidateOverrideCaps(override); err != nil {
		return RateCaps{}, fmt.Errorf("override L3 caps: %w", err)
	}
	if global.DNSQueriesPerMinute == 0 && global.DNSBurst == 0 {
		global.DNSQueriesPerMinute = defaultDNSQueriesPerMinute
		global.DNSBurst = defaultDNSBurst
	}
	return RateCaps{
		PacketsPerSecond:     effectiveCap(global.PacketsPerSecond, override.PacketsPerSecond),
		PacketBurst:          effectiveCap(global.PacketBurst, override.PacketBurst),
		ConnectionsPerMinute: effectiveCap(global.ConnectionsPerMinute, override.ConnectionsPerMinute),
		ConnectionBurst:      effectiveCap(global.ConnectionBurst, override.ConnectionBurst),
		MaxConcurrent:        effectiveCap(global.MaxConcurrent, override.MaxConcurrent),
		DNSQueriesPerMinute:  effectiveCap(global.DNSQueriesPerMinute, override.DNSQueriesPerMinute),
		DNSBurst:             effectiveCap(global.DNSBurst, override.DNSBurst),
	}, nil
}

func effectiveCap(global, override int) int {
	if override == 0 {
		return global
	}
	if override < global {
		return override
	}
	return global
}
