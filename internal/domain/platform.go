package domain

import "errors"

// TargetMode identifies the only supported M10 execution target mode.
type TargetMode string

const TargetModeAssignedSandbox TargetMode = "assigned_sandbox"

// ErrUnsupportedTargetMode is returned for lab/production/unknown target modes.
var ErrUnsupportedTargetMode = errors.New("domain: unsupported target mode")

func (m TargetMode) Valid() bool { return m == TargetModeAssignedSandbox }

// ParseTargetMode accepts only assigned_sandbox; lab/production/other fail closed.
func ParseTargetMode(raw string) (TargetMode, error) {
	m := TargetMode(raw)
	if !m.Valid() {
		return "", ErrUnsupportedTargetMode
	}
	return m, nil
}

// ValidateTargetMode requires a valid assigned_sandbox mode and an explicit
// operator assignment marker.
func ValidateTargetMode(mode TargetMode, explicitAssignment bool) error {
	if !mode.Valid() {
		return ErrUnsupportedTargetMode
	}
	if !explicitAssignment {
		return errors.New("domain: target mode requires explicit operator assignment")
	}
	return nil
}
