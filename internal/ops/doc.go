// Package ops contains the production-operations orchestration layer.
//
// It is intentionally thin: pinning, backup archives, retention policies and
// operational metrics snapshots are owned by the U6 packages and reused rather
// than duplicated. The baseline contract gate in this package records and
// verifies the exact interfaces that the production hardening tasks build on.
package ops
