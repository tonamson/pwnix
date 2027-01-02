//go:build !linux && !darwin

package ops

// diskUsage is unsupported on platforms without a statfs implementation
// (linux and darwin provide one); preflight reports the disk check as skipped
// rather than inventing a value.
func diskUsage(string) (total, free int64, supported bool) {
	return 0, 0, false
}
