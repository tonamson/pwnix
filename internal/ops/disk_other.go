//go:build !linux

package ops

// diskUsage is unsupported outside Linux; preflight reports the disk check as
// skipped rather than inventing a value.
func diskUsage(string) (total, free int64, supported bool) {
	return 0, 0, false
}
