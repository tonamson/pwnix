//go:build !linux

package metrics

// diskUsage is unsupported on non-linux platforms; callers receive
// disk_supported=false with zero values rather than platform-specific syscalls.
func diskUsage(string) (total, free int64, supported bool) {
	return 0, 0, false
}
