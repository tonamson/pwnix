//go:build darwin

package ops

import "syscall"

// diskUsage reports total/free bytes for path on macOS. darwin's Statfs_t uses
// different integer widths than linux (Bsize uint32, Blocks/Bavail uint64), so
// the linux body cannot be shared; the guard semantics (clamp to int64) are
// identical.
func diskUsage(path string) (total, free int64, supported bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, false
	}
	const maxInt64 = uint64(^uint64(0) >> 1)
	bsize := uint64(st.Bsize)
	totalU := st.Blocks * bsize
	freeU := st.Bavail * bsize
	if totalU > maxInt64 {
		totalU = maxInt64
	}
	if freeU > maxInt64 {
		freeU = maxInt64
	}
	return int64(totalU), int64(freeU), true
}
