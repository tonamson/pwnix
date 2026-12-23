//go:build linux

package metrics

import "syscall"

func diskUsage(path string) (total, free int64, supported bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, false
	}
	const maxInt64 = uint64(^uint64(0) >> 1)
	bsize := uint64(st.Bsize)
	totalU := uint64(st.Blocks) * bsize
	freeU := uint64(st.Bavail) * bsize
	if totalU > maxInt64 {
		totalU = maxInt64
	}
	if freeU > maxInt64 {
		freeU = maxInt64
	}
	return int64(totalU), int64(freeU), true
}
