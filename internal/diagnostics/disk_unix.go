//go:build unix

package diagnostics

import "syscall"

// diskFree returns the bytes available to us and the size of the file
// system holding dir.
func diskFree(dir string) (free, total int64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	bs := int64(st.Bsize) //nolint:unconvert // int32/uint32/int64 by platform
	return int64(st.Bavail) * bs, int64(st.Blocks) * bs, nil
}
