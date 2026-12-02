//go:build !unix && !windows

package diskspace

import "errors"

// Free is not supported on this platform.
func Free(string) (int64, int64, error) {
	return 0, 0, errors.New("not supported on this platform")
}
