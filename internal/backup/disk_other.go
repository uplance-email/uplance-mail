//go:build !unix && !windows

package backup

import "errors"

func diskFree(string) (int64, int64, error) {
	return 0, 0, errors.New("not supported on this platform")
}
