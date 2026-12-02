//go:build !linux

package tamper

import (
	"errors"
	"os"
)

var errLinuxOnly = errors.New("tamper: kernel uevents need Linux (use -events FILE to simulate)")

// OpenKernel is Linux only.
func OpenKernel() (<-chan Input, func(), error) { return nil, nil, errLinuxOnly }

func killUser(string) (int, error) { return 0, errLinuxOnly }

// driveHasDisc is Linux only: the caller uses the size from sysfs.
func driveHasDisc(string) (disc, ok bool) { return false, false }

// rootOnly cannot check the owner here (tests on other systems).
func rootOnly(os.FileInfo) error { return nil }
