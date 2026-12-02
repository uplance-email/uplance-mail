package backup

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// lowerPriority makes the calling (locked) OS thread nice 10 and puts its
// disk I/O in the idle class, so archiving never competes with mail.
// Failures are ignored: the backup then simply runs at normal priority.
func lowerPriority() {
	tid := unix.Gettid()
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, tid, 10)
	const ioprioWhoProcess, ioprioClassIdle = 1, 3
	_, _, _ = unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, uintptr(tid), ioprioClassIdle<<13)
}
