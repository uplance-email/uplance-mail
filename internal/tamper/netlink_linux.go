//go:build linux

package tamper

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// OpenKernel listens to kernel uevents (NETLINK_KOBJECT_UEVENT, multicast
// group 1). The kernel sends every event to all listeners on its own, next
// to calling the hotplug helper (/sbin/mdev), so this neither depends on nor
// disturbs mdev. Only messages from the kernel (sender port 0) count. The
// returned stop function ends the reader within a second.
func OpenKernel() (<-chan Input, func(), error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_KOBJECT_UEVENT)
	if err != nil {
		return nil, nil, fmt.Errorf("tamper: netlink socket: %w", err)
	}
	// A large buffer (root may exceed rmem_max) so a burst of events, e.g. a
	// USB hub with many ports, does not overflow; if it still does, the
	// watcher rescans sysfs.
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, 16<<20) != nil {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 16<<20)
	}
	tv := syscall.Timeval{Sec: 1}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: 1}); err != nil {
		syscall.Close(fd)
		return nil, nil, fmt.Errorf("tamper: netlink bind: %w", err)
	}
	ch := make(chan Input, 256)
	var stopped atomic.Bool
	go func() {
		defer close(ch)
		defer syscall.Close(fd)
		buf := make([]byte, 64<<10)
		for !stopped.Load() {
			n, from, err := syscall.Recvfrom(fd, buf, 0)
			switch {
			case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EINTR):
				continue
			case errors.Is(err, syscall.ENOBUFS):
				ch <- Input{Overflow: true}
				continue
			case err != nil:
				ch <- Input{Err: fmt.Errorf("tamper: netlink receive: %w", err)}
				return
			}
			if sa, ok := from.(*syscall.SockaddrNetlink); !ok || sa.Pid != 0 {
				continue // not from the kernel
			}
			ev, err := ParseUevent(buf[:n])
			if err != nil {
				continue
			}
			ch <- Input{Ev: &ev}
		}
	}()
	return ch, func() { stopped.Store(true) }, nil
}

// killUser sends SIGKILL to every process whose real or effective uid is
// that of name. Returns how many it signalled.
func killUser(name string) (int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	self := os.Getpid()
	n := 0
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self || pid <= 1 {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/status")
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(l, "Uid:") {
				continue
			}
			f := strings.Fields(l)
			if len(f) >= 3 && (f[1] == u.Uid || f[2] == u.Uid) {
				if syscall.Kill(pid, syscall.SIGKILL) == nil {
					n++
				}
			}
			break
		}
	}
	return n, nil
}

// driveHasDisc asks an optical drive (sr*) whether a disc is in it
// (CDROM_DRIVE_STATUS). Opening the drive also makes the kernel revalidate
// its size. ok is false for other devices or when the drive does not answer
// within 2 s; the caller then uses the size from sysfs.
func driveHasDisc(name string) (disc, ok bool) {
	if !strings.HasPrefix(name, "sr") || strings.ContainsAny(name, "/.") {
		return false, false
	}
	type res struct{ disc, ok bool }
	done := make(chan res, 1)
	go func() {
		f, err := os.OpenFile("/dev/"+name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			done <- res{}
			return
		}
		defer f.Close()
		const cdromDriveStatus, cdslCurrent, cdsDiscOK = 0x5326, 0x7fffffff, 4
		st, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), cdromDriveStatus, cdslCurrent)
		done <- res{disc: errno == 0 && st == cdsDiscOK, ok: errno == 0}
	}()
	select {
	case r := <-done:
		return r.disc, r.ok
	case <-time.After(2 * time.Second):
		return false, false
	}
}

// rootOnly reports why a file holding a secret is not safe: it must belong
// to root and be unreadable for group and others.
func rootOnly(fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read the owner")
	}
	if st.Uid != 0 {
		return fmt.Errorf("owned by uid %d, not root", st.Uid)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("mode %04o (chmod 600)", fi.Mode().Perm())
	}
	return nil
}
