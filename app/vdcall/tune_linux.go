package vdcall

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// tune keeps little unsent data in the socket, so urgent packets do not wait behind a file
func tune(c net.Conn) {
	if t, ok := c.(*net.TCPConn); ok {
		t.SetNoDelay(true)
		if r, err := t.SyscallConn(); err == nil {
			r.Control(func(fd uintptr) {
				syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, 25, 128<<10) // TCP_NOTSENT_LOWAT
				syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, "bbr")
			})
		}
	}
}

// nap sleeps exactly: Go's own timers are late by up to a millisecond
func nap(d time.Duration) { ts := unix.NsecToTimespec(int64(d)); unix.Nanosleep(&ts, nil) }
