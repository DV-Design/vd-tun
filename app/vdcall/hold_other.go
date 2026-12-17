//go:build unix && !linux

package vdcall

import (
	"context"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func share(_, _ string, c syscall.RawConn) (err error) {
	if e := c.Control(func(fd uintptr) {
		if err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err == nil {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}
	}); e != nil {
		return e
	}
	return err
}

// hold sends the SYN and closes the socket before the first repeat: macOS repeats after 50 ms when it knows the host and
// gives up after 14 s, so a waiting socket is of no use there. The listener on the same port takes what comes.
func hold(ctx context.Context, local *net.TCPAddr, to string, _ time.Duration) net.Conn {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	d := net.Dialer{LocalAddr: local, KeepAlive: -1, Control: share}
	if c, err := d.DialContext(ctx, "tcp4", to); err == nil {
		c.Close() // the VPS never answers
	}
	return nil
}
