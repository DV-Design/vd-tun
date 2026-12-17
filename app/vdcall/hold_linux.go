package vdcall

import (
	"context"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// share: the listener and the waiting socket use one port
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

// hold sends the SYN and leaves the socket waiting in SYN_SENT: when the SYN of the VPS comes, the kernel answers it
// with the same first number. The repeats of ours get TTL 1 and die at the first hop; IP_MINTTL makes the kernel drop
// the ICMP errors about them, so they do not end the wait.
func hold(ctx context.Context, local *net.TCPAddr, to string, wait time.Duration) net.Conn {
	d := net.Dialer{LocalAddr: local, KeepAlive: -1, Timeout: wait + 15*time.Second, Control: func(n, a string, c syscall.RawConn) error {
		if err := share(n, a, c); err != nil {
			return err
		}
		return c.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_SYNCNT, 7) })
	}}
	raw := make(chan syscall.RawConn, 1)
	inner := d.Control
	d.Control = func(n, a string, c syscall.RawConn) error { raw <- c; return inner(n, a, c) }
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		c := <-raw
		mute := func(ttl, min int) {
			c.Control(func(fd uintptr) {
				unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MINTTL, min)
				unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
			})
		}
		for _, s := range []struct {
			d        time.Duration
			ttl, min int
		}{{300 * time.Millisecond, 1, 2}, {wait - 1300*time.Millisecond, 64, 0}} {
			select {
			case <-time.After(s.d):
				mute(s.ttl, s.min)
			case <-ctx.Done():
				return
			}
		}
	}()
	c, err := d.DialContext(ctx, "tcp4", to)
	if err != nil {
		return nil
	}
	return c
}
