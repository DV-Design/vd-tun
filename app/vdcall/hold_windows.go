package vdcall

import (
	"context"
	"net"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func share(_, _ string, c syscall.RawConn) (err error) {
	if e := c.Control(func(fd uintptr) {
		err = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
	}); e != nil {
		return e
	}
	return err
}

// hold sends the SYN and leaves the socket waiting: Windows lets a program choose the pause before the first repeat, up
// to 65 s, so nothing has to be hidden. NOT TESTED on a real Windows yet; where it does not work the usual paths stay.
func hold(ctx context.Context, local *net.TCPAddr, to string, wait time.Duration) net.Conn {
	d := net.Dialer{LocalAddr: local, KeepAlive: -1, Timeout: wait + 15*time.Second, Control: func(n, a string, c syscall.RawConn) (err error) {
		if err = share(n, a, c); err != nil {
			return err
		}
		e := c.Control(func(fd uintptr) {
			p := struct { // TCP_INITIAL_RTO_PARAMETERS
				Rtt uint16 // ms
				Max uint8  // repeats
			}{65530, 1}
			var n uint32
			const sioTCPInitialRTO = 0x98000011
			err = windows.WSAIoctl(windows.Handle(fd), sioTCPInitialRTO, (*byte)(unsafe.Pointer(&p)), uint32(unsafe.Sizeof(p)), nil, 0, &n, nil, 0)
		})
		if e != nil {
			return e
		}
		return err // without it the repeats would tell the censor who began: rather no boost
	}}
	c, err := d.DialContext(ctx, "tcp4", to)
	if err != nil {
		return nil
	}
	return c
}
