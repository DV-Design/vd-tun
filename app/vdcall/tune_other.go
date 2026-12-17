//go:build !linux

package vdcall

import (
	"net"
	"time"
)

func tune(c net.Conn) {
	if t, ok := c.(*net.TCPConn); ok {
		t.SetNoDelay(true)
	}
}

func nap(d time.Duration) { time.Sleep(d) }
