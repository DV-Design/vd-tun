//go:build !darwin && !linux

package tunhelper

import (
	"errors"
	"net"
)

func peerUID(c net.Conn) (int, error) { return -1, errors.New("not supported") }
