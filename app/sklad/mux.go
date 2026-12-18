package sklad

import (
	"io"
	"time"

	"github.com/xtaci/smux"
)

// Shared by both ends: smux over a pair of one-way streams (the PUT parts one way, the GET parts the other).

// Version 2 of smux gives every stream its own window: one that is read slowly holds only itself. With version 1
// (apps up to 0.4.5) it held the whole session; the server still speaks it with them.
func smuxConfig(version int) *smux.Config {
	c := smux.DefaultConfig()
	c.Version = version
	c.KeepAliveInterval = 60 * time.Second // rare: an idle device sends almost nothing
	c.KeepAliveTimeout = 200 * time.Second
	c.MaxReceiveBuffer = 2 << 20
	c.MaxStreamBuffer = 1 << 20
	if version == 2 {
		c.MaxReceiveBuffer = 16 << 20 // all streams together: reached only when 16 of them stand still
	}
	return c
}

type pipeConn struct {
	r io.Reader
	w io.Writer
	c func()
}

func (p *pipeConn) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeConn) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeConn) Close() error                { p.c(); return nil }
