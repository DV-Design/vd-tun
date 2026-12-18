package sklad

import (
	"io"
	"time"

	"github.com/xtaci/smux"
)

// Shared by both ends: smux over a pair of one-way streams (the PUT parts one way, the GET parts the other).

func smuxConfig() *smux.Config {
	c := smux.DefaultConfig()
	c.KeepAliveInterval = 60 * time.Second // rare: an idle device sends almost nothing
	c.KeepAliveTimeout = 200 * time.Second
	c.MaxReceiveBuffer = 2 << 20
	c.MaxStreamBuffer = 1 << 20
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
