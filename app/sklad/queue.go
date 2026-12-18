package sklad

import (
	"errors"
	"sync"
	"time"
)

// queue: bytes waiting for the next part (an upload body on the client, a download body on the server).
type queue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	max    int
	closed bool
}

var (
	errTimeout = errors.New("part time is over")
	errClosed  = errors.New("session closed")
)

func newQueue(max int) *queue {
	q := &queue{max: max}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *queue) Write(p []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for len(p) > 0 {
		for len(q.buf) >= q.max && !q.closed {
			q.cond.Wait()
		}
		if q.closed {
			return n, errClosed
		}
		k := min(len(p), q.max-len(q.buf))
		q.buf = append(q.buf, p[:k]...)
		p, n = p[k:], n+k
		q.cond.Broadcast()
	}
	return n, nil
}

// read: whatever is there (up to len(p)), waiting until the deadline; errTimeout when nothing came.
func (q *queue) read(p []byte, deadline time.Time) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.buf) == 0 && !q.closed {
		t := time.AfterFunc(time.Until(deadline), func() { q.mu.Lock(); q.cond.Broadcast(); q.mu.Unlock() })
		defer t.Stop()
		for len(q.buf) == 0 && !q.closed && time.Now().Before(deadline) {
			q.cond.Wait()
		}
	}
	if len(q.buf) == 0 {
		if q.closed {
			return 0, errClosed
		}
		return 0, errTimeout
	}
	n := copy(p, q.buf)
	q.buf = q.buf[n:]
	if len(q.buf) == 0 {
		q.buf = nil
	}
	q.cond.Broadcast()
	return n, nil
}

// wait: until there is something to send (or closed).
func (q *queue) wait() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.buf) == 0 && !q.closed {
		q.cond.Wait()
	}
	return !q.closed
}

func (q *queue) Close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}
