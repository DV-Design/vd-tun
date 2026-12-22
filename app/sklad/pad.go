package sklad

// Padding (apps from 0.4.8, first byte 3): the connections inside start with greetings of well-known sizes, and TLS keeps
// sizes visible. So small pieces travel in records with random padding:
//
//	length 2 | padding 2 | data | padding
//
// Big pieces (a transfer) are left as they are, and padding never takes more than padFree bytes plus 1/20 of the data.

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
)

const (
	padVersion = 3
	padFree    = 64 << 10
	padSmall   = 2 << 10 // up to this: up to 900 bytes of padding
	padMedium  = 8 << 10 // up to this: up to 255 bytes
	padMax     = 900
)

type padWriter struct {
	w    io.Writer
	data int64
	pad  int64
}

func (p *padWriter) Write(b []byte) (int, error) {
	done := 0
	for len(b) > 0 {
		k := min(len(b), 0xffff)
		n := 0
		if k <= padSmall {
			n = rand.IntN(padMax + 1)
		} else if k <= padMedium {
			n = rand.IntN(256)
		}
		if p.pad+int64(n) > padFree+p.data/20 {
			n = 0
		}
		rec := make([]byte, 4+k+n) // the padding is zeros: TLS hides them
		binary.BigEndian.PutUint16(rec, uint16(k))
		binary.BigEndian.PutUint16(rec[2:], uint16(n))
		copy(rec[4:], b[:k])
		if _, err := p.w.Write(rec); err != nil {
			return done, err
		}
		p.data, p.pad = p.data+int64(k), p.pad+int64(n)
		b, done = b[k:], done+k
	}
	return done, nil
}

type padReader struct {
	r    io.Reader
	data int // left of the record's data and padding
	pad  int
}

var errRecord = errors.New("bad record")

func (p *padReader) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for p.data == 0 {
		if p.pad > 0 {
			if _, err := io.CopyN(io.Discard, p.r, int64(p.pad)); err != nil {
				return 0, err
			}
			p.pad = 0
		}
		var h [4]byte
		if _, err := io.ReadFull(p.r, h[:]); err != nil {
			return 0, err
		}
		p.data, p.pad = int(binary.BigEndian.Uint16(h[:])), int(binary.BigEndian.Uint16(h[2:]))
		if p.data == 0 || p.pad > padMax {
			return 0, errRecord
		}
	}
	n, err := p.r.Read(b[:min(len(b), p.data)])
	p.data -= n
	return n, err
}
