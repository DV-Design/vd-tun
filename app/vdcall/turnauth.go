package vdcall

import (
	"bufio"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"time"
)

// The first messages are those of an ordinary TURN client. The server passes them to a real TURN server until a message
// carries a user name and MESSAGE-INTEGRITY made with a tunnel key, so a stranger only ever talks to the real server.
const (
	stunCookie   = 0x2112A442
	mAllocate    = 0x0003
	mAllocateOK  = 0x0103
	mAllocateErr = 0x0113
	aUser        = 0x0006
	aIntegrity   = 0x0008
	aError       = 0x0009
	aRealm       = 0x0014
	aNonce       = 0x0015
	aXorRelayed  = 0x0016
	aXorMapped   = 0x0020
	aTransport   = 0x0019
	aLifetime    = 0x000D
)

type stunMsg struct {
	typ   uint16
	tid   [12]byte
	attrs map[uint16][]byte
	raw   []byte
	miAt  int // where MESSAGE-INTEGRITY starts, 0 if none
}

func readStun(r io.Reader) (*stunMsg, []byte, error) {
	h := make([]byte, 20)
	if n, err := io.ReadFull(r, h[:1]); err != nil {
		return nil, h[:n], err
	}
	if h[0]&0xC0 != 0 {
		return nil, h[:1], errors.New("not STUN")
	}
	if n, err := io.ReadFull(r, h[1:]); err != nil {
		return nil, h[:1+n], err
	}
	l := int(get16(h[2:]))
	if binary.BigEndian.Uint32(h[4:]) != stunCookie || l > 2048 || l%4 != 0 {
		return nil, h, errors.New("not STUN")
	}
	raw := append(h, make([]byte, l)...)
	if n, err := io.ReadFull(r, raw[20:]); err != nil {
		return nil, raw[:20+n], err
	}
	m := &stunMsg{typ: get16(raw), attrs: map[uint16][]byte{}, raw: raw}
	copy(m.tid[:], raw[8:20])
	for p := 20; p+4 <= len(raw); {
		t, n := get16(raw[p:]), int(get16(raw[p+2:]))
		if p+4+n > len(raw) {
			return nil, raw, errors.New("bad STUN")
		}
		if t == aIntegrity {
			m.miAt = p
		}
		if _, ok := m.attrs[t]; !ok {
			m.attrs[t] = raw[p+4 : p+4+n]
		}
		p += 4 + (n+3)&^3
	}
	return m, raw, nil
}

type attr struct {
	t uint16
	v []byte
}

func buildStun(typ uint16, tid [12]byte, key []byte, as ...attr) []byte {
	b := make([]byte, 20)
	put16(b, typ)
	binary.BigEndian.PutUint32(b[4:], stunCookie)
	copy(b[8:], tid[:])
	for _, a := range as {
		b = append(b, byte(a.t>>8), byte(a.t), byte(len(a.v)>>8), byte(len(a.v)))
		b = append(b, a.v...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	put16(b[2:], uint16(len(b)-20))
	if key != nil {
		put16(b[2:], uint16(len(b)-20+24))
		b = append(b, 0, aIntegrity, 0, 20)
		b = append(b, integrity(b[:len(b)-4], key)...)
	}
	return b
}

func integrity(b, key []byte) []byte { h := hmac.New(sha1.New, key); h.Write(b); return h.Sum(nil) }
func (m *stunMsg) checks(key []byte) bool {
	if m.miAt == 0 {
		return false
	}
	b := append([]byte(nil), m.raw[:m.miAt]...)
	put16(b[2:], uint16(m.miAt-20+24))
	return hmac.Equal(m.attrs[aIntegrity], integrity(b, key))
}
func turnKey(user, realm string, secret []byte) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(user))
	k := md5.Sum([]byte(user + ":" + realm + ":" + base64.StdEncoding.EncodeToString(h.Sum(nil))))
	return k[:]
}

type hello struct {
	User [5]byte // id of the tunnel user
	SID  [10]byte
	Have uint64 // what the client has received
}

// name looks like the user name of time-limited TURN credentials: "<expiry>:<id>"
func (h hello) name() string {
	var b [21]byte
	copy(b[:], h.User[:])
	copy(b[5:], h.SID[:])
	put48(b[15:], h.Have)
	return fmt.Sprintf("%d:%s", time.Now().Add(time.Hour).Unix(), base64.RawURLEncoding.EncodeToString(b[:]))
}
func parseName(s string) (h hello, ok bool) {
	a, b, f := strings.Cut(s, ":")
	if !f {
		return
	}
	exp, err := strconv.ParseInt(a, 10, 64)
	raw, e2 := base64.RawURLEncoding.DecodeString(b)
	if d := exp - time.Now().Unix(); err != nil || e2 != nil || len(raw) != 21 || d < 0 || d > 7500 {
		return
	}
	copy(h.User[:], raw)
	copy(h.SID[:], raw[5:])
	h.Have = get48(raw[15:])
	return h, true
}

var udpTransport = []byte{17, 0, 0, 0}

// clientAuth: Allocate -> 401 with realm and nonce -> Allocate with credentials -> success
func clientAuth(c net.Conn, h hello, secret []byte) (*bufio.Reader, []step, error) {
	c.SetDeadline(time.Now().Add(8 * time.Second))
	defer c.SetDeadline(time.Time{})
	var tid [12]byte
	rand.Read(tid[:])
	until(time.Now().Add(time.Duration(50+mrand.IntN(150))*time.Microsecond), nil)
	if _, err := c.Write(buildStun(mAllocate, tid, nil, attr{aTransport, udpTransport})); err != nil {
		return nil, nil, err
	}
	r := bufio.NewReaderSize(c, 64<<10)
	m, _, err := readStun(r)
	if err != nil {
		return nil, nil, err
	}
	realm, nonce := m.attrs[aRealm], m.attrs[aNonce]
	if m.typ != mAllocateErr || nonce == nil {
		return nil, nil, fmt.Errorf("unexpected answer %#x", m.typ)
	}
	until(time.Now().Add(time.Duration(90+mrand.IntN(120))*time.Microsecond), nil)
	name := h.name()
	key := turnKey(name, string(realm), secret)
	rand.Read(tid[:])
	if _, err = c.Write(buildStun(mAllocate, tid, key, attr{aTransport, udpTransport}, attr{aUser, []byte(name)}, attr{aRealm, realm}, attr{aNonce, nonce})); err != nil {
		return nil, nil, err
	}
	if m, _, err = readStun(r); err != nil {
		return nil, nil, err
	}
	if m.typ != mAllocateOK || !m.checks(key) {
		return nil, nil, errors.New("not accepted")
	}
	return r, opening(key, 0), nil
}
