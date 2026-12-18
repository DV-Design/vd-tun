package sklad

// Tokens of the sync API: Authorization: Bearer <base64url(ts 8 | nonce 12 | sid 16)>.<base64url(mac 16)>.
// mac = HMAC-SHA256(key, method \n path \n first part) where key comes from the user's pre-shared secret by HKDF.
// A token is good once (nonce list), only for that method and path, and only within ±90 s of the server's clock.
// Anything else gets the same 401 as no token at all.

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	skew     = 90 * time.Second
	headLen  = 8 + 12 + 16
	macLen   = 16
	maxNonce = 200000
)

var b64 = base64.RawURLEncoding

type Key []byte

func DeriveKey(secret []byte) Key {
	k, err := hkdf.Key(sha256.New, secret, []byte("sklad"), "sklad v1 api token", 32)
	if err != nil {
		panic(err)
	}
	return k
}

func (k Key) mac(method, path string, head []byte) []byte {
	m := hmac.New(sha256.New, k)
	m.Write([]byte(method + "\n" + path + "\n"))
	m.Write(head)
	return m.Sum(nil)[:macLen]
}

// Token: a fresh token for one request of session sid.
func (k Key) Token(method, path string, sid [16]byte, now time.Time) string {
	head := make([]byte, headLen)
	binary.BigEndian.PutUint64(head, uint64(now.Unix()))
	rand.Read(head[8:20])
	copy(head[20:], sid[:])
	return b64.EncodeToString(head) + "." + b64.EncodeToString(k.mac(method, path, head))
}

var errAuth = errors.New("unauthorized")

type nonces struct {
	mu   sync.Mutex
	seen map[[12]byte]time.Time
}

// Check: the session of a valid, unused token.
func (k Key) Check(n *nonces, method, path, header string, now time.Time) ([16]byte, error) {
	var sid [16]byte
	tok, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return sid, errAuth
	}
	a, c, ok := strings.Cut(tok, ".")
	if !ok || len(a) > 64 || len(c) > 32 {
		return sid, errAuth
	}
	head, err1 := b64.DecodeString(a)
	mac, err2 := b64.DecodeString(c)
	if err1 != nil || err2 != nil || len(head) != headLen || len(mac) != macLen {
		return sid, errAuth
	}
	if !hmac.Equal(mac, k.mac(method, path, head)) {
		return sid, errAuth
	}
	t := time.Unix(int64(binary.BigEndian.Uint64(head)), 0)
	if d := now.Sub(t); d > skew || d < -skew {
		return sid, errAuth
	}
	var nc [12]byte
	copy(nc[:], head[8:20])
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.seen == nil {
		n.seen = map[[12]byte]time.Time{}
	}
	if _, dup := n.seen[nc]; dup {
		return sid, errAuth
	}
	if len(n.seen) >= maxNonce {
		for x, until := range n.seen {
			if now.After(until) {
				delete(n.seen, x)
			}
		}
		if len(n.seen) >= maxNonce {
			return sid, errAuth // flooded with valid tokens: refuse rather than forget
		}
	}
	n.seen[nc] = t.Add(2 * skew)
	copy(sid[:], head[20:])
	return sid, nil
}

// TargetName: the address the app asks for to reach Server.Target (the relay's VLESS entry)
const TargetName = "vless.polka:443"
