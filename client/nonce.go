package client

import (
	"crypto/rand"
	"encoding/binary"
	"sync/atomic"
)

// NonceSource hands out nonces for one issuer. Nonces only need to be unused
// by that issuer, not sequential, so it counts up from a random start: its
// own nonces never repeat, and another source for the same key (say, a
// second client run with the same key file) overlaps its range only with
// negligible probability. It is safe for concurrent use.
type NonceSource struct {
	next atomic.Uint64
}

func NewNonceSource() *NonceSource {
	var b [8]byte
	rand.Read(b[:])
	s := &NonceSource{}
	s.next.Store(binary.BigEndian.Uint64(b[:]))
	return s
}

// Next returns an unused nonce.
func (s *NonceSource) Next() uint64 {
	return s.next.Add(1) - 1
}
