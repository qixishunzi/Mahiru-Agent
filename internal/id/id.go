// Package id generates stable, time-ordered, prefixed identifiers such as
// "srv_01JD3Q6W5Z8M7X9K2B4N6P8R0T". The suffix uses the ULID layout:
// 48-bit millisecond timestamp + 80 bits of crypto randomness, encoded with
// Crockford base32 (26 characters).
package id

import (
	"crypto/rand"
	"encoding/binary"
	"strings"
	"sync"
	"time"
)

const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	mu       sync.Mutex
	lastMs   uint64
	lastRand [10]byte
)

// New returns prefix + "_" + a 26 character ULID. IDs generated within the
// same millisecond are monotonically increasing.
func New(prefix string) string {
	var b [16]byte
	ms := uint64(time.Now().UnixMilli())

	mu.Lock()
	if ms <= lastMs {
		ms = lastMs
		// increment the random part to keep monotonic order
		for i := 9; i >= 0; i-- {
			lastRand[i]++
			if lastRand[i] != 0 {
				break
			}
		}
	} else {
		lastMs = ms
		if _, err := rand.Read(lastRand[:]); err != nil {
			mu.Unlock()
			panic("id: crypto/rand failed: " + err.Error())
		}
	}
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], ms)
	copy(b[0:6], ts[2:8])
	copy(b[6:16], lastRand[:])
	mu.Unlock()

	var sb strings.Builder
	sb.Grow(len(prefix) + 27)
	if prefix != "" {
		sb.WriteString(prefix)
		sb.WriteByte('_')
	}
	sb.WriteString(encode(b))
	return sb.String()
}

// encode encodes 128 bits into 26 Crockford base32 characters.
func encode(b [16]byte) string {
	var out [26]byte
	// Treat as a 130-bit number with 2 leading zero bits.
	hi := binary.BigEndian.Uint64(b[0:8])
	lo := binary.BigEndian.Uint64(b[8:16])
	for i := 25; i >= 0; i-- {
		out[i] = alphabet[lo&0x1f]
		lo = (lo >> 5) | (hi << 59)
		hi >>= 5
	}
	return string(out[:])
}

// Token returns n random bytes encoded as URL-safe base32 (lowercase, no padding).
func Token(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic("id: crypto/rand failed: " + err.Error())
	}
	const lower = "0123456789abcdefghjkmnpqrstvwxyz"
	var sb strings.Builder
	var acc uint32
	bits := 0
	for _, c := range buf {
		acc = acc<<8 | uint32(c)
		bits += 8
		for bits >= 5 {
			bits -= 5
			sb.WriteByte(lower[(acc>>uint(bits))&0x1f])
		}
	}
	if bits > 0 {
		sb.WriteByte(lower[(acc<<uint(5-bits))&0x1f])
	}
	return sb.String()
}

// Prefix returns the prefix part of an id ("srv" for "srv_01…").
func Prefix(s string) string {
	if i := strings.IndexByte(s, '_'); i > 0 {
		return s[:i]
	}
	return ""
}
