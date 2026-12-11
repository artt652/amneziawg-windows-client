// Package obfs implements the wire protocol of ClusterM/wg-obfuscator v1.6
// (https://github.com/ClusterM/wg-obfuscator) as a conn.Bind wrapper, so a
// WireGuard/AmneziaWG client can talk to a wg-obfuscator server directly,
// without a local obfuscator process.
//
// Ported from obfuscation.h / obfuscation.c (GPL-3.0). This package is
// therefore distributed under GPL-3.0 as well.
package obfs

import (
	"encoding/binary"
	"math/rand/v2"
	"sync"
)

const (
	// Version is OBFUSCATION_VERSION of wg-obfuscator v1.6.
	Version = 1

	wgTypeHandshake     = 1
	wgTypeHandshakeResp = 2
	wgTypeCookie        = 3
	wgTypeData          = 4

	maxDummyTotal     = 1024 // MAX_DUMMY_LENGTH_TOTAL
	maxDummyHandshake = 512  // MAX_DUMMY_LENGTH_HANDSHAKE

	// DefaultMaxDummy is MAX_DUMMY_LENGTH_DATA_DEFAULT.
	DefaultMaxDummy = 4
)

func wgType(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }

// isObfuscated mirrors is_obfuscated(): plain WireGuard starts with type 1..4.
func isObfuscated(b []byte) bool {
	t := wgType(b)
	return !(t >= 1 && t <= 4)
}

// crc8 tables: one step of the original bit-by-bit CRC8 (poly 0x8C), split into
// the contribution of the state and of the input byte, exactly as obfuscation.c.
var crcA, crcB [256]byte

func crc8Step(crc, in byte) byte {
	for j := 0; j < 8; j++ {
		mix := (crc ^ in) & 1
		crc >>= 1
		if mix != 0 {
			crc ^= 0x8C
		}
		in >>= 1
	}
	return crc
}

func init() {
	for i := 0; i < 256; i++ {
		crcA[i] = crc8Step(byte(i), 0)
		crcB[i] = crc8Step(0, byte(i))
	}
}

// keystream caches the XOR keystream, which depends only on the key and
// (packet length mod 256). Row c holds keystream bytes for length class c.
type keystream struct {
	key  []byte
	mu   sync.RWMutex
	rows [256][]byte
}

func newKeystream(key []byte) *keystream {
	return &keystream{key: append([]byte(nil), key...)}
}

const keystreamRowMax = 2048

// row returns at least min(n, keystreamRowMax) keystream bytes for class cls.
func (k *keystream) row(cls int, n int) []byte {
	if n > keystreamRowMax {
		n = keystreamRowMax
	}
	k.mu.RLock()
	r := k.rows[cls]
	k.mu.RUnlock()
	if len(r) >= n {
		return r
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	r = k.rows[cls]
	if len(r) >= n {
		return r
	}
	want := (n + 255) &^ 255
	if want > keystreamRowMax {
		want = keystreamRowMax
	}
	nr := make([]byte, want)
	k.fill(nr, cls)
	k.rows[cls] = nr
	return nr
}

// fill computes keystream bytes from position 0 for length class cls.
func (k *keystream) fill(dst []byte, cls int) {
	kl := len(k.key)
	var crc byte
	ki := 0
	for i := range dst {
		in := k.key[ki] + byte(cls) + byte(kl) // uint8 wrap-around, as in C
		crc = crcA[crc] ^ crcB[in]
		dst[i] = crc
		if ki++; ki == kl {
			ki = 0
		}
	}
}

// xor applies xor_data() to b in place.
func (k *keystream) xor(b []byte) {
	n := len(b)
	if n == 0 {
		return
	}
	cls := n & 0xFF
	ks := k.row(cls, n)
	m := n
	if m > len(ks) {
		m = len(ks)
	}
	for i := 0; i < m; i++ {
		b[i] ^= ks[i]
	}
	if m < n {
		// Tail beyond the cached row: continue the CRC chain.
		kl := len(k.key)
		crc := ks[m-1]
		ki := m % kl
		for i := m; i < n; i++ {
			in := k.key[ki] + byte(cls) + byte(kl)
			crc = crcA[crc] ^ crcB[in]
			b[i] ^= crc
			if ki++; ki == kl {
				ki = 0
			}
		}
	}
}

// encode obfuscates the WireGuard packet in buf[:n] in place and returns the new
// length. buf must have room for n+maxDummyHandshake bytes (or up to
// maxDummyTotal, whichever is smaller).
func (k *keystream) encode(buf []byte, n int, version int, maxDummyData int) int {
	if version >= 1 {
		t := wgType(buf)
		rnd := byte(1 + rand.IntN(255))
		buf[0] ^= rnd
		buf[1] = rnd
		if n < maxDummyTotal {
			dummy := 0
			maxDummy := maxDummyTotal - n
			switch t {
			case wgTypeHandshake, wgTypeHandshakeResp:
				dummy = rand.IntN(min(maxDummy, maxDummyHandshake))
			case wgTypeCookie, wgTypeData:
				if maxDummyData > 0 {
					dummy = rand.IntN(min(maxDummy, maxDummyData))
				}
			}
			buf[2] = byte(dummy)
			buf[3] = byte(dummy >> 8)
			for i := n; i < n+dummy; i++ {
				buf[i] = 0xFF
			}
			n += dummy
		}
	}
	k.xor(buf[:n])
	return n
}

// decode reverses encode in place. It returns the plain length and the
// detected version, or -1 if the result is not a WireGuard packet (wrong key,
// junk or a truncated packet).
func (k *keystream) decode(buf []byte) (n int, version int) {
	n = len(buf)
	if n < 4 {
		return -1, 0
	}
	k.xor(buf)
	if !isObfuscated(buf) {
		return n, 0 // version 0: XOR only
	}
	buf[0] ^= buf[1]
	dummy := int(buf[2]) | int(buf[3])<<8
	n -= dummy
	buf[1], buf[2], buf[3] = 0, 0, 0
	if n < 4 || isObfuscated(buf) {
		return -1, 0
	}
	return n, 1
}
