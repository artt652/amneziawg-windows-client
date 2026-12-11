package obfs

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"
)

func wgPacket(typ uint32, n int) []byte {
	p := make([]byte, n)
	binary.LittleEndian.PutUint32(p, typ)
	for i := 4; i < n; i++ {
		p[i] = byte(rand.IntN(256))
	}
	return p
}

func TestRoundTrip(t *testing.T) {
	ks := newKeystream([]byte("jnD1j4zRQjv9Unsh7xZfZVTZUHEMO0olJAMqUfpLwIKpSnB4O1RssWAgnMDxlFl6"))
	for _, tc := range []struct {
		typ uint32
		n   int
	}{{1, 148}, {2, 92}, {3, 64}, {4, 32}, {4, 1420}, {4, 3000}} {
		for i := 0; i < 200; i++ {
			p := wgPacket(tc.typ, tc.n)
			buf := make([]byte, bufSize)
			copy(buf, p)
			n := ks.encode(buf, len(p), Version, 4)
			if !isObfuscated(buf[:n]) {
				t.Fatalf("type %d: encoded packet still looks like WireGuard", tc.typ)
			}
			m, ver := ks.decode(buf[:n])
			if m != len(p) || ver != 1 || !bytes.Equal(buf[:m], p) {
				t.Fatalf("type %d len %d: round trip failed (m=%d ver=%d)", tc.typ, tc.n, m, ver)
			}
		}
	}
}

func TestWrongKeyDropped(t *testing.T) {
	a, b := newKeystream([]byte("right")), newKeystream([]byte("wrong"))
	drops := 0
	for i := 0; i < 1000; i++ {
		p := wgPacket(4, 200)
		buf := make([]byte, bufSize)
		copy(buf, p)
		n := a.encode(buf, len(p), Version, 4)
		if m, _ := b.decode(buf[:n]); m < 0 {
			drops++
		}
	}
	if drops < 950 {
		t.Fatalf("wrong key accepted too often: %d/1000 dropped", drops)
	}
}

func TestStunWrap(t *testing.T) {
	buf := make([]byte, 200)
	copy(buf[24:], []byte("payload-bytes"))
	n := stunWrap(buf, 13)
	if !stunCheckMagic(buf) || stunPeekType(buf) != stunTypeDataInd {
		t.Fatal("bad STUN header")
	}
	off, ln, ok := stunUnwrap(buf[:n])
	if !ok || string(buf[off:off+ln]) != "payload-bytes" {
		t.Fatal("unwrap failed")
	}
}

func TestExtractSettings(t *testing.T) {
	in := "private_key=aa\nobfuscator_key=k=1\nobfuscator_masking=stun\nobfuscator_max_dummy=0\nreplace_peers=true\n"
	rest, cfg, err := ExtractSettings(in)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Key != "k=1" || cfg.Masking != MaskingSTUN || cfg.MaxDummy != 0 {
		t.Fatalf("bad cfg %+v", cfg)
	}
	if rest != "private_key=aa\nreplace_peers=true\n" {
		t.Fatalf("bad rest %q", rest)
	}
}
