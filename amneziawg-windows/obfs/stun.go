package obfs

// STUN masking, ported from masking_stun.c of wg-obfuscator v1.6.

import (
	"crypto/rand"
	"encoding/binary"
	"hash/crc32"
	"net/netip"
)

const (
	stunTypeDataInd  = 0x0115
	stunBindingReq   = 0x0001
	stunBindingResp  = 0x0101
	stunAttrXorMap   = 0x0020
	stunAttrFingerpr = 0x8028
	stunAttrData     = 0x0013

	stunHeader       = 20
	stunWrapOverhead = 24 // STUN header + DATA attribute header
)

var stunCookie = [4]byte{0x21, 0x12, 0xA4, 0x42}

func stunCheckMagic(b []byte) bool {
	return len(b) >= 8 && b[4] == stunCookie[0] && b[5] == stunCookie[1] && b[6] == stunCookie[2] && b[7] == stunCookie[3]
}

func stunPeekType(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

func stunWriteHeader(b []byte, typ uint16, mlen uint16, txid []byte) {
	binary.BigEndian.PutUint16(b[0:], typ)
	binary.BigEndian.PutUint16(b[2:], mlen)
	copy(b[4:8], stunCookie[:])
	copy(b[8:20], txid)
}

// stunFingerprint appends a FINGERPRINT attribute over pkt[:cur] and returns 8.
// The C code computes the CRC before the length field is final, keep that.
func stunFingerprint(pkt []byte, cur int) int {
	b := pkt[cur:]
	binary.BigEndian.PutUint16(b[0:], stunAttrFingerpr)
	binary.BigEndian.PutUint16(b[2:], 4)
	binary.BigEndian.PutUint32(b[4:], crc32.ChecksumIEEE(pkt[:cur])^0x5354554e)
	return 8
}

// stunBindingRequest builds a Binding Request with only a FINGERPRINT.
func stunBindingRequest(out []byte) int {
	var txid [12]byte
	rand.Read(txid[:])
	stunWriteHeader(out, stunBindingReq, 0, txid[:])
	mlen := stunFingerprint(out, stunHeader)
	binary.BigEndian.PutUint16(out[2:], uint16(mlen))
	return stunHeader + mlen
}

// stunBindingSuccess answers a Binding Request with XOR-MAPPED-ADDRESS + FINGERPRINT.
func stunBindingSuccess(out []byte, txid []byte, src netip.AddrPort) int {
	stunWriteHeader(out, stunBindingResp, 0, txid)
	b := out[stunHeader:]
	binary.BigEndian.PutUint16(b[0:], stunAttrXorMap)
	binary.BigEndian.PutUint16(b[2:], 8)
	b[4] = 0
	b[5] = 0x01 // IPv4
	binary.BigEndian.PutUint16(b[6:], src.Port())
	b[6] ^= stunCookie[0]
	b[7] ^= stunCookie[1]
	a4 := src.Addr().Unmap().As4()
	for i := 0; i < 4; i++ {
		b[8+i] = a4[i] ^ stunCookie[i]
	}
	mlen := 12
	mlen += stunFingerprint(out, stunHeader+mlen)
	binary.BigEndian.PutUint16(out[2:], uint16(mlen))
	return stunHeader + mlen
}

// stunWrap writes a Data Indication header into buf[:24]; the payload must
// already be at buf[24:24+n]. Returns the total length.
func stunWrap(buf []byte, n int) int {
	var txid [12]byte
	rand.Read(txid[:])
	stunWriteHeader(buf, stunTypeDataInd, 0, txid[:]) // length 0, as the C code sends
	binary.BigEndian.PutUint16(buf[20:], stunAttrData)
	binary.BigEndian.PutUint16(buf[22:], uint16(n))
	return stunWrapOverhead + n
}

// stunUnwrap returns the payload offset and length of a Data Indication.
func stunUnwrap(b []byte) (off, n int, ok bool) {
	if len(b) < stunWrapOverhead || stunPeekType(b) != stunTypeDataInd {
		return 0, 0, false
	}
	msgLen := int(binary.BigEndian.Uint16(b[2:]))
	if msgLen+stunHeader > len(b) {
		return 0, 0, false
	}
	if binary.BigEndian.Uint16(b[20:]) != stunAttrData {
		return 0, 0, false
	}
	dl := int(binary.BigEndian.Uint16(b[22:]))
	if dl+stunWrapOverhead > len(b) {
		return 0, 0, false
	}
	return stunWrapOverhead, dl, true
}
