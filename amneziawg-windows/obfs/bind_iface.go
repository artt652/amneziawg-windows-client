package obfs

import (
	"errors"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// BindSocketToInterface4/6 forward to the inner bind. The Windows tunnel
// service pins the UDP socket to the default-route interface through them;
// without that a full tunnel would route obfuscated packets into itself.
var _ conn.BindSocketToInterface = (*Bind)(nil)

var errNoBindToInterface = errors.New("inner bind cannot bind to an interface")

func (b *Bind) BindSocketToInterface4(interfaceIndex uint32, blackhole bool) error {
	if s, ok := b.inner.(conn.BindSocketToInterface); ok {
		return s.BindSocketToInterface4(interfaceIndex, blackhole)
	}
	return errNoBindToInterface
}

func (b *Bind) BindSocketToInterface6(interfaceIndex uint32, blackhole bool) error {
	if s, ok := b.inner.(conn.BindSocketToInterface); ok {
		return s.BindSocketToInterface6(interfaceIndex, blackhole)
	}
	return errNoBindToInterface
}
