package obfs

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// Masking selects how obfuscated packets are wrapped on the wire.
type Masking int

const (
	MaskingNone Masking = iota
	MaskingSTUN
)

func (m Masking) String() string {
	if m == MaskingSTUN {
		return "STUN"
	}
	return "NONE"
}

// Config holds the client-side obfuscator settings. They must match the
// wg-obfuscator server: same key; masking STUN needs server masking STUN or AUTO.
type Config struct {
	Key      string
	Masking  Masking
	MaxDummy int // dummy bytes for data packets, 0..1024 (wg-obfuscator default 4)
}

func (c Config) Enabled() bool { return c.Key != "" }

func (c Config) String() string {
	return fmt.Sprintf("masking=%s max_dummy=%d", c.Masking, c.MaxDummy)
}

// Settings keys accepted by ExtractSettings, in UAPI style.
const (
	KeyKey      = "obfuscator_key"
	KeyMasking  = "obfuscator_masking"
	KeyMaxDummy = "obfuscator_max_dummy"
)

// ExtractSettings removes the obfuscator_* lines from a UAPI configuration
// string (which amneziawg-go would reject) and returns them as a Config.
func ExtractSettings(settings string) (rest string, cfg Config, err error) {
	cfg.MaxDummy = DefaultMaxDummy
	var keep []string
	for _, line := range strings.Split(settings, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || !strings.HasPrefix(k, "obfuscator_") {
			keep = append(keep, line)
			continue
		}
		switch k {
		case KeyKey:
			if len(v) > 255 {
				return "", cfg, errors.New("obfuscator key is longer than 255 bytes")
			}
			cfg.Key = v
		case KeyMasking:
			switch strings.ToUpper(strings.TrimSpace(v)) {
			case "STUN":
				cfg.Masking = MaskingSTUN
			case "", "NONE", "AUTO":
				// AUTO on the client means "no masking": the server adapts.
				cfg.Masking = MaskingNone
			default:
				return "", cfg, fmt.Errorf("unknown obfuscator masking %q", v)
			}
		case KeyMaxDummy:
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || n < 0 || n > maxDummyTotal {
				return "", cfg, fmt.Errorf("obfuscator max dummy must be 0..%d", maxDummyTotal)
			}
			cfg.MaxDummy = n
		default:
			return "", cfg, fmt.Errorf("unknown setting %q", k)
		}
	}
	return strings.Join(keep, "\n"), cfg, nil
}

// Bind wraps another conn.Bind and obfuscates every packet it carries.
type Bind struct {
	inner conn.Bind
	cfg   Config
	ks    *keystream
	pool  sync.Pool

	mu      sync.Mutex
	peers   map[string]*peerState // by destination address
	stop    chan struct{}
	stopped sync.WaitGroup
}

type peerState struct {
	ep        conn.Endpoint
	lastSend  time.Time
	lastTimer time.Time
}

const (
	bufSize       = stunWrapOverhead + 65535 + maxDummyHandshake
	stunInterval  = 10 * time.Second // stun_masking_handler.timer_interval_s
	peerIdleLimit = 5 * time.Minute  // stop STUN keepalives for idle endpoints
)

// NewBind returns inner unchanged when cfg is not enabled.
func NewBind(inner conn.Bind, cfg Config) conn.Bind {
	if !cfg.Enabled() {
		return inner
	}
	b := &Bind{inner: inner, cfg: cfg, ks: newKeystream([]byte(cfg.Key)), peers: map[string]*peerState{}}
	b.pool.New = func() any { s := make([]byte, bufSize); return &s }
	return b
}

func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		wrapped[i] = b.wrapReceive(fn)
	}
	b.mu.Lock()
	if b.stop == nil && b.cfg.Masking == MaskingSTUN {
		b.stop = make(chan struct{})
		b.stopped.Add(1)
		go b.timerLoop(b.stop)
	}
	b.mu.Unlock()
	return wrapped, actual, nil
}

func (b *Bind) Close() error {
	b.mu.Lock()
	if b.stop != nil {
		close(b.stop)
		b.stop = nil
	}
	b.peers = map[string]*peerState{}
	b.mu.Unlock()
	err := b.inner.Close()
	b.stopped.Wait()
	return err
}

func (b *Bind) SetMark(mark uint32) error                     { return b.inner.SetMark(mark) }
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) { return b.inner.ParseEndpoint(s) }
func (b *Bind) BatchSize() int                                { return b.inner.BatchSize() }
func (b *Bind) Inner() conn.Bind                              { return b.inner }
func (b *Bind) Settings() Config                              { return b.cfg }

// PeekLookAtSocketFd4/6 keep VpnService.protect() working on Android.
func (b *Bind) PeekLookAtSocketFd4() (int, error) {
	if p, ok := b.inner.(conn.PeekLookAtSocketFd); ok {
		return p.PeekLookAtSocketFd4()
	}
	return -1, errors.New("inner bind has no socket fd")
}

func (b *Bind) PeekLookAtSocketFd6() (int, error) {
	if p, ok := b.inner.(conn.PeekLookAtSocketFd); ok {
		return p.PeekLookAtSocketFd6()
	}
	return -1, errors.New("inner bind has no socket fd")
}

func (b *Bind) getBuf() *[]byte  { return b.pool.Get().(*[]byte) }
func (b *Bind) putBuf(p *[]byte) { b.pool.Put(p) }

// Send obfuscates each WireGuard packet and hands it to the inner bind.
func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	stun := b.cfg.Masking == MaskingSTUN
	if stun {
		// Like the C client: a Binding Request precedes every handshake
		// initiation, so the flow starts the way a STUN session would.
		for _, p := range bufs {
			if len(p) >= 4 && wgType(p) == wgTypeHandshake {
				b.sendBindingRequest(ep)
				break
			}
		}
	}
	b.touch(ep)

	held := make([]*[]byte, 0, len(bufs))
	out := make([][]byte, 0, len(bufs))
	defer func() {
		for _, h := range held {
			b.putBuf(h)
		}
	}()
	for _, p := range bufs {
		if len(p) < 4 || len(p) > 65535 {
			continue
		}
		hp := b.getBuf()
		held = append(held, hp)
		w := *hp
		payload := w[stunWrapOverhead:]
		copy(payload, p)
		n := b.ks.encode(payload, len(p), Version, b.cfg.MaxDummy)
		if stun {
			out = append(out, w[:stunWrap(w, n)])
		} else {
			out = append(out, payload[:n])
		}
	}
	if len(out) == 0 {
		return nil
	}
	return b.inner.Send(out, ep)
}

func (b *Bind) wrapReceive(fn conn.ReceiveFunc) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, err := fn(packets, sizes, eps)
			if n == 0 || err != nil {
				return n, err
			}
			kept := 0
			for i := 0; i < n; i++ {
				p := packets[i][:sizes[i]]
				off, ln, ok := b.unmask(p, eps[i])
				if !ok {
					continue
				}
				plain, _ := b.ks.decode(p[off : off+ln])
				if plain < 4 {
					continue // wrong key, junk or STUN control traffic
				}
				// Compact in place: the device owns packets[kept]'s buffer.
				copy(packets[kept], p[off:off+plain])
				sizes[kept] = plain
				eps[kept] = eps[i]
				kept++
			}
			if kept > 0 {
				return kept, nil
			}
			// Everything in this batch was control traffic: read again.
		}
	}
}

// unmask strips STUN framing (answering Binding Requests) and returns the
// obfuscated payload window. Plain WireGuard is never accepted: a server
// that is configured for obfuscation always obfuscates.
func (b *Bind) unmask(p []byte, ep conn.Endpoint) (off, n int, ok bool) {
	if len(p) < 4 {
		return 0, 0, false
	}
	if !stunCheckMagic(p) {
		return 0, len(p), true
	}
	switch stunPeekType(p) {
	case stunTypeDataInd:
		return stunUnwrap(p)
	case stunBindingReq:
		if len(p) >= stunHeader {
			b.sendBindingSuccess(ep, p[8:20])
		}
	}
	return 0, 0, false
}

func (b *Bind) sendBindingRequest(ep conn.Endpoint) {
	hp := b.getBuf()
	defer b.putBuf(hp)
	w := *hp
	n := stunBindingRequest(w)
	b.inner.Send([][]byte{w[:n]}, ep)
}

func (b *Bind) sendBindingSuccess(ep conn.Endpoint, txid []byte) {
	ap, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil || !ap.Addr().Unmap().Is4() {
		return
	}
	hp := b.getBuf()
	defer b.putBuf(hp)
	w := *hp
	var id [12]byte
	copy(id[:], txid)
	n := stunBindingSuccess(w, id[:], ap)
	b.inner.Send([][]byte{w[:n]}, ep)
}

func (b *Bind) touch(ep conn.Endpoint) {
	if b.cfg.Masking != MaskingSTUN {
		return
	}
	key := ep.DstToString()
	now := time.Now()
	b.mu.Lock()
	ps, ok := b.peers[key]
	if !ok {
		ps = &peerState{lastTimer: now}
		b.peers[key] = ps
	}
	ps.ep = ep
	ps.lastSend = now
	b.mu.Unlock()
}

// timerLoop sends a STUN Binding Request to every active endpoint every 10 s,
// matching stun_on_timer() of the C obfuscator.
func (b *Bind) timerLoop(stop chan struct{}) {
	defer b.stopped.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			var due []conn.Endpoint
			b.mu.Lock()
			for k, ps := range b.peers {
				if now.Sub(ps.lastSend) > peerIdleLimit {
					delete(b.peers, k)
					continue
				}
				if now.Sub(ps.lastTimer) >= stunInterval {
					ps.lastTimer = now
					due = append(due, ps.ep)
				}
			}
			b.mu.Unlock()
			for _, ep := range due {
				b.sendBindingRequest(ep)
			}
		}
	}
}
