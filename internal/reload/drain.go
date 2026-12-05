package reload

import (
	"context"
	"io"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

const sealedBit int64 = 1 << 62

var nopDone = func() {}

type trackedProxy struct {
	C.Proxy
	exit, closeWhenIdle, closed bool
	state                       atomic.Int64
	drainOnce                   sync.Once
	drainCtx                    context.Context
	cancelDrain                 context.CancelFunc
	mu                          sync.Mutex
	conns                       map[io.Closer]struct{}
}

func (p *trackedProxy) initDrain() {
	p.drainOnce.Do(func() { p.drainCtx, p.cancelDrain = context.WithCancel(context.Background()) })
}
func (p *trackedProxy) begin(ctx context.Context) (context.Context, func()) {
	for s := p.state.Load(); s&sealedBit == 0; s = p.state.Load() {
		if p.state.CompareAndSwap(s, s+1) {
			p.initDrain()
			if ctx.Done() == nil {
				return p.drainCtx, nopDone
			}
			dctx, cancel := context.WithCancel(ctx)
			stop := context.AfterFunc(p.drainCtx, cancel)
			return dctx, func() { stop(); cancel() }
		}
	}
	return nil, nil
}
func (p *trackedProxy) releaseConn(conn io.Closer) {
	if conn != nil {
		p.mu.Lock()
		delete(p.conns, conn)
		p.mu.Unlock()
	}
	if p.state.Add(-1)&^sealedBit == 0 {
		_ = p.closeIdle(false)
	}
}
func (p *trackedProxy) closeIdle(arm bool) error {
	p.mu.Lock()
	if arm {
		p.closeWhenIdle = true
	}
	do := p.closeWhenIdle && !p.closed && p.state.Load()&^sealedBit == 0
	if do {
		p.closed = true
	}
	p.mu.Unlock()
	if do && p.Proxy != nil {
		return p.Proxy.Close()
	}
	return nil
}
func (p *trackedProxy) sealFlag() {
	for s := p.state.Load(); s&sealedBit == 0 && !p.state.CompareAndSwap(s, s|sealedBit); s = p.state.Load() {
	}
}
func (p *trackedProxy) forceDrain() {
	p.sealFlag()
	if p.state.Load()&^sealedBit != 0 {
		p.initDrain()
		p.cancelDrain()
	}
	p.mu.Lock()
	conns := slices.Collect(maps.Keys(p.conns))
	p.mu.Unlock()
	for _, c := range conns {
		if c != nil {
			_ = c.Close()
		}
	}
}
func (p *trackedProxy) seal() bool {
	for s := p.state.Load(); s&^sealedBit == 0; s = p.state.Load() {
		if s&sealedBit != 0 || p.state.CompareAndSwap(s, s|sealedBit) {
			return true
		}
	}
	return false
}
func (p *trackedProxy) track(c io.Closer) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state.Load()&sealedBit != 0 {
		return false
	}
	if p.conns == nil {
		p.conns = make(map[io.Closer]struct{}, 4)
	}
	p.conns[c] = struct{}{}
	return true
}
func dialTracked[T io.Closer](p *trackedProxy, ctx context.Context, dial func(context.Context) (T, error), wrap func(T) T) (T, error) {
	var zero T
	dctx, done := p.begin(ctx)
	if done == nil {
		return zero, net.ErrClosed
	}
	raw, err := dial(dctx)
	done()
	if err != nil {
		p.releaseConn(nil)
		return zero, err
	}
	c := wrap(raw)
	if !p.track(c) {
		_ = c.Close()
		return zero, net.ErrClosed
	}
	return c, nil
}
func (p *trackedProxy) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	return dialTracked(p, ctx, func(c context.Context) (C.Conn, error) { return p.Proxy.DialContext(c, m) },
		func(raw C.Conn) C.Conn { return &trackedConn{Conn: raw, owner: p} })
}
func (p *trackedProxy) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	return dialTracked(p, ctx, func(c context.Context) (C.PacketConn, error) { return p.Proxy.ListenPacketContext(c, m) },
		func(raw C.PacketConn) C.PacketConn { return &trackedPacketConn{PacketConn: raw, owner: p} })
}
func (p *trackedProxy) URLTest(ctx context.Context, url string, statuses utils.IntRanges[uint16]) (uint16, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	dctx, done := p.begin(ctx)
	if done == nil {
		return 0, net.ErrClosed
	}
	defer func() { done(); p.releaseConn(nil) }()
	return p.Proxy.URLTest(dctx, url, statuses)
}
func (p *trackedProxy) Close() error {
	p.initDrain()
	p.sealFlag()
	p.cancelDrain()
	return p.closeIdle(true)
}

type trackedConn struct {
	C.Conn
	owner  *trackedProxy
	closed atomic.Bool
}
type trackedPacketConn struct {
	C.PacketConn
	owner  *trackedProxy
	closed atomic.Bool
}

func closeTracked(closed *atomic.Bool, owner *trackedProxy, self, raw io.Closer) error {
	if closed.Swap(true) {
		return nil
	}
	err := raw.Close()
	owner.releaseConn(self)
	return err
}
func (c *trackedConn) Close() error        { return closeTracked(&c.closed, c.owner, c, c.Conn) }
func (c *trackedConn) Upstream() any       { return c.Conn }
func (c *trackedPacketConn) Close() error  { return closeTracked(&c.closed, c.owner, c, c.PacketConn) }
func (c *trackedPacketConn) Upstream() any { return c.PacketConn }
