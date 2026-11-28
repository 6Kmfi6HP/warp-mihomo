package reload

import (
	"context"
	"io"
	"maps"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

// trackedProxy counts pending dials, connections, and health checks.
type trackedProxy struct {
	C.Proxy
	exit          bool
	mu            sync.Mutex
	users         int
	sealed        bool
	closeWhenIdle bool
	drain         context.Context
	cancelDrain   context.CancelFunc
	conns         map[io.Closer]struct{}
}

func (p *trackedProxy) begin(ctx context.Context) (context.Context, func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sealed {
		return nil, nil
	}
	if p.drain == nil {
		p.drain, p.cancelDrain = context.WithCancel(context.Background())
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(p.drain, cancel)
	p.users++
	return ctx, func() {
		stop()
		cancel()
	}
}

func (p *trackedProxy) release() {
	p.releaseConn(nil)
}

func (p *trackedProxy) releaseConn(conn io.Closer) {
	p.mu.Lock()
	delete(p.conns, conn)
	p.users--
	closeNow := p.users == 0 && p.closeWhenIdle
	p.mu.Unlock()
	if closeNow {
		_ = p.Proxy.Close()
	}
}

func (p *trackedProxy) track(conn io.Closer) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sealed {
		return false
	}
	if p.conns == nil {
		p.conns = make(map[io.Closer]struct{})
	}
	p.conns[conn] = struct{}{}
	return true
}

func (p *trackedProxy) forceDrain() {
	p.mu.Lock()
	p.sealed = true
	if p.cancelDrain != nil {
		p.cancelDrain()
	}
	conns := slices.Collect(maps.Keys(p.conns))
	p.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func (p *trackedProxy) seal() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.users != 0 {
		return false
	}
	p.sealed = true
	return true
}

func (p *trackedProxy) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	ctx, done := p.begin(ctx)
	if done == nil {
		return nil, net.ErrClosed
	}
	defer done()
	conn, err := p.Proxy.DialContext(ctx, m)
	if err != nil {
		p.release()
		return nil, err
	}
	tracked := &trackedConn{Conn: conn, owner: p}
	if !p.track(tracked) {
		_ = tracked.Close()
		return nil, net.ErrClosed
	}
	return tracked, nil
}

func (p *trackedProxy) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	ctx, done := p.begin(ctx)
	if done == nil {
		return nil, net.ErrClosed
	}
	defer done()
	conn, err := p.Proxy.ListenPacketContext(ctx, m)
	if err != nil {
		p.release()
		return nil, err
	}
	tracked := &trackedPacketConn{PacketConn: conn, owner: p}
	if !p.track(tracked) {
		_ = tracked.Close()
		return nil, net.ErrClosed
	}
	return tracked, nil
}

func (p *trackedProxy) URLTest(ctx context.Context, url string, statuses utils.IntRanges[uint16]) (uint16, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	// A retired provider cancels its checks. Finish any shared check within
	// its original deadline so cancellation cannot mark an active exit down.
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	check, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	defer cancel()
	check, done := p.begin(check)
	if done == nil {
		return 0, net.ErrClosed
	}
	defer p.release()
	defer done()
	return p.Proxy.URLTest(check, url, statuses)
}

func (p *trackedProxy) Close() error {
	p.mu.Lock()
	if p.closeWhenIdle {
		p.mu.Unlock()
		return nil
	}
	p.sealed, p.closeWhenIdle = true, true
	closeNow := p.users == 0
	p.mu.Unlock()
	if closeNow {
		return p.Proxy.Close()
	}
	return nil
}

type trackedConn struct {
	C.Conn
	owner    *trackedProxy
	once     sync.Once
	closeErr error
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.closeErr = c.Conn.Close()
		c.owner.releaseConn(c)
	})
	return c.closeErr
}

func (c *trackedConn) Upstream() any { return c.Conn }

type trackedPacketConn struct {
	C.PacketConn
	owner    *trackedProxy
	once     sync.Once
	closeErr error
}

func (c *trackedPacketConn) Close() error {
	c.once.Do(func() {
		c.closeErr = c.PacketConn.Close()
		c.owner.releaseConn(c)
	})
	return c.closeErr
}

func (c *trackedPacketConn) Upstream() any { return c.PacketConn }
