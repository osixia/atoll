package gate

import (
	"context"
	"net"
	"sync"
)

// DNSQueries revokes the upstream exchanges of all the environments together.
// Its zero value is closed. Open and Close are serialised with plan changes
// by the caller; a new generation never revives an old question or socket.
type DNSQueries struct {
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
	conns  map[net.Conn]struct{}
}

// Open starts a fresh generation after the new routing and rules are in place.
func (d *DNSQueries) Open() {
	d.Close()
	d.mu.Lock()
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.mu.Unlock()
}

// Close cancels dials and closes sockets already in use, before routes change.
// Registration and cancellation share the lock: a dial completing late cannot
// write its question, even if another generation has already opened.
func (d *DNSQueries) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel != nil {
		d.cancel()
	}
	d.ctx, d.cancel = nil, nil
	for conn := range d.conns {
		_ = conn.Close()
		delete(d.conns, conn)
	}
}

func (d *DNSQueries) current() context.Context {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ctx
}

func (d *DNSQueries) track(ctx context.Context, conn net.Conn) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if ctx != d.ctx || ctx.Err() != nil {
		return false
	}
	if d.conns == nil {
		d.conns = make(map[net.Conn]struct{})
	}
	d.conns[conn] = struct{}{}
	return true
}

func (d *DNSQueries) forget(conn net.Conn) {
	d.mu.Lock()
	defer d.mu.Unlock()
	_ = conn.Close()
	delete(d.conns, conn)
}
