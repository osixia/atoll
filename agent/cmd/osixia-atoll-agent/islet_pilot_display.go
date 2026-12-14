package main

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
)

// The pilot hands each SPICE channel of the domain to the viewer, never
// libvirt's socket: once both ends are checked, the viewer receives the open
// connection to QEMU (SCM_RIGHTS) and the images no longer pass through the
// agent, dmabufs of SPICE GL included (ARCHITECTURE.md 11.3). The pilot keeps
// a duplicate, and shuts the connection down for every holder before pausing
// the domain; the viewer keeps a control connection per channel, whose end
// releases it.
type isletPilotDisplay struct {
	mu            sync.Mutex
	path          string
	enabled       bool
	connections   map[net.Conn]net.Conn
	sessionUID    uint32
	hypervisorUID uint32
	allow         func() bool
}

func systemDisplayPath(uri, domainPrefix string) string {
	path, ok := strings.CutPrefix(strings.TrimSpace(uri), "spice+unix://")
	if !ok || filepath.Clean(path) != path || filepath.Base(path) != "spice.sock" {
		return ""
	}
	dir := filepath.Dir(path)
	if filepath.Dir(dir) != "/var/lib/libvirt/qemu" ||
		!strings.Contains(filepath.Base(dir), domainPrefix) ||
		!strings.HasPrefix(filepath.Base(dir), "domain-") {
		return ""
	}
	return path
}

func (d *isletPilotDisplay) setPath(path string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.path != path {
		d.closeConnections()
	}
	d.path = path
}

func (d *isletPilotDisplay) setEnabled(enabled bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.enabled = enabled
	if !enabled {
		d.closeConnections()
	}
}

// handoffByte goes with the connection handed to the viewer.
const handoffByte = 'S'

func (d *isletPilotDisplay) closeConnections() {
	for client, upstream := range d.connections {
		release(client, upstream)
	}
	clear(d.connections)
}

// release ends a channel for every holder: a shutdown acts on the socket,
// the copy the viewer received included, where a close would end only ours.
func release(client, upstream net.Conn) {
	if u, ok := upstream.(*net.UnixConn); ok {
		_ = u.CloseRead()
		_ = u.CloseWrite()
	}
	_ = upstream.Close()
	_ = client.Close()
}

// handoff gives upstream to the viewer at the other end of client.
func handoff(client, upstream net.Conn) error {
	c, ok := client.(*net.UnixConn)
	u, ok2 := upstream.(*net.UnixConn)
	if !ok || !ok2 {
		return errors.New("display handoff needs unix sockets")
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return err
	}
	var sent error
	if err := raw.Control(func(fd uintptr) {
		_ = c.SetWriteDeadline(time.Now().Add(time.Second))
		var n, oobn int
		n, oobn, sent = c.WriteMsgUnix([]byte{handoffByte}, syscall.UnixRights(int(fd)), nil)
		if sent == nil && (n != 1 || oobn == 0) {
			sent = errors.New("display handoff not sent")
		}
	}); err != nil {
		return err
	}
	return sent
}

func (d *isletPilotDisplay) serve(listener net.Listener) {
	for {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		d.connect(client)
	}
}

func (d *isletPilotDisplay) connect(client net.Conn) {
	if uid, err := agentipc.PeerUID(client); err != nil || uid != d.sessionUID {
		_ = client.Close()
		return
	}
	if d.allow != nil && !d.allow() {
		_ = client.Close()
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enabled || d.path == "" || len(d.connections) >= 16 {
		_ = client.Close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	upstream, err := (&net.Dialer{}).DialContext(ctx, "unix", d.path)
	if err != nil {
		_ = client.Close()
		return
	}
	if uid, err := agentipc.PeerUID(upstream); err != nil || uid != d.hypervisorUID {
		_ = upstream.Close()
		_ = client.Close()
		return
	}
	if err := handoff(client, upstream); err != nil {
		release(client, upstream)
		return
	}
	d.connections[client] = upstream
	go d.watch(client, upstream)
}

// watch waits for the end of the control connection of a channel: the
// viewer sends nothing on it, so anything sent ends it too.
func (d *isletPilotDisplay) watch(client, upstream net.Conn) {
	var b [1]byte
	_, _ = io.ReadFull(client, b[:])
	d.mu.Lock()
	if d.connections[client] == upstream {
		delete(d.connections, client)
	}
	d.mu.Unlock()
	release(client, upstream)
}
