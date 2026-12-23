package gateway

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
	"github.com/osixia/atoll/ui/internal/seqpacket"
)

type fixture struct {
	dir string
	ui  *net.UnixConn
	g   *Gateway
	// told are the instances ui was told connected (uiEvent).
	told map[string]bool
}

func start(t *testing.T, uid uint32) (*fixture, string) {
	t.Helper()
	return startFor(t, func() (uint32, bool) { return uid, true })
}

func startFor(t *testing.T, account func() (uint32, bool)) (*fixture, string) {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sock := filepath.Join(dir, "gateway.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: sock, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{GuestAgentDir: filepath.Join(dir, "guest-agent"), Account: account}
	go func() { _ = g.Run(ctx, ln) }()
	return &fixture{dir: g.GuestAgentDir, g: g}, sock
}

func (f *fixture) connectUI(t *testing.T, sock string) {
	t.Helper()
	c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: sock, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	f.ui, f.told = c, map[string]bool{}
}

// uiEvent is the next event of the interface. A guest and an interface that
// connect at the same time make the gateway tell the guest twice, in the
// list it gives the interface and by itself: the second time is passed over.
func (f *fixture) uiEvent(t *testing.T) *gatewayv1.GatewayMessage {
	t.Helper()
	_ = f.ui.SetReadDeadline(time.Now().Add(5 * time.Second))
	var m gatewayv1.GatewayMessage
	if err := seqpacket.Read(f.ui, &m); err != nil {
		t.Fatal(err)
	}
	if id := m.GetInstanceConnected().GetInstanceId(); id != "" {
		if f.told[id] {
			return f.uiEvent(t)
		}
		f.told[id] = true
	}
	delete(f.told, m.GetInstanceDisconnected().GetInstanceId())
	return &m
}

// guest emulates QEMU's listening channel socket with a guest agent behind it.
func (f *fixture) guest(t *testing.T, id string) net.Conn {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(f.dir, id), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(f.dir, id, ChannelName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	_ = ln.(*net.UnixListener).SetDeadline(time.Now().Add(5 * time.Second))
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func send(t *testing.T, c net.Conn, m *guestagentv1.GuestMessage) {
	t.Helper()
	if err := frame.Write(c, m, frame.MaxGuestAgentSize); err != nil {
		t.Fatal(err)
	}
}

func receive(t *testing.T, c net.Conn) *guestagentv1.HostMessage {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var m guestagentv1.HostMessage
	if err := frame.Read(c, &m, frame.MaxGuestAgentSize, nil); err != nil {
		t.Fatal(err)
	}
	// The flag of sharing and the time of the computer come at each
	// connection; the tests look past them.
	if m.GetSharing() != nil || m.GetClock() != nil {
		return receive(t, c)
	}
	return &m
}

var hello = &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Hello{Hello: &guestagentv1.Hello{ProtocolVersion: ProtocolVersion}}}

func TestInstancePresence(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	guest := f.guest(t, "vm-1")
	send(t, guest, hello)
	if receive(t, guest).GetWelcome().GetProtocolVersion() != ProtocolVersion {
		t.Fatal("no welcome")
	}
	if got := f.uiEvent(t).GetInstanceConnected().GetInstanceId(); got != "vm-1" {
		t.Fatalf("connected %q", got)
	}
	guest.Close()
	if got := f.uiEvent(t).GetInstanceDisconnected().GetInstanceId(); got != "vm-1" {
		t.Fatalf("disconnected %q", got)
	}
}

func TestMisbehavingGuestIsDisconnected(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	guest := f.guest(t, "vm-2")
	send(t, guest, hello)
	receive(t, guest)
	f.uiEvent(t)
	// No guest message is expected after Hello.
	send(t, guest, hello)
	if got := f.uiEvent(t).GetInstanceDisconnected().GetInstanceId(); got != "vm-2" {
		t.Fatalf("disconnected %q", got)
	}
}

func TestGuestMustStartWithHello(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	guest := f.guest(t, "vm-3")
	// The removed open_section request (field 2) is now unknown.
	if _, err := guest.Write([]byte{0, 0, 0, 2, 0x12, 0}); err != nil {
		t.Fatal(err)
	}
	_ = guest.SetReadDeadline(time.Now().Add(5 * time.Second))
	var m guestagentv1.HostMessage
	if err := frame.Read(guest, &m, frame.MaxGuestAgentSize, nil); err == nil {
		t.Fatal("guest without hello was answered")
	}
}

func TestWrongInterfaceUserIsRefused(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid())+1)
	f.connectUI(t, sock)
	_ = f.ui.SetReadDeadline(time.Now().Add(5 * time.Second))
	var m gatewayv1.GatewayMessage
	if err := seqpacket.Read(f.ui, &m); err == nil {
		t.Fatal("connection from another user was served")
	}
}

// The account served changes, or none is: the interface connected is let go
// (ARCHITECTURE.md 7.1), and one of another account does not learn the
// guests of the first.
func TestInterfaceNoLongerAllowedIsLetGo(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	f, sock := startFor(t, func() (uint32, bool) { return uint32(os.Getuid()), allowed.Load() })
	f.connectUI(t, sock)
	guest := f.guest(t, "vm-1")
	send(t, guest, hello)
	receive(t, guest)
	if f.uiEvent(t).GetInstanceConnected() == nil {
		t.Fatal("not connected")
	}
	allowed.Store(false)
	f.g.Recheck()
	_ = f.ui.SetReadDeadline(time.Now().Add(5 * time.Second))
	var m gatewayv1.GatewayMessage
	if err := seqpacket.Read(f.ui, &m); err == nil {
		t.Fatalf("still served: %v", &m)
	}
	// Another account: the gateway lets go of the guests of the first.
	f.g.mu.Lock()
	f.g.served++
	f.g.mu.Unlock()
	allowed.Store(true)
	f.connectUI(t, sock)
	_ = guest.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		var h guestagentv1.HostMessage
		if err := frame.Read(guest, &h, frame.MaxGuestAgentSize, nil); err != nil {
			break
		}
	}
	_ = f.ui.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if err := seqpacket.Read(f.ui, &m); err == nil && m.GetInstanceConnected() != nil {
		t.Fatalf("the other account learned %v", &m)
	}
}

func TestOlderGuestAgentIsRefused(t *testing.T) {
	in := &instance{id: "vm-1"}
	client, server := net.Pipe()
	defer client.Close()
	in.conn = server
	done := make(chan error, 1)
	go func() { done <- (&Gateway{}).handshake(in) }()
	_ = frame.Write(client, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Hello{Hello: &guestagentv1.Hello{ProtocolVersion: MinProtocolVersion - 1}}}, frame.MaxGuestAgentSize)
	if err := <-done; err == nil {
		t.Fatal("older guest agent accepted")
	}
}

func (f *fixture) setScreens(t *testing.T, id string, count uint32) {
	t.Helper()
	if err := seqpacket.Write(f.ui, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_SetScreens{SetScreens: &gatewayv1.SetScreens{InstanceId: id, Count: count}}}); err != nil {
		t.Fatal(err)
	}
}

func TestScreensReachTheGuestAgent(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	// Known before its guest agent connects, as a VM shown while it starts.
	f.setScreens(t, "windows", 2)
	guest := f.guest(t, "windows")
	if err := frame.Write(guest, hello, frame.MaxGuestAgentSize); err != nil {
		t.Fatal(err)
	}
	if v := receive(t, guest).GetWelcome().GetProtocolVersion(); v != ProtocolVersion {
		t.Fatalf("welcome %d", v)
	}
	if n := receive(t, guest).GetScreens().GetCount(); n != 2 {
		t.Fatalf("%d screens", n)
	}
	f.setScreens(t, "windows", 1)
	if n := receive(t, guest).GetScreens().GetCount(); n != 1 {
		t.Fatalf("%d screens", n)
	}
}

func TestOlderGuestAgentStillWorksWithoutScreens(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	f.connectUI(t, sock)
	f.setScreens(t, "debian", 2)
	guest := f.guest(t, "debian")
	if err := frame.Write(guest, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Hello{Hello: &guestagentv1.Hello{ProtocolVersion: MinProtocolVersion}}}, frame.MaxGuestAgentSize); err != nil {
		t.Fatal(err)
	}
	// It reads its own version back, and nothing it would not understand.
	if v := receive(t, guest).GetWelcome().GetProtocolVersion(); v != MinProtocolVersion {
		t.Fatalf("welcome %d", v)
	}
	if f.uiEvent(t).GetInstanceConnected().GetInstanceId() != "debian" {
		t.Fatal("not connected")
	}
	_ = guest.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var m guestagentv1.HostMessage
	if err := frame.Read(guest, &m, frame.MaxGuestAgentSize, nil); err == nil {
		t.Fatalf("an older guest agent received %v", &m)
	}
}

func TestInvalidScreensAreRefused(t *testing.T) {
	g := &Gateway{screens: map[string]uint32{}, instances: map[string]*instance{}}
	for _, c := range []struct {
		id    string
		count uint32
	}{{"../x", 2}, {"windows", 0}, {"windows", maxScreens + 1}} {
		if err := g.setScreens(c.id, c.count); err == nil {
			t.Fatalf("accepted %q, %d", c.id, c.count)
		}
	}
}

// TestVMsThatStartAreSeenBesideClosedOnes: a VM that starts after the
// directory is watched is connected at once, beside a closed one.
func TestVMsThatStartAreSeenBesideClosedOnes(t *testing.T) {
	f, sock := start(t, uint32(os.Getuid()))
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f.connectUI(t, sock)
	// The directory made after the gateway started: watched at the next
	// reading.
	time.Sleep(2 * scanInterval)
	// A closed VM: its channel stays, nobody listens.
	closed := filepath.Join(f.dir, "closed")
	if err := os.MkdirAll(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(closed, ChannelName))
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(filepath.Join(closed, ChannelName), old, old); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * scanInterval)
	// A VM that starts: seen well before rescanInterval.
	started := time.Now()
	guest := f.guest(t, "vm-1")
	send(t, guest, hello)
	receive(t, guest)
	if got := f.uiEvent(t).GetInstanceConnected().GetInstanceId(); got != "vm-1" || time.Since(started) > 2*scanInterval {
		t.Fatalf("connected %q after %v", got, time.Since(started))
	}
}

func TestWatchTellsChannelsMade(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	told := make(chan struct{}, 8)
	attribs := make(chan string, 8)
	lost, ok := watchChannels(ctx, dir, func() { told <- struct{}{} }, func(id string) { attribs <- id })
	if !ok {
		t.Fatal("not watched")
	}
	expect := func(what string) {
		t.Helper()
		select {
		case <-told:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s not told", what)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "vm-1"), 0o700); err != nil {
		t.Fatal(err)
	}
	expect("directory")
	ln, err := net.Listen("unix", filepath.Join(dir, "vm-1", ChannelName))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	expect("channel")
	// Given to the gateway, or taken back, by osixia-atoll-agent.
	if err := os.Chmod(filepath.Join(dir, "vm-1", ChannelName), 0o660); err != nil {
		t.Fatal(err)
	}
	expect("change of mode")
	select {
	case id := <-attribs:
		if id != "vm-1" {
			t.Fatalf("change told for %q", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("change of mode not told with its instance")
	}
	// Another file, or a directory not named as an instance, tells nothing.
	_ = os.WriteFile(filepath.Join(dir, "vm-1", "other"), nil, 0o600)
	_ = os.Mkdir(filepath.Join(dir, "Not_An_Instance"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "Not_An_Instance", ChannelName), nil, 0o600)
	select {
	case <-told:
		// The directory itself is told; nothing inside it.
		select {
		case <-told:
			t.Fatal("a file of no channel told")
		case <-time.After(300 * time.Millisecond):
		}
	case <-time.After(300 * time.Millisecond):
	}
	cancel()
	select {
	case <-lost:
	case <-time.After(2 * time.Second):
		t.Fatal("watch still reading after its end")
	}
}

func TestClosedVMNotTriedAgainEverySecond(t *testing.T) {
	dir := t.TempDir()
	g := &Gateway{wake: make(chan struct{}, 1)}
	channel := filepath.Join(dir, ChannelName)
	if err := os.WriteFile(channel, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	woken := func() bool {
		select {
		case <-g.wake:
			return true
		case <-time.After(scanInterval + 500*time.Millisecond):
			return false
		}
	}
	// Fresh: the QEMU may not listen yet.
	g.again(channel, syscall.ECONNREFUSED)
	if !woken() {
		t.Fatal("fresh channel refused, not tried again")
	}
	old := time.Now().Add(-time.Minute)
	_ = os.Chtimes(channel, old, old)
	g.again(channel, syscall.ECONNREFUSED)
	if woken() {
		t.Fatal("closed VM tried again")
	}
	// A connection that ended, its VM still running: tried again.
	g.again(channel, nil)
	if !woken() {
		t.Fatal("running VM not tried again")
	}
}
