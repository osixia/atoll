package main

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// received reads the connection the pilot hands over client.
func received(t *testing.T, client net.Conn) net.Conn {
	t.Helper()
	b, oob := make([]byte, 1), make([]byte, syscall.CmsgSpace(4))
	n, oobn, _, _, err := client.(*net.UnixConn).ReadMsgUnix(b, oob)
	if err != nil || n != 1 || b[0] != handoffByte {
		t.Fatalf("no display handed over: %v", err)
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		t.Fatalf("no display handed over: %v", err)
	}
	fds, err := syscall.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		t.Fatalf("no display handed over: %v", err)
	}
	f := os.NewFile(uintptr(fds[0]), "display")
	defer f.Close()
	conn, err := net.FileConn(f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	return conn
}

func TestIsletPilotDisplayRevokesLiveConnection(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "atoll-display-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	listen := func(name string) net.Listener {
		t.Helper()
		l, err := net.Listen("unix", filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	backend := listen("backend")
	frontend := listen("frontend")
	display := &isletPilotDisplay{
		path: backend.Addr().String(), enabled: true, connections: make(map[net.Conn]net.Conn),
		sessionUID: uint32(os.Getuid()), hypervisorUID: uint32(os.Getuid()),
	}
	defer display.setEnabled(false)
	go display.serve(frontend)
	go func() {
		peer, err := backend.Accept()
		if err == nil {
			defer peer.Close()
			_, _ = peer.Write([]byte("display"))
			_, _ = io.Copy(io.Discard, peer)
		}
	}()
	connect := func() net.Conn {
		t.Helper()
		client, err := net.Dial("unix", frontend.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		_ = client.SetReadDeadline(time.Now().Add(time.Second))
		return client
	}
	client := connect()
	vm := received(t, client)
	data := make([]byte, len("display"))
	if _, err := io.ReadFull(vm, data); err != nil || string(data) != "display" {
		t.Fatalf("display not handed over: %q, %v", data, err)
	}
	display.setEnabled(false)
	// The copy the viewer holds ends too, not only the control connection.
	if _, err := vm.Read(data); !errors.Is(err, io.EOF) {
		t.Fatalf("display still connected after lock: %v", err)
	}
	if _, err := client.Read(data); !errors.Is(err, io.EOF) {
		t.Fatalf("control connection still open after lock: %v", err)
	}
	if _, err := connect().Read(data); !errors.Is(err, io.EOF) {
		t.Fatalf("new display connection accepted after lock: %v", err)
	}
}

func TestIsletPilotDisplayReleasesWithViewer(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "atoll-display-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	backend, err := net.Listen("unix", filepath.Join(dir, "backend"))
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	frontend, err := net.Listen("unix", filepath.Join(dir, "frontend"))
	if err != nil {
		t.Fatal(err)
	}
	defer frontend.Close()
	display := &isletPilotDisplay{
		path: backend.Addr().String(), enabled: true, connections: make(map[net.Conn]net.Conn),
		sessionUID: uint32(os.Getuid()), hypervisorUID: uint32(os.Getuid()),
	}
	defer display.setEnabled(false)
	go display.serve(frontend)
	closed := make(chan error, 1)
	go func() {
		peer, err := backend.Accept()
		if err != nil {
			closed <- err
			return
		}
		defer peer.Close()
		_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = peer.Read(make([]byte, 1))
		closed <- err
	}()
	client, err := net.Dial("unix", frontend.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	vm := received(t, client)
	// The viewer ends: its control connection closes, its copy stays open
	// here, and QEMU still sees the channel end.
	_ = client.Close()
	if err := <-closed; !errors.Is(err, io.EOF) {
		t.Fatalf("channel not released with the viewer: %v", err)
	}
	_ = vm
}
