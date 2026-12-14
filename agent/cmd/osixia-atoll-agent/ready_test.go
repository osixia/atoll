package main

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestNotifyReady(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify")
	l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	t.Setenv("NOTIFY_SOCKET", path)
	if err := notifyReady(true, nil); err == nil {
		t.Fatal("ISO ready without a start listener")
	}
	start, err := net.Listen("unix", filepath.Join(t.TempDir(), "start"))
	if err != nil {
		t.Fatal(err)
	}
	defer start.Close()
	if err := notifyReady(true, start); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = l.SetReadDeadline(time.Now().Add(time.Second))
	n, err := l.Read(buf)
	if err != nil || string(buf[:n]) != "READY=1" {
		t.Fatalf("%q %v", buf[:n], err)
	}
	_ = l.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
	if n, err := l.Read(buf); err == nil {
		t.Fatalf("unexpected second notification: %q", buf[:n])
	}
	t.Setenv("NOTIFY_SOCKET", "")
	if err := notifyReady(false, nil); err != nil {
		t.Fatal(err)
	}
}
