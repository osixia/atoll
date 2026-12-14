package transfer

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func sharingSocket(t testing.TB) (*Manager, func()) {
	t.Helper()
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	path, err := SocketPath()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	m := &Manager{}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for ctx.Err() == nil {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go m.serveLocal(c)
		}
	}()
	return m, func() { cancel(); ln.Close() }
}

func TestSharingQueryTracksStateWithoutOfferingFiles(t *testing.T) {
	m, close := sharingSocket(t)
	defer close()
	for _, available := range []bool{false, true, false} {
		m.SetSharing(available)
		if got := SendAvailable(); got != available {
			t.Fatalf("got %v want %v", got, available)
		}
		if m.plan != nil || m.walking {
			t.Fatal("status query started a send")
		}
	}
	close()
	if SendAvailable() {
		t.Fatal("available without service")
	}
}

func BenchmarkSharingQuery(b *testing.B) {
	m, close := sharingSocket(b)
	defer close()
	m.SetSharing(true)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !SendAvailable() {
			b.Fatal("not available")
		}
	}
}

func BenchmarkSharingMenuCommand(b *testing.B) {
	binary := os.Getenv("OSIXIA_ATOLL_MENU_QUERY_BINARY")
	if binary == "" {
		b.Skip("set OSIXIA_ATOLL_MENU_QUERY_BINARY to measure the menu helper")
	}
	m, close := sharingSocket(b)
	defer close()
	m.SetSharing(true)
	b.ResetTimer()
	for b.Loop() {
		if err := exec.Command(binary, "can-send").Run(); err != nil {
			b.Fatal(err)
		}
	}
}
