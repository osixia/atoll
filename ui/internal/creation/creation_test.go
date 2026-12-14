package creation

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	creationv1 "github.com/osixia/atoll/ui/internal/creationproto/v1"
	"github.com/osixia/atoll/ui/internal/seqpacket"
)

func startServer(t *testing.T, handler Handler) {
	t.Helper()
	// Unix socket addresses are short even when the repository is deeply nested.
	dir, err := os.MkdirTemp("", "osixia-atoll-creation-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Setenv("XDG_RUNTIME_DIR", dir)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, handler) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	path, _ := socketPath()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if info, err := os.Stat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("server did not start")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestStatusAndImportProgress(t *testing.T) {
	startServer(t, func(ctx context.Context, req *creationv1.Request, report func(*creationv1.Response)) *creationv1.Response {
		if req.Action == creationv1.Action_ACTION_STATUS {
			return &creationv1.Response{CanImport: true}
		}
		if req.File != "created.atoll" {
			return &creationv1.Response{Error: "wrong file"}
		}
		report(&creationv1.Response{Phase: "copying", Completed: 4, Total: 10})
		return &creationv1.Response{Id: "islet-1"}
	})
	r, err := Call(context.Background(), &creationv1.Request{Action: creationv1.Action_ACTION_STATUS}, nil)
	if err != nil || !r.CanImport || !r.Done {
		t.Fatalf("%v %v", r, err)
	}
	count := 0
	r, err = Call(context.Background(), &creationv1.Request{Action: creationv1.Action_ACTION_IMPORT, File: "created.atoll"}, func(p *creationv1.Response) {
		count++
		if p.Phase != "copying" || p.Completed != 4 || p.Total != 10 || p.Done {
			t.Errorf("%+v", p)
		}
	})
	if err != nil || r.Id != "islet-1" || count != 1 {
		t.Fatalf("%v %v, reports %d", r, err, count)
	}
}

// Explicit read-only qualification against the desktop actually running in
// the session. Ordinary tests never connect to it or import a real islet.
func TestLiveDesktopStatus(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_CREATION_LIVE_STATUS") != "1" {
		t.Skip("explicit session qualification only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, err := Call(ctx, &creationv1.Request{Action: creationv1.Action_ACTION_STATUS}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !r.CanImport && r.Reason == "" {
		t.Fatal("unavailable import without explanation")
	}
	t.Logf("desktop import available: %t; reason: %s", r.CanImport, r.Reason)
}

func TestCancelRevokesServerOperation(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	startServer(t, func(ctx context.Context, _ *creationv1.Request, _ func(*creationv1.Response)) *creationv1.Response {
		close(started)
		<-ctx.Done()
		close(stopped)
		return &creationv1.Response{Error: "cancelled"}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := Call(ctx, &creationv1.Request{Action: creationv1.Action_ACTION_IMPORT, File: "created.atoll"}, nil)
		done <- err
	}()
	<-started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("disconnection left import running")
	}
}

func TestRefusePathsInvalidRequestsAndUnsafeDirectories(t *testing.T) {
	for _, name := range []string{"", "../x.atoll", "/tmp/x.atoll", "x\\y.atoll", "x.atoll\n", "x.qcow2", strings.Repeat("x", 256) + ".atoll"} {
		if validFile(name) {
			t.Fatalf("accepted %q", name)
		}
	}
	startServer(t, func(context.Context, *creationv1.Request, func(*creationv1.Response)) *creationv1.Response {
		t.Error("invalid request reached the importer")
		return &creationv1.Response{}
	})
	path, _ := socketPath()
	for _, req := range []*creationv1.Request{
		{ProtocolVersion: 99, Action: creationv1.Action_ACTION_STATUS},
		{ProtocolVersion: version, Action: creationv1.Action_ACTION_IMPORT, File: "../x.atoll"},
		{ProtocolVersion: version, Action: creationv1.Action_ACTION_STATUS, File: "x.atoll"},
		{ProtocolVersion: version, Action: creationv1.Action(99)},
	} {
		conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if err := seqpacket.Write(conn, req); err != nil {
			t.Fatal(err)
		}
		var response creationv1.Response
		if err := seqpacket.Read(conn, &response); err == nil {
			t.Fatal("invalid request answered")
		}
		conn.Close()
	}
	// A second listener must not remove the live socket.
	if err := Serve(context.Background(), nil); err == nil {
		t.Fatal("second importer replaced the first")
	}
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Serve(context.Background(), nil); err == nil {
		t.Fatal("public directory accepted")
	}
}
