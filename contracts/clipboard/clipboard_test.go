package clipboard

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	clipboardv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/clipboard/v1"
)

func TestTextBoundary(t *testing.T) {
	for _, b := range [][]byte{[]byte("Bonjour 🏝️\n\tété\r\n"), bytes.Repeat([]byte("a"), MaxText)} {
		if err := Check(b); err != nil {
			t.Fatal(err)
		}
	}
	for _, b := range [][]byte{nil, {0xff}, []byte("mot\x00suite"), []byte("\x1b[31m"), []byte("a\u202eb"), []byte("a\u2066b"), []byte("\u200e"), bytes.Repeat([]byte("a"), MaxText+1)} {
		if Check(b) == nil {
			t.Fatalf("accepted %q", b[:min(len(b), 32)])
		}
	}
}
func FuzzText(f *testing.F) {
	for _, s := range []string{"bonjour", "\u202e", "\x00", "é\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if Check(b) == nil && (len(b) == 0 || len(b) > MaxText) {
			t.Fatal("unbounded")
		}
	})
}

type backend struct {
	read   []byte
	writes chan context.Context
}

func (b *backend) Read(context.Context) ([]byte, error)         { return bytes.Clone(b.read), nil }
func (b *backend) Write(ctx context.Context, text []byte) error { b.writes <- ctx; return nil }
func pair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	s, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	return c, s
}
func TestReadAndLeaseRevocation(t *testing.T) {
	c, s := pair(t)
	b := &backend{read: []byte("secret"), writes: make(chan context.Context, 1)}
	go serve(context.Background(), s, b)
	if err := frame.Write(c, &clipboardv1.Request{Action: clipboardv1.Request_ACTION_READ}, MaxFrame); err != nil {
		t.Fatal(err)
	}
	var res clipboardv1.Response
	if err := frame.Read(c, &res, MaxFrame, nil); err != nil || !res.Ok || string(res.Text) != "secret" {
		t.Fatalf("read %v %v", res.String(), err)
	}
	c, s = pair(t)
	go serve(context.Background(), s, b)
	_ = frame.Write(c, &clipboardv1.Request{Action: clipboardv1.Request_ACTION_WRITE, Text: []byte("secret")}, MaxFrame)
	if err := frame.Read(c, &res, MaxFrame, nil); err != nil || !res.Ok || len(res.Text) != 0 {
		t.Fatalf("write %v %v", res.String(), err)
	}
	lease := <-b.writes
	select {
	case <-lease.Done():
		t.Fatal("lease ended before connection closed")
	default:
	}
	c.Close()
	select {
	case <-lease.Done():
	case <-time.After(time.Second):
		t.Fatal("lease survived disconnection")
	}
}
func TestMalformedRequestNeverReachesBackend(t *testing.T) {
	for _, req := range []*clipboardv1.Request{{Action: clipboardv1.Request_ACTION_READ, Text: []byte("hidden")}, {Action: clipboardv1.Request_ACTION_WRITE, Text: []byte("bad\x00text")}, {Action: clipboardv1.Request_Action(99)}} {
		c, s := pair(t)
		b := &backend{writes: make(chan context.Context, 1)}
		done := make(chan struct{})
		go func() { serve(context.Background(), s, b); s.Close(); close(done) }()
		_ = frame.Write(c, req, MaxFrame)
		<-done
		select {
		case <-b.writes:
			t.Fatal("malformed request delivered")
		default:
		}
	}
}
func TestViewerAuthenticationBeforeContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "viewer")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan int, 1)
	go func() { peer, _ := l.Accept(); defer peer.Close(); var b [8]byte; n, _ := peer.Read(b[:]); got <- n }()
	_, conn, err := Call(context.Background(), path, os.Getuid()+1, &clipboardv1.Request{Action: clipboardv1.Request_ACTION_WRITE, Text: []byte("secret")})
	if err == nil || conn != nil {
		t.Fatal("wrong UID accepted")
	}
	if n := <-got; n != 0 {
		t.Fatal("content sent before peer authenticated")
	}
}
func TestUnknownFieldsRejected(t *testing.T) {
	c, s := pair(t)
	b := &backend{writes: make(chan context.Context, 1)}
	done := make(chan struct{})
	go func() { serve(context.Background(), s, b); close(done) }()
	req := &clipboardv1.Request{Action: clipboardv1.Request_ACTION_WRITE, Text: []byte("secret")}
	req.ProtoReflect().SetUnknown([]byte{0x18, 1})
	if err := frame.Write(c, req, MaxFrame); err != nil {
		t.Fatal(err)
	}
	<-done
	select {
	case <-b.writes:
		t.Fatal("unknown field accepted")
	default:
	}
}

func BenchmarkText64KiB(b *testing.B) {
	text := bytes.Repeat([]byte("a"), MaxText)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for b.Loop() {
		if Check(text) != nil {
			b.Fatal("invalid")
		}
	}
}
