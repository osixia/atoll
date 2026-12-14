package installipc

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
)

func serve(t *testing.T, uid uint32) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "install.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	s := Handler(uid, func(_ context.Context, r *installv1.Request) *installv1.Response {
		return &installv1.Response{State: &installv1.State{Generation: r.Generation + 1, Phase: installv1.Phase_PHASE_QUESTIONS}}
	})
	go s.Serve(l)
	t.Cleanup(func() { s.Close() })
	return path
}

// The installer serves its account alone; the window talks only to root,
// so here, unless the test runs as root, the client refuses the server.
func TestPeers(t *testing.T) {
	me := uint32(os.Getuid())
	path := serve(t, me)
	_, err := Client{Path: path}.Call(context.Background(), &installv1.Request{Action: installv1.Action_ACTION_STATE})
	if me != 0 && err == nil {
		t.Fatal("a server not root accepted")
	}
	if me == 0 && err != nil {
		t.Fatal(err)
	}
	// Another account than the one served: forbidden.
	path = serve(t, me+1)
	if _, err := (Client{Path: path}).Call(context.Background(), &installv1.Request{Action: installv1.Action_ACTION_STATE}); err == nil {
		t.Fatal("another account served")
	}
}
