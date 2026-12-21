package btvm

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

func TestLockRevokesPairingBeforeItsResult(t *testing.T) {
	host, vm := net.Pipe()
	defer host.Close()
	defer vm.Close()
	var locked atomic.Bool
	m := &Manager{Locked: locked.Load, conn: host, status: &btvmv1.Status{Ready: true, Adapter: true}}
	result := make(chan btvmv1.Error, 1)
	go func() {
		e, err := m.Command(t.Context(), &btvmv1.Command{Action: &btvmv1.Command_Pair{Pair: "AA:BB:CC:DD:EE:01"}})
		if err != nil {
			t.Error(err)
		}
		result <- e
	}()
	read := func() *btvmv1.Command {
		t.Helper()
		vm.SetReadDeadline(time.Now().Add(time.Second))
		var msg btvmv1.HostMessage
		if err := frame.Read(vm, &msg, MaxFrame, nil); err != nil {
			t.Fatal(err)
		}
		return msg.GetCommand()
	}
	req := read()
	if req.GetPair() == "" {
		t.Fatal("pairing command not sent")
	}
	locked.Store(true)
	revoked := make(chan error, 1)
	go func() { revoked <- m.Revoke() }()
	if !read().GetRevoke() || <-revoked != nil {
		t.Fatal("revocation blocked behind pairing")
	}
	locked.Store(false) // A quick unlock cannot restore an old request.
	m.result(&btvmv1.Result{Id: req.Id})
	if <-result != btvmv1.Error_ERROR_REJECTED {
		t.Fatal("late success accepted")
	}
	locked.Store(true)
	m.keep(&btvmv1.Keys{Address: "AA:BB:CC:DD:EE:02", Stored: []*btvmv1.Stored{{Address: req.GetPair()}}})
	if m.keys != nil {
		t.Fatal("late keys accepted")
	}
	for _, cmd := range []*btvmv1.Command{
		{Action: &btvmv1.Command_Connect{Connect: req.GetPair()}},
		{Action: &btvmv1.Command_Confirm{Confirm: &btvmv1.Confirm{Address: req.GetPair(), Same: true}}},
		{Action: &btvmv1.Command_Discover{Discover: true}},
	} {
		if _, err := m.Command(t.Context(), cmd); err == nil {
			t.Fatal("command issued while locked")
		}
	}
}
