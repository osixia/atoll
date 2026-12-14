package btvm

import (
	"testing"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
)

func TestDisconnectNotifiesOnceAfterClearingState(t *testing.T) {
	m := &Manager{}
	m.load()
	m.status = &btvmv1.Status{Ready: true, Adapter: true}
	pending := make(chan btvmv1.Error, 1)
	m.waiting[1] = pending
	notifications := 0
	m.Changed = func() {
		notifications++
		if s := m.State(); s.Ready || s.Status != nil || len(pending) != 1 {
			t.Fatal("notified before cleanup")
		}
	}
	m.disconnected()
	m.disconnected()
	if notifications != 1 || <-pending != btvmv1.Error_ERROR_FAILED {
		t.Fatal("incorrect disconnect notification")
	}
}
