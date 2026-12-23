package agentclient

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type roomIPC struct {
	mu    sync.Mutex
	asked []*agentv1.RoomHold
	err   error
}

func (r *roomIPC) Call(_ context.Context, request *agentv1.Request) (*agentv1.Response, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, request.RoomHold)
	return &agentv1.Response{}, r.err
}

func (r *roomIPC) last() (int, *agentv1.RoomHold) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.asked), r.asked[len(r.asked)-1]
}

func (r *roomIPC) fail(err error) {
	r.mu.Lock()
	r.err = err
	r.mu.Unlock()
}

func TestHoldRoom(t *testing.T) {
	former := roomHoldEvery
	roomHoldEvery = 5 * time.Millisecond
	defer func() { roomHoldEvery = former }()
	gone := agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_NO_ROOM, "Il manque 1 Go sur cet ordinateur.")
	ipc := &roomIPC{err: gone}
	c := &Client{IPC: ipc}
	if _, h, err := c.HoldRoom(ForUpdate(t.Context()), 10, 5); h != nil || !NoRoom(err) {
		t.Fatalf("%v, %v", h, err)
	}
	if _, r := ipc.last(); r.OwnBytes != 10 || r.CommonBytes != 5 || !r.Update || len(r.Id) != 64 {
		t.Fatal(r)
	}
	ipc.fail(nil)
	ctx, h, err := c.HoldRoom(t.Context(), 10, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, r := ipc.last(); r.Update {
		t.Fatal("the request of a person told as an update")
	}
	h.Left(3, 5)
	for start := time.Now(); ; time.Sleep(time.Millisecond) {
		if _, r := ipc.last(); r.OwnBytes == 3 {
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("what is left not told")
		}
	}
	// An agent that does not answer stops nothing; the room gone does.
	ipc.fail(errors.New("no answer"))
	time.Sleep(20 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("stopped without a refusal")
	}
	ipc.fail(gone)
	<-ctx.Done()
	if err := h.End(ctx.Err()); !NoRoom(err) {
		t.Fatal(err)
	}
	n, r := ipc.last()
	if r.OwnBytes != 0 || r.CommonBytes != 0 {
		t.Fatal("not given back")
	}
	_ = h.End(nil)
	if again, _ := ipc.last(); again != n {
		t.Fatal("given back twice")
	}
	var none *RoomHold
	none.Left(1, 1)
	if none.End(gone) != gone {
		t.Fatal("without a hold")
	}
}
