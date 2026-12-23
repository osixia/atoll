package agentclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// roomHoldEvery is between two questions of an operation that goes on: its
// room given back soon once it has written, and stopped soon when the room
// goes. Moved by tests.
var roomHoldEvery = 5 * time.Second

type updateKey struct{}

// ForUpdate marks an automatic update: refused for want of room, it waits
// for osixia-atoll-agent to say that one fits (StorageRoom.UpdateWaits).
func ForUpdate(ctx context.Context) context.Context {
	return context.WithValue(ctx, updateKey{}, true)
}

// NoRoom tells an operation refused, or stopped, for want of room.
func NoRoom(err error) bool {
	return agentipc.ErrorCodeOf(err) == agentv1.ErrorCode_ERROR_CODE_NO_ROOM
}

// RoomHold is the room osixia-atoll-agent holds for an operation that writes
// in the space of the person (ARCHITECTURE.md 11.2.3).
type RoomHold struct {
	c      *Client
	id     string
	ctx    context.Context
	cancel context.CancelCauseFunc
	once   sync.Once
	ended  chan struct{}

	mu          sync.Mutex
	own, common int64
}

// HoldRoom asks osixia-atoll-agent for the room of an operation: own bytes
// written in the space of the person, common ones out of it, the most at
// once. Refused, the error says what is missing. The context it gives ends
// when the room goes meanwhile; End tells it.
func (c *Client) HoldRoom(ctx context.Context, own, common int64) (context.Context, *RoomHold, error) {
	var id [32]byte
	rand.Read(id[:])
	h := &RoomHold{c: c, id: hex.EncodeToString(id[:]), own: max(own, 1), common: max(common, 0), ended: make(chan struct{})}
	update, _ := ctx.Value(updateKey{}).(bool)
	if err := h.ask(ctx, h.own, h.common, update); err != nil {
		return ctx, nil, err
	}
	h.ctx, h.cancel = context.WithCancelCause(ctx)
	go h.follow()
	return h.ctx, h, nil
}

func (h *RoomHold) ask(ctx context.Context, own, common int64, update bool) error {
	_, err := h.c.request(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLD_ROOM,
		RoomHold: &agentv1.RoomHold{Id: h.id, OwnBytes: uint64(own), CommonBytes: uint64(common), Update: update}})
	return err
}

func (h *RoomHold) follow() {
	defer close(h.ended)
	ticker := time.NewTicker(roomHoldEvery)
	defer ticker.Stop()
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-ticker.C:
		}
		h.mu.Lock()
		own, common := h.own, h.common
		h.mu.Unlock()
		// An agent restarted holds nothing: this asks it again.
		if err := h.ask(h.ctx, own, common, false); NoRoom(err) {
			h.cancel(err)
			return
		}
	}
}

// Left tells what is still to write.
func (h *RoomHold) Left(own, common int64) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.own, h.common = max(own, 1), max(common, 0)
	h.mu.Unlock()
}

// End gives the room back, once, and gives err, or that the room went when
// this is what stopped the operation.
func (h *RoomHold) End(err error) error {
	if h == nil {
		return err
	}
	if cause := context.Cause(h.ctx); err != nil && NoRoom(cause) {
		err = cause
	}
	h.once.Do(func() {
		h.cancel(context.Canceled)
		<-h.ended
		// Whatever ended the operation; without an answer, it expires.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(h.ctx), 5*time.Second)
		defer cancel()
		_ = h.ask(ctx, 0, 0, false)
	})
	return err
}
