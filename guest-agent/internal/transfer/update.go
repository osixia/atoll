package transfer

import (
	"context"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/guestpackage"
	"github.com/osixia/atoll/guest-agent/internal/updater"
)

// The unprivileged guest agent forwards bytes; only the pinned-key updater can
// authorize their installation. No user-supplied path is ever accepted.
func (m *Manager) forwardUpdate(port Port, first *updatev1.Request) error {
	send := func(r *updatev1.Reply) error {
		return writeGuest(port, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Update{Update: r}})
	}
	m.mu.Lock()
	busy := m.walking || m.plan != nil
	m.mu.Unlock()
	if busy {
		return send(&updatev1.Reply{Status: updatev1.Reply_STATUS_BUSY})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c, err := updater.Dial(ctx)
	if err != nil {
		return send(&updatev1.Reply{Status: updatev1.Reply_STATUS_REFUSED})
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(60 * time.Second))
	if first.GetHeader() == nil {
		return errRefusedUpdate
	}
	if err := frame.Write(c, first, guestpackage.MaxHeader+128); err != nil {
		return err
	}
	var response updatev1.Reply
	if frame.Read(c, &response, 64, nil) != nil {
		return errRefusedUpdate
	}
	if err := send(&response); err != nil {
		return err
	}
	if response.Status != updatev1.Reply_STATUS_READY {
		return nil
	}
	var size uint64
	for {
		in, err := readHost(port)
		if err != nil {
			return err
		}
		r := in.GetUpdate()
		if r == nil {
			return errRefusedUpdate
		}
		if r.GetDone() {
			if frame.Write(c, r, 64) != nil {
				return errRefusedUpdate
			}
			break
		}
		b := r.GetChunk()
		if len(b) == 0 || len(b) > guestpackage.Chunk || size+uint64(len(b)) > guestpackage.MaxBinary {
			return errRefusedUpdate
		}
		size += uint64(len(b))
		if frame.Write(c, r, guestpackage.MaxFrame) != nil {
			return errRefusedUpdate
		}
	}
	if frame.Read(c, &response, 64, nil) != nil {
		return errRefusedUpdate
	}
	if err := send(&response); err != nil {
		return err
	}
	if response.Status == updatev1.Reply_STATUS_INSTALLED && m.OnUpdated != nil {
		m.OnUpdated()
	}
	return nil
}
