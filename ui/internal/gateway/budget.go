package gateway

import (
	"errors"
	"io"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

var errGuestFlood = errors.New("guest message budget exceeded")

const (
	guestBurstFrames     = 32
	guestFramesPerSecond = 8
	guestBurstBytes      = 64 << 10
	guestBytesPerSecond  = 16 << 10
	guestCooldown        = 5 * time.Second
)

// Budgets belong to the instance, not its connection. Reconnecting cannot
// replenish them. No timer or goroutine is needed to refill a bucket.
type guestBudget struct {
	at            time.Time
	frames, bytes float64
	blockedUntil  time.Time
}

func (g *Gateway) takeGuest(id string, bytes, frames int, now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.budgets == nil {
		g.budgets = map[string]*guestBudget{}
	}
	b := g.budgets[id]
	if b == nil {
		if len(g.budgets) >= maxInstances {
			for id, old := range g.budgets {
				// A fully replenished, inactive budget can be forgotten safely.
				if now.Sub(old.at) >= guestCooldown && !now.Before(old.blockedUntil) {
					delete(g.budgets, id)
				}
			}
			if len(g.budgets) >= maxInstances {
				return errGuestFlood
			}
		}
		b = &guestBudget{at: now, frames: guestBurstFrames, bytes: guestBurstBytes}
		g.budgets[id] = b
	}
	if now.Before(b.blockedUntil) {
		return errGuestFlood
	}
	elapsed := max(0, now.Sub(b.at).Seconds())
	b.frames = min(guestBurstFrames, b.frames+elapsed*guestFramesPerSecond)
	b.bytes = min(guestBurstBytes, b.bytes+elapsed*guestBytesPerSecond)
	b.at = now
	if float64(frames) > b.frames || float64(bytes) > b.bytes {
		b.blockedUntil = now.Add(guestCooldown)
		return errGuestFlood
	}
	b.frames -= float64(frames)
	b.bytes -= float64(bytes)
	return nil
}

type guestReader struct {
	io.Reader
	g  *Gateway
	in *instance
}

func (r guestReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		if budgetErr := r.g.takeGuest(r.in.id, n, 0, time.Now()); budgetErr != nil {
			r.in.conn.Close()
			return 0, budgetErr
		}
	}
	return n, err
}

// Charge headers and bytes before Protobuf allocates and decodes the payload.
func (g *Gateway) readGuest(in *instance, m *guestagentv1.GuestMessage, started func()) error {
	var exceeded bool
	err := frame.Read(guestReader{in.conn, g, in}, m, frame.MaxGuestAgentSize, func() {
		if g.takeGuest(in.id, 0, 1, time.Now()) != nil {
			exceeded = true
			in.conn.Close()
			return
		}
		if started != nil {
			started()
		}
	})
	if exceeded {
		return errGuestFlood
	}
	return err
}
