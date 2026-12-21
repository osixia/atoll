package gateway

import (
	"errors"
	"io"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

var errGuestFlood = errors.New("guest message budget exceeded")

// violation is a breach of the contract by the guest: a frame refused by the
// strict decoder, a message out of the contract or a check that fails. Unlike
// the end of the channel (VM stopped, timeout), it keeps the islet away for
// guestCooldown, as the flood does (ARCHITECTURE.md 7.1).
type violation struct{ error }

func (v violation) Unwrap() error { return v.error }

func isViolation(err error) bool {
	var v violation
	return errors.As(err, &v)
}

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

// penalize keeps the islet id away for guestCooldown from now, its budget
// kept for the reconnection; an earlier end is never brought forward.
func (g *Gateway) penalize(id string, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.budgets == nil {
		g.budgets = map[string]*guestBudget{}
	}
	b := g.budgets[id]
	if b == nil {
		// A connected islet whose budget was forgotten while idle: one
		// entry per channel served, bounded as the instances are.
		b = &guestBudget{at: now, frames: guestBurstFrames, bytes: guestBurstBytes}
		g.budgets[id] = b
	}
	if until := now.Add(guestCooldown); until.After(b.blockedUntil) {
		b.blockedUntil = until
	}
}

// blockedFor tells how long the islet id is still kept away, 0 if not.
func (g *Gateway) blockedFor(id string, now time.Time) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if b := g.budgets[id]; b != nil && now.Before(b.blockedUntil) {
		return b.blockedUntil.Sub(now)
	}
	return 0
}

type guestReader struct {
	io.Reader
	g  *Gateway
	in *instance
	// err is the last error of the channel itself, to tell it from a
	// refusal of the frame.
	err *error
}

func (r guestReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		if budgetErr := r.g.takeGuest(r.in.id, n, 0, time.Now()); budgetErr != nil {
			r.in.conn.Close()
			*r.err = budgetErr
			return 0, budgetErr
		}
	}
	if err != nil {
		*r.err = err
	}
	return n, err
}

// Charge headers and bytes before Protobuf allocates and decodes the payload.
// A frame refused while the channel itself did not fail (size out of bounds,
// strict decoding) is a violation.
func (g *Gateway) readGuest(in *instance, m *guestagentv1.GuestMessage, started func()) error {
	var exceeded bool
	var channelErr error
	err := frame.Read(guestReader{in.conn, g, in, &channelErr}, m, frame.MaxGuestAgentSize, func() {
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
	if err != nil && channelErr == nil {
		return violation{err}
	}
	return err
}
