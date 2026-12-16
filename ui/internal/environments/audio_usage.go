package environments

import (
	"sync"
	"time"
)

// usageHold is how long a mark of the bar stays after the sound stopped
// passing (ARCHITECTURE.md 10.7).
const usageHold = 3 * time.Second

// usage tells whether an islet uses its speakers or its microphone now, from
// what its relay sees pass, never from the guest: on at the first sound, off
// usageHold after the last. changed runs at each turn, never with a lock of
// Sound held.
type usage struct {
	mu      sync.Mutex
	last    time.Time
	on      bool
	timer   *time.Timer
	changed func()
}

func (u *usage) mark(now time.Time) {
	u.mu.Lock()
	u.last = now
	if u.on {
		u.mu.Unlock()
		return
	}
	u.on = true
	if u.timer == nil {
		u.timer = time.AfterFunc(usageHold, u.check)
	} else {
		u.timer.Reset(usageHold)
	}
	u.mu.Unlock()
	u.changed()
}

// check turns the mark off once no sound has passed for usageHold: one timer
// per hold, not one per piece of sound.
func (u *usage) check() {
	u.mu.Lock()
	if !u.on {
		u.mu.Unlock()
		return
	}
	if left := usageHold - time.Since(u.last); left > 0 {
		u.timer.Reset(left)
		u.mu.Unlock()
		return
	}
	u.on = false
	u.mu.Unlock()
	u.changed()
}

func (u *usage) used() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.on
}

// stop ends the mark with the relay.
func (u *usage) stop() {
	u.mu.Lock()
	if u.timer != nil {
		u.timer.Stop()
	}
	was := u.on
	u.on = false
	u.mu.Unlock()
	if was {
		u.changed()
	}
}

// silenceLevel is the loudest sample still taken for silence: a guest that
// keeps its output open plays zeros, or a faint noise of its converter.
const silenceLevel = 16

// audible tells whether samples, signed 16-bit little-endian, hold more than
// silence.
func audible(samples []byte) bool {
	for i := 0; i+1 < len(samples); i += 2 {
		v := int16(uint16(samples[i]) | uint16(samples[i+1])<<8)
		if v > silenceLevel || v < -silenceLevel {
			return true
		}
	}
	return false
}

// drain tells, from what the relay writes into the microphone pipe of an
// islet, whether the islet takes it: more than the pipe holds written within
// a window is only possible if the islet reads. Its first filling, before
// it reads anything, never counts.
type drain struct {
	capacity int
	window   time.Duration
	start    time.Time
	written  int
}

// newDrain sizes the window to twice the time the pipe takes to fill at
// rate bytes per second, at least a second.
func newDrain(capacity, rate int) *drain {
	window := time.Duration(2*capacity) * time.Second / time.Duration(rate)
	return &drain{capacity: capacity, window: max(window, time.Second)}
}

// wrote counts n bytes written at now and tells whether the islet reads.
func (d *drain) wrote(n int, now time.Time) bool {
	if d.start.IsZero() || now.Sub(d.start) > d.window {
		d.start, d.written = now, 0
	}
	d.written += n
	if d.written > d.capacity {
		d.start, d.written = now, 0
		return true
	}
	return false
}
