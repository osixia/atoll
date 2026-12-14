// Package screens turns on the screens the host shows, on the guests that do
// not do it by themselves: Windows leaves a new screen off until told, and the
// person must never have to go to its settings. It only turns on: the SPICE
// agent of the guest turns off the screens that the host no longer shows.
package screens

import (
	"context"
	"errors"
	"log"
	"time"
)

const (
	// waitSession is the wait for someone to open a session: nothing runs but
	// one question to the system.
	waitSession = 5 * time.Second
	// A failure in a session, such as on a locked one, is tried again more and
	// more rarely, as each try starts a process.
	firstRetry = 5 * time.Second
	lastRetry  = time.Minute
)

// errNoSession says that nobody has a session open yet.
var errNoSession = errors.New("no session open")

// ensure turns on count screens of the guest, overridden by tests.
var ensure = ensureScreens

// Keep gives the guest the last number of screens received, until it has them
// or ctx ends. It wakes only while a number of screens is still to reach.
func Keep(ctx context.Context, wanted <-chan int) {
	count, delay, last := 0, firstRetry, ""
	var retry <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case count = <-wanted:
			delay = firstRetry
		case <-retry:
		}
		retry = nil
		if count <= 1 {
			continue
		}
		err := ensure(count)
		switch {
		case err == nil:
			last, delay = "", firstRetry
		case errors.Is(err, errNoSession):
			delay = firstRetry
			retry = time.After(waitSession)
		default:
			if err.Error() != last {
				last = err.Error()
				log.Printf("guest screens: %v", err)
			}
			retry = time.After(delay)
			delay = min(2*delay, lastRetry)
		}
	}
}
