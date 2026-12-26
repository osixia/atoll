package main

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/godbus/dbus/v5"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestAptInstalling(t *testing.T) {
	apt := inhibitor{What: "shutdown", Who: "APT", Why: "APT is installing or removing packages", Mode: "block"}
	with := func(change func(*inhibitor)) inhibitor { l := apt; change(&l); return l }
	for name, c := range map[string]struct {
		lock inhibitor
		want bool
	}{
		"apt":              {apt, true},
		"several":          {with(func(l *inhibitor) { l.What = "sleep:shutdown" }), true},
		"of the person":    {with(func(l *inhibitor) { l.UID = 1000 }), false},
		"another program":  {with(func(l *inhibitor) { l.Who = "Unattended Upgrades Shutdown" }), false},
		"delay":            {with(func(l *inhibitor) { l.Mode = "delay" }), false},
		"not the shutdown": {with(func(l *inhibitor) { l.What = "handle-power-key" }), false},
	} {
		if got := aptInstalling([]inhibitor{{Who: "other"}, c.lock}); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// As logind sends it.
	var locks []inhibitor
	if err := dbus.Store([]any{[][]any{{"shutdown", "APT", "why", "block", uint32(0), uint32(42)}}}, &locks); err != nil || !aptInstalling(locks) {
		t.Fatalf("%v, %v", locks, err)
	}
}

// The end of an installation is waited for once the islets are closed, for
// installTime at most; never at a critical battery, before or during.
func TestUnattendedOffAwaitsInstall(t *testing.T) {
	lock := func(o *unattendedOff) {
		o.follow(context.Background(), &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_OFF, Revision: 3})
	}
	for _, c := range []struct {
		name string
		// lasts is how long the packages are installed.
		lasts time.Duration
		begin func(*unattendedOff)
		// during happens after a minute.
		during func(*unattendedOff)
		off    time.Duration
	}{
		{"none", 0, lock, nil, 0},
		{"short", 3*time.Minute - time.Second, lock, nil, 3 * time.Minute},
		{"too long", time.Hour, lock, nil, installTime},
		{"battery", time.Hour, func(o *unattendedOff) { o.battery(context.Background()) }, nil, 0},
		{"battery meanwhile", time.Hour, lock, func(o *unattendedOff) { o.battery(context.Background()); o.battery(context.Background()) }, time.Minute},
		{"erased meanwhile", time.Hour, lock, func(o *unattendedOff) { o.erase(context.Background(), false) }, time.Minute},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o, r := newOffRecorder(false)
				start := time.Now()
				o.now = time.Now
				o.after = nil // The real net, on the clock of the test.
				o.installing = func(context.Context) bool { return time.Since(start) < c.lasts }
				var at atomic.Int64
				at.Store(-1)
				o.powerOff = func() error {
					if !at.CompareAndSwap(-1, int64(time.Since(start))) {
						t.Error("asked twice")
					}
					return nil
				}
				var forced atomic.Int64
				o.force = func(bool) error { forced.CompareAndSwap(0, int64(time.Since(start))); return nil }
				c.begin(o)
				if c.during != nil {
					time.Sleep(time.Minute)
					c.during(o)
				}
				time.Sleep(installTime + 2*offMargin)
				synctest.Wait()
				if got := time.Duration(at.Load()); got != c.off {
					t.Errorf("turned off after %v, want %v", got, c.off)
				}
				if !slices.Equal(r.steps, []string{"asked", "close"}) {
					t.Errorf("steps %v", r.steps)
				}
				// Still on, the net insists soon after.
				if got := time.Duration(forced.Load()); got <= c.off || got > c.off+30*time.Second+offMargin {
					t.Errorf("forced after %v", got)
				}
				o.mu.Lock()
				o.net.Stop()
				o.mu.Unlock()
			})
		})
	}
}
