package main

import (
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/upower"
	"github.com/osixia/atoll/contracts/policy"
)

type fakeTimer struct {
	after   time.Duration
	fire    func()
	stopped bool
}

func (t *fakeTimer) Stop() bool { t.stopped = true; return true }

// testGuard gives a guard at 15 and 5 %, its timers kept to fire by hand.
func testGuard(t *testing.T) (*batteryGuard, *[]*fakeTimer, *int) {
	t.Helper()
	timers := &[]*fakeTimer{}
	offs := new(int)
	now := time.UnixMilli(1_000_000)
	g := &batteryGuard{
		now: func() time.Time { return now },
		after: func(d time.Duration, f func()) stopper {
			tm := &fakeTimer{after: d, fire: f}
			*timers = append(*timers, tm)
			return tm
		},
		rules:    func() policy.BatteryRules { return policy.BatteryRules{Warning: 15, Shutdown: 5} },
		changed:  func() {},
		shutdown: func() { *offs++ },
	}
	return g, timers, offs
}

func onBattery(percent int) upower.Reading {
	return upower.Reading{Measured: true, OnBattery: true, Percentage: percent}
}

func TestBatteryWarningOnceUntilPlugged(t *testing.T) {
	g, _, _ := testGuard(t)
	g.Update(onBattery(40))
	if g.State().Low {
		t.Fatal("low at 40 %")
	}
	g.Update(onBattery(15))
	if !g.State().Low {
		t.Fatal("not low at the warning")
	}
	// The charge moving above the threshold keeps the warning: it comes once.
	g.Update(onBattery(16))
	if !g.State().Low {
		t.Fatal("warning lost above the threshold on battery")
	}
	g.Update(upower.Reading{Measured: true, OnMains: true, Percentage: 16})
	if g.State().Low {
		t.Fatal("still low plugged in")
	}
}

func TestBatteryUnknownNeverEmpty(t *testing.T) {
	g, timers, _ := testGuard(t)
	g.Update(upower.Reading{OnBattery: true})
	if s := g.State(); s.Low || s.OffAt != 0 || len(*timers) != 0 {
		t.Fatalf("an unknown charge acted: %v", s)
	}
}

func TestBatteryEmergencyCancelledByPlugging(t *testing.T) {
	g, timers, offs := testGuard(t)
	g.Update(onBattery(5))
	s := g.State()
	if s.OffAt == 0 || len(*timers) != 1 || (*timers)[0].after != batteryCountdown {
		t.Fatalf("no countdown at the threshold: %v", s)
	}
	g.Update(upower.Reading{Measured: true, OnMains: true, Percentage: 5})
	if s := g.State(); s.OffAt != 0 || s.TurningOff || !(*timers)[0].stopped {
		t.Fatalf("countdown not cancelled plugged in: %v", s)
	}
	// A timer of the cancelled countdown does nothing.
	(*timers)[0].fire()
	if g.State().TurningOff || *offs != 0 {
		t.Fatal("a cancelled countdown turned off")
	}
}

// At the end of the countdown, osixia-atoll-agent turns the computer off itself;
// plugged in then, it goes on.
func TestBatteryEmergencyTurnsOffAfterCountdown(t *testing.T) {
	g, timers, offs := testGuard(t)
	g.Update(onBattery(4))
	(*timers)[0].fire()
	s := g.State()
	if !s.TurningOff || s.ForcedAt == 0 || *offs != 1 {
		t.Fatalf("not turning off at the end of the countdown: %v %d", s, *offs)
	}
	g.Update(upower.Reading{Measured: true, OnMains: true, Percentage: 4})
	if !g.State().TurningOff {
		t.Fatal("a turning off under way stopped plugged in")
	}
}

func TestBatteryActionCountsAsShutdown(t *testing.T) {
	g, _, _ := testGuard(t)
	g.Update(upower.Reading{Measured: true, OnBattery: true, Percentage: 30, Action: true})
	if g.State().OffAt == 0 {
		t.Fatal("UPower's action level did not start the countdown")
	}
}

func TestBatteryMeasurementLossKeepsDeadline(t *testing.T) {
	g, timers, offs := testGuard(t)
	g.Update(onBattery(15))
	g.Update(upower.Reading{})
	if !g.State().Low || len(*timers) != 0 {
		t.Fatal("measurement loss cleared warning or started countdown")
	}
	g.Update(onBattery(3))
	deadline := g.State().OffAt
	start := g.now()
	g.now = func() time.Time { return start.Add(40 * time.Second) }
	for _, r := range []upower.Reading{{}, {OnBattery: true}, onBattery(3), {OnMains: true, Laptop: true}, {}} {
		g.Update(r)
		g.Recheck()
		if s := g.State(); !s.Low || s.OffAt != deadline || s.OffAt-g.now().UnixMilli() != 20000 || len(*timers) != 1 || (*timers)[0].stopped {
			t.Fatalf("deadline changed after %+v: %v", r, s)
		}
	}
	(*timers)[0].fire()
	if *offs != 1 || !g.State().TurningOff {
		t.Fatal("lost emergency shutdown")
	}
}

func TestBatteryMainsWithoutPercentage(t *testing.T) {
	g, timers, offs := testGuard(t)
	g.Update(upower.Reading{Laptop: true, Measured: true, OnBattery: true, Percentage: 3})
	g.Update(upower.Reading{})
	g.Update(upower.Reading{Laptop: true, OnMains: true})
	if s := g.State(); s.Low || s.OffAt != 0 || len(*timers) != 1 || !(*timers)[0].stopped {
		t.Fatalf("confirmed mains did not cancel: %v", s)
	}
	(*timers)[0].fire()
	if *offs != 0 {
		t.Fatal("cancelled timer shut down")
	}
}
