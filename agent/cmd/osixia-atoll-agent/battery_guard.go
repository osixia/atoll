package main

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/upower"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The warning of a low battery and the emergency shutdown
// (ARCHITECTURE.md 10.3): osixia-atoll-agent reads the battery itself and decides,
// at the thresholds of the configuration of the computer; the interface
// only shows.

// The countdown before turning off; osixia-atoll-agent then closes the islets and
// turns the computer off itself (unattendedOff.battery).
const batteryCountdown = time.Minute

// stopper is a timer that can be stopped.
type stopper interface{ Stop() bool }

type batteryPhase int

const (
	batteryFine batteryPhase = iota
	batteryCounting
	batteryTurningOff
)

type batteryGuard struct {
	now     func() time.Time
	after   func(time.Duration, func()) stopper
	rules   func() policy.BatteryRules
	changed func()
	// shutdown closes the islets and turns the computer off, nobody being
	// there (unattendedOff.battery).
	shutdown func()
	// Called once on entry into the low state, under mu.
	onLow  func()
	energy *energy

	mu sync.Mutex
	// reading is the reserve that decides (choose): host, what UPower
	// tells, or ups, what the USB VM reads.
	reading upower.Reading
	host    upower.Reading
	ups     *usbvmv1.Ups
	// hasLaptop: the computer has a battery of its own, which decides alone,
	// even while it is not measured.
	hasLaptop bool
	// decided is the thresholds of the last decision.
	decided policy.BatteryRules
	// low stays on from the warning until the computer is plugged in: the
	// warning comes once, not at each move of the charge around it.
	low      bool
	laptop   bool // reserve that raised the warning or started the countdown
	phase    batteryPhase
	offAt    time.Time
	forcedAt time.Time
	timer    stopper
	// revision makes a timer of a countdown cancelled do nothing.
	revision uint64
}

func newBatteryGuard(rules func() policy.BatteryRules, changed func()) *batteryGuard {
	return &batteryGuard{now: time.Now, after: func(d time.Duration, f func()) stopper { return time.AfterFunc(d, f) }, rules: rules, changed: changed}
}

// Run follows the battery until ctx ends.
func (g *batteryGuard) Run(ctx context.Context) {
	var refresh func()
	if g.energy != nil {
		refresh = g.energy.refresh
	}
	upower.Watch(ctx, g.Update, refresh)
}

// Update decides on a new reading of the battery.
func (g *batteryGuard) Update(r upower.Reading) {
	g.mu.Lock()
	g.host = r
	g.hasLaptop = g.hasLaptop || r.Laptop
	g.choose()
	changed := g.decide()
	g.mu.Unlock()
	if g.energy != nil {
		g.energy.supply(r)
	}
	if changed {
		g.changed()
	}
}

// UpdateUPS decides on what the UPS of the USB VM tells, nil without one or
// once the VM no longer answers.
func (g *batteryGuard) UpdateUPS(ups *usbvmv1.Ups) {
	g.mu.Lock()
	g.ups = ups
	g.choose()
	g.decide()
	g.mu.Unlock()
	g.changed()
}

// choose takes the reserve that decides: the battery of a laptop, which
// powers it whatever a UPS says (ARCHITECTURE.md 10.3), else the UPS. The
// caller holds g.mu.
func (g *batteryGuard) choose() {
	g.reading = g.host
	if g.hasLaptop && !g.host.Laptop {
		// Not measured, or a UPS UPower gives meanwhile.
		g.reading = upower.Reading{}
	}
	if g.hasLaptop || g.host.OnMains || g.host.OnBattery || g.ups == nil {
		return
	}
	g.reading = upower.Reading{
		OnMains:   g.ups.Supply == usbvmv1.UpsSupply_UPS_SUPPLY_MAINS,
		OnBattery: g.ups.Supply == usbvmv1.UpsSupply_UPS_SUPPLY_BATTERY,
		Measured:  g.ups.Percentage != nil, Percentage: int(g.ups.GetPercentage()), Action: g.ups.Critical,
	}
}

// OnBattery tells whether the reserve powers the computer.
func (g *batteryGuard) OnBattery() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reading.OnBattery
}

// Recheck decides again on the last reading once the thresholds are no
// longer those of the last decision.
func (g *batteryGuard) Recheck() {
	g.mu.Lock()
	changed := g.rules() != g.decided && g.decide()
	g.mu.Unlock()
	if changed {
		g.changed()
	}
}

// decide applies the thresholds to the reading; it tells whether what the
// interface sees changed. The caller holds g.mu.
func (g *batteryGuard) decide() bool {
	r, rules := g.reading, g.rules()
	g.decided = rules
	low, phase := g.low, g.phase
	// A laptop plugged into a UPS does not confirm that mains returned
	// to the UPS if that device disappears.
	if r.OnMains && r.Laptop == g.laptop {
		g.low = false
		if g.phase == batteryCounting {
			log.Printf("battery: emergency shutdown cancelled")
			g.stop()
		}
		return low != g.low || phase != g.phase
	}
	// A UPS without a known charge still tells when it is about to give out.
	if !r.OnBattery || !r.Measured && !r.Action {
		return false
	}
	if r.Measured && r.Percentage <= rules.Warning {
		if !g.low {
			g.laptop = r.Laptop
		}
		g.low = true
	}
	if g.phase == batteryFine && (r.Measured && r.Percentage <= rules.Shutdown || r.Action) {
		log.Printf("battery: %d %%, emergency shutdown in %v", r.Percentage, batteryCountdown)
		g.low = true
		g.laptop = r.Laptop
		g.phase = batteryCounting
		g.offAt = g.now().Add(batteryCountdown)
		revision := g.revision
		g.timer = g.after(batteryCountdown, func() { g.turnOff(revision) })
	}
	if !low && g.low && g.onLow != nil {
		g.onLow()
	}
	return low != g.low || phase != g.phase
}

func (g *batteryGuard) isLow() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.low
}

// stop ends a countdown or a forced shutdown. The caller holds g.mu.
func (g *batteryGuard) stop() {
	g.revision++
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
	g.phase, g.offAt, g.forcedAt = batteryFine, time.Time{}, time.Time{}
}

// turnOff ends the countdown: osixia-atoll-agent closes the islets and turns the
// computer off, whatever the interface does (ARCHITECTURE.md 10.3); the
// computer plugged in meanwhile, it goes on, the turning off under way.
func (g *batteryGuard) turnOff(revision uint64) {
	g.mu.Lock()
	if revision != g.revision || g.phase != batteryCounting {
		g.mu.Unlock()
		return
	}
	g.phase = batteryTurningOff
	g.forcedAt = g.now().Add(batteryCloseTime + offMargin)
	g.timer = nil
	shutdown := g.shutdown
	g.mu.Unlock()
	log.Printf("battery: turning off")
	g.changed()
	if shutdown != nil {
		shutdown()
	}
}

// setForcedAt replaces the initial upper bound once the open islets
// are known, or an earlier shutdown is taken over by the battery.
func (g *batteryGuard) setForcedAt(at time.Time) {
	g.mu.Lock()
	changed := g.phase == batteryTurningOff && at.Before(g.forcedAt)
	if changed {
		g.forcedAt = at
	}
	g.mu.Unlock()
	if changed {
		g.changed()
	}
}

// State is what the interface sees.
func (g *batteryGuard) State() *agentv1.BatteryGuard {
	rules := g.rules()
	g.mu.Lock()
	defer g.mu.Unlock()
	s := &agentv1.BatteryGuard{Warning: uint32(rules.Warning), Shutdown: uint32(rules.Shutdown), Low: g.low, TurningOff: g.phase == batteryTurningOff}
	if g.phase == batteryCounting {
		s.OffAt = g.offAt.UnixMilli()
	}
	if g.phase == batteryTurningOff {
		s.ForcedAt = g.forcedAt.UnixMilli()
	}
	if u := g.ups; u != nil {
		s.Ups = &agentv1.UpsState{OnMains: u.Supply == usbvmv1.UpsSupply_UPS_SUPPLY_MAINS, OnBattery: u.Supply == usbvmv1.UpsSupply_UPS_SUPPLY_BATTERY,
			Percentage: u.Percentage, Minutes: u.Minutes, Charging: u.Charging}
	}
	return s
}

// recheckGuards applies the thresholds of the battery and the wait of the
// start screen at once, whoever changed the configuration of the computer:
// the administrator here, an exchange or a folder of the MDM. start nil, out
// of our ISO or not made yet.
func recheckGuards(battery *batteryGuard, start *startScreenGuard) {
	battery.Recheck()
	if start != nil {
		start.Recheck()
	}
}

// withBatteryGuard gives the battery in every response.
func withBatteryGuard(call func(context.Context, *agentv1.Request) *agentv1.Response, g *batteryGuard) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		response.Battery = g.State()
		if g.energy != nil {
			g.energy.state(response.Battery)
		}
		return response
	}
}
