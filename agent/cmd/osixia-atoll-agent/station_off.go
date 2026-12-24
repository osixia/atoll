package main

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// cutTime bounds how long the islets are cut, libvirt waiting for each,
// before the computer turns off all the same.
const cutTime = 2 * time.Minute

// offMargin is how long after the longest time of the islets the computer
// still on is turned off whatever happens (ARCHITECTURE.md 11.1.2,
// « Filet »), and batteryCloseTime the longest an islet is given to stop at
// a critical battery (ARCHITECTURE.md 10.3).
const (
	offMargin        = 2 * time.Minute
	batteryCloseTime = 2 * time.Minute
)

// unattendedOff turns the computer off when nobody is there, at the end of
// a lock and at a critical battery (ARCHITECTURE.md 11.1.2): osixia-atoll-agent
// closes the islets itself, without the interface, which only shows how it
// goes. The vault suspended, the islets are cut at once, never resumed,
// their writes waiting on the vault (ARCHITECTURE.md 11.1.3); otherwise each
// is asked to stop cleanly and cut at the end of its time, then the computer
// turns off. Accepted risk: what was not saved in an islet cut is lost, as at a
// power cut.
type unattendedOff struct {
	// suspended tells whether the vault is suspended, once an operation
	// under way on it has ended (vaults.suspendedNow).
	suspended func(context.Context) bool
	// cut cuts the islets (managedIslets.cutAll).
	cut func(context.Context) error
	// cutEvery cuts the islets whatever the lock, for the erasing.
	cutEvery func(context.Context) error
	// times are the times of the islets of the person, each at most most
	// (0 for no bound), and the longest (managedIslets.closeTimes); close
	// closes them (managedIslets.closeUnattended).
	times func(ctx context.Context, most time.Duration) (map[string]time.Duration, time.Duration)
	close func(context.Context, map[string]time.Duration, func(time.Duration) time.Time)
	// powerOff turns the computer off by logind; reboot restarts it.
	powerOff func() error
	reboot   func() error
	// stopping tells the computer already turning off or restarting.
	stopping func() bool
	// after arms the net, time.AfterFunc when nil; moved by tests.
	after func(time.Duration, func()) stopper
	// onNet publishes the actual safety deadline to the battery guard.
	onNet func(time.Time)

	mu sync.Mutex
	// done is the revision of the lock already ended so; started, the
	// start time of the only shutdown in progress.
	done      uint64
	started   time.Time
	restart   bool
	emergency bool
	erasing   bool
	// why is what turns the computer off, for the closing of the vault.
	why   closeReason
	net   stopper
	netAt time.Time
	now   func() time.Time
}

// follow ends the lock s, once, when it turns off.
func (o *unattendedOff) follow(ctx context.Context, s *agentv1.StationLock) {
	if s.Phase != agentv1.StationLock_PHASE_OFF {
		return
	}
	o.mu.Lock()
	if o.done == s.Revision {
		o.mu.Unlock()
		return
	}
	o.done = s.Revision
	o.mu.Unlock()
	o.start(ctx, 0, false, closeLockDelay)
}

// battery turns the computer off at a critical battery, each islet given
// batteryCloseTime at most.
func (o *unattendedOff) battery(ctx context.Context) {
	o.start(ctx, batteryCloseTime, false, closeBattery)
}

// erase turns the computer off for its erasing (erase.go): the islets are
// cut at once, nothing of them being kept. Another shutdown already under
// way goes on, and ends the same. restart: only the next start can erase.
func (o *unattendedOff) erase(ctx context.Context, restart bool) {
	o.mu.Lock()
	o.erasing, o.restart = true, restart
	o.mu.Unlock()
	o.start(ctx, 0, restart, closeShutdown)
}

// startScreen turns the computer off at the start screen left alone: no
// islet of a person is open then.
func (o *unattendedOff) startScreen(ctx context.Context) {
	o.start(ctx, 0, false, closeShutdown)
}

// sessionEnded restarts the computer when the session of the person ends
// on our ISO, the interface fallen for one (ARCHITECTURE.md 11.1.2): never
// the start window again in the same start, where something of the person
// could stay. Nobody is there: the islets closed as at the end of a lock.
func (o *unattendedOff) sessionEnded(ctx context.Context) {
	if o.stopping != nil && o.stopping() {
		return
	}
	log.Printf("the session of the person ended: the computer restarts")
	o.start(ctx, 0, true, closeSessionEnd)
}

// A critical battery takes over the same shutdown. Keep the original
// start time so an islet never gets extra time and never resume it twice.
func (o *unattendedOff) start(ctx context.Context, most time.Duration, restart bool, why closeReason) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.started.IsZero() {
		if most > 0 && !o.emergency {
			o.emergency, o.restart, o.why = true, false, closeBattery
			o.armLocked(batteryCloseTime)
		}
		return
	}
	if o.now == nil {
		o.now = time.Now
	}
	o.started, o.restart, o.emergency, o.why = o.now(), restart, most > 0, why
	go o.run(ctx, most)
}

// reason is why the computer turns off: turned off by nobody here, closeShutdown.
func (o *unattendedOff) reason() closeReason {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.why == "" {
		return closeShutdown
	}
	return o.why
}

// deadline is checked again at each close step, including after a long
// libvirt call. The same cap applies to the safety timer.
func (o *unattendedOff) deadline(limit time.Duration) time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.deadlineLocked(limit)
}

func (o *unattendedOff) deadlineLocked(limit time.Duration) time.Time {
	if o.emergency {
		limit = min(limit, batteryCloseTime)
	}
	return o.started.Add(limit)
}

// armLocked only shortens the net, including if the battery took over
// before the initial state of the islets was available.
func (o *unattendedOff) armLocked(longest time.Duration) {
	at := o.deadlineLocked(longest).Add(offMargin)
	if o.emergency && o.onNet != nil {
		// Also publish an earlier deadline inherited from a lock.
		defer func() { o.onNet(o.netAt) }()
	}
	if o.net != nil && (!at.Before(o.netAt) || !o.net.Stop()) {
		return
	}
	after := o.after
	if after == nil {
		after = func(d time.Duration, f func()) stopper { return time.AfterFunc(d, f) }
	}
	o.netAt = at
	o.net = after(max(0, at.Sub(o.now())), func() {
		log.Printf("lock: still on at the end of the turning off: turned off now")
		o.finish()
	})
}

func (o *unattendedOff) finish() {
	o.mu.Lock()
	off := o.powerOff
	if o.restart {
		off = o.reboot
	}
	o.mu.Unlock()
	if err := off(); err != nil {
		log.Printf("lock: the computer not turned off: %v", err)
	}
}

func (o *unattendedOff) run(ctx context.Context, most time.Duration) {
	o.mu.Lock()
	erasing := o.erasing
	if erasing {
		o.armLocked(cutTime)
	}
	o.mu.Unlock()
	if erasing {
		cut, cancel := context.WithTimeout(ctx, cutTime)
		if err := o.cutEvery(cut); err != nil {
			log.Printf("erase: islets not cut: %v", err)
		}
		cancel()
		o.finish()
		return
	}
	times, longest := o.times(ctx, most)
	o.mu.Lock()
	o.armLocked(longest)
	o.mu.Unlock()
	if o.suspended(ctx) {
		log.Printf("lock: turning off, the vault suspended: the islets cut")
		cut, cancel := context.WithTimeout(ctx, cutTime)
		if err := o.cut(cut); err != nil {
			log.Printf("lock: islets not cut: %v", err)
		}
		cancel()
	} else {
		log.Printf("lock: turning off: the islets closed, each cut at the end of its time")
		o.close(ctx, times, o.deadline)
	}
	// The net stays armed: a turning off refused is tried again by it.
	o.finish()
}

// systemStopping tells whether the computer is already turning off or
// restarting, as systemd says: a session that ends then is no reason to
// restart it.
func systemStopping() bool {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return false
	}
	defer conn.Close()
	v, err := conn.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1").GetProperty("org.freedesktop.systemd1.Manager.SystemState")
	state, ok := v.Value().(string)
	return err == nil && ok && state == "stopping"
}

// powerOff asks logind to turn the computer off or restart it.
func powerOff(restart bool) error {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	method := "org.freedesktop.login1.Manager.PowerOff"
	if restart {
		method = "org.freedesktop.login1.Manager.Reboot"
	}
	return conn.Object("org.freedesktop.login1", "/org/freedesktop/login1").Call(method, 0, false).Err
}
