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
	// times are the times of the islets of the person, each at most most
	// (0 for no bound), and the longest (managedIslets.closeTimes); close
	// closes them (managedIslets.closeUnattended).
	times func(ctx context.Context, most time.Duration) (map[string]time.Duration, time.Duration)
	close func(context.Context, map[string]time.Duration)
	// powerOff turns the computer off by logind; reboot restarts it.
	powerOff func() error
	reboot   func() error
	// stopping tells the computer already turning off or restarting.
	stopping func() bool
	// after arms the net, time.AfterFunc when nil; moved by tests.
	after func(time.Duration, func()) stopper

	mu sync.Mutex
	// done is the revision of the lock already ended so; running, a
	// turning off under way, the only one.
	done    uint64
	running bool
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
	o.start(ctx, 0, false)
}

// battery turns the computer off at a critical battery, each islet given
// batteryCloseTime at most.
func (o *unattendedOff) battery(ctx context.Context) {
	o.start(ctx, batteryCloseTime, false)
}

// startScreen turns the computer off at the start screen left alone: no
// islet of a person is open then.
func (o *unattendedOff) startScreen(ctx context.Context) {
	o.start(ctx, batteryCloseTime, false)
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
	o.start(ctx, 0, true)
}

// start runs one turning off at a time: a second one, the battery during
// the end of a lock, joins the first.
func (o *unattendedOff) start(ctx context.Context, most time.Duration, restart bool) {
	o.mu.Lock()
	if o.running {
		o.mu.Unlock()
		return
	}
	o.running = true
	o.mu.Unlock()
	go o.run(ctx, most, restart)
}

func (o *unattendedOff) run(ctx context.Context, most time.Duration, restart bool) {
	off := o.powerOff
	if restart {
		off = o.reboot
	}
	times, longest := o.times(ctx, most)
	// The net: still on past the longest time and the margin, the
	// computer turns off whatever happens.
	after := o.after
	if after == nil {
		after = func(d time.Duration, f func()) stopper { return time.AfterFunc(d, f) }
	}
	after(max(longest, cutTime)+offMargin, func() {
		log.Printf("lock: still on at the end of the turning off: turned off now")
		if err := off(); err != nil {
			log.Printf("lock: the computer not turned off: %v", err)
		}
	})
	if o.suspended(ctx) {
		log.Printf("lock: turning off, the vault suspended: the islets cut")
		cut, cancel := context.WithTimeout(ctx, cutTime)
		if err := o.cut(cut); err != nil {
			log.Printf("lock: islets not cut: %v", err)
		}
		cancel()
	} else {
		log.Printf("lock: turning off: the islets closed, each cut at the end of its time")
		o.close(ctx, times)
	}
	// The net stays armed: a turning off refused is tried again by it.
	if err := off(); err != nil {
		log.Printf("lock: the computer not turned off: %v", err)
	}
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
