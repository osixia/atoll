package main

import (
	"context"
	"errors"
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
	offMargin = 2 * time.Minute
	// offRetry is how long a computer still on is given before it is
	// turned off again, and offCallTime how long logind or systemd may
	// take to answer: less, so that one stuck never holds the next try.
	offRetry         = time.Minute
	offCallTime      = 20 * time.Second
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
	// force has systemd do it, restarting or not, when logind refuses or
	// the computer is still on.
	force func(restart bool) error
	// installing tells whether the Linux of an added session installs
	// packages, waited for (install_wait.go); nil on our ISO.
	installing func(context.Context) bool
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
	// hurry ends the wait for an installation, nil without any.
	hurry chan struct{}
	// accepted: logind has already said yes.
	accepted bool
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
			if o.hurryLocked() {
				if o.onNet != nil {
					defer o.onNet(o.netAt)
				}
				return
			}
			o.armLocked(batteryCloseTime)
		} else if o.erasing {
			o.hurryLocked()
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
	o.netAt = at
	o.setNetLocked(max(0, at.Sub(o.now())))
}

// setNetLocked turns the computer off in d, then again every offRetry as
// long as it is on: only its turning off ends the net.
func (o *unattendedOff) setNetLocked(d time.Duration) {
	after := o.after
	if after == nil {
		after = func(d time.Duration, f func()) stopper { return time.AfterFunc(d, f) }
	}
	o.net = after(d, func() {
		log.Printf("lock: still on at the end of the turning off: turned off now")
		// Armed again first: a try that does not end holds no other.
		o.mu.Lock()
		o.setNetLocked(offRetry)
		o.mu.Unlock()
		o.finish()
	})
}

// finish turns the computer off: by logind, which announces it first, then
// by systemd when logind refuses, as it does, to root too, while a program
// of the computer asks it not to turn off. systemd first once logind has
// accepted and the computer is still on. Both stop the services in their
// order, the vault closed (shutdown_vault.go): never a power cut.
func (o *unattendedOff) finish() {
	o.mu.Lock()
	restart := o.restart
	logind := o.powerOff
	if restart {
		logind = o.reboot
	}
	accepted := o.accepted
	o.mu.Unlock()
	systemd := func() error {
		if o.force == nil {
			return errors.New("no other way")
		}
		return o.force(restart)
	}
	if accepted {
		err := systemd()
		if err == nil {
			return
		}
		log.Printf("lock: the computer not turned off by systemd: %v", err)
	}
	err := logind()
	if err == nil {
		o.mu.Lock()
		o.accepted = true
		o.mu.Unlock()
		return
	}
	log.Printf("lock: the computer not turned off by logind: %v", err)
	if accepted {
		return
	}
	if err := systemd(); err != nil {
		log.Printf("lock: the computer not turned off by systemd: %v", err)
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
	o.awaitInstall(ctx)
	// The net stays armed: it tries again as long as the computer is on.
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

// busCall calls a method of the system bus.
type busCall func(ctx context.Context, dest string, path dbus.ObjectPath, method string, args ...any) error

// onSystemBus runs ask on the system bus, offCallTime at most.
func onSystemBus(ask func(context.Context, busCall, bool) error, restart bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), offCallTime)
	defer cancel()
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return err
	}
	defer conn.Close()
	return ask(ctx, func(ctx context.Context, dest string, path dbus.ObjectPath, method string, args ...any) error {
		return conn.Object(dest, path).CallWithContext(ctx, method, 0, args...).Err
	}, restart)
}

// powerOff asks logind to turn the computer off or restart it.
func powerOff(restart bool) error { return onSystemBus(askLogind, restart) }

// forceOff asks systemd itself, which follows no lock of logind.
func forceOff(restart bool) error { return onSystemBus(askSystemd, restart) }

// askLogind takes no flag to ignore the locks of other programs: logind
// then asks polkit even for root, which wants an administrator there.
func askLogind(ctx context.Context, call busCall, restart bool) error {
	method := "org.freedesktop.login1.Manager.PowerOff"
	if restart {
		method = "org.freedesktop.login1.Manager.Reboot"
	}
	err := call(ctx, "org.freedesktop.login1", "/org/freedesktop/login1", method, false)
	var refused dbus.Error
	if errors.As(err, &refused) && refused.Name == "org.freedesktop.login1.OperationInProgress" {
		return nil
	}
	return err
}

// askSystemd starts the turning off as logind does, the services stopped in
// their order; systemd bounds it itself (JobTimeoutSec= of its targets).
func askSystemd(ctx context.Context, call busCall, restart bool) error {
	target := "poweroff.target"
	if restart {
		target = "reboot.target"
	}
	return call(ctx, "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager.StartUnit", target, "replace-irreversibly")
}
