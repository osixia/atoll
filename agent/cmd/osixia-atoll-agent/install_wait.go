package main

import (
	"context"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// In an added session, the Linux updates itself in place, by apt: stopped
// while it installs, it may no longer start. Nobody being there, the
// computer waits for the end of the installation, installTime at most,
// before it turns off (ARCHITECTURE.md 11.1.2), never at a critical battery.
const installTime = 10 * time.Minute

// installPoll is how often the end is looked for: logind announces only the
// set of its locks, not each one, and this lasts installTime at most, once,
// the computer turning off next.
const installPoll = 5 * time.Second

// awaitInstall waits for the installation under way, if any, the net moved
// after it. A critical battery or an erasing ends the wait at once.
func (o *unattendedOff) awaitInstall(ctx context.Context) {
	if o.installing == nil || !o.installing(ctx) {
		return
	}
	o.mu.Lock()
	// The net fired already: the computer is turning off.
	if o.emergency || o.erasing || o.net == nil || !o.net.Stop() {
		o.mu.Unlock()
		return
	}
	hurry := make(chan struct{})
	o.hurry = hurry
	o.netInLocked(installTime + offMargin)
	o.mu.Unlock()
	log.Printf("shutdown: waiting for the packages apt installs, %s at most", installTime)

	end := time.NewTimer(installTime)
	defer end.Stop()
	poll := time.NewTicker(installPoll)
	defer poll.Stop()
	for waiting := true; waiting; {
		select {
		case <-hurry:
			return
		case <-ctx.Done():
			waiting = false
		case <-end.C:
			log.Printf("shutdown: packages still being installed, turned off all the same")
			waiting = false
		case <-poll.C:
			waiting = o.installing(ctx)
		}
	}
	o.mu.Lock()
	o.hurryLocked()
	o.mu.Unlock()
}

// hurryLocked ends the wait of awaitInstall, if any, and tells whether
// there was one; the net then is what is left to turn off. The caller holds
// o.mu.
func (o *unattendedOff) hurryLocked() bool {
	if o.hurry == nil {
		return false
	}
	close(o.hurry)
	o.hurry = nil
	if o.net.Stop() {
		o.netInLocked(offMargin)
	}
	return true
}

func (o *unattendedOff) netInLocked(d time.Duration) {
	o.netAt = o.now().Add(d)
	o.setNetLocked(d)
}

// inhibitor is a lock of logind, as ListInhibitors gives it.
type inhibitor struct {
	What, Who, Why, Mode string
	UID, PID             uint32
}

// aptInstalling tells whether apt says it installs packages: by the lock
// libapt takes while dpkg runs, whatever the program that uses it. Of root
// only: no program of the person holds the computer on.
func aptInstalling(locks []inhibitor) bool {
	return slices.ContainsFunc(locks, func(l inhibitor) bool {
		return l.UID == 0 && l.Who == "APT" && l.Mode == "block" && slices.Contains(strings.Split(l.What, ":"), "shutdown")
	})
}

// installingPackages asks logind; without an answer, nothing is waited for.
func installingPackages(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, offCallTime)
	defer cancel()
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		log.Printf("shutdown: installation under way not known: %v", err)
		return false
	}
	defer conn.Close()
	var locks []inhibitor
	if err := conn.Object("org.freedesktop.login1", "/org/freedesktop/login1").CallWithContext(ctx, "org.freedesktop.login1.Manager.ListInhibitors", 0).Store(&locks); err != nil {
		log.Printf("shutdown: installation under way not known: %v", err)
		return false
	}
	return aptInstalling(locks)
}
