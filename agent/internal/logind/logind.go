// Package logind holds back the shutdown of the computer until osixia-atoll-agent
// has stopped its system VMs and closed the network of the environments.
//
// Without it, libvirtd holds a delay lock of logind while a domain runs, and
// logind waits its maximum (InhibitDelayMaxSec, 30 s) before stopping the
// services: osixia-atoll-agent then stops its VMs in less than 2 s (extinctions of
// the 26 and 27 octobre 2026).
package logind

import (
	"context"
	"errors"
	"os"

	"github.com/godbus/dbus/v5"
)

const (
	service = "org.freedesktop.login1"
	path    = dbus.ObjectPath("/org/freedesktop/login1")
	manager = "org.freedesktop.login1.Manager"
)

// Lock is a delay lock of logind on the shutdown, and the announce of it.
type Lock struct {
	conn *dbus.Conn
	// owner is the unique name of logind on the bus: anyone may send a signal
	// to osixia-atoll-agent directly, whatever its matches.
	owner   string
	file    *os.File
	signals chan *dbus.Signal
}

// Inhibit takes a delay lock on the shutdown, until Release, and listens for
// its announce.
func Inhibit(ctx context.Context) (*Lock, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	// The match first: an announce between the lock and the match would be
	// lost.
	if err := conn.AddMatchSignalContext(ctx, dbus.WithMatchSender(service), dbus.WithMatchObjectPath(path), dbus.WithMatchInterface(manager), dbus.WithMatchMember("PrepareForShutdown")); err != nil {
		conn.Close()
		return nil, err
	}
	l := &Lock{conn: conn, signals: make(chan *dbus.Signal, 8)}
	conn.Signal(l.signals)
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, service).Store(&l.owner); err != nil {
		conn.Close()
		return nil, err
	}
	var fd dbus.UnixFD
	err = conn.Object(service, path).CallWithContext(ctx, manager+".Inhibit", 0, "shutdown", "Osixia Atoll", "Les machines virtuelles système s’arrêtent.", "delay").Store(&fd)
	if err != nil {
		conn.Close()
		return nil, err
	}
	l.file = os.NewFile(uintptr(fd), "logind-inhibit")
	return l, nil
}

// Wait returns true when logind announces the shutdown, false when ctx ends
// or the bus is lost.
func (l *Lock) Wait(ctx context.Context) bool {
	for {
		select {
		case <-ctx.Done():
			return false
		case s, ok := <-l.signals:
			if !ok {
				return false
			}
			if Preparing(s, l.owner) {
				return true
			}
		}
	}
}

// Preparing tells whether s announces a shutdown: PrepareForShutdown(true)
// from logind, of unique name owner, its single argument a boolean; false
// when it is cancelled.
func Preparing(s *dbus.Signal, owner string) bool {
	if s == nil || owner == "" || s.Sender != owner || s.Name != manager+".PrepareForShutdown" || s.Path != path || len(s.Body) != 1 {
		return false
	}
	start, ok := s.Body[0].(bool)
	return ok && start
}

// Release lets the shutdown go on, and leaves the bus.
func (l *Lock) Release() error {
	return errors.Join(l.file.Close(), l.conn.Close())
}
