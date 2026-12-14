package logind

import (
	"context"
	"errors"

	"github.com/godbus/dbus/v5"
)

// SessionOf is the session of the account uid on the main seat, "/" for
// none: on our ISO, the session osixia-atoll-agent started for a person
// (ARCHITECTURE.md 6.0.1).
func (s *Seat) SessionOf(ctx context.Context, uid uint32) (dbus.ObjectPath, error) {
	var sessions []struct {
		ID   string
		UID  uint32
		User string
		Seat string
		Path dbus.ObjectPath
	}
	if err := s.conn.Object(service, path).CallWithContext(ctx, manager+".ListSessions", 0).Store(&sessions); err != nil {
		return "", err
	}
	for _, session := range sessions {
		if session.UID == uid && session.Seat == "seat0" && session.Path.IsValid() {
			return session.Path, nil
		}
	}
	return "/", nil
}

// ActiveIs tells whether session is the one shown on the screen.
func (s *Seat) ActiveIs(session dbus.ObjectPath) (bool, error) {
	active, err := s.activeSession()
	return err == nil && active == session, err
}

// Activate brings session to the screen: logind switches to its virtual
// terminal.
func (s *Seat) Activate(ctx context.Context, session dbus.ObjectPath) error {
	if !session.IsValid() || session == "/" {
		return errors.New("invalid session")
	}
	return s.conn.Object(service, session).CallWithContext(ctx, sessionInterface+".Activate", 0).Err
}

// StartUnit starts the unit name of the system; the job queued is enough.
func StartUnit(ctx context.Context, name string) error { return unitJob(ctx, "StartUnit", name) }

// StopUnit stops the unit name of the system.
func StopUnit(ctx context.Context, name string) error { return unitJob(ctx, "StopUnit", name) }

func unitJob(ctx context.Context, method, name string) error {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	var job dbus.ObjectPath
	return conn.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1").CallWithContext(ctx, "org.freedesktop.systemd1.Manager."+method, 0, name, "replace").Store(&job)
}
