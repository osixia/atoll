package logind

import (
	"context"
	"errors"

	"github.com/godbus/dbus/v5"
)

const (
	// seatPath is the main seat of the computer, its screen and keyboard.
	seatPath      = dbus.ObjectPath("/org/freedesktop/login1/seat/seat0")
	seatInterface = "org.freedesktop.login1.Seat"
	properties    = "org.freedesktop.DBus.Properties"
)

// Seat follows the session shown on the screen of the computer: the active
// session of its main seat (ARCHITECTURE.md 6.2).
type Seat struct {
	conn    *dbus.Conn
	owner   string
	signals chan *dbus.Signal
}

// FollowSeat follows the main seat of the computer until ctx ends.
func FollowSeat(ctx context.Context) (*Seat, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	// The match first: a change between the first reading and the match
	// would be lost.
	if err := conn.AddMatchSignalContext(ctx, dbus.WithMatchSender(service), dbus.WithMatchObjectPath(seatPath), dbus.WithMatchInterface(properties), dbus.WithMatchMember("PropertiesChanged")); err != nil {
		conn.Close()
		return nil, err
	}
	s := &Seat{conn: conn, signals: make(chan *dbus.Signal, 16)}
	conn.Signal(s.signals)
	if err := followOwner(ctx, conn, &s.owner); err != nil {
		conn.Close()
		return nil, err
	}
	return s, nil
}

// Active tells the account of the session shown on the screen, when it is
// one osixia-atoll-agent may serve (Servable); ok false when there is none,
// as on the login screen.
func (s *Seat) Active(ctx context.Context) (uid uint32, ok bool, err error) {
	session, err := s.activeSession()
	if err != nil || session == "/" {
		return 0, false, err
	}
	var props map[string]dbus.Variant
	if err := s.conn.Object(service, session).CallWithContext(ctx, properties+".GetAll", 0, sessionInterface).Store(&props); err != nil {
		return 0, false, err
	}
	uid, ok = Servable(props)
	return uid, ok, nil
}

// activeSession is the session shown on the screen, "/" for none.
func (s *Seat) activeSession() (dbus.ObjectPath, error) {
	v, err := s.conn.Object(service, seatPath).GetProperty(seatInterface + ".ActiveSession")
	if err != nil {
		return "", err
	}
	fields, isPair := v.Value().([]any)
	if !isPair || len(fields) != 2 {
		return "", errors.New("invalid active session")
	}
	session, isPath := fields[1].(dbus.ObjectPath)
	if !isPath || !session.IsValid() {
		return "", errors.New("invalid active session")
	}
	return session, nil
}

// Shows tells whether the process pid is in the session shown on the
// screen: not in one left in the background nor a remote one. A process in
// no session is refused (ARCHITECTURE.md 6.2), as a service of the service
// manager of the account, which a remote connection of the same account
// may start: the interface runs in the session, under labwc, as do the
// tools of the development session.
func (s *Seat) Shows(ctx context.Context, pid int32) (bool, error) {
	if pid <= 0 {
		return false, errors.New("invalid process")
	}
	active, err := s.activeSession()
	if err != nil || active == "/" {
		return false, err
	}
	var session dbus.ObjectPath
	err = s.conn.Object(service, path).CallWithContext(ctx, manager+".GetSessionByPID", 0, uint32(pid)).Store(&session)
	return inSession(active, session, err)
}

// inSession tells, from the answer of GetSessionByPID, session or err,
// whether a process is in the session active.
func inSession(active, session dbus.ObjectPath, err error) (bool, error) {
	if noSession(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return session == active, nil
}

// noSession tells whether err is logind saying a process is in no session.
func noSession(err error) bool {
	var named dbus.Error
	if errors.As(err, &named) {
		return named.Name == service+".NoSessionForPID"
	}
	var pointer *dbus.Error
	return errors.As(err, &pointer) && pointer.Name == service+".NoSessionForPID"
}

// Servable tells the account of a session, from its properties, when it is
// one osixia-atoll-agent may serve: a graphical session of a person,
// active, on this computer, never of root nor a remote one, a login screen
// or a text console.
func Servable(props map[string]dbus.Variant) (uint32, bool) {
	text := func(name string) string {
		v, _ := props[name].Value().(string)
		return v
	}
	remote, ok := props["Remote"].Value().(bool)
	if !ok || remote {
		return 0, false
	}
	if text("Class") != "user" || text("State") != "active" {
		return 0, false
	}
	if t := text("Type"); t != "wayland" && t != "x11" {
		return 0, false
	}
	fields, ok := props["User"].Value().([]any)
	if !ok || len(fields) != 2 {
		return 0, false
	}
	uid, ok := fields[0].(uint32)
	if !ok || uid == 0 {
		return 0, false
	}
	return uid, true
}

// Wait returns true once the session shown on the screen may have changed,
// false when ctx ends or the bus is lost, when no change is seen any more.
func (s *Seat) Wait(ctx context.Context) bool {
	for {
		select {
		case <-ctx.Done():
			return false
		case signal, ok := <-s.signals:
			if !ok {
				return false
			}
			if (ownerChanged(signal, &s.owner) && s.owner != "") || ActiveChanged(signal, s.owner) {
				return true
			}
		}
	}
}

// Close leaves the bus.
func (s *Seat) Close() error { return s.conn.Close() }

// ActiveChanged tells whether s says the active session of the main seat
// changed: PropertiesChanged of the seat, from logind of unique name owner,
// naming ActiveSession, changed or invalidated.
func ActiveChanged(s *dbus.Signal, owner string) bool {
	if s == nil || owner == "" || s.Sender != owner || s.Name != properties+".PropertiesChanged" || s.Path != seatPath || len(s.Body) != 3 {
		return false
	}
	if iface, ok := s.Body[0].(string); !ok || iface != seatInterface {
		return false
	}
	if changed, ok := s.Body[1].(map[string]dbus.Variant); ok {
		if _, named := changed["ActiveSession"]; named {
			return true
		}
	}
	invalidated, _ := s.Body[2].([]string)
	for _, name := range invalidated {
		if name == "ActiveSession" {
			return true
		}
	}
	return false
}
