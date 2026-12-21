package logind

import (
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"
)

func session(remote bool, class, typ, state string, uid uint32) map[string]dbus.Variant {
	return map[string]dbus.Variant{
		"Remote": dbus.MakeVariant(remote),
		"Class":  dbus.MakeVariant(class),
		"Type":   dbus.MakeVariant(typ),
		"State":  dbus.MakeVariant(state),
		"User":   dbus.MakeVariant([]any{uid, dbus.ObjectPath("/org/freedesktop/login1/user/_1000")}),
	}
}

func TestServable(t *testing.T) {
	if uid, ok := Servable(session(false, "user", "wayland", "active", 1000)); !ok || uid != 1000 {
		t.Fatalf("a local graphical session: %d %v", uid, ok)
	}
	if _, ok := Servable(session(false, "user", "x11", "active", 1001)); !ok {
		t.Fatal("an X11 session refused")
	}
	for name, props := range map[string]map[string]dbus.Variant{
		"remote":         session(true, "user", "wayland", "active", 1000),
		"login screen":   session(false, "greeter", "wayland", "active", 120),
		"text console":   session(false, "user", "tty", "active", 1000),
		"in background":  session(false, "user", "wayland", "online", 1000),
		"root":           session(false, "user", "wayland", "active", 0),
		"no properties":  {},
		"wrong user":     {"Remote": dbus.MakeVariant(false), "Class": dbus.MakeVariant("user"), "Type": dbus.MakeVariant("wayland"), "State": dbus.MakeVariant("active"), "User": dbus.MakeVariant("1000")},
		"remote missing": {"Class": dbus.MakeVariant("user"), "Type": dbus.MakeVariant("wayland"), "State": dbus.MakeVariant("active"), "User": dbus.MakeVariant([]any{uint32(1000), dbus.ObjectPath("/")})},
	} {
		if _, ok := Servable(props); ok {
			t.Errorf("%s: served", name)
		}
	}
}

func TestActiveChanged(t *testing.T) {
	const owner = ":1.5"
	signal := func(sender string, path dbus.ObjectPath, iface string, changed map[string]dbus.Variant, invalidated []string) *dbus.Signal {
		return &dbus.Signal{Sender: sender, Path: path, Name: properties + ".PropertiesChanged", Body: []any{iface, changed, invalidated}}
	}
	active := map[string]dbus.Variant{"ActiveSession": dbus.MakeVariant([]any{"2", dbus.ObjectPath("/org/freedesktop/login1/session/_32")})}
	if !ActiveChanged(signal(owner, seatPath, seatInterface, active, nil), owner) {
		t.Fatal("a change of the active session missed")
	}
	if !ActiveChanged(signal(owner, seatPath, seatInterface, nil, []string{"ActiveSession"}), owner) {
		t.Fatal("an invalidated active session missed")
	}
	other := map[string]dbus.Variant{"IdleHint": dbus.MakeVariant(true)}
	for name, s := range map[string]*dbus.Signal{
		"another property": signal(owner, seatPath, seatInterface, other, nil),
		"another sender":   signal(":1.9", seatPath, seatInterface, active, nil),
		"another seat":     signal(owner, "/org/freedesktop/login1/seat/seat1", seatInterface, active, nil),
		"another object":   signal(owner, seatPath, sessionInterface, active, nil),
		"nil":              nil,
	} {
		if ActiveChanged(s, owner) {
			t.Errorf("%s: taken for a change", name)
		}
	}
}

func TestNoSession(t *testing.T) {
	if !noSession(dbus.Error{Name: "org.freedesktop.login1.NoSessionForPID"}) || !noSession(&dbus.Error{Name: "org.freedesktop.login1.NoSessionForPID"}) {
		t.Fatal("a process in no session not told")
	}
	if noSession(dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied"}) || noSession(errors.New("bus lost")) {
		t.Fatal("another error taken for no session")
	}
}

// TestInSession: only a process of the session on the screen is served; one
// in no session, as a service of the account started from a remote
// connection, is refused like one of another session.
func TestInSession(t *testing.T) {
	const active = dbus.ObjectPath("/org/freedesktop/login1/session/_32")
	if shown, err := inSession(active, active, nil); !shown || err != nil {
		t.Fatalf("the session on the screen: %v %v", shown, err)
	}
	if shown, err := inSession(active, "/org/freedesktop/login1/session/_33", nil); shown || err != nil {
		t.Fatalf("another session: %v %v", shown, err)
	}
	if shown, err := inSession(active, "", dbus.Error{Name: "org.freedesktop.login1.NoSessionForPID"}); shown || err != nil {
		t.Fatalf("no session: %v %v", shown, err)
	}
	if shown, err := inSession(active, "", errors.New("bus lost")); shown || err == nil {
		t.Fatalf("bus lost: %v %v", shown, err)
	}
}
