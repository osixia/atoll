package logind

import (
	"context"
	"strings"

	"github.com/godbus/dbus/v5"
)

const bus = "org.freedesktop.DBus"

// Subscribe before reading the initial owner. A restart of logind changes
// its unique bus name even though the system bus remains connected.
func followOwner(ctx context.Context, conn *dbus.Conn, owner *string) error {
	if err := conn.AddMatchSignalContext(ctx, dbus.WithMatchSender(bus), dbus.WithMatchObjectPath("/org/freedesktop/DBus"), dbus.WithMatchInterface(bus), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, service)); err != nil {
		return err
	}
	return conn.BusObject().CallWithContext(ctx, bus+".GetNameOwner", 0, service).Store(owner)
}

// Only the bus itself can name the next sender. Losing the owner does
// not establish that a session ended.
func ownerChanged(signal *dbus.Signal, owner *string) bool {
	if signal == nil || signal.Sender != bus || signal.Path != "/org/freedesktop/DBus" || signal.Name != bus+".NameOwnerChanged" || len(signal.Body) != 3 {
		return false
	}
	name, ok := signal.Body[0].(string)
	previous, oldOK := signal.Body[1].(string)
	next, newOK := signal.Body[2].(string)
	if !ok || name != service || !oldOK || previous != *owner || !newOK || next == previous || (next != "" && !strings.HasPrefix(next, ":")) {
		return false
	}
	*owner = next
	return true
}
