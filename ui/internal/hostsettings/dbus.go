package hostsettings

import (
	"github.com/godbus/dbus/v5"
)

const propertiesIface = "org.freedesktop.DBus.Properties"

// props holds the properties of one D-Bus interface.
type props map[string]dbus.Variant

func getAll(conn *dbus.Conn, dest string, path dbus.ObjectPath, iface string) (props, error) {
	var p props
	err := conn.Object(dest, path).Call(propertiesIface+".GetAll", 0, iface).Store(&p)
	return p, err
}

func setProp(conn *dbus.Conn, dest string, path dbus.ObjectPath, iface, name string, value any) error {
	return conn.Object(dest, path).Call(propertiesIface+".Set", 0, iface, name, dbus.MakeVariant(value)).Err
}

// value reads a property into the type of its zero value; a missing or
// mistyped property gives the zero value.
func value[T any](p map[string]dbus.Variant, name string) T {
	var v T
	if variant, ok := p[name]; ok {
		_ = variant.Store(&v)
	}
	return v
}
