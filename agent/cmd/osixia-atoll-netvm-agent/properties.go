package main

import "github.com/godbus/dbus/v5"

type propertyReader func(dbus.ObjectPath, string) (map[string]dbus.Variant, error)

// reportProperties lives for one synchronous status call under manager.mu.
// It is never retained by the manager or used for a configuration/command.
func reportProperties(conn *dbus.Conn) propertyReader {
	type key struct {
		path  dbus.ObjectPath
		iface string
	}
	type result struct {
		values map[string]dbus.Variant
		err    error
	}
	read := map[key]result{}
	return func(path dbus.ObjectPath, iface string) (map[string]dbus.Variant, error) {
		k := key{path, iface}
		if r, ok := read[k]; ok {
			return r.values, r.err
		}
		values, err := getAll(conn, path, iface)
		read[k] = result{values, err}
		return values, err
	}
}
