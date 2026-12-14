package publicname

import (
	"context"
	"log"
	"strings"
	"sync"

	"github.com/godbus/dbus/v5"
)

const (
	bluez         = "org.bluez"
	adapter       = "org.bluez.Adapter1"
	objectManager = "org.freedesktop.DBus.ObjectManager"
)

// Adapters gives the Bluetooth adapters of the computer the public name,
// as their alias in BlueZ, which their neighbours see: at the start, when
// an adapter comes, BlueZ itself started again included, and when the name
// changes. It waits for the signals of BlueZ, never polls.
type Adapters struct {
	mu   sync.Mutex
	conn *dbus.Conn
	name string
}

// Watch follows BlueZ on the system bus until ctx ends, with the name Set
// gave; without bus, the
// computer keeps the names its adapters had.
func (a *Adapters) Watch(ctx context.Context) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		log.Printf("public name: Bluetooth: %v", err)
		return
	}
	defer conn.Close()
	signals := make(chan *dbus.Signal, 16)
	conn.Signal(signals)
	if err := conn.AddMatchSignalContext(ctx, dbus.WithMatchSender(bluez), dbus.WithMatchInterface(objectManager), dbus.WithMatchMember("InterfacesAdded")); err != nil {
		log.Printf("public name: Bluetooth: %v", err)
		return
	}
	a.mu.Lock()
	a.conn = conn
	a.mu.Unlock()
	a.applyAll()
	for {
		select {
		case <-ctx.Done():
			a.mu.Lock()
			a.conn = nil
			a.mu.Unlock()
			return
		case s := <-signals:
			if s == nil || s.Name != objectManager+".InterfacesAdded" || len(s.Body) < 2 {
				continue
			}
			path, ok := s.Body[0].(dbus.ObjectPath)
			interfaces, typed := s.Body[1].(map[string]map[string]dbus.Variant)
			if !ok || !typed {
				continue
			}
			if _, isAdapter := interfaces[adapter]; isAdapter {
				a.apply(path)
			}
		}
	}
}

// Set gives the adapters a new name.
func (a *Adapters) Set(name string) {
	a.mu.Lock()
	a.name = name
	a.mu.Unlock()
	a.applyAll()
}

// applyAll names every adapter BlueZ holds now.
func (a *Adapters) applyAll() {
	a.mu.Lock()
	conn := a.conn
	a.mu.Unlock()
	if conn == nil {
		return
	}
	var objects map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	if err := conn.Object(bluez, "/").Call(objectManager+".GetManagedObjects", 0).Store(&objects); err != nil {
		// No BlueZ, or no adapter yet: one that comes is named then.
		return
	}
	for path, interfaces := range objects {
		if _, ok := interfaces[adapter]; ok {
			a.apply(path)
		}
	}
}

// apply names the adapter at path, an object of BlueZ under /org/bluez.
func (a *Adapters) apply(path dbus.ObjectPath) {
	if !path.IsValid() || !strings.HasPrefix(string(path), "/org/bluez/") {
		return
	}
	a.mu.Lock()
	conn, name := a.conn, Bluetooth(a.name)
	a.mu.Unlock()
	if conn == nil {
		return
	}
	if err := conn.Object(bluez, path).SetProperty(adapter+".Alias", dbus.MakeVariant(name)); err != nil {
		log.Printf("public name: Bluetooth %s: %v", path, err)
	}
}
