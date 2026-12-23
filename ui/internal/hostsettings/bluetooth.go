package hostsettings

import (
	"cmp"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/ui/internal/settings"
)

// BlueZ, read and changed as the session account, which its D-Bus policy
// allows for the local session. The host keeps the radio and the pairings
// (ARCHITECTURE.md 10.4).
const (
	bluezName     = "org.bluez"
	bluezAdapter  = "org.bluez.Adapter1"
	bluezDevice   = "org.bluez.Device1"
	objectManager = "org.freedesktop.DBus.ObjectManager"
	// discoveryTime bounds a search for nearby devices.
	discoveryTime = 30 * time.Second
)

type bluetooth struct {
	settings.Bluetooth
	adapter dbus.ObjectPath
	items   []item
	// paths of the devices by item ID.
	paths map[string]dbus.ObjectPath
}

func readBluetooth(conn *dbus.Conn) (bluetooth, error) {
	var objects map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	if err := conn.Object(bluezName, "/").Call(objectManager+".GetManagedObjects", 0).Store(&objects); err != nil {
		var dbusErr dbus.Error
		// BlueZ not running: no Bluetooth, not a failure of the interface.
		if errors.As(err, &dbusErr) && strings.Contains(dbusErr.Name, "ServiceUnknown") {
			return bluetooth{paths: map[string]dbus.ObjectPath{}}, nil
		}
		return bluetooth{}, err
	}
	return bluetoothFromObjects(objects), nil
}

func bluetoothFromObjects(objects map[dbus.ObjectPath]map[string]map[string]dbus.Variant) bluetooth {
	b := bluetooth{paths: map[string]dbus.ObjectPath{}}
	for path, ifaces := range objects {
		if a, ok := ifaces[bluezAdapter]; ok && (b.adapter == "" || path < b.adapter) {
			b.adapter = path
			b.Present = true
			b.Enabled = value[bool](a, "Powered")
			b.Discovering = value[bool](a, "Discovering")
		}
	}
	for path, ifaces := range objects {
		d, ok := ifaces[bluezDevice]
		if !ok || value[dbus.ObjectPath](d, "Adapter") != b.adapter {
			continue
		}
		name := value[string](d, "Name")
		paired := value[bool](d, "Paired")
		// Nearby devices without a name are noise in the list.
		if name == "" && !paired {
			continue
		}
		if alias := value[string](d, "Alias"); alias != "" {
			name = alias
		}
		kind := bluetoothKind(value[string](d, "Icon"))
		typeName := settings.TypeName(settings.BusBluetooth, kind)
		address := value[string](d, "Address")
		id := "bt-" + strings.ReplaceAll(address, ":", "")
		var rssi *int16
		if property, ok := d["RSSI"]; ok {
			if measured, ok := property.Value().(int16); ok {
				rssi = &measured
			}
		}
		b.paths[id] = path
		b.items = append(b.items, item{ID: id, Identity: "bluetooth:" + address, Name: typeName, Announced: settings.AnnouncedName(name, typeName), Kind: kind,
			Bus: settings.BusBluetooth, Paired: paired, Connected: value[bool](d, "Connected"), RSSI: rssi, Bars: -1})
	}
	return b
}

// steadyBluetooth shares Wi-Fi's level stabilization and sorting. The caller
// holds h.mu. Missing RSSI retains a known level only while that device remains.
func (h *Host) steadyBluetooth(b *bluetooth) {
	bars := map[string]int{}
	for i := range b.items {
		it := &b.items[i]
		previous, ok := h.btBars[it.ID]
		if !ok || !b.Enabled {
			previous = -1
		}
		it.Bars = previous
		if it.RSSI != nil && b.Enabled {
			it.Bars = settings.BluetoothBars(int(*it.RSSI), previous)
		}
		if it.Bars >= 0 {
			bars[it.ID] = it.Bars
		}
	}
	h.btBars = bars
	settings.SortBySignal(b.items, func(it item) settings.SignalOrder {
		return settings.SignalOrder{Priority: settings.ConnectionPriority(it.Connected, it.Paired), Level: it.Bars, Name: cmp.Or(it.Announced, it.Name), ID: it.ID}
	})
}

// bluetoothKind maps the BlueZ icon, derived from the device class, as
// osixia-atoll-agent does.
func bluetoothKind(icon string) string { return devices.BluetoothKind(icon) }

func (b bluetooth) device(id string) (dbus.ObjectPath, error) {
	if !b.Present {
		return "", errors.New("Pas de Bluetooth sur cet ordinateur.")
	}
	if !b.Enabled {
		return "", errors.New("Le Bluetooth est désactivé.")
	}
	path, ok := b.paths[id]
	if !ok {
		return "", errors.New("Périphérique Bluetooth introuvable.")
	}
	return path, nil
}

func bluezError(err error) error {
	if err == nil {
		return nil
	}
	var dbusErr dbus.Error
	if errors.As(err, &dbusErr) {
		switch {
		case strings.HasSuffix(dbusErr.Name, "AuthenticationFailed"), strings.HasSuffix(dbusErr.Name, "AuthenticationRejected"),
			strings.HasSuffix(dbusErr.Name, "AuthenticationCanceled"):
			return errors.New("Le jumelage a été refusé ou annulé.")
		case strings.HasSuffix(dbusErr.Name, "AuthenticationTimeout"), strings.HasSuffix(dbusErr.Name, "ConnectionAttemptFailed"):
			return errors.New("Le périphérique ne répond pas. Rapprochez-le et vérifiez qu’il est en mode jumelage.")
		case strings.HasSuffix(dbusErr.Name, "AlreadyExists"), strings.HasSuffix(dbusErr.Name, "AlreadyConnected"):
			return nil
		case refused(dbusErr):
			return errors.New("Le périphérique a refusé. Mettez-le en mode jumelage, puis réessayez.")
		case strings.HasSuffix(dbusErr.Name, "NotReady"):
			return errors.New("Le Bluetooth n’est pas encore prêt. Réessayez dans quelques secondes.")
		}
	}
	log.Printf("bluetooth: %v", err)
	return errors.New("Le Bluetooth ne répond pas. Réessayez ; si cela recommence, désactivez puis réactivez le Bluetooth.")
}

// refused tells a connection the device refused: it does not know this
// computer, or does not accept it now (BlueZ gives the reason as text).
func refused(err dbus.Error) bool {
	if len(err.Body) == 0 {
		return false
	}
	text, _ := err.Body[0].(string)
	return strings.Contains(text, "br-connection-refused") || strings.Contains(text, "Connection refused")
}
