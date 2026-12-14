package hostsettings

import (
	"bufio"
	"fmt"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/godbus/dbus/v5"
)

// A private bus keeps the test independent of the computer's radio and keys.
func testRadios(t testing.TB) (*Host, *dbus.Conn, *atomic.Int64) {
	t.Helper()
	daemon, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("no dbus-daemon")
	}
	cmd := exec.CommandContext(t.Context(), daemon, "--session", "--nofork", "--print-address=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	address, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	connect := func() *dbus.Conn {
		conn, err := dbus.Connect(strings.TrimSpace(address))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	service := connect()
	for _, name := range []string{bluezName, nmName} {
		if _, err := service.RequestName(name, dbus.NameFlagDoNotQueue); err != nil {
			t.Fatal(err)
		}
	}
	register := func(path dbus.ObjectPath, iface, method string, f any) {
		if err := service.ExportMethodTable(map[string]any{method: f}, path, iface); err != nil {
			t.Fatal(err)
		}
	}
	var reads atomic.Int64
	properties := func(path dbus.ObjectPath, values props) {
		register(path, propertiesIface, "GetAll", func(string) (props, *dbus.Error) {
			reads.Add(1)
			return values, nil
		})
	}
	properties(nmPath, props{"WirelessEnabled": dbus.MakeVariant(true), "WirelessHardwareEnabled": dbus.MakeVariant(true)})
	const wifi = dbus.ObjectPath(nmPath + "/Devices/1")
	properties(wifi, props{"Managed": dbus.MakeVariant(true), "DeviceType": dbus.MakeVariant(uint32(deviceWiFi))})
	register(nmPath, nmName, "GetDevices", func() ([]dbus.ObjectPath, *dbus.Error) { return []dbus.ObjectPath{wifi}, nil })
	register(nmSettings, nmName+".Settings", "ListConnections", func() ([]dbus.ObjectPath, *dbus.Error) { return nil, nil })
	var aps []dbus.ObjectPath
	for i := range 24 {
		path := dbus.ObjectPath(fmt.Sprintf("%s/AccessPoint/%d", nmPath, i))
		properties(path, props{"Ssid": dbus.MakeVariant([]byte(fmt.Sprintf("Maison %d", i))), "Strength": dbus.MakeVariant(byte(60))})
		aps = append(aps, path)
	}
	register(wifi, nmWireless, "GetAllAccessPoints", func() ([]dbus.ObjectPath, *dbus.Error) { return aps, nil })
	type objects = map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	const adapter = dbus.ObjectPath("/org/bluez/hci0")
	radio := objects{adapter: {bluezAdapter: {"Powered": dbus.MakeVariant(true)}}}
	for i := range 8 {
		path := dbus.ObjectPath(fmt.Sprintf("%s/dev_%d", adapter, i))
		radio[path] = map[string]map[string]dbus.Variant{bluezDevice: {"Name": dbus.MakeVariant("Casque"), "Address": dbus.MakeVariant(fmt.Sprintf("AA:BB:CC:DD:EE:%02X", i)), "Adapter": dbus.MakeVariant(adapter)}}
	}
	register("/", objectManager, "GetManagedObjects", func() (objects, *dbus.Error) { return radio, nil })
	h := New()
	h.usbRoot = t.TempDir()
	conn := connect()
	h.refresh(conn, nil, readAll)
	if s := h.Snapshot(); len(s.Networks) != 24 || len(s.Devices) != 8 {
		t.Fatalf("fixture has %d networks and %d devices", len(s.Networks), len(s.Devices))
	}
	reads.Store(0)
	return h, conn, &reads
}

func BenchmarkBluetoothRefresh(b *testing.B) {
	h, conn, reads := testRadios(b)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		h.refresh(conn, func() {}, readBlueZ)
	}
	b.ReportMetric(float64(reads.Load())/float64(b.N), "network-properties/op")
}

// A Bluetooth event cannot discard the USB inventory, even if a fresh scan
// would now fail. A mixed burst still updates both services.
func TestRefreshSources(t *testing.T) {
	h, conn, reads := testRadios(t)
	h.usbRoot = t.TempDir() + "/missing"
	h.bt.Enabled = false
	changes := 0
	changed := func() { changes++ }
	owner := func(service string) refreshParts {
		return signalParts(&dbus.Signal{Name: "org.freedesktop.DBus.NameOwnerChanged", Body: []any{service, ":1.1", ":1.2"}})
	}
	for _, part := range []refreshParts{
		signalParts(&dbus.Signal{Path: "/org/bluez/hci0", Name: propertiesIface + ".PropertiesChanged"}),
		signalParts(&dbus.Signal{Path: "/", Name: objectManager + ".InterfacesAdded"}),
		owner(bluezName),
	} {
		h.refresh(conn, changed, part)
	}
	if s := h.Snapshot(); changes != 1 || !s.Bluetooth.Enabled || s.DevicesError != "" || reads.Load() != 0 {
		t.Fatalf("Bluetooth refresh: changes %d, radio %v, device error %q, network reads %d", changes, s.Bluetooth, s.DevicesError, reads.Load())
	}
	h.bt.Enabled = false
	h.net.Networks = nil
	h.refresh(conn, changed, signalParts(&dbus.Signal{Path: nmPath + "/Devices/1", Name: propertiesIface + ".PropertiesChanged"}))
	if s := h.Snapshot(); s.Bluetooth.Enabled || len(s.Networks) != 24 || s.DevicesError != "" || changes != 2 {
		t.Fatalf("network refresh: radio %v, networks %d, error %q, changes %d", s.Bluetooth, len(s.Networks), s.DevicesError, changes)
	}
	h.net.Networks = nil
	h.refresh(conn, changed, owner(nmName)|owner(bluezName))
	if s := h.Snapshot(); !s.Bluetooth.Enabled || len(s.Networks) != 24 || s.DevicesError != "" || changes != 3 {
		t.Fatalf("mixed refresh: radio %v, networks %d, error %q, changes %d", s.Bluetooth, len(s.Networks), s.DevicesError, changes)
	}
	h.refresh(conn, changed, readAll)
	if h.Snapshot().DevicesError == "" || changes != 4 {
		t.Fatal("recovery missed the unreadable USB inventory")
	}
}
