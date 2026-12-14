package main

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

const testWifi dbus.ObjectPath = nmPath + "/Devices/1"
const testEthernet dbus.ObjectPath = nmPath + "/Devices/2"
const testActive dbus.ObjectPath = nmPath + "/ActiveConnection/1"
const testAP dbus.ObjectPath = nmPath + "/AccessPoint/1"
const testIP4 dbus.ObjectPath = nmPath + "/IP4Config/1"
const testConnection dbus.ObjectPath = settingsPath + "/1"

// A private bus, with no access to the station's NetworkManager or cards.
type statusFixture struct {
	mu         sync.Mutex
	props      map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	calls      map[string]int
	updates    []string
	failActive bool
}

func variants(values map[string]any) map[string]dbus.Variant {
	r := map[string]dbus.Variant{}
	for k, v := range values {
		r[k] = dbus.MakeVariant(v)
	}
	return r
}

type fixtureObject struct {
	f    *statusFixture
	path dbus.ObjectPath
}

func (o fixtureObject) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	o.f.mu.Lock()
	defer o.f.mu.Unlock()
	o.f.calls[string(o.path)+"/"+iface]++
	if o.path == testActive && o.f.failActive {
		return nil, dbus.NewError("test.Unavailable", nil)
	}
	return o.f.props[o.path][iface], nil
}
func (o fixtureObject) GetDevices() ([]dbus.ObjectPath, *dbus.Error) {
	o.f.mu.Lock()
	defer o.f.mu.Unlock()
	o.f.calls["GetDevices"]++
	return []dbus.ObjectPath{testWifi, testEthernet}, nil
}
func (o fixtureObject) GetAllAccessPoints() ([]dbus.ObjectPath, *dbus.Error) {
	o.f.mu.Lock()
	defer o.f.mu.Unlock()
	o.f.calls["GetAllAccessPoints"]++
	return []dbus.ObjectPath{testAP}, nil
}
func (o fixtureObject) ListConnections() ([]dbus.ObjectPath, *dbus.Error) {
	o.f.mu.Lock()
	defer o.f.mu.Unlock()
	o.f.calls["ListConnections"]++
	return []dbus.ObjectPath{testConnection}, nil
}
func (o fixtureObject) GetSettings() (map[string]map[string]dbus.Variant, *dbus.Error) {
	o.f.mu.Lock()
	defer o.f.mu.Unlock()
	o.f.calls["GetSettings"]++
	return map[string]map[string]dbus.Variant{"connection": variants(map[string]any{"type": "802-11-wireless", "id": "saved"})}, nil
}
func (o fixtureObject) Update(s map[string]map[string]dbus.Variant) *dbus.Error {
	o.f.mu.Lock()
	defer o.f.mu.Unlock()
	o.f.updates = append(o.f.updates, value[string](s["802-11-wireless-security"], "key-mgmt"))
	return nil
}

func statusBus(tb testing.TB) (*manager, *statusFixture) {
	tb.Helper()
	path, err := exec.LookPath("dbus-daemon")
	if err != nil {
		tb.Skip("dbus-daemon is needed for the private NetworkManager fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	cmd := exec.CommandContext(ctx, path, "--session", "--nofork", "--print-address=1", "--address=unix:tmpdir=/tmp")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		tb.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		tb.Fatal(err)
	}
	tb.Cleanup(func() { cancel(); _ = cmd.Wait() })
	scan := bufio.NewScanner(stdout)
	if !scan.Scan() {
		tb.Fatal("private bus did not announce an address")
	}
	address := scan.Text()
	server, err := dbus.Connect(address, dbus.WithContext(ctx))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = server.Close() })
	if _, err := server.RequestName(nmName, dbus.NameFlagDoNotQueue); err != nil {
		tb.Fatal(err)
	}
	f := &statusFixture{props: map[dbus.ObjectPath]map[string]map[string]dbus.Variant{}, calls: map[string]int{}}
	put := func(path dbus.ObjectPath, iface string, p map[string]any) {
		if f.props[path] == nil {
			f.props[path] = map[string]map[string]dbus.Variant{}
		}
		f.props[path][iface] = variants(p)
	}
	put(nmPath, nmName, map[string]any{"WirelessEnabled": true, "WirelessHardwareEnabled": true, "PrimaryConnection": testActive, "Connectivity": uint32(4)})
	put(testWifi, nmDevice, map[string]any{"DeviceType": uint32(deviceWiFi), "Managed": true, "Real": true, "HwAddress": "02:00:00:00:00:01", "State": uint32(deviceActivated), "ActiveConnection": testActive})
	put(testEthernet, nmDevice, map[string]any{"DeviceType": uint32(deviceEthernet), "Managed": true, "Real": true, "HwAddress": "02:00:00:00:00:02", "State": uint32(deviceDisconnected), "ActiveConnection": dbus.ObjectPath("/"), "Autoconnect": true})
	put(testWifi, nmWireless, map[string]any{"ActiveAccessPoint": testAP, "LastScan": int64(1)})
	put(testEthernet, nmWired, map[string]any{"Carrier": false})
	put(testAP, nmAccessPoint, map[string]any{"Ssid": []byte("Example"), "Strength": byte(70), "Flags": uint32(apPrivacy), "RsnFlags": uint32(keyPSK | pairCCMP)})
	put(testActive, nmActive, map[string]any{"Id": "saved", "Type": "802-11-wireless", "State": uint32(activeActivated), "Ip4Config": testIP4})
	put(testIP4, nmIP4, map[string]any{"Gateway": "192.0.2.1", "AddressData": []map[string]dbus.Variant{variants(map[string]any{"address": "192.0.2.2", "prefix": uint32(24)})}})
	for p := range f.props {
		if err := server.Export(fixtureObject{f, p}, p, "org.freedesktop.DBus.Properties"); err != nil {
			tb.Fatal(err)
		}
	}
	for _, x := range []struct {
		p dbus.ObjectPath
		i string
	}{{nmPath, nmName}, {testWifi, nmWireless}, {settingsPath, nmName + ".Settings"}, {testConnection, nmConnection}} {
		if err := server.Export(fixtureObject{f, x.p}, x.p, x.i); err != nil {
			tb.Fatal(err)
		}
	}
	client, err := dbus.Connect(address, dbus.WithContext(ctx))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = client.Close() })
	m := newManager(client)
	m.config = &netvmv1.Config{Generation: 9}
	m.given["saved"] = &netvmv1.Connection{Id: "saved", Ssid: []byte("Example"), Security: netvmv1.Security_SECURITY_PERSONAL}
	m.keyMgmt["saved"] = keyMgmtWPA2
	return m, f
}

func TestNetworkStatusFreshReadings(t *testing.T) {
	m, f := statusBus(t)
	s := m.status()
	if s.Generation != 9 || s.Active.GetConnection() != "saved" || s.Active.GetState() != netvmv1.ActiveState_ACTIVE_STATE_CONNECTED || s.Uplink.GetAddress() != "192.0.2.2/24" || len(s.Ethernet) != 1 || len(s.Wifi.GetNetworks()) != 1 {
		t.Fatalf("status: %v", s)
	}
	f.mu.Lock()
	t.Logf("calls per status: %v", f.calls)
	if f.calls["GetDevices"] != 1 || f.calls[string(testActive)+"/"+nmActive] != 1 || f.calls["ListConnections"] != 0 {
		t.Errorf("duplicate reads or unnecessary saved connection scan: %v", f.calls)
	}
	f.props[testAP][nmAccessPoint]["Strength"] = dbus.MakeVariant(byte(31))
	f.failActive = true
	f.mu.Unlock()
	next := m.status()
	if next.Active != nil || next.Uplink != nil || next.Wifi.Networks[0].Signal != 31 {
		t.Fatalf("stale connection or access point survived a fresh reading: %v", next)
	}
}

func TestStatusWPA3MigrationWithoutDowngrade(t *testing.T) {
	m, f := statusBus(t)
	_ = m.status()
	f.mu.Lock()
	if len(f.updates) != 0 {
		t.Fatal("unexpected migration")
	}
	f.props[testAP][nmAccessPoint]["RsnFlags"] = dbus.MakeVariant(uint32(keySAE | pairCCMP))
	f.mu.Unlock()
	_ = m.status()
	f.mu.Lock()
	if fmt.Sprint(f.updates) != "[sae]" {
		t.Fatalf("WPA3 upgrade: %v", f.updates)
	}
	f.props[testAP][nmAccessPoint]["RsnFlags"] = dbus.MakeVariant(uint32(keyPSK | pairCCMP))
	f.mu.Unlock()
	_ = m.status()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.updates) != 1 {
		t.Fatal("WPA3 downgraded")
	}
}

func BenchmarkNetworkStatus(b *testing.B) {
	m, f := statusBus(b)
	want := m.status()
	f.mu.Lock()
	f.calls = map[string]int{}
	f.mu.Unlock()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := m.status(); !proto.Equal(got, want) {
			b.Fatal("status changed")
		}
	}
	b.StopTimer()
	f.mu.Lock()
	defer f.mu.Unlock()
	total := 0
	for _, n := range f.calls {
		total += n
	}
	b.ReportMetric(float64(total)/float64(b.N), "bus-reads/op")
}

func TestPasswordRefused(t *testing.T) {
	for _, c := range []struct {
		name   string
		reason uint32
		left   int32
		want   bool
	}{
		{"WPA3 refuses in its first exchange", reasonNoSecrets, 0, true},
		{"WPA2 handshake times out", reasonNoSecrets, -15, true},
		{"network ends the handshake", reasonNoSecrets, 15, true},
		{"network calls the exchange invalid", reasonSupplicantGone, 2, true},
		{"key refused by the card, password right", reasonNoSecrets, -1, false},
		{"no handshake from the network", reasonNoSecrets, -3, false},
		{"not a question of secrets", reasonSSIDNotFound, -15, false},
	} {
		if got := passwordRefused(c.reason, c.left); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
