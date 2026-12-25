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
	// applied is how the Wi-Fi in use was signed in to.
	applied string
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

func (o fixtureObject) GetAppliedConnection(uint32) (map[string]map[string]dbus.Variant, uint64, *dbus.Error) {
	o.f.mu.Lock()
	defer o.f.mu.Unlock()
	o.f.calls["GetAppliedConnection"]++
	if o.f.applied == "" {
		return nil, 0, dbus.NewError("test.Unavailable", nil)
	}
	return map[string]map[string]dbus.Variant{"connection": variants(map[string]any{"id": "saved"}),
		"802-11-wireless-security": variants(map[string]any{"key-mgmt": o.f.applied})}, 1, nil
}
func (o fixtureObject) Set(string, string, dbus.Variant) *dbus.Error { return nil }
func (o fixtureObject) Delete() *dbus.Error {
	o.f.mu.Lock()
	defer o.f.mu.Unlock()
	o.f.calls["Delete"]++
	return nil
}
func (o fixtureObject) AddConnection2(map[string]map[string]dbus.Variant, uint32, map[string]dbus.Variant) (dbus.ObjectPath, map[string]dbus.Variant, *dbus.Error) {
	o.f.mu.Lock()
	defer o.f.mu.Unlock()
	o.f.calls["AddConnection2"]++
	return testConnection, map[string]dbus.Variant{}, nil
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
	f := &statusFixture{props: map[dbus.ObjectPath]map[string]map[string]dbus.Variant{}, calls: map[string]int{}, applied: keyMgmtWPA2}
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
	}{{nmPath, nmName}, {testWifi, nmWireless}, {testWifi, nmDevice}, {settingsPath, nmName + ".Settings"}, {testConnection, nmConnection}} {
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

// A network in range is signed in to as it offers, and back to WPA2 as long
// as it was never joined by WPA3: anyone may have offered it. Joined by it,
// never again; only the settings of the join tell, not those saved since.
func TestStatusWPA3OnlyOnceJoined(t *testing.T) {
	m, f := statusBus(t)
	offer := func(flags uint32) *netvmv1.Status {
		f.mu.Lock()
		f.props[testAP][nmAccessPoint]["RsnFlags"] = dbus.MakeVariant(flags)
		f.mu.Unlock()
		return m.status()
	}
	want := func(what, updates string, s *netvmv1.Status, wpa3 bool) {
		t.Helper()
		f.mu.Lock()
		defer f.mu.Unlock()
		if fmt.Sprint(f.updates) != updates || s.Active.GetWpa3() != wpa3 {
			t.Fatalf("%s: %v, %v", what, f.updates, s.Active)
		}
	}
	const wpa2, wpa3 = uint32(keyPSK | pairCCMP), uint32(keySAE | pairCCMP)
	want("joined by WPA2", "[]", offer(wpa2), false)
	want("WPA3 offered", "[sae]", offer(wpa3), false)
	want("no longer offered", "[sae wpa-psk]", offer(wpa2), false)
	want("offered again", "[sae wpa-psk sae]", offer(wpa3), false)
	f.mu.Lock()
	if f.calls["GetAppliedConnection"] != 1 {
		t.Errorf("read at each status: %v", f.calls)
	}
	// It joins again, by WPA3.
	f.applied = keyMgmtWPA3
	f.props[testActive][nmActive]["State"] = dbus.MakeVariant(uint32(activeActivating))
	f.mu.Unlock()
	want("being joined", "[sae wpa-psk sae]", m.status(), false)
	f.mu.Lock()
	f.props[testActive][nmActive]["State"] = dbus.MakeVariant(uint32(activeActivated))
	f.mu.Unlock()
	want("joined by WPA3", "[sae wpa-psk sae]", m.status(), true)
	want("then WPA2 alone", "[sae wpa-psk sae]", offer(wpa2), true)
	// osixia-atoll-agent keeps it: the network in use is not left for that.
	n := proto.Clone(m.given["saved"]).(*netvmv1.Connection)
	n.Wpa3 = true
	if err := m.apply(&netvmv1.Config{Generation: 10, WifiEnabled: true, Connections: []*netvmv1.Connection{n}}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	if f.calls["Delete"] != 0 || f.calls["AddConnection2"] != 0 || !m.given["saved"].Wpa3 {
		t.Errorf("left once known: %v", f.calls)
	}
	// Left, and WPA2 alone in range: still WPA3.
	f.props[testWifi][nmDevice]["ActiveConnection"] = dbus.MakeVariant(dbus.ObjectPath("/"))
	f.mu.Unlock()
	want("known, left", "[sae wpa-psk sae]", offer(wpa2), false)
	// Another password of the organisation: it starts afresh.
	n = proto.Clone(n).(*netvmv1.Connection)
	n.Wpa3, n.Secret = false, []byte("another")
	if err := m.apply(&netvmv1.Config{Generation: 11, WifiEnabled: true, Connections: []*netvmv1.Connection{n}}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls["Delete"] != 1 || f.calls["AddConnection2"] != 1 || m.keyMgmt["saved"] != keyMgmtWPA2 {
		t.Errorf("after another password: %v %v", f.calls, m.keyMgmt)
	}
}

// How it was joined unknown, nothing is told, and it is read again.
func TestStatusJoinUnread(t *testing.T) {
	m, f := statusBus(t)
	f.mu.Lock()
	f.applied = ""
	f.mu.Unlock()
	if s := m.status(); s.Active == nil || s.Active.Wpa3 {
		t.Fatal(s)
	}
	f.mu.Lock()
	f.applied = keyMgmtWPA3
	f.mu.Unlock()
	if s := m.status(); !s.Active.GetWpa3() {
		t.Fatal(s)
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
