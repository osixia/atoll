package desktop

import (
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/hostsettings"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// One primary screen without a foreground islet. As in the running client,
// each read of a system VM returns an independent copy of its last report.
func BenchmarkBarState(b *testing.B) {
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences = preferences.Load("")
	a.screens = []bar.Screen{{Name: "screen", Primary: true, Width: 1920, Height: 1080, Scale: 1}}
	net := &agentv1.NetworkVm{WifiPresent: true, WifiEnabled: true, Connected: true}
	for i := range 24 {
		net.Networks = append(net.Networks, &agentv1.WifiNetwork{Ssid: []byte(fmt.Sprintf("Maison %d", i)), Signal: 60, Active: i == 0})
	}
	bt := &agentv1.BluetoothVm{Ready: true, Enabled: true}
	for i := range 8 {
		bt.Devices = append(bt.Devices, &agentv1.BluetoothDevice{Address: fmt.Sprintf("AA:BB:CC:DD:EE:%02X", i), Name: "Casque", Icon: "audio-card", Paired: true})
	}
	h := a.Settings.(*hostsettings.Host)
	var cards, radios int
	h.NetworkVM = func() *agentv1.NetworkVm { cards++; return proto.Clone(net).(*agentv1.NetworkVm) }
	h.BluetoothVM = func() *agentv1.BluetoothVm { radios++; return proto.Clone(bt).(*agentv1.BluetoothVm) }
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if !a.barState().Bluetooth {
			b.Fatal("Bluetooth state missing")
		}
	}
	b.ReportMetric(float64(cards)/float64(b.N), "network-reads/op")
	b.ReportMetric(float64(radios)/float64(b.N), "bluetooth-reads/op")
}
