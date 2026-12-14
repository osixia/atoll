package agentclient

import (
	"context"
	"fmt"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func BenchmarkWatchReport(b *testing.B) {
	c, ipc := clientFixture()
	net := &agentv1.NetworkVm{WifiPresent: true, WifiEnabled: true, Connected: true}
	for i := range 24 {
		net.Networks = append(net.Networks, &agentv1.WifiNetwork{Ssid: []byte(fmt.Sprintf("Maison %d", i)), Signal: 60, Active: i == 0})
	}
	bt := &agentv1.BluetoothVm{Ready: true, Enabled: true}
	for i := range 8 {
		bt.Devices = append(bt.Devices, &agentv1.BluetoothDevice{Address: fmt.Sprintf("AA:BB:CC:DD:EE:%02X", i), Name: "Casque", Icon: "audio-card", Paired: true})
	}
	ipc.response.NetworkVm, ipc.response.BluetoothVm = net, bt
	ctx := context.Background()
	if err := c.watch(ctx); err != nil {
		b.Fatal(err)
	}
	previous := c.observe()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		notify, _, err := c.follow(ctx, &previous)
		if err != nil || notify {
			b.Fatalf("report: %v, changed: %t", err, notify)
		}
	}
}
