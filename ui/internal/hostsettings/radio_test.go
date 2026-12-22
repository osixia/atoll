package hostsettings

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestAddressOf(t *testing.T) {
	if a, err := addressOf("bt-AABBCCDDEE01"); err != nil || a != "AA:BB:CC:DD:EE:01" {
		t.Fatalf("%q %v", a, err)
	}
	for _, id := range []string{"bt-aabbccddee01", "bt-AABBCCDDEE", "usb-1-2", "bt-AABBCCDDEE01X", ""} {
		if _, err := addressOf(id); err == nil {
			t.Errorf("%q accepted", id)
		}
	}
}

// The Bluetooth of the VM shows as that of the host: the same identifiers,
// so that an islet keeps its devices, nameless devices left out.
func TestFromRadio(t *testing.T) {
	b := fromRadio(&agentv1.BluetoothVm{Enabled: true, Ready: true, Discovering: true, Devices: []*agentv1.BluetoothDevice{
		{Address: "AA:BB:CC:DD:EE:01", Name: "Enceinte du salon", Icon: "audio-card", Paired: true, Connected: true, Rssi: -55},
		{Address: "11:22:33:44:55:66"},
	}})
	if !b.Present || !b.Enabled || !b.Discovering || len(b.items) != 1 {
		t.Fatalf("%+v", b)
	}
	it := b.items[0]
	if it.ID != "bt-AABBCCDDEE01" || it.Identity != "bluetooth:AA:BB:CC:DD:EE:01" || !it.Paired || !it.Connected || it.RSSI == nil || *it.RSSI != -55 {
		t.Fatalf("%+v", it)
	}
	// A failing VM starts again by itself: the Bluetooth stays on.
	if failing := fromRadio(&agentv1.BluetoothVm{Enabled: true, Failed: true}); !failing.Enabled {
		t.Fatal("a failing VM shows off")
	}
	if none := fromRadio(&agentv1.BluetoothVm{Enabled: true, NoAdapter: true}); none.Present {
		t.Fatal("no adapter shows a Bluetooth")
	}
}
