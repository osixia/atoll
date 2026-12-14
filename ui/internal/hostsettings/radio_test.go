package hostsettings

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestAddressOf(t *testing.T) {
	if a, err := addressOf("bt-38420B0F10B0"); err != nil || a != "38:42:0B:0F:10:B0" {
		t.Fatalf("%q %v", a, err)
	}
	for _, id := range []string{"bt-38420b0f10b0", "bt-38420B0F10", "usb-1-2", "bt-38420B0F10B0X", ""} {
		if _, err := addressOf(id); err == nil {
			t.Errorf("%q accepted", id)
		}
	}
}

// The Bluetooth of the VM shows as that of the host: the same identifiers,
// so that an islet keeps its devices, nameless devices left out.
func TestFromRadio(t *testing.T) {
	b := fromRadio(&agentv1.BluetoothVm{Enabled: true, Ready: true, Discovering: true, Devices: []*agentv1.BluetoothDevice{
		{Address: "38:42:0B:0F:10:B0", Name: "Sonos Roam (SONOS 10B0)", Icon: "audio-card", Paired: true, Connected: true, Rssi: -55},
		{Address: "11:22:33:44:55:66"},
	}})
	if !b.Present || !b.Enabled || !b.Discovering || len(b.items) != 1 {
		t.Fatalf("%+v", b)
	}
	it := b.items[0]
	if it.ID != "bt-38420B0F10B0" || it.Identity != "bluetooth:38:42:0B:0F:10:B0" || !it.Paired || !it.Connected || it.RSSI == nil || *it.RSSI != -55 {
		t.Fatalf("%+v", it)
	}
	if off := fromRadio(&agentv1.BluetoothVm{Enabled: true, Failed: true}); off.Enabled {
		t.Fatal("a failed VM shows on")
	}
	if none := fromRadio(&agentv1.BluetoothVm{Enabled: true, NoAdapter: true}); none.Present {
		t.Fatal("no adapter shows a Bluetooth")
	}
}
