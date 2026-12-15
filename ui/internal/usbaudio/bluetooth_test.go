package usbaudio

import (
	"strings"
	"testing"
)

// A device of the Bluetooth VM is a speaker that carries its address, as
// BlueZ would, for the sound of its islet to go there only.
func TestBluetoothConfig(t *testing.T) {
	c := Card{BusID: "bt-AABBCCDDEE01", Name: `Enceinte "Salon"`, Playback: true, Bluetooth: "AA:BB:CC:DD:EE:01"}
	conf := config(c, "/run/user/1000/osixia-atoll-audio/bt-AABBCCDDEE01")
	for _, want := range []string{`node.name = "osixia-atoll-bt-AABBCCDDEE01-play"`, `node.description = "Enceinte Salon"`, `device.bus = "bluetooth"`, `api.bluez5.address = "AA:BB:CC:DD:EE:01"`, "tunnel.mode = sink"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %s in\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "tunnel.mode = source") {
		t.Error("a microphone without capture")
	}
}

func TestValidBluetoothBusID(t *testing.T) {
	for id, want := range map[string]bool{"bt-AABBCCDDEE01": true, "bt-aabbccddee01": false, "bt-AABBCCDDEE": false, "bt-../../x": false, "1-10": true} {
		if validBusID(id) != want {
			t.Errorf("%q: %v", id, !want)
		}
	}
	if bluetoothAddress.MatchString(`AA:BB:CC:DD:EE:01" evil = "x`) {
		t.Error("address with quotes accepted")
	}
}
