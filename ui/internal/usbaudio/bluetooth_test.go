package usbaudio

import (
	"strings"
	"testing"
)

// A device of the Bluetooth VM is a speaker that carries its address, as
// BlueZ would, for the sound of its islet to go there only.
func TestBluetoothConfig(t *testing.T) {
	c := Card{BusID: "bt-38420B0F10B0", Name: `Sonos "Roam"`, Playback: true, Bluetooth: "38:42:0B:0F:10:B0"}
	conf := config(c, "/run/user/1000/osixia-atoll-audio/bt-38420B0F10B0")
	for _, want := range []string{`node.name = "osixia-atoll-bt-38420B0F10B0-play"`, `node.description = "Sonos Roam"`, `device.bus = "bluetooth"`, `api.bluez5.address = "38:42:0B:0F:10:B0"`, "tunnel.mode = sink"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %s in\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "tunnel.mode = source") {
		t.Error("a microphone without capture")
	}
}

func TestValidBluetoothBusID(t *testing.T) {
	for id, want := range map[string]bool{"bt-38420B0F10B0": true, "bt-38420b0f10b0": false, "bt-38420B0F10": false, "bt-../../x": false, "1-10": true} {
		if validBusID(id) != want {
			t.Errorf("%q: %v", id, !want)
		}
	}
	if bluetoothAddress.MatchString(`38:42:0B:0F:10:B0" evil = "x`) {
		t.Error("address with quotes accepted")
	}
}
