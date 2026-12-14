package environments

import (
	"encoding/json"
	"testing"

	"github.com/osixia/atoll/ui/internal/capture"
)

// Every environment records the default microphone of the computer, a
// Bluetooth headset as any other; never a gate.
func TestCaptureUsesTheDefaultMicrophone(t *testing.T) {
	var objects []pwObject
	if err := json.Unmarshal([]byte(`[
		{"id": 40, "type": "PipeWire:Interface:Node", "info": {"props": {"media.class": "Audio/Source", "node.name": "alsa_input", "priority.session": 2000}}},
		{"id": 51, "type": "PipeWire:Interface:Node", "info": {"props": {"media.class": "Audio/Source", "node.name": "bluez_input.AA_BB.0", "api.bluez5.address": "AA:BB:CC:DD:EE:FF"}}},
		{"id": 41, "type": "PipeWire:Interface:Metadata", "props": {"metadata.name": "default"}, "metadata": [
			{"subject": 0, "key": "default.audio.source", "value": {"name": "bluez_input.AA_BB.0"}}
		]}
	]`), &objects); err != nil {
		t.Fatal(err)
	}
	virtual := pwObject{ID: 2000, Type: "PipeWire:Interface:Node"}
	virtual.Info.Props = map[string]any{"media.class": sourceClass, "node.name": capture.Prefix + "ubuntu", "priority.session": 5000.0}
	objects = append(objects, virtual)
	targets := captureTargets(objects)
	for _, env := range List() {
		if targets[env.ID] != "bluez_input.AA_BB.0" {
			t.Fatalf("%s records %q: %v", env.ID, targets[env.ID], targets)
		}
	}
	if targets := captureTargets(objects, map[string]bool{"alsa_input": true}); targets["debian"] != "alsa_input" {
		t.Fatalf("an unavailable microphone recorded: %v", targets)
	}
}
