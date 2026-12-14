package settings

import "testing"

func TestCameraPermissionsIndependentOfUSB(t *testing.T) {
	camera := Device{Kind: KindCamera, Bus: BusUSB, Identity: "usb:046d:0825:cam"}
	rules := Rules{Off: []string{KindKey(BusUSB, KindStorage)}, Allow: []DeviceRef{{Bus: BusUSB, Identity: "usb:other"}}}
	h := Hardening{Bus: func(string, string) bool { return false }, Environment: func(_ string, d Device) bool { return rules.Reason(d.Kind, d.Bus, d.Identity) == "" }}
	if !h.Allows("Debian", camera) {
		t.Fatal("generic USB restrictions must not disable the dedicated camera permission")
	}
	rules.Off = append(rules.Off, KindKey(BusUSB, KindCamera))
	if h.Allows("Debian", camera) {
		t.Fatal("camera permission must refuse the camera even when USB restrictions are bypassed")
	}
	// A camera turned off in the devices page is never offered.
	rules.Off = nil
	rules.Deny = []DeviceRef{{Bus: BusUSB, Identity: camera.Identity}}
	if h.Allows("Debian", camera) {
		t.Fatal("a camera turned off must be refused")
	}
	station := Hardening{Station: func(d Device) string { return rules.Reason(d.Kind, d.Bus, d.Identity) }}
	if got := station.Refusal(camera); got != NotOffered {
		t.Fatalf("station refusal of a camera turned off: %q", got)
	}
	off := Rules{Off: []string{KindKey(BusUSB, KindCamera)}}
	station.Station = func(d Device) string { return off.Reason(d.Kind, d.Bus, d.Identity) }
	if got := station.Refusal(camera); got != "" {
		t.Fatalf("obsolete station camera restriction applied: %q", got)
	}
}

func TestCameraStatus(t *testing.T) {
	camera := Device{Kind: KindCamera, Connected: true, Attached: "Debian"}
	for _, test := range []struct {
		name                   string
		devices                []Device
		environment, scanError string
		want                   CameraLevel
	}{
		{"absent", nil, "Debian", "", CameraNone},
		{"unreadable", nil, "Debian", "scan failed", CameraUnknown},
		{"here", []Device{camera}, "Debian", "", CameraReady},
		{"elsewhere", []Device{camera}, "Ubuntu", "", CameraOff},
		{"waiting", []Device{{Kind: KindCamera, Connected: true, Allowed: []string{"Debian"}}}, "Debian", "", CameraPending},
		{"forbidden waiting", []Device{{Kind: KindCamera, Connected: true, Allowed: []string{"Ubuntu"}}}, "Debian", "", CameraOff},
		{"empty screen", []Device{camera}, "", "", CameraNone},
		{"empty screen, unreadable", []Device{camera}, "", "scan failed", CameraNone},
		{"unplugged", []Device{{Kind: KindCamera}}, "Debian", "", CameraNone},
		{"USB is not camera", []Device{{Kind: KindStorage, Connected: true}}, "Debian", "", CameraNone},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := CameraStatus(test.devices, test.environment, test.scanError); got != test.want {
				t.Fatalf("got %q, want %q", got, test.want)
			}
		})
	}
}
