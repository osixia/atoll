package settings

import "testing"

func TestCameraPermissionsIndependentOfUSB(t *testing.T) {
	camera := Device{Kind: KindCamera, Bus: BusUSB, Identity: "usb:046d:0825:cam"}
	h := Hardening{Bus: func(string, string) bool { return false }, Environment: func(string, Device) bool { return true }}
	if !h.Allows("Debian", camera) {
		t.Fatal("the USB of an islet closed must not disable the dedicated camera permission")
	}
	h.Environment = func(string, Device) bool { return false }
	if h.Allows("Debian", camera) {
		t.Fatal("a camera the rules refuse let in")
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
