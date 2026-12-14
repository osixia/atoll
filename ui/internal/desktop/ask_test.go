package desktop

import (
	"context"
	"testing"

	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/settings"
)

func TestAppeared(t *testing.T) {
	stick := settings.Device{ID: "stick", Bus: settings.BusUSB, Allowed: []string{"Debian"}, Connected: true}
	attached := stick
	attached.Attached = "Debian"
	refused := stick
	refused.Refusal = "type de périphérique non autorisé"
	unplugged := stick
	unplugged.Connected = false
	camera := stick
	camera.Kind = settings.KindCamera
	keyboard := settings.Device{ID: "keyboard", Kind: settings.KindKeyboard, Bus: settings.BusUSB, Allowed: []string{}, Connected: true, Waiting: true}
	accepted := keyboard
	accepted.Waiting = false
	for _, c := range []struct {
		name   string
		before map[string]bool
		list   []settings.Device
		want   string
	}{
		{"plugged in, it asks", map[string]bool{}, []settings.Device{stick}, "stick"},
		{"the first reading only notes", nil, []settings.Device{stick}, ""},
		{"already there, it asks no more", map[string]bool{"stick": true}, []settings.Device{stick}, ""},
		{"gone to an environment, nothing to ask", map[string]bool{}, []settings.Device{attached}, ""},
		{"refused, nothing to ask", map[string]bool{}, []settings.Device{refused}, ""},
		{"unplugged, nothing to ask", map[string]bool{}, []settings.Device{unplugged}, ""},
		{"a keyboard to accept, it asks", map[string]bool{}, []settings.Device{keyboard}, "keyboard"},
		{"a keyboard accepted, nothing to ask", map[string]bool{}, []settings.Device{accepted}, ""},
		{"camera asks like USB", map[string]bool{}, []settings.Device{camera}, "stick"},
	} {
		present, fresh := appeared(c.before, c.list)
		got := ""
		if fresh != nil {
			got = fresh.ID
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		if present[c.list[0].ID] != c.list[0].Connected {
			t.Errorf("%s: present %v", c.name, present)
		}
	}
}

func TestPeripheralTarget(t *testing.T) {
	if devices["camera"].panel != "devices" || devices["camera"].device != DeviceCamera {
		t.Fatal("camera must keep its compact view and expand to Peripherals")
	}
	for _, c := range []struct{ kind, bus, want string }{
		{settings.KindStorage, settings.BusUSB, "usb"},
		{settings.KindCamera, settings.BusUSB, "camera"},
		{settings.KindAudio, settings.BusBluetooth, "bluetooth"},
	} {
		if got := peripheralTarget(settings.Device{Kind: c.kind, Bus: c.bus}); got != c.want {
			t.Fatalf("%s routed to %s, want %s", c.kind, got, c.want)
		}
	}
}

// A keyboard is asked about on the primary screen of the islet one works
// in, plugged in, not on the last screen of the views (19 novembre 2026).
func TestKeyboardAskedOnTheIsletShown(t *testing.T) {
	keyboard := settings.Device{ID: "usbvm-3-1", Bus: settings.BusUSB, Kind: settings.KindKeyboard, Connected: true, Waiting: true}
	for _, tc := range []struct {
		name    string
		screens []string
		output  string
		want    string
	}{
		{"islet on the dock", []string{"laptop", "dock-1", "dock-2"}, "laptop", "dock-2"},
		{"views on the islet", []string{"laptop", "dock-1", "dock-2"}, "dock-1", "dock-2"},
		{"dock not back yet", []string{"laptop"}, "dock-1", "laptop"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m := &environments.Manager{Engine: &environments.Simulated{}, Group: func(string) string { return "" }}
			if err := m.SetLayout(ctx, environments.Layout{"debian": {"dock-2", "dock-1"}}); err != nil {
				t.Fatal(err)
			}
			if err := m.Prepare(ctx, "debian"); err != nil {
				t.Fatal(err)
			}
			if err := m.Show(ctx, "debian"); err != nil {
				t.Fatal(err)
			}
			var screens []bar.Screen
			for i, name := range tc.screens {
				screens = append(screens, bar.Screen{Name: name, Primary: i == 0})
			}
			a := &App{Environments: m, screens: screens, output: tc.output}
			if got := a.askOn(keyboard); got != tc.want {
				t.Fatalf("asked on %q, want %q", got, tc.want)
			}
		})
	}
}
