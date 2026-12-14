package devsession

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigureKeepsBarAndGuestEdgesWithoutResizeAreas(t *testing.T) {
	for _, area := range []string{"0", "6"} {
		t.Run(area, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "rc.xml")
			original := `<labwc_config><keyboard></keyboard><resize><minimumArea>` + area + `</minimumArea></resize><windowRules><windowRule identifier="keep-me" /></windowRules></labwc_config>`
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			if err := Configure(path); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got := string(data)
			for _, want := range []string{`<minimumArea>0</minimumArea>`, `identifier="keep-me"`, `button="W-Right" action="Drag"`} {
				if !strings.Contains(got, want) {
					t.Errorf("configuration lacks %s", want)
				}
			}
			if err := Configure(path); err != nil {
				t.Fatal(err)
			}
			again, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(again) != got {
				t.Fatal("configuration changes on repeat")
			}
		})
	}
}

// The development tools come above the full interface; no rule reaches a
// window of Atoll or of an islet.
func TestConfigurePutsToolsAboveTheInterface(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rc.xml")
	if err := os.WriteFile(path, []byte(`<labwc_config><resize><minimumArea>0</minimumArea></resize></labwc_config>`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Configure(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	for _, id := range []string{"terminator", "org.gnome.Terminal", "firefox*", "code"} {
		if !strings.Contains(got, `<windowRule identifier="`+id+`"><action name="ToggleAlwaysOnTop" /></windowRule>`) {
			t.Errorf("no rule for %s", id)
		}
	}
	for _, id := range developmentTools {
		for _, window := range []string{"net.osixia.atoll.interface", "net.osixia.atoll.bar.eDP_1", "osixia-atoll-vm-islet-9"} {
			if matched, _ := filepath.Match(strings.ToLower(id), window); matched {
				t.Errorf("%s reaches %s", id, window)
			}
		}
	}
	if strings.Count(got, developmentWindows.Begin) != 1 {
		t.Fatal("windows block not unique")
	}
}
