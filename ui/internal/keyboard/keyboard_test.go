package keyboard

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/ui/internal/labwc"
)

// memory keeps the settings for the tests, with a three-level backlight.
type memory struct {
	settings  Settings
	backlight Backlight
}

func (m *memory) read() (Settings, error) { return m.settings, nil }
func (m *memory) write(s Settings) error  { m.settings = s; return nil }

type memoryLight struct{ *memory }

func (m memoryLight) read() (Backlight, error) { return m.backlight, nil }
func (m memoryLight) set(level int) error      { m.backlight.Level = level; return nil }

func TestSettings(t *testing.T) {
	m := &memory{settings: Defaults, backlight: Backlight{Present: true, Level: 1, Max: 3}}
	s := &Service{backend: m, light: memoryLight{m}}
	s.state = s.load()
	if got := s.Current(); got.Settings != Defaults || !got.Backlight.Present {
		t.Fatalf("initial state %+v", got)
	}
	want := Settings{Layout: "fr+bepo", Repeat: false, Delay: 300, Rate: 40}
	if err := s.Set(want); err != nil {
		t.Fatal(err)
	}
	if got := s.Current(); got.Settings != want || got.Error != "" {
		t.Fatalf("state %+v, want %+v", got, want)
	}
	for _, bad := range []Settings{
		{Layout: "xx", Delay: 600, Rate: 25},
		{Layout: "fr", Delay: 100, Rate: 25},
		{Layout: "fr", Delay: 600, Rate: 100},
	} {
		if err := s.Set(bad); err == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
	if err := s.SetBacklight(3); err != nil || s.Current().Backlight.Level != 3 {
		t.Fatalf("backlight: %v, %+v", err, s.Current().Backlight)
	}
	if s.SetBacklight(4) == nil || s.SetBacklight(-1) == nil {
		t.Fatal("backlight out of range accepted")
	}
}

// A layout set elsewhere stays offered and can be kept.
func TestUnknownLayout(t *testing.T) {
	m := &memory{settings: Settings{Layout: "dvorak", Repeat: true, Delay: 600, Rate: 25}}
	s := &Service{backend: m, light: memoryLight{m}}
	s.state = s.load()
	if got := s.state.Layouts; got[len(got)-1] != (Layout{"dvorak", "dvorak"}) {
		t.Fatalf("layouts %v", got)
	}
	if err := s.Set(Settings{Layout: "dvorak", Repeat: true, Delay: 500, Rate: 25}); err != nil {
		t.Fatal(err)
	}
}

// The labwc files keep the product configuration and get one block each.
func TestLabwcFiles(t *testing.T) {
	t.Setenv("LABWC_PID", "") // Never signal the real compositor of the test runner.
	dir := t.TempDir()
	rc, env := filepath.Join(dir, "rc.xml"), filepath.Join(dir, "environment")
	t.Setenv("XKB_DEFAULT_LAYOUT", "")
	t.Setenv("XKB_DEFAULT_VARIANT", "")
	if err := os.WriteFile(rc, []byte("<?xml version=\"1.0\"?>\n<labwc_config>\n  <windowRules/>\n</labwc_config>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env, []byte("XCURSOR_SIZE=24\nXKB_DEFAULT_LAYOUT=be\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := &labwcFiles{rc: rc}
	if got, err := l.read(); err != nil || got != (Settings{Layout: "be", Repeat: true, Delay: 600, Rate: 25}) {
		t.Fatalf("no block: %+v, %v", got, err)
	}
	// Without labwc to signal, the writes save and report the reload failure.
	for _, want := range []Settings{
		{Layout: "fr+bepo", Repeat: true, Delay: 300, Rate: 40},
		{Layout: "us", Repeat: false, Delay: 500, Rate: 30},
	} {
		if err := l.write(want); !errors.Is(err, labwc.ErrReload) {
			t.Fatalf("write outside labwc: %v", err)
		}
		got, err := l.read()
		if !want.Repeat {
			// The rate of a turned-off repeat is not kept.
			want.Rate = Defaults.Rate
		}
		if err != nil || got != want {
			t.Fatalf("read back %+v, %v; want %+v", got, err, want)
		}
	}
	data, _ := os.ReadFile(rc)
	if config := string(data); strings.Count(config, rcMarkers.Begin) != 1 || !strings.Contains(config, "<windowRules/>") || !strings.Contains(config, "<repeatRate>0</repeatRate>") {
		t.Fatalf("rc.xml:\n%s", config)
	}
	data, _ = os.ReadFile(env)
	if got := string(data); got != "XCURSOR_SIZE=24\nXKB_DEFAULT_LAYOUT=be\n# osixia-atoll:keyboard\nXKB_DEFAULT_LAYOUT=us\nXKB_DEFAULT_VARIANT=\n# /osixia-atoll:keyboard\n" {
		t.Fatalf("environment:\n%s", got)
	}
}
