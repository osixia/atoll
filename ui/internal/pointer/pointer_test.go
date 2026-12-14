package pointer

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// memory keeps the settings for the tests.
type memory struct{ settings Settings }

func (m *memory) read() (Settings, error) { return m.settings, nil }
func (m *memory) write(s Settings) error  { m.settings = s; return nil }

func TestSettings(t *testing.T) {
	s := &Service{backend: &memory{settings: Defaults}}
	s.state = s.load()
	if !s.Current().Acceleration {
		t.Fatal("acceleration off by default")
	}
	want := Settings{LeftHanded: true, Speed: -0.5, NaturalScroll: true}
	if err := s.Set(want); err != nil {
		t.Fatal(err)
	}
	if got := s.Current(); got.Settings != want || got.Error != "" {
		t.Fatalf("state %+v, want %+v", got, want)
	}
	for _, speed := range []float64{1.5, -2, math.NaN()} {
		if err := s.Set(Settings{Speed: speed}); err == nil {
			t.Fatalf("speed %v accepted", speed)
		}
	}
}

// The labwc file keeps the product rules and gets one settings block.
func TestLabwcConfig(t *testing.T) {
	t.Setenv("LABWC_PID", "") // Never signal the real compositor of the test runner.
	path := filepath.Join(t.TempDir(), "rc.xml")
	product := "<?xml version=\"1.0\"?>\n<labwc_config>\n  <windowRules/>\n</labwc_config>\n"
	if err := os.WriteFile(path, []byte(product), 0o644); err != nil {
		t.Fatal(err)
	}
	l := &labwcFile{path: path}
	if got, err := l.read(); err != nil || got != Defaults {
		t.Fatalf("no block: %+v, %v; want the defaults", got, err)
	}
	want := Settings{LeftHanded: true, Speed: 0.35, NaturalScroll: true}
	// Without labwc to signal, the write saves and reports the reload failure.
	if err := l.write(want); err == nil || !strings.Contains(err.Error(), "recharger") {
		t.Fatalf("write outside labwc: %v", err)
	}
	if err := l.write(Settings{Speed: -1, Acceleration: true}); err == nil {
		t.Fatal("second write outside labwc succeeded")
	}
	if err := l.write(want); err == nil {
		t.Fatal("third write outside labwc succeeded")
	}
	if got, err := l.read(); err != nil || got != want {
		t.Fatalf("read back %+v, %v; want %+v", got, err, want)
	}
	data, _ := os.ReadFile(path)
	config := string(data)
	if strings.Count(config, markers.Begin) != 1 || !strings.Contains(config, "<windowRules/>") || !strings.Contains(config, `<device category="non-touch">`) {
		t.Fatalf("config:\n%s", config)
	}
}
