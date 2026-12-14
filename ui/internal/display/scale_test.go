package display

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/ui/internal/personal"
)

func denseScreen() Output {
	m := Mode{Width: 3840, Height: 2160, Refresh: 60}
	return Output{Name: "eDP-1", Builtin: true, Enabled: true, Mode: m, Modes: []Mode{m}, Scale: 1, Scales: testScales,
		AutoScale: true, RecommendedScale: 2, widthMM: 344, heightMM: 194}
}

func TestAutomaticScalePhysicalSizesAndSafety(t *testing.T) {
	for _, tt := range []struct {
		name                     string
		w, h, mmw, mmh, rotation int
		want                     float64
	}{
		{"low resolution laptop", 1366, 768, 344, 194, 0, 1},
		{"full HD laptop", 1920, 1080, 344, 194, 0, 1.25},
		{"dense laptop", 2560, 1440, 309, 174, 0, 1.75},
		{"4K laptop", 3840, 2160, 344, 194, 0, 2},
		{"4K desktop", 3840, 2160, 597, 336, 0, 1.25},
		{"portrait", 3840, 2160, 344, 194, 90, 2},
		{"room for the interface", 1920, 1080, 208, 117, 0, 1.5},
		{"unknown dimensions", 3840, 2160, 0, 0, 0, 1},
		{"negative dimensions", 3840, 2160, -344, 194, 0, 1},
		{"absurd dimensions", 3840, 2160, 2147483647, 194, 0, 1},
		{"wrong aspect ratio", 3840, 2160, 344, 344, 0, 1},
		{"absurd density", 16000, 16000, 200, 200, 0, 1},
		{"missing mode", 0, 0, 344, 194, 0, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := Output{Mode: Mode{Width: tt.w, Height: tt.h}, widthMM: tt.mmw, heightMM: tt.mmh, Rotation: tt.rotation, Scales: testScales}
			if got := automaticScale(o); got != tt.want {
				t.Fatalf("scale %g, want %g", got, tt.want)
			}
		})
	}
}

type countingScreens struct {
	*memory
	applies int
	fail    bool
}

func (c *countingScreens) apply(outputs []Output) error {
	c.applies++
	_ = c.memory.apply(outputs)
	if c.fail {
		c.fail = false
		return errors.New("partial compositor failure")
	}
	return nil
}

// A screen an earlier version scaled in the compositor goes back to scale 1,
// once, its size kept as the choice; its neighbour moves to make room.
func TestCompositorBackToOneOnceAndPlacesNeighbours(t *testing.T) {
	one := denseScreen()
	one.compositor, one.Scale, one.AutoScale = 2, 2, false
	two := newMemory().outputs[1]
	two.X, two.compositor = 1920, 1
	m := &countingScreens{memory: &memory{outputs: []Output{one, two}}}
	s := &Service{screens: m}
	if !s.syncScales(m.outputs) || m.outputs[0].Scale != 2 || m.outputs[1].X != 3840 {
		t.Fatalf("layout: %+v", m.outputs)
	}
	for range 50 {
		s.syncScales(m.outputs)
	}
	if m.applies != 1 {
		t.Fatalf("repeatedly applied: %d", m.applies)
	}
	// At scale 1, nothing to do.
	m.outputs[0].compositor = 1
	m.outputs[0].identity = "another panel"
	if s.syncScales(m.outputs) || m.applies != 1 {
		t.Fatal("applied at scale 1")
	}
}

func TestCompositorFailureReportedWithoutLoop(t *testing.T) {
	o := denseScreen()
	o.compositor = 2
	m := &countingScreens{memory: &memory{outputs: []Output{o}}, fail: true}
	s := &Service{screens: m}
	s.syncScales(m.outputs)
	if m.applies != 1 {
		t.Fatalf("applies: %d", m.applies)
	}
	if s.scaleError == "" {
		t.Fatal("automatic failure was not reported")
	}
	for range 5 {
		s.syncScales(m.outputs)
	}
	if m.applies != 1 {
		t.Fatal("failure caused a retry loop")
	}
}

func TestAutomaticChoiceRevertAndPendingConfirmation(t *testing.T) {
	s := newTestService()
	m := s.screens.(*memory)
	o := denseScreen()
	o.AutoScale = false
	m.outputs = []Output{o}
	s.refresh()
	layout := Layout{Outputs: settings(m.outputs)}
	layout.Outputs[0].AutoScale = true
	if err := s.SetLayout(layout); err != nil {
		t.Fatal(err)
	}
	if got := s.Current(); got.Outputs[0].Scale != 2 || !got.Outputs[0].AutoScale || got.ConfirmDeadline == 0 {
		t.Fatalf("auto choice: %+v", got)
	}
	s.refresh()
	if s.Current().ConfirmDeadline == 0 {
		t.Fatal("refresh cancelled confirmation")
	}
	if err := s.RevertLayout(); err != nil {
		t.Fatal(err)
	}
	s.refresh()
	if got := s.Current().Outputs[0]; got.AutoScale || got.Scale != 1 {
		t.Fatalf("revert did not restore manual choice: %+v", got)
	}
	if err := s.SetLayout(layout); err != nil {
		t.Fatal(err)
	}
	if err := s.KeepLayout(); err != nil {
		t.Fatal(err)
	}
	// A mode change recomputes the automatic value and leaves enough space.
	m.outputs[0].Mode = Mode{Width: 1920, Height: 1080, Refresh: 60}
	m.outputs[0].Modes = []Mode{m.outputs[0].Mode}
	s.refresh()
	if got := s.Current().Outputs[0]; !got.AutoScale || got.Scale != 1.25 {
		t.Fatalf("mode change: %+v", got)
	}
}

func TestAutomaticScaleParsingAndPersistence(t *testing.T) {
	t.Cleanup(personal.Redirect(t.TempDir()))
	dir := t.TempDir()
	l := newLabwc(filepath.Join(dir, "rc.xml"))
	data := []byte(`[{"name":"eDP-1","make":"Panel","model":"Laptop","serial":"123","enabled":true,"scale":1,"transform":"normal","physical_size":{"width":344,"height":194},"modes":[{"width":3840,"height":2160,"refresh":60,"current":true}]}]`)
	outputs, err := l.parseOutputs(data)
	if err != nil || len(outputs) != 1 || !outputs[0].AutoScale || outputs[0].RecommendedScale != 2 {
		t.Fatalf("parsed: %+v, %v", outputs, err)
	}
	// Save a deliberate manual 125%, then restart with a different connector.
	outputs[0].Scale, outputs[0].AutoScale = 1.25, false
	if err := l.keep(outputs); err != nil {
		t.Fatal(err)
	}
	restarted := newLabwc(filepath.Join(t.TempDir(), "rc.xml"))
	outputs, err = restarted.parseOutputs([]byte(strings.ReplaceAll(string(data), "eDP-1", "DP-2")))
	if err != nil || outputs[0].AutoScale || outputs[0].scaleTarget != 1.25 {
		t.Fatalf("manual choice lost: %+v, %v", outputs, err)
	}
	outputs[0].AutoScale, outputs[0].Scale = true, 2
	if err := restarted.keep(outputs); err != nil {
		t.Fatal(err)
	}
	again := newLabwc(filepath.Join(t.TempDir(), "rc.xml"))
	outputs, err = again.parseOutputs(data)
	if err != nil || !outputs[0].AutoScale || outputs[0].RecommendedScale != 2 {
		t.Fatalf("automatic choice lost: %+v, %v", outputs, err)
	}
	for _, bad := range []string{`[{"physical_size":{"width":"344"}}]`, `[{"physical_size":{"height":1.5}}]`, `[{"physical_size":{"width":9999999999999999999999999}}]`} {
		if _, err := l.parseOutputs([]byte(bad)); err == nil {
			t.Fatalf("invalid dimensions accepted: %s", bad)
		}
	}
}

func TestAutomaticDoesNotChangeMirroring(t *testing.T) {
	one, two := denseScreen(), denseScreen()
	two.Name = "DP-1"
	m := &countingScreens{memory: &memory{outputs: []Output{one, two}}}
	s := &Service{screens: m}
	if s.syncScales(m.outputs) || m.applies != 0 {
		t.Fatal("independent scales broke mirroring")
	}
}

func BenchmarkSteadyAutomaticScreens(b *testing.B) {
	m := newMemory()
	s := &Service{screens: m}
	s.syncScales(m.outputs)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		s.syncScales(m.outputs)
	}
}

// Opt in only inside an isolated labwc with a custom 3840x2160 output. Inject
// physical dimensions as headless outputs have none, then use real wlr-randr.
func TestLiveAutomaticScale(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_DISPLAY_LIVE_TEST") != "1" {
		t.Skip("requires an isolated labwc test session")
	}
	t.Cleanup(personal.Redirect(t.TempDir()))
	l := newLabwc(filepath.Join(t.TempDir(), "rc.xml"))
	outputs, err := l.read()
	if err != nil || len(outputs) != 1 || outputs[0].Mode.Width != 3840 || outputs[0].Mode.Height != 2160 {
		t.Fatalf("expected isolated 4K output: %+v, %v", outputs, err)
	}
	before := outputs[0].Scale
	defer func() {
		outputs[0].AutoScale, outputs[0].Scale = false, before
		_ = l.apply(outputs)
	}()
	outputs[0].widthMM, outputs[0].heightMM, outputs[0].compositor = 344, 194, 2
	s := &Service{screens: l}
	if !s.syncScales(outputs) {
		t.Fatal("automatic change was not applied")
	}
	actual, err := l.read()
	if err != nil || len(actual) != 1 || actual[0].compositor != 1 || actual[0].Scale != 2 || width(actual[0], false) != 3840 {
		t.Fatalf("native output not scaled: %+v, %v", actual, err)
	}
}

// A compositor scale other than 1, left by kanshi or another program on a
// screen without size choice, becomes the size of the screen.
func TestCompositorScaleBecomesTheSize(t *testing.T) {
	t.Cleanup(personal.Redirect(t.TempDir()))
	l := newLabwc(filepath.Join(t.TempDir(), "rc.xml"))
	l.choices["eDP-1"] = scaleChoice{}
	data := []byte(`[{"name":"eDP-1","enabled":true,"scale":1.5,"transform":"normal","physical_size":{"width":344,"height":194},"modes":[{"width":3840,"height":2160,"refresh":60,"current":true}]}]`)
	outputs, err := l.parseOutputs(data)
	if err != nil || outputs[0].AutoScale || outputs[0].Scale != 1.5 || outputs[0].compositor != 1.5 {
		t.Fatalf("parsed: %+v, %v", outputs, err)
	}
	if args := strings.Join(layoutArguments(outputs), " "); !strings.Contains(args, "--scale 1") || strings.Contains(args, "1.5") {
		t.Fatalf("compositor not kept at 1: %s", args)
	}
}
