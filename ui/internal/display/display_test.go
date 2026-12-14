package display

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osixia/atoll/ui/internal/personal"
)

func settings(outputs []Output) []Setting {
	var list []Setting
	for _, o := range outputs {
		list = append(list, Setting{Name: o.Name, Enabled: o.Enabled, Mode: o.Mode, Scale: o.Scale, Rotation: o.Rotation, Y: o.Y})
	}
	return list
}

// The screens are placed from left to right in logical pixels.
func TestArrange(t *testing.T) {
	current, _ := newMemory().read()
	l := Layout{Outputs: settings(current)}
	// External screen on the left, turned a quarter.
	l.Outputs[0], l.Outputs[1] = l.Outputs[1], l.Outputs[0]
	l.Outputs[0].Rotation = 90
	placed, err := arrange(current, l, true)
	if err != nil {
		t.Fatal(err)
	}
	if placed[0].Name != "HDMI-A-1" || placed[0].X != 0 || placed[1].X != 1440 {
		t.Fatalf("placed %+v", placed)
	}
	// The built-in screen at scale 1.25 takes 1536 logical pixels.
	l = Layout{Outputs: settings(current)}
	if placed, _ := arrange(current, l, true); placed[1].X != 1536 {
		t.Fatalf("scaled width: %d", placed[1].X)
	}
	for name, bad := range map[string]func(*Layout){
		"all off":        func(l *Layout) { l.Outputs[0].Enabled, l.Outputs[1].Enabled = false, false },
		"unknown mode":   func(l *Layout) { l.Outputs[0].Mode.Width = 1000 },
		"bad scale":      func(l *Layout) { l.Outputs[0].Scale = 3 },
		"bad rotation":   func(l *Layout) { l.Outputs[0].Rotation = 45 },
		"missing":        func(l *Layout) { l.Outputs = l.Outputs[:1] },
		"duplicate":      func(l *Layout) { l.Outputs[1] = l.Outputs[0] },
		"mirror differs": func(l *Layout) { l.Mirror = true },
	} {
		l := Layout{Outputs: settings(current)}
		bad(&l)
		if _, err := arrange(current, l, true); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// With three screens, moving the middle one to the right swaps it with the
// last one, as the arrows of the screen page do.
func TestArrangeThree(t *testing.T) {
	mode := Mode{Width: 1920, Height: 1080, Refresh: 60}
	current := []Output{
		{Name: "DP-1", Enabled: true, Mode: mode, Modes: []Mode{mode}, Scale: 1, Scales: []float64{1}, X: 0},
		{Name: "DP-2", Enabled: true, Mode: mode, Modes: []Mode{mode}, Scale: 1, Scales: []float64{1}, X: 1920},
		{Name: "DP-3", Enabled: true, Mode: mode, Modes: []Mode{mode}, Scale: 1, Scales: []float64{1}, X: 3840},
	}
	l := Layout{Outputs: settings(current)}
	l.Outputs[1], l.Outputs[2] = l.Outputs[2], l.Outputs[1]
	placed, err := arrange(current, l, true)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct {
		name string
		x    int
	}{{"DP-1", 0}, {"DP-3", 1920}, {"DP-2", 3840}} {
		if placed[i].Name != want.name || placed[i].X != want.x {
			t.Fatalf("placed %+v", placed)
		}
	}
}

func TestVerticalPlacement(t *testing.T) {
	makeOutput := func(name string, w, h int) Output {
		mode := Mode{Width: w, Height: h, Refresh: 60}
		return Output{Name: name, Enabled: true, Mode: mode, Modes: []Mode{mode}, Scale: 1, Scales: []float64{1, 2}}
	}
	current := []Output{makeOutput("eDP-1", 1366, 768), makeOutput("DP-3", 2560, 1440)}
	for _, y := range []int{0, 336, 672, -100} {
		l := Layout{Outputs: settings(current)}
		l.Outputs[0].Y = y
		placed, err := arrange(current, l, true)
		if err != nil || placed[0].Y != max(y, 0) || placed[1].Y != max(-y, 0) || placed[1].X != 1366 {
			t.Fatalf("y=%d: %+v, %v", y, placed, err)
		}
		// The setting survives changing horizontal order.
		l.Outputs[0], l.Outputs[1] = l.Outputs[1], l.Outputs[0]
		moved, err := arrange(current, l, true)
		if err != nil || moved[1].Y != placed[0].Y || moved[0].Y != placed[1].Y {
			t.Fatalf("reordered y=%d: %+v, %v", y, moved, err)
		}
	}
	for _, bad := range []int{1440, -768, 32769, -32769} {
		l := Layout{Outputs: settings(current)}
		l.Outputs[0].Y = bad
		if _, err := arrange(current, l, true); err == nil {
			t.Fatalf("disconnected or out-of-range position accepted: %d", bad)
		}
	}
	// Check overlap using rotated, scaled logical dimensions.
	l := Layout{Outputs: settings(current)}
	l.Outputs[1].Rotation, l.Outputs[1].Scale = 90, 2
	l.Outputs[0].Y = 512 // rotated external height is 2560 / 2 = 1280
	placed, err := arrange(current, l, true)
	if err != nil || placed[0].Y != 512 || height(placed[1], true) != 1280 {
		t.Fatalf("rotated/scaled placement: %+v, %v", placed, err)
	}
}

func TestVerticalPlacementReverts(t *testing.T) {
	s := newTestService()
	before := s.Current().Outputs
	l := Layout{Outputs: settings(before)}
	l.Outputs[0].Y = 100
	if err := s.SetLayout(l); err != nil {
		t.Fatal(err)
	}
	if got := s.Current(); got.Outputs[0].Y != 100 || got.ConfirmDeadline == 0 {
		t.Fatalf("position not applied with confirmation: %+v", got)
	}
	if err := s.RevertLayout(); err != nil {
		t.Fatal(err)
	}
	if got := s.Current().Outputs; got[0].Y != before[0].Y || got[1].Y != before[1].Y {
		t.Fatalf("previous positions not restored: %+v", got)
	}
}

func TestMirror(t *testing.T) {
	current, _ := newMemory().read()
	l := Layout{Outputs: settings(current), Mirror: true}
	if _, err := arrange(current, l, true); err == nil {
		t.Fatal("different resolutions mirrored")
	}
	common := Mode{Width: 1920, Height: 1080, Refresh: 60}
	for i := range l.Outputs {
		l.Outputs[i].Mode, l.Outputs[i].Scale = common, 1
	}
	placed, err := arrange(current, l, true)
	if err != nil || !mirrored(placed) {
		t.Fatalf("mirror: %v, %+v", err, placed)
	}
}

// A new layout comes back to the previous one unless the user keeps it.
func TestConfirm(t *testing.T) {
	s := newTestService()
	before := s.Current().Outputs
	l := Layout{Outputs: settings(before)}
	l.Outputs[1].Enabled = false
	if err := s.SetLayout(l); err != nil {
		t.Fatal(err)
	}
	if st := s.Current(); st.ConfirmDeadline == 0 || st.Outputs[1].Enabled {
		t.Fatalf("after change: %+v", st)
	}
	// A second change while waiting still comes back to the first layout.
	l.Outputs[0].Scale = 1
	if err := s.SetLayout(l); err != nil {
		t.Fatal(err)
	}
	if err := s.RevertLayout(); err != nil {
		t.Fatal(err)
	}
	if st := s.Current(); st.ConfirmDeadline != 0 || !st.Outputs[1].Enabled || st.Outputs[0].Scale != 1.25 {
		t.Fatalf("after revert: %+v", st)
	}
	if s.KeepLayout() == nil || s.RevertLayout() == nil {
		t.Fatal("nothing waits, yet keep or revert succeeded")
	}
	if err := s.SetLayout(l); err != nil {
		t.Fatal(err)
	}
	if err := s.KeepLayout(); err != nil || s.Current().ConfirmDeadline != 0 {
		t.Fatalf("keep: %v", err)
	}
}

// Without an answer, the timer brings the previous layout back and reports
// the change.
func TestExpire(t *testing.T) {
	s := newTestService()
	changed := make(chan struct{}, 1)
	s.changed = func() { changed <- struct{}{} }
	l := Layout{Outputs: settings(s.Current().Outputs)}
	l.Outputs[1].Enabled = false
	if err := s.SetLayout(l); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	timer := s.timer
	s.mu.Unlock()
	s.expire(timer)
	select {
	case <-changed:
	case <-time.After(time.Second):
		t.Fatal("no change reported")
	}
	if st := s.Current(); st.ConfirmDeadline != 0 || !st.Outputs[1].Enabled {
		t.Fatalf("after expiry: %+v", st)
	}
	// A replaced timer does nothing.
	s.expire(timer)
}

func TestSettings(t *testing.T) {
	s := newTestService()
	if err := s.SetBrightness(30); err != nil || s.Current().Brightness.Level != 30 {
		t.Fatalf("brightness: %v", err)
	}
	if s.SetBrightness(0) == nil || s.SetBrightness(101) == nil {
		t.Fatal("brightness out of range accepted")
	}
	if err := s.SetScreenOff(0); err != nil || s.Current().ScreenOff != 0 {
		t.Fatalf("screen off: %v", err)
	}
	if s.SetScreenOff(7) == nil {
		t.Fatal("unknown delay accepted")
	}
}

func TestKanshiConfig(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(personal.Redirect(dir))
	l := newLabwc(filepath.Join(dir, "rc.xml"))
	outputs := []Output{
		{Name: "eDP-1", Enabled: false},
		{Name: "DP-3", identity: "Dell Inc. DELL U2723QE ABC123", Enabled: true, Mode: Mode{Width: 2560, Height: 1440, Refresh: 59.951}, Scale: 1.25, Rotation: 90, X: 0},
	}
	if err := l.keep(outputs); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "kanshi"))
	config := string(data)
	for _, want := range []string{
		"profile osixia-atoll-1 {",
		`output "eDP-1" disable`,
		`output "Dell Inc. DELL U2723QE ABC123" enable mode 2560x1440@59.951Hz position 0,0 scale 1 transform 90`,
	} {
		if !strings.Contains(config, want) {
			t.Fatalf("missing %q in:\n%s", want, config)
		}
	}
	// The same screens keep one profile.
	if err := l.keep(outputs); err != nil || len(l.load().Profiles) != 1 {
		t.Fatalf("profiles: %v, %d", err, len(l.load().Profiles))
	}
	if got := l.screenOff(); got != defaultScreenOff {
		t.Fatalf("default delay %d", got)
	}
	if err := (labwcIdle{l}).write(10); err != nil || l.screenOff() != 10 {
		t.Fatalf("delay: %v, %d", err, l.screenOff())
	}
}

// A layout read back from x=1920 is kept, and given to kanshi, with its
// leftmost screen at 0,0, the others above when higher;
// a screen off does not count.
func TestKanshiFromOrigin(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(personal.Redirect(dir))
	l := newLabwc(filepath.Join(dir, "rc.xml"))
	outputs := []Output{
		{Name: "HDMI-A-1", Enabled: false, X: 0},
		{Name: "DVI-I-2", identity: "AOC A", Enabled: true, Mode: Mode{Width: 1920, Height: 1080, Refresh: 60}, Scale: 1, X: 1920, Y: 120},
		{Name: "eDP-1", identity: "Built-in", Enabled: true, Mode: Mode{Width: 1920, Height: 1200, Refresh: 60}, Scale: 1.25, X: 3840, Y: 100},
	}
	if err := l.keep(outputs); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "kanshi"))
	for _, want := range []string{`output "AOC A" enable mode 1920x1080@60.000Hz position 0,0 `, `output "Built-in" enable mode 1920x1200@60.000Hz position 1920,-20 `} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("missing %q in:\n%s", want, data)
		}
	}
	for _, profile := range l.load().Profiles {
		for _, o := range profile {
			if o.Criteria == "AOC A" && (o.X != 0 || o.Y != 0) {
				t.Fatalf("kept at %d,%d", o.X, o.Y)
			}
		}
	}
	// A layout kept before, from x=1920, reaches kanshi from 0.
	if got := renderKanshi(map[string][]savedOutput{"k": {{Criteria: "A", Enabled: true, Mode: Mode{Width: 10, Height: 10}, X: 1920}}}); !strings.Contains(got, "position 0,0 ") {
		t.Fatalf("old layout:\n%s", got)
	}
}

func TestBacklight(t *testing.T) {
	root := t.TempDir()
	defer func(old string) { backlightRoot = old }(backlightRoot)
	backlightRoot = root
	if b, err := (backlight{}).read(); err != nil || b.Present {
		t.Fatalf("no backlight: %+v, %v", b, err)
	}
	for name, kind := range map[string]string{"acpi_video0": "firmware", "intel_backlight": "raw"} {
		dir := filepath.Join(root, name)
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "type"), []byte(kind+"\n"), 0o644)
		os.WriteFile(filepath.Join(dir, "brightness"), []byte("30\n"), 0o644)
		os.WriteFile(filepath.Join(dir, "max_brightness"), []byte("120\n"), 0o644)
	}
	if dir, _ := device(); filepath.Base(dir) != "acpi_video0" {
		t.Fatalf("device %s, want the firmware one", dir)
	}
	if b, err := (backlight{}).read(); err != nil || b != (Brightness{Present: true, Level: 25}) {
		t.Fatalf("read %+v, %v", b, err)
	}
}

func TestNightLight(t *testing.T) {
	s := newTestService()
	if s.Current().NightLight != DefaultNightLight {
		t.Fatalf("default %+v", s.Current().NightLight)
	}
	want := NightLight{Mode: NightSchedule, From: 21*60 + 30, To: 7 * 60, Temperature: 3200}
	if err := s.SetNightLight(want); err != nil || s.Current().NightLight != want {
		t.Fatalf("set: %v, %+v", err, s.Current().NightLight)
	}
	for _, bad := range []NightLight{
		{Mode: "auto", From: 0, To: 60, Temperature: 2700},
		{Mode: NightAlways, From: 0, To: 24 * 60, Temperature: 2700},
		{Mode: NightAlways, From: 0, To: 60, Temperature: 6500},
		{Mode: NightSchedule, From: 60, To: 60, Temperature: 2700},
	} {
		if s.SetNightLight(bad) == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
}

func TestLabwcNightLight(t *testing.T) {
	t.Cleanup(personal.Redirect(t.TempDir()))
	l := newLabwc(filepath.Join(t.TempDir(), "rc.xml"))
	n := NightLight{Mode: NightAlways, From: 20 * 60, To: 6 * 60, Temperature: 3000}
	if err := (labwcNight{l}).write(n); err != nil {
		t.Fatal(err)
	}
	if got, _ := (labwcNight{l}).read(); got != n {
		t.Fatalf("read back %+v", got)
	}
	if clock(9*60+5) != "09:05" {
		t.Fatalf("clock %s", clock(9*60+5))
	}
}

func TestIsBacklight(t *testing.T) {
	event := []byte("change@/devices/pci0000:00/card1-eDP-1/intel_backlight\x00ACTION=change\x00SUBSYSTEM=backlight\x00SOURCE=sysfs\x00")
	if !isBacklight(event) {
		t.Fatal("backlight event missed")
	}
	if isBacklight([]byte("change@/devices/x\x00ACTION=change\x00SUBSYSTEM=power_supply\x00")) {
		t.Fatal("power supply event taken for a backlight")
	}
}

func TestRescueOnUnplug(t *testing.T) {
	s := newTestService()
	m := s.screens.(*memory)
	// Only the external screen is on, then it is unplugged.
	m.outputs[0].Enabled = false
	m.outputs = m.outputs[:1]
	s.refresh()
	if st := s.Current(); len(st.Outputs) != 1 || !st.Outputs[0].Enabled {
		t.Fatalf("built-in screen still off: %+v", st.Outputs)
	}
	// A desktop computer: no built-in screen, the first one turns on.
	m.outputs = []Output{
		{Name: "DP-1", Modes: []Mode{{Width: 1920, Height: 1080, Refresh: 60}}, Scales: []float64{0, 1, 2}},
		{Name: "DP-2", Modes: []Mode{{Width: 2560, Height: 1440, Refresh: 60}}, Scales: testScales},
	}
	s.refresh()
	if st := s.Current(); !st.Outputs[0].Enabled || st.Outputs[0].Name != "DP-1" || st.Outputs[0].Mode.Width != 1920 || st.Outputs[0].Scale != 1 || st.Outputs[1].Enabled {
		t.Fatalf("desktop screens: %+v", st.Outputs)
	}
}

func TestModeString(t *testing.T) {
	if got := modeString(Mode{Width: 2560, Height: 1440, Refresh: 59.951}); got != "2560x1440@59.951Hz" {
		t.Errorf("mode %q", got)
	}
	// A nested compositor gives its screens a mode without refresh rate.
	if got := modeString(Mode{Width: 1280, Height: 720}); got != "1280x720" {
		t.Errorf("custom mode %q", got)
	}
}

func TestTurnOnAgain(t *testing.T) {
	current, _ := newMemory().read()
	// Off, a screen tells neither mode nor scale; a nested screen lists no
	// mode at all.
	current[1].Enabled, current[1].Mode, current[1].Scale = false, Mode{}, 0
	l := Layout{Outputs: settings(current)}
	l.Outputs[1].Enabled = true
	placed, err := arrange(current, l, true)
	if err != nil {
		t.Fatal(err)
	}
	if o := placed[1]; !o.Enabled || o.Mode != current[1].Modes[0] || o.Scale != 1 {
		t.Errorf("turned on: %+v", o)
	}
	current[1].Modes = nil
	placed, err = arrange(current, l, true)
	if err != nil {
		t.Fatal(err)
	}
	if o := placed[1]; !o.Enabled || o.Mode != (Mode{}) || o.Scale != 1 {
		t.Errorf("nested screen turned on: %+v", o)
	}
}

// misplacing turns a screen on beside the others, at the left, as labwc may
// do with a screen turned on again, the first time only.
type misplacing struct {
	*memory
	done bool
}

func (m *misplacing) apply(o []Output) error {
	placed := slices.Clone(o)
	if !m.done && len(placed) == 2 && placed[0].Enabled && placed[1].Enabled {
		m.done = true
		placed[0].X, placed[1].X = placed[1].X, placed[0].X
	}
	return m.memory.apply(placed)
}

// A screen turned on again elsewhere than it was goes back to its place.
func TestRevertPlacesAgain(t *testing.T) {
	s := newTestService()
	mem := s.screens.(*memory)
	l := Layout{Outputs: settings(s.Current().Outputs)}
	l.Outputs[1].Enabled = false
	if err := s.SetLayout(l); err != nil {
		t.Fatal(err)
	}
	before := slices.Clone(s.previous)
	s.screens = &misplacing{memory: mem}
	if err := s.RevertLayout(); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.screens.read(); !samePlaces(got, before) {
		t.Fatalf("after revert: %+v, want %+v", got, before)
	}
}

// counted counts the readings of the screens, each a wlr-randr.
type counted struct {
	*memory
	reads atomic.Int32
}

func (c *counted) read() ([]Output, error) { c.reads.Add(1); return c.memory.read() }

func TestRefreshReadsTheScreensOnce(t *testing.T) {
	s := newTestService()
	c := &counted{memory: s.screens.(*memory)}
	s.screens = c
	s.refresh()
	if c.reads.Load() != 1 {
		t.Fatalf("%d readings of the screens without change", c.reads.Load())
	}
	// Rescued, the screens are read again to show the one turned on.
	c.outputs[0].Enabled, c.outputs[1].Enabled = false, false
	c.reads.Store(0)
	s.refresh()
	if c.reads.Load() != 2 || !s.Current().Outputs[0].Enabled {
		t.Fatalf("%d readings after a rescue: %+v", c.reads.Load(), s.Current().Outputs)
	}
}

// plugging is a screens backend whose kernel tells the screens plugged in.
type plugging struct {
	counted
	plugged chan func()
}

func (p *plugging) watch(ctx context.Context, changed func()) {
	p.plugged <- changed
	<-ctx.Done()
}

func TestPluggedScreenReadOnItsEventNotEveryFewSeconds(t *testing.T) {
	s := newTestService()
	p := &plugging{counted: counted{memory: s.screens.(*memory)}, plugged: make(chan func(), 1)}
	s.screens = p
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx, nil)
	plug := <-p.plugged
	// At the start, twice, for the layout kanshi applies then.
	time.Sleep(settleLate + 500*time.Millisecond)
	if n := p.reads.Swap(0); n != 2 {
		t.Fatalf("%d readings at the start, want 2", n)
	}
	time.Sleep(pollPeriod + 500*time.Millisecond)
	if n := p.reads.Load(); n != 0 {
		t.Fatalf("%d readings without any event", n)
	}
	plug()
	plug()
	time.Sleep(settleLate + 500*time.Millisecond)
	if n := p.reads.Load(); n != 2 {
		t.Fatalf("%d readings after a plug, want 2 (settled, then placed)", n)
	}
}

func TestIsScreen(t *testing.T) {
	if !isScreen([]byte("change@/devices/pci0000:00/0000:00:02.0/drm/card1\x00ACTION=change\x00DEVPATH=/devices/pci0000:00/0000:00:02.0/drm/card1\x00SUBSYSTEM=drm\x00HOTPLUG=1\x00")) {
		t.Fatal("screen plugged missed")
	}
	if isScreen([]byte("change@/devices/x\x00SUBSYSTEM=backlight\x00")) {
		t.Fatal("backlight taken for a screen")
	}
}

// The compositor gets the leftmost screen on at 0,0, a higher one above it:
// with no screen at 0,0, the windows of the interface never drew.
func TestLayoutArgumentsFromOrigin(t *testing.T) {
	args := strings.Join(layoutArguments([]Output{
		{Name: "HDMI-A-1", Enabled: false},
		{Name: "eDP-1", Enabled: true, Mode: Mode{Width: 1920, Height: 1200}, X: 0, Y: 3},
		{Name: "DVI-I-2", Enabled: true, Mode: Mode{Width: 1920, Height: 1080}, X: 1920, Y: 0},
	}), " ")
	for _, want := range []string{"--output eDP-1 --on --mode 1920x1200 --pos 0,0 ", "--output DVI-I-2 --on --mode 1920x1080 --pos 1920,-3 "} {
		if !strings.Contains(args, want) {
			t.Fatalf("missing %q in %s", want, args)
		}
	}
}

// The choices of the screens are the person's once their space is open, in
// it; a copy stays at the computer for the start window, and a person without
// choices of their own starts from it.
func TestDisplaysOfThePerson(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(personal.Redirect(dir))
	computer := filepath.Join(personal.Dir(), "displays.json")
	if displaysPath() != computer {
		t.Fatalf("before the opening: %s", displaysPath())
	}
	t.Setenv("OSIXIA_ATOLL_PERSON", "0123456789abcdef")
	t.Setenv("OSIXIA_ATOLL_SPACE", "clear")
	personal.Inherit()
	own := filepath.Join(personal.Dir(), "0123456789abcdef", "displays.json")
	if displaysPath() != own {
		t.Fatalf("after the opening: %s", displaysPath())
	}
	if err := os.MkdirAll(filepath.Dir(computer), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(computer, []byte(`{"screenOff": 10}`), 0o600); err != nil {
		t.Fatal(err)
	}
	l := newLabwc(filepath.Join(dir, "rc.xml"))
	if got := l.screenOff(); got != 10 {
		t.Fatalf("not started from the computer: %d", got)
	}
	if err := (labwcIdle{l}).write(15); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{own, computer} {
		var s saved
		data, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(data, &s) != nil || s.ScreenOff == nil || *s.ScreenOff != 15 {
			t.Fatalf("%s: %v, %s", path, err, data)
		}
	}
}
