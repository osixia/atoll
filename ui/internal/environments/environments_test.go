package environments

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/ui/internal/audio"
)

func TestShowFollowsBackground(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		background string
		want       State
	}{
		{"pause", StatePaused},
		{"keep running", StateRunning},
	} {
		engine := &Simulated{}
		m := &Manager{Engine: engine, KeepRunning: func(string) bool { return tc.background != "pause" }}
		if err := m.SetLayout(ctx, Layout{"debian": {"eDP-1", "HDMI-A-1"}, "ubuntu": {"eDP-1"}}); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"debian", "ubuntu"} {
			if err := m.Prepare(ctx, id); err != nil {
				t.Fatal(err)
			}
			if err := m.Show(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
		if e, ok := m.Shown(); !ok || e.ID != "ubuntu" {
			t.Fatalf("%s: shown %v, want ubuntu", tc.background, e)
		}
		if got, _ := engine.State(ctx, "debian"); got != tc.want {
			t.Errorf("%s: debian %s, want %s", tc.background, got, tc.want)
		}
		if _, ok := m.ShownOn("HDMI-A-1"); ok {
			t.Errorf("%s: ubuntu shown on a screen outside its layout", tc.background)
		}
		statuses := m.Statuses()
		if !statuses[1].Shown || statuses[0].Shown || statuses[1].State != StateRunning {
			t.Errorf("%s: statuses %+v", tc.background, statuses)
		}
	}
}

func TestStoppedEnvironmentIsNoLongerShown(t *testing.T) {
	ctx := context.Background()
	engine := &Simulated{}
	m := &Manager{Engine: engine}
	_ = m.SetLayout(ctx, Layout{"debian": {"eDP-1"}})
	if err := m.Prepare(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	if err := m.Show(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	// The guest shuts down by itself.
	_ = engine.Stop(ctx, "debian")
	m.refresh(ctx, false)
	if _, ok := m.Shown(); ok {
		t.Error("a stopped environment is still shown")
	}
	if err := m.Prepare(ctx, "unknown"); err == nil {
		t.Error("unknown environment prepared")
	}
}

func TestEnvironmentsOnScreensApart(t *testing.T) {
	ctx := context.Background()
	engine := &Simulated{}
	m := &Manager{Engine: engine}
	_ = m.SetLayout(ctx, Layout{"debian": {"eDP-1"}, "ubuntu": {"HDMI-A-1"}})
	for _, id := range []string{"debian", "ubuntu"} {
		if err := m.Prepare(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := m.Show(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if e, ok := m.ShownOn("eDP-1"); !ok || e.ID != "debian" {
		t.Fatalf("eDP-1 shows %v, want debian", e)
	}
	if e, ok := m.ShownOn("HDMI-A-1"); !ok || e.ID != "ubuntu" {
		t.Fatalf("HDMI-A-1 shows %v, want ubuntu", e)
	}
	if got, _ := engine.State(ctx, "debian"); got != StateRunning {
		t.Errorf("debian %s on its own screen, want running", got)
	}
	// Ubuntu takes the screen of Debian too: Debian goes to the background.
	if err := m.SetLayout(ctx, Layout{"debian": {"eDP-1"}, "ubuntu": {"HDMI-A-1", "eDP-1"}}); err != nil {
		t.Fatal(err)
	}
	if e, ok := m.ShownOn("eDP-1"); !ok || e.ID != "ubuntu" {
		t.Errorf("eDP-1 shows %v, want ubuntu", e)
	}
	if got, _ := engine.State(ctx, "debian"); got != StatePaused {
		t.Errorf("debian %s once covered, want paused", got)
	}
	if got := m.Screens("ubuntu"); len(got) != 2 || got[0] != "HDMI-A-1" {
		t.Errorf("screens of ubuntu %v", got)
	}
}

func TestShowNotifies(t *testing.T) {
	ctx := context.Background()
	changes := 0
	m := &Manager{Engine: &Simulated{}, OnChange: func() { changes++ }}
	_ = m.SetLayout(ctx, Layout{"debian": {"eDP-1"}})
	if err := m.Prepare(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	before := changes
	if err := m.Show(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	if changes == before {
		t.Error("showing an environment did not notify")
	}
}

func TestBeginByGroup(t *testing.T) {
	changes := 0
	groups := map[string]string{"debian": "1", "ubuntu": "1", "internet": "2"}
	m := &Manager{Engine: &Simulated{}, OnChange: func() { changes++ }, Group: func(id string) string { return groups[id] }}
	end, err := m.Begin("debian", OperationOpening, []string{"HDMI-A-1"})
	if err != nil {
		t.Fatal(err)
	}
	if changes != 1 {
		t.Errorf("%d changes once begun, want 1", changes)
	}
	if _, err := m.Begin("debian", OperationClosing, nil); err == nil || !strings.Contains(err.Error(), "Debian est en cours d’ouverture") {
		t.Errorf("second operation on the same environment: %v", err)
	}
	if _, err := m.Begin("internet", OperationOpening, nil); err == nil || !strings.Contains(err.Error(), "Debian est en cours d’ouverture") {
		t.Errorf("operation on another group: %v", err)
	}
	endUbuntu, err := m.Begin("ubuntu", OperationClosing, nil)
	if err != nil {
		t.Fatalf("operation within the same group: %v", err)
	}
	for _, s := range m.Statuses() {
		if want := map[string]Operation{"debian": OperationOpening, "ubuntu": OperationClosing}[s.ID]; s.Operation != want {
			t.Errorf("%s under %q, want %q", s.ID, s.Operation, want)
		}
	}
	if kind, screens, ok := m.Operation("debian"); !ok || kind != OperationOpening || len(screens) != 1 {
		t.Errorf("operation %s %v %v", kind, screens, ok)
	}
	end()
	if _, _, ok := m.Operation("debian"); ok {
		t.Error("operation still under way once ended")
	}
	if _, err := m.Begin("internet", OperationOpening, nil); err == nil {
		t.Error("operation on another group while one of the first still runs")
	}
	endUbuntu()
	if _, err := m.Begin("internet", OperationOpening, nil); err != nil {
		t.Errorf("operation once the others ended: %v", err)
	}
}

func TestUnpluggedIsPaused(t *testing.T) {
	ctx := context.Background()
	engine := &Simulated{}
	m := &Manager{Engine: engine}
	_ = m.SetLayout(ctx, Layout{"debian": {"eDP-1"}, "internet": {"HDMI-A-1"}})
	for _, id := range []string{"debian", "internet"} {
		if err := m.Prepare(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := m.Show(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	// HDMI-A-1 unplugged, no free screen: internet is put aside.
	if err := m.SetLayoutAside(ctx, Layout{"debian": {"eDP-1"}, "internet": nil}, []string{"internet"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := engine.State(ctx, "internet"); got != StatePaused {
		t.Errorf("internet %s once unplugged, want paused", got)
	}
	status := func(id string) Status {
		return m.Statuses()[slices.IndexFunc(m.Statuses(), func(s Status) bool { return s.ID == id })]
	}
	if s := status("internet"); !s.Unplugged || s.Shown {
		t.Errorf("internet %+v, want unplugged and not shown", s)
	}
	if s := status("debian"); !s.Shown || s.Unplugged {
		t.Errorf("debian %+v, want still shown", s)
	}
	_ = m.SetLayout(ctx, Layout{"debian": {"eDP-1"}, "internet": {"HDMI-A-1"}})
	if err := m.Prepare(ctx, "internet"); err != nil {
		t.Fatal(err)
	}
	if err := m.Show(ctx, "internet"); err != nil {
		t.Fatal(err)
	}
	if s := status("internet"); s.Unplugged || !s.Shown {
		t.Errorf("internet %+v once back, want shown and no longer unplugged", s)
	}
}

type speakersFixture struct{ sets []map[string]bool }

func (f *speakersFixture) Set(allowed map[string]bool, ready bool) error {
	f.sets = append(f.sets, allowed)
	return nil
}
func (f *speakersFixture) Close() {}

// An islet that may play has its sink, one that may not has none: nothing
// is muted, the sink is simply absent.
func TestSoundOpensSinkOnlyToIsletsThatMayPlay(t *testing.T) {
	id := List()[0].ID
	manager := &Manager{states: map[string]State{id: StateRunning}}
	speakers := &speakersFixture{}
	allowed := true
	sound := &Sound{Manager: manager, Speakers: speakers,
		Allowed: func(string) (bool, bool) { return allowed, false },
		Graph:   func() audio.GraphSnapshot { return audio.GraphSnapshot{Ready: true} }}
	sound.Apply()
	allowed = false
	sound.Apply()
	manager.states[id] = StateOff
	allowed = true
	sound.Apply()
	if len(speakers.sets) != 3 || !speakers.sets[0][id] || speakers.sets[1][id] || len(speakers.sets[2]) != 0 {
		t.Fatalf("sinks: %v", speakers.sets)
	}
}

func TestSetColor(t *testing.T) {
	defer SetColor("ubuntu", "")
	if err := SetColor("ubuntu", "#12AB34"); err != nil {
		t.Fatal(err)
	}
	if e, _ := Find("ubuntu"); e.Color != "#12ab34" || Colors()["ubuntu"] != "#12ab34" {
		t.Errorf("chosen colour not used: %+v, %v", e, Colors())
	}
	if err := SetColor("ubuntu", "red"); err == nil {
		t.Error("invalid colour accepted")
	}
	_ = SetColor("ubuntu", "")
	if e, _ := Find("ubuntu"); e.Color != "#e95420" {
		t.Errorf("colour of the catalog not back: %+v", e)
	}
}

func TestIsolateReleasesOtherGroups(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		release Release
		want    State
	}{
		{ReleaseStop, StateOff},
		{ReleasePause, StatePaused},
		{ReleaseStandby, StateSaved},
	} {
		engine := &Simulated{}
		groups := map[string]string{"debian": "1", "ubuntu": "2"}
		m := &Manager{Engine: engine, KeepRunning: func(string) bool { return true }, Group: func(id string) string { return groups[id] },
			Release: func(group string) Release { return tc.release }}
		if err := m.SetLayout(ctx, Layout{"debian": {"eDP-1"}, "ubuntu": {"HDMI-A-1"}}); err != nil {
			t.Fatal(err)
		}
		if err := m.Prepare(ctx, "debian"); err != nil {
			t.Fatal(err)
		}
		if err := m.Show(ctx, "debian"); err != nil {
			t.Fatal(err)
		}
		if err := m.Isolate(ctx, "ubuntu"); err != nil {
			t.Fatal(err)
		}
		if s := status(m, "debian"); s != tc.want {
			t.Fatalf("%s: debian %s, want %s", tc.release, s, tc.want)
		}
		if _, ok := m.Shown(); ok {
			t.Fatalf("%s: debian still shown", tc.release)
		}
		// Back in memory, then the same group: nothing is released.
		groups["ubuntu"] = "1"
		if err := m.Prepare(ctx, "debian"); err != nil {
			t.Fatal(err)
		}
		if err := m.Isolate(ctx, "ubuntu"); err != nil {
			t.Fatal(err)
		}
		if s := status(m, "debian"); s != StateRunning {
			t.Fatalf("%s: debian %s, want running", tc.release, s)
		}
	}
}

func status(m *Manager, id string) State {
	for _, s := range m.Statuses() {
		if s.ID == id {
			return s.State
		}
	}
	return ""
}

func TestControl(t *testing.T) {
	ctx := context.Background()
	m := &Manager{Engine: &Simulated{}}
	_ = m.SetLayout(ctx, Layout{"debian": {"eDP-1"}})
	if err := m.Prepare(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	if err := m.Show(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	// Paused from its page, the environment shown closes.
	if err := m.Control(ctx, "debian", ReleasePause); err != nil {
		t.Fatal(err)
	}
	if _, shown := m.Shown(); shown {
		t.Error("paused environment still shown")
	}
	if s, _ := m.Engine.State(ctx, "debian"); s != StatePaused {
		t.Errorf("state %s, want paused", s)
	}
	if err := m.Control(ctx, "debian", ReleaseStop); err != nil {
		t.Fatal(err)
	}
	if s, _ := m.Engine.State(ctx, "debian"); s != StateOff {
		t.Errorf("state %s, want off", s)
	}
	if err := m.Control(ctx, "debian", "explode"); err == nil {
		t.Error("unknown action accepted")
	}
}

// A send of files keeps its islets running: the one put in the background
// meanwhile pauses once the send ends, as does a destination opened only for
// it; one shown again before stays as it is.
func TestBusyDefersBackground(t *testing.T) {
	ctx := context.Background()
	engine := &Simulated{}
	var busy []string
	m := &Manager{Engine: engine, Busy: func() []string { return busy }}
	if err := m.SetLayout(ctx, Layout{"debian": {"eDP-1"}, "ubuntu": {"eDP-1"}, "internet": {"eDP-1"}}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"debian", "internet"} {
		if err := m.Prepare(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Show(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	m.Aside("internet")
	busy = []string{"debian", "internet"}
	if err := m.Prepare(ctx, "ubuntu"); err != nil {
		t.Fatal(err)
	}
	if err := m.Show(ctx, "ubuntu"); err != nil {
		t.Fatal(err)
	}
	if err := m.Settle(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"debian", "internet"} {
		if got, _ := engine.State(ctx, id); got != StateRunning {
			t.Fatalf("during the send: %s %s, want running", id, got)
		}
	}
	busy = nil
	if err := m.Settle(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"debian", "internet"} {
		if got, _ := engine.State(ctx, id); got != StatePaused {
			t.Errorf("after the send: %s %s, want paused", id, got)
		}
	}

	// Shown again during the send, it is not paused at its end.
	busy = []string{"ubuntu", "debian"}
	for _, id := range []string{"debian", "ubuntu"} {
		if err := m.Prepare(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := m.Show(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	busy = nil
	if err := m.Settle(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := engine.State(ctx, "ubuntu"); got != StateRunning {
		t.Errorf("shown: ubuntu %s, want running", got)
	}
}

// TestKeepRunningIsByIslet: only the islet set to keep running does, once
// replaced on its screen or its screen unplugged; the others pause.
func TestKeepRunningIsByIslet(t *testing.T) {
	ctx := context.Background()
	engine := &Simulated{}
	m := &Manager{Engine: engine, KeepRunning: func(id string) bool { return id == "debian" }}
	_ = m.SetLayout(ctx, Layout{"debian": {"eDP-1"}, "ubuntu": {"eDP-1"}, "internet": {"HDMI-A-1"}})
	for _, id := range []string{"debian", "internet", "ubuntu"} {
		if err := m.Prepare(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := m.Show(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := engine.State(ctx, "debian"); got != StateRunning {
		t.Errorf("debian %s once replaced, want running", got)
	}
	_ = m.SetLayout(ctx, Layout{"debian": {"eDP-1"}, "internet": {"eDP-1"}, "ubuntu": {"eDP-1"}})
	if err := m.Prepare(ctx, "internet"); err != nil {
		t.Fatal(err)
	}
	if err := m.Show(ctx, "internet"); err != nil {
		t.Fatal(err)
	}
	if got, _ := engine.State(ctx, "ubuntu"); got != StatePaused {
		t.Errorf("ubuntu %s once replaced, want paused", got)
	}
}
