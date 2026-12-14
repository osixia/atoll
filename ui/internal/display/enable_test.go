package display

import (
	"context"
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"
)

func reenableFixture(t *testing.T) ([]Output, Layout, []Output) {
	t.Helper()
	makeOutput := func(name string, mode Mode, x int) Output {
		return Output{Name: name, Enabled: true, Mode: mode, Modes: []Mode{mode}, Scale: 1, Scales: []float64{1}, X: x}
	}
	current := []Output{makeOutput("laptop", Mode{1366, 768, 60}, 0), makeOutput("desk", Mode{2560, 1440, 59.951}, 1366)}
	current = append(current, Output{Name: "third", Modes: []Mode{{2560, 1440, 59.951}, {2560, 1440, 74.968}, {1920, 1080, 74.973}, {1920, 1080, 60}}, Scales: []float64{1}})
	l := Layout{Outputs: settings(current)}
	l.Outputs[2].Enabled = true
	placed, err := arrange(current, l, true)
	if err != nil {
		t.Fatal(err)
	}
	return current, l, placed
}

func TestReenableFindsAcceptedModeWithoutChangingOtherScreens(t *testing.T) {
	current, l, placed := reenableFixture(t)
	before := slices.Clone(current)
	calls := 0
	got, err := fitEnabledOutput(context.Background(), current, l, placed, true, func(_ context.Context, o []Output) error {
		calls++
		if !reflect.DeepEqual(o[:2], placed[:2]) {
			t.Fatal("existing screen settings changed")
		}
		if o[2].Mode.Width == 2560 {
			return errors.New("output combination refused")
		}
		return nil
	})
	if err != nil || calls != 2 || got[2].Mode != (Mode{1920, 1080, 74.973}) || got[2].X != 3926 {
		t.Fatalf("fallback: %+v, calls=%d, %v", got, calls, err)
	}
	if !reflect.DeepEqual(current, before) || l.Outputs[2].Mode != (Mode{}) {
		t.Fatal("probing mutated the current or requested layout")
	}
}

func TestReenableKeepsSupportedPreferredAndExplicitModes(t *testing.T) {
	current, l, placed := reenableFixture(t)
	got, err := fitEnabledOutput(context.Background(), current, l, placed, true, func(context.Context, []Output) error { return nil })
	if err != nil || got[2].Mode != placed[2].Mode {
		t.Fatal("supported preferred mode changed")
	}
	for _, kind := range []string{"explicit", "mirror", "already enabled"} {
		current, l, placed := reenableFixture(t)
		switch kind {
		case "explicit":
			l.Outputs[2].Mode = placed[2].Mode
		case "mirror":
			l.Mirror = true
		case "already enabled":
			current[2].Enabled = true
		}
		_, err := fitEnabledOutput(context.Background(), current, l, placed, true, func(context.Context, []Output) error {
			t.Fatalf("unnecessary test for %s", kind)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestReenableFailureAndCancellationLeaveOutputsUntouched(t *testing.T) {
	current, l, placed := reenableFixture(t)
	calls := 0
	_, err := fitEnabledOutput(context.Background(), current, l, placed, true, func(context.Context, []Output) error {
		calls++
		return errors.New("refused")
	})
	if err == nil || calls != 3 || current[2].Enabled {
		t.Fatalf("failure: calls=%d, %v", calls, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls = 0
	_, err = fitEnabledOutput(ctx, current, l, placed, true, func(ctx context.Context, _ []Output) error { calls++; return ctx.Err() })
	if err == nil || calls != 1 || current[2].Enabled {
		t.Fatalf("cancellation: calls=%d, %v", calls, err)
	}
}

func TestReenableProbeBudget(t *testing.T) {
	current, l, _ := reenableFixture(t)
	for i := 0; i < 30; i++ {
		current[2].Modes = append(current[2].Modes, Mode{2500 - i*10, 1400, 60})
	}
	placed, _ := arrange(current, l, true)
	calls := 0
	_, err := fitEnabledOutput(context.Background(), current, l, placed, true, func(context.Context, []Output) error {
		calls++
		return errors.New("refused")
	})
	if err == nil || calls != 8 {
		t.Fatalf("unbounded probing: %d, %v", calls, err)
	}
}

type constrainedScreens struct {
	*memory
	applies int
}

func (m *constrainedScreens) test(_ context.Context, outputs []Output) error {
	if outputs[2].Mode.Width > 1920 {
		return errors.New("refused")
	}
	return nil
}

func (m *constrainedScreens) apply(outputs []Output) error {
	m.applies++
	return m.memory.apply(outputs)
}

func TestReenableAppliesOnceAndRetainsConfirmation(t *testing.T) {
	current, l, _ := reenableFixture(t)
	m := &constrainedScreens{memory: &memory{outputs: current}}
	s := newTestService()
	s.screens = m
	if err := s.SetLayout(l); err != nil {
		t.Fatal(err)
	}
	if got := s.Current(); m.applies != 1 || got.ConfirmDeadline == 0 || !got.Outputs[2].Enabled || got.Outputs[2].Mode.Width != 1920 {
		t.Fatalf("fallback not confirmed/applied once: %+v, applies=%d", got, m.applies)
	}
	if err := s.RevertLayout(); err != nil {
		t.Fatal(err)
	}
	if m.outputs[2].Enabled || m.outputs[0].Mode != current[0].Mode || m.outputs[1].Mode != current[1].Mode {
		t.Fatal("previous layout not restored")
	}
}

// Explicit repair/qualification only: enable one named output, preserving all
// active outputs exactly. Never runs as part of the regular tests.
func TestLiveReenableOutput(t *testing.T) {
	name, rc := os.Getenv("OSIXIA_ATOLL_DISPLAY_ENABLE_OUTPUT"), os.Getenv("OSIXIA_ATOLL_DISPLAY_CONFIG")
	if name == "" || rc == "" {
		t.Skip("explicit output and labwc config required")
	}
	l := newLabwc(rc)
	before, err := l.read()
	if err != nil {
		t.Fatal(err)
	}
	before = sorted(before)
	index := slices.IndexFunc(before, func(o Output) bool { return o.Name == name })
	if index < 0 || before[index].Enabled {
		t.Fatal("the named output must exist and be disabled")
	}
	layout := Layout{}
	for _, o := range before {
		layout.Outputs = append(layout.Outputs, Setting{Name: o.Name, Enabled: o.Enabled || o.Name == name, Mode: o.Mode, Scale: o.Scale, AutoScale: o.AutoScale, Rotation: o.Rotation, Y: o.Y})
	}
	placed, err := arrange(before, layout, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	placed, err = fitEnabledOutput(ctx, before, layout, placed, true, l.test)
	if err != nil {
		t.Fatal(err)
	}
	unchanged := func(got []Output) bool {
		for _, old := range before {
			if !old.Enabled {
				continue
			}
			i := slices.IndexFunc(got, func(o Output) bool { return o.Name == old.Name })
			if i < 0 || !got[i].Enabled || !got[i].Mode.same(old.Mode) || got[i].Scale != old.Scale || got[i].Rotation != old.Rotation || got[i].X != old.X || got[i].Y != old.Y {
				return false
			}
		}
		return true
	}
	if !unchanged(placed) {
		t.Fatal("refusing to change any already active output")
	}
	complete := false
	defer func() {
		if !complete {
			_ = l.apply(before)
			_ = l.keep(before)
		}
	}()
	if err := l.apply(placed); err != nil {
		t.Fatal(err)
	}
	after, err := l.read()
	i := slices.IndexFunc(after, func(o Output) bool { return o.Name == name })
	if err != nil || i < 0 || !after[i].Enabled || !unchanged(after) {
		t.Fatalf("output activation not verified: %v", err)
	}
	if err := l.keep(after); err != nil {
		t.Fatal(err)
	}
	complete = true
	t.Logf("%s enabled and saved at %dx%d@%.3fHz; existing outputs unchanged", name, after[i].Mode.Width, after[i].Mode.Height, after[i].Mode.Refresh)
}
