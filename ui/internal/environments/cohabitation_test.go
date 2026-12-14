package environments

import (
	"context"
	"fmt"
	"testing"
)

func TestCohabitingGroupKeepsRunning(t *testing.T) {
	for _, keep := range []bool{false, true} {
		for _, mode := range []string{"distinct", "covered", "layout"} {
			t.Run(fmt.Sprint(keep)+"/"+mode, func(t *testing.T) {
				ctx := context.Background()
				releases := map[string]Release{"1": ReleaseNone, "2": ReleaseNone}
				m := &Manager{Engine: &Simulated{}, KeepRunning: func(string) bool { return keep },
					Group: func(id string) string {
						if id == "debian" {
							return "1"
						}
						return "2"
					},
					Release: func(group string) Release { return releases[group] },
				}
				layout := Layout{"debian": {"left"}, "ubuntu": {"right"}}
				if mode == "covered" {
					layout["ubuntu"] = []string{"left"}
				}
				if err := m.SetLayout(ctx, layout); err != nil {
					t.Fatal(err)
				}
				for _, id := range []string{"debian", "ubuntu"} {
					if err := m.Isolate(ctx, id); err != nil {
						t.Fatal(err)
					}
					if err := m.Prepare(ctx, id); err != nil {
						t.Fatal(err)
					}
					if err := m.Show(ctx, id); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "layout" {
					if err := m.SetLayout(ctx, Layout{"debian": {"left"}, "ubuntu": {"left"}}); err != nil {
						t.Fatal(err)
					}
				}
				if got := status(m, "debian"); got != StateRunning {
					t.Fatalf("cohabiting source was released: %s", got)
				}
				_, shown := m.ShownOn("left")
				if !shown {
					t.Fatal("no environment on left screen")
				}
				for _, s := range m.Statuses() {
					if s.ID == "debian" && s.Shown != (mode == "distinct") {
						t.Fatalf("unexpected source visibility: %+v", s)
					}
				}
				// A later exclusive choice is applied on the next switch.
				releases["2"] = ReleaseStop
				if err := m.Isolate(ctx, "debian"); err != nil {
					t.Fatal(err)
				}
				if got := status(m, "ubuntu"); got != StateOff {
					t.Fatalf("stop group was kept running: %s", got)
				}
			})
		}
	}
}

func TestGroupChoicesPreservedWithMutualNoneCohabitation(t *testing.T) {
	for _, tc := range []struct {
		first, second Release
		want, reverse State
	}{
		{ReleaseNone, ReleaseNone, StateRunning, StateRunning},
		{ReleaseNone, ReleaseStandby, StateSaved, StateSaved},
		{ReleaseNone, ReleaseStop, StateOff, StateOff},
		{ReleaseStandby, ReleaseNone, StateSaved, StateSaved},
		{ReleaseStandby, ReleaseStandby, StateSaved, StateSaved},
		{ReleaseStandby, ReleaseStop, StateSaved, StateOff},
		{ReleaseStop, ReleaseNone, StateOff, StateOff},
		{ReleaseStop, ReleaseStandby, StateOff, StateSaved},
		{ReleaseStop, ReleaseStop, StateOff, StateOff},
	} {
		for _, ids := range [][]string{{"debian", "ubuntu"}, {"ubuntu", "debian"}} {
			t.Run(string(tc.first)+"/"+string(tc.second)+"/"+ids[0], func(t *testing.T) {
				want := tc.want
				if ids[0] == "ubuntu" {
					want = tc.reverse
				}
				ctx := context.Background()
				m := &Manager{Engine: &Simulated{},
					Group: func(id string) string {
						if id == "debian" {
							return "1"
						}
						return "2"
					},
					Release: func(group string) Release {
						if group == "1" {
							return tc.first
						}
						return tc.second
					},
				}
				if err := m.SetLayout(ctx, Layout{"debian": {"left"}, "ubuntu": {"right"}}); err != nil {
					t.Fatal(err)
				}
				for _, id := range ids {
					if err := m.Isolate(ctx, id); err != nil {
						t.Fatal(err)
					}
					if err := m.Prepare(ctx, id); err != nil {
						t.Fatal(err)
					}
					if err := m.Show(ctx, id); err != nil {
						t.Fatal(err)
					}
				}
				if got := status(m, ids[0]); got != want {
					t.Fatalf("previous %s, want %s", got, want)
				}
				if got := status(m, ids[1]); got != StateRunning {
					t.Fatalf("opened %s, want running", got)
				}
				for _, s := range m.Statuses() {
					if s.ID == ids[0] && s.Shown != (want == StateRunning) {
						t.Fatalf("exclusive group remained shown: %+v", s)
					}
				}
			})
		}
	}
}

func TestCohabitationDoesNotChangeSameGroupBackgroundOrExplicitPause(t *testing.T) {
	ctx := context.Background()
	m := &Manager{Engine: &Simulated{}, Release: func(string) Release { return ReleaseNone }}
	_ = m.SetLayout(ctx, Layout{"debian": {"left"}, "ubuntu": {"left"}})
	for _, id := range []string{"debian", "ubuntu"} {
		if err := m.Prepare(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := m.Show(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if got := status(m, "debian"); got != StatePaused {
		t.Fatalf("same-group background changed: %s", got)
	}
	if err := m.Control(ctx, "ubuntu", ReleasePause); err != nil {
		t.Fatal(err)
	}
	if got := status(m, "ubuntu"); got != StatePaused {
		t.Fatalf("explicit pause ignored: %s", got)
	}
	if err := m.Control(ctx, "ubuntu", ReleaseNone); err == nil {
		t.Fatal("none accepted as a direct control action")
	}
}

func TestIndependentOperationsAcrossCohabitingGroups(t *testing.T) {
	m := &Manager{Engine: &Simulated{}, Group: func(id string) string {
		if id == "debian" {
			return "1"
		}
		return "2"
	}, Release: func(string) Release { return ReleaseNone }}
	end, err := m.Begin("debian", OperationOpening, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	other, err := m.Begin("ubuntu", OperationOpening, nil)
	if err != nil {
		t.Fatalf("cohabiting groups blocked: %v", err)
	}
	other()
	if _, err := m.Begin("debian", OperationClosing, nil); err == nil {
		t.Fatal("same environment ran two operations")
	}
	m.Release = func(string) Release { return ReleaseStandby }
	if _, err := m.Begin("ubuntu", OperationOpening, nil); err == nil {
		t.Fatal("conflicting groups ran two operations")
	}
}

// A send opens its destination only beside a source it may stay open with.
func TestCohabit(t *testing.T) {
	groups := map[string]string{"debian": "1", "ubuntu": "1", "internet": "2", "travail": "3"}
	releases := map[string]Release{"1": ReleaseNone, "2": ReleaseNone, "3": ReleaseStop}
	m := &Manager{Group: func(id string) string { return groups[id] }, Release: func(g string) Release { return releases[g] }}
	for _, c := range []struct {
		from, to string
		want     bool
	}{{"debian", "ubuntu", true}, {"debian", "internet", true}, {"debian", "travail", false}, {"travail", "debian", false}} {
		if got := m.Cohabit(c.from, c.to); got != c.want {
			t.Errorf("%s → %s: %v", c.from, c.to, got)
		}
	}
}
