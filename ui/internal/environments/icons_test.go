package environments

import (
	"context"
	"testing"
)

func TestIconFollowsEnvironment(t *testing.T) {
	t.Cleanup(func() { _ = SetIcon("internet", "") })
	m := &Manager{Engine: &Simulated{}}
	ctx := context.Background()
	if err := m.SetLayout(ctx, Layout{"internet": {"eDP-1"}}); err != nil {
		t.Fatal(err)
	}
	if err := m.Prepare(ctx, "internet"); err != nil {
		t.Fatal(err)
	}
	if err := m.Show(ctx, "internet"); err != nil {
		t.Fatal(err)
	}
	if err := SetIcon("internet", "briefcase"); err != nil {
		t.Fatal(err)
	}
	byID, _ := Find("internet")
	onScreen, _ := m.ShownOn("eDP-1")
	views := []Environment{byID, onScreen}
	for _, status := range m.Statuses() {
		if status.ID == "internet" {
			views = append(views, status.Environment)
		}
	}
	for _, e := range views {
		if e.Icon != "briefcase" {
			t.Errorf("view did not take the chosen icon: %+v", e)
		}
	}
	if err := SetIcon("internet", "unknown"); err == nil {
		t.Fatal("unknown icon accepted")
	}
	if e, _ := Find("internet"); e.Icon != "briefcase" {
		t.Fatal("rejected change replaced the chosen icon")
	}
	if err := SetIcon("unknown", "globe"); err == nil {
		t.Fatal("unknown environment accepted")
	}
	if err := SetIcon("internet", ""); err != nil {
		t.Fatal(err)
	}
	if e, _ := m.ShownOn("eDP-1"); e.Icon != "globe" {
		t.Fatalf("reset did not restore the catalog icon: %+v", e)
	}
}
