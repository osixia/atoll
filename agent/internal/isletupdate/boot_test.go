package isletupdate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

// A prepared version is always tried at the next boot, until its trial
// fails; only a confirmed boot resets the installation clock.
func TestTrial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history")
	if _, err := ReadBoot(path); err == nil {
		t.Fatal("missing history accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("boot entry service created history")
	}
	now := time.Unix(1800000000, 0)
	a := strings.Repeat("a", 64)
	b := strings.Repeat("b", 64)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	s := OpenState(path)
	if s.Ready("2", a, "b") == nil {
		t.Fatal("prepared before installation")
	}
	check(s.Installed(now))
	if s.Boot().Trial() {
		t.Fatal("trial without preparation")
	}
	check(s.Ready("2", a, "b"))
	trial, err := ReadBoot(path)
	check(err)
	if !trial.Trial() || trial.Version != "2" || trial.Commit != a || trial.Slot != "b" {
		t.Fatal("prepared version not tried at the next boot")
	}
	check(s.Ready("3", b, "b"))
	check(s.BootResult(now.Add(5*day), b, false))
	if got := OpenState(path).Boot(); !got.Failed || got.Since != now.Unix() || got.Trial() {
		t.Fatal("failed trial counted as success or retried")
	}
	check(s.Ready("4", a, "b"))
	if s.BootResult(now, b, true) == nil {
		t.Fatal("stale confirmation")
	}
	check(s.BootResult(now.Add(7*day), a, true))
	if got := s.Boot(); got != (Boot{Since: now.Add(7 * day).Unix()}) {
		t.Fatal(got)
	}
}

func TestTrialMaxAge(t *testing.T) {
	s := OpenState(filepath.Join(t.TempDir(), "state"))
	now := time.Unix(1800000000, 0)
	c := policy.Computer{UpdateMaxAge: &policy.Setting[int]{Value: 7}}
	if err := s.Installed(now); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSystem(now.Add(8*day), "2"); err != nil {
		t.Fatal(err)
	}
	if p := currentPlan(t, s, now.Add(8*day), c); !p.Overdue || p.Deferrable {
		t.Fatal(p)
	}
	if err := s.Ready("2", strings.Repeat("a", 64), "b"); err != nil {
		t.Fatal(err)
	}
	if !s.Boot().Trial() {
		t.Fatal("overdue version not tried")
	}
}

// A return to the version before is kept until its start ends or it is
// withdrawn; the version left is withheld for a bounded time, and the age
// of the system goes on.
func TestReturn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history")
	now := time.Unix(1800000000, 0)
	a, c := strings.Repeat("a", 64), strings.Repeat("c", 64)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	s := OpenState(path)
	check(s.Installed(now))
	back := func() { t.Helper(); check(s.Return(now.Add(day), "1", a, "a", "2", "one")) }
	if s.Return(now, "1", a, "a", "1", "one") == nil || s.Return(now, "1", a, "a", "", "one") == nil || s.Return(now, "1", a, "a", "2", "") == nil {
		t.Fatal("incomplete return recorded")
	}
	back()
	if got, err := ReadBoot(path); err != nil || !got.Returning() || !got.Trial() || got.From != "2" {
		t.Fatalf("%+v %v", got, err)
	}
	if s.Ready("3", c, "a") == nil || s.Return(now, "1", a, "a", "2", "one") == nil || s.ReturnWithdrawn() == nil {
		t.Fatal("return replaced")
	}
	check(s.WithdrawReturn())
	if got, _ := ReadBoot(path); !got.Withdrawn || got.Trial() || !got.Returning() {
		t.Fatalf("%+v", got)
	}
	check(s.ReturnWithdrawn())
	if got := s.Boot(); got != (Boot{Since: now.Unix()}) {
		t.Fatalf("%+v", got)
	}
	back()
	check(s.BootResult(now.Add(day), a, false))
	if got := s.Boot(); !got.Failed || got.Returning() || got.Left != "" {
		t.Fatalf("%+v", got)
	}
	back()
	check(s.BootResult(now.Add(2*day), a, true))
	b := OpenState(path).Boot()
	left := now.Add(2 * day)
	if b != (Boot{Since: now.Unix(), Left: "2", LeftUnix: left.Unix()}) {
		t.Fatalf("%+v", b)
	}
	if got := s.Ages().Outdated; !got.Equal(left) {
		t.Fatal("version left not missing:", got)
	}
	var free policy.Computer
	limit := time.Duration(free.Updates().MaxAge) * day
	for _, step := range []struct {
		version  string
		at       time.Time
		computer policy.Computer
		want     bool
	}{
		{"2", left, free, true},
		{"2", left.Add(limit - time.Second), free, true},
		{"2", left.Add(limit), free, false},
		{"2", left.Add(-time.Second), free, false},
		{"3", left, free, false},
		{"2", left, policy.Computer{UpdateReturn: &policy.Setting[bool]{}}, false},
	} {
		if got := b.Withheld(step.version, step.at, step.computer); got != step.want {
			t.Errorf("%+v: %v", step, got)
		}
	}
	check(s.Ready("3", c, "b"))
	if s.Boot().Left != "2" || s.Boot().From != "" {
		t.Fatal("version left forgotten before the next one started")
	}
	check(s.Ready("2", c, "b"))
	if s.Boot().Left != "" {
		t.Fatal("version asked for again still withheld")
	}
}
