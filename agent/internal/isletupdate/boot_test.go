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
