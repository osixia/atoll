package isletupdate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

func TestTrialDeadline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history")
	if _, err := ReadBoot(path); err == nil {
		t.Fatal("missing history accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("shutdown created history")
	}
	now := time.Unix(1800000000, 0)
	c := policy.Computer{}
	a := strings.Repeat("a", 64)
	b := strings.Repeat("b", 64)
	id := strings.Repeat("1", 36)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	s := OpenState(path)
	check(s.Installed(now))
	check(s.Ready(now.Add(day), c, "2", a, "b"))
	if s.Boot().Select(now.Add(2*day), c, id) {
		t.Fatal("early automatic activation")
	}
	if s.ChooseBoot("3", id) == nil {
		t.Fatal("wrong version")
	}
	check(s.ChooseBoot("2", id))
	trial, err := ReadBoot(path)
	check(err)
	if !trial.Select(now.Add(2*day), c, id) || trial.Select(now.Add(2*day), c, "other") {
		t.Fatal("choice not bound to this boot")
	}
	check(s.ChooseBoot("2", ""))
	if s.Boot().Select(now.Add(2*day), c, id) {
		t.Fatal("cancelled choice")
	}
	check(s.ChooseBoot("2", id))
	check(s.Ready(now.Add(3*day), c, "3", b, "b"))
	s = OpenState(path)
	if s.Boot().Requested != "" || s.Boot().Until != now.Add(8*day).Unix() {
		t.Fatal("replacement changed deadline or inherited authorization")
	}
	strict := policy.Computer{UpdateInstallDeferral: &policy.Setting[int]{Value: 3}}
	check(s.LimitBoot(now.Add(3*day), strict))
	if s.Boot().Select(now.Add(4*day-time.Second), c, id) || !s.Boot().Select(now.Add(4*day), c, id) {
		t.Fatal("shortened deadline")
	}
	check(s.LimitBoot(now.Add(4*day), c))
	if !OpenState(path).Boot().Select(now.Add(2*day), c, "") {
		t.Fatal("clock rollback extended deferral")
	}
	check(s.BootResult(now.Add(5*day), b, false))
	if !s.Boot().Failed || s.Boot().Since != now.Unix() || s.Boot().Select(now.Add(10*day), c, id) {
		t.Fatal("failed trial counted as success or retried")
	}
	check(s.Ready(now.Add(6*day), c, "4", a, "b"))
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
	if err := s.Ready(now.Add(8*day), c, "2", strings.Repeat("a", 64), "b"); err != nil {
		t.Fatal(err)
	}
	if !s.Boot().Select(now.Add(8*day), c, "") {
		t.Fatal("overdue version deferred")
	}
}
