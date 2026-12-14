package isletupdate

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

var day0 = time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)

func TestPlan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	c := policy.Computer{}
	offers := []Offer{{Environment: "islet-1", Version: "2026.11.2"}, {Environment: "islet-2", Version: "1"}}
	if plan, err := s.Plan(day0, c, nil); err != nil || plan.Decision != None {
		t.Fatalf("nothing offered: %+v %v", plan, err)
	}
	if plan, err := s.Plan(day0, c, offers); err != nil || plan.Decision != Ask || !plan.Deferrable || !plan.DeferredUntil.Equal(day0.Add(downloadNotice)) {
		t.Fatalf("initial notice: %+v %v", plan, err)
	}
	if plan := s.Current(day0.Add(downloadNotice), c); plan.Decision != Download {
		t.Fatalf("automatic after notice: %+v", plan)
	}

	until, err := s.Defer(day0.Add(time.Minute), c)
	if err != nil || !until.Equal(day0.Add(policy.DefaultUpdateDeferral*day+time.Minute)) {
		t.Fatalf("deferred until %v, %v", until, err)
	}
	s = OpenState(path)
	if plan := s.Current(day0.Add(day), c); plan.Decision != Deferred || plan.Deferrable || !plan.DeferredUntil.Equal(until) {
		t.Fatalf("shared deferral after restart: %+v", plan)
	}
	if _, err := s.Defer(day0.Add(day), c); !errors.Is(err, ErrNotDeferrable) {
		t.Fatalf("the same batch was deferred twice: %v", err)
	}
	if plan := s.Current(until, c); plan.Decision != Download {
		t.Fatalf("automatic after deferral: %+v", plan)
	}
	noDeferral := policy.Computer{UpdateDownloadDeferral: &policy.Setting[int]{Value: 0}}
	if plan := s.Current(day0.Add(day), noDeferral); plan.Decision != Download || plan.Deferrable {
		t.Fatalf("a forbidden deferral survived: %+v", plan)
	}
	if plan := s.Current(day0.Add(policy.DefaultUpdateMaxAge*day), c); plan.Decision != Download || !plan.Overdue {
		t.Fatalf("deadline: %+v", plan)
	}
}

func TestDeferralStopsAtDeadline(t *testing.T) {
	s := OpenState(filepath.Join(t.TempDir(), "updates.json"))
	c := policy.Computer{
		UpdateMaxAge:           &policy.Setting[int]{Value: 7},
		UpdateDownloadDeferral: &policy.Setting[int]{Value: 30},
	}
	offers := []Offer{{Environment: "islet-1", Version: "1"}}
	if _, err := s.Plan(day0, c, offers); err != nil {
		t.Fatal(err)
	}
	deadline := day0.Add(7 * day)
	if until, err := s.Defer(day0, c); err != nil || !until.Equal(deadline) {
		t.Fatalf("report exceeded deadline: %v %v", until, err)
	}
	if plan := s.Current(deadline, c); plan.Decision != Download {
		t.Fatalf("deadline did not trigger download: %+v", plan)
	}
	if err := s.Updated("islet-1"); err != nil {
		t.Fatal(err)
	}
	if plan, err := s.Plan(deadline, c, []Offer{{Environment: "islet-1", Version: "2"}}); err != nil || plan.Decision != Ask {
		t.Fatalf("new batch: %+v %v", plan, err)
	}
}

// An unreadable or strange file starts again empty: automatically.
func TestStateUnreadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	for _, bad := range []string{"{", `{"version":2}`, `{"version":1,"other":1}`, `{"version":1,"seen":{"islet-1":{"version":"a b","firstUnix":1}}}`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if plan, err := OpenState(path).Plan(day0, policy.Computer{}, []Offer{{Environment: "islet-1", Version: "2"}}); !errors.Is(err, ErrState) || plan.Decision != None {
			t.Errorf("%s: %+v", bad, plan)
		}
	}
}

// The rules are those of the computer, the defaults without; a person
// changing her space does not change them.
func TestStateRules(t *testing.T) {
	s := OpenState(filepath.Join(t.TempDir(), "updates.json"))
	computer := policy.Computer{UpdateDownloadDeferral: &policy.Setting[int]{Value: 1}}
	if r := s.Current(time.Now(), computer).Rules; r.DownloadDeferral != 1 || r.MaxAge != policy.DefaultUpdateMaxAge {
		t.Fatalf("of the computer: %+v", r)
	}
}

func TestDamagedHistoryCannotBeOverwrittenByPreferences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	if err := s.Verified(strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	damaged := []byte("{")
	if err := os.WriteFile(path, damaged, 0600); err != nil {
		t.Fatal(err)
	}
	s = OpenState(path)
	if !errors.Is(s.Check(), ErrState) {
		t.Fatal("lost history accepted")
	}
	if _, err := s.Defer(day0, policy.Computer{}); !errors.Is(err, ErrState) {
		t.Fatal("preferences rewrote lost history", err)
	}
	if err := s.Verified(strings.Repeat("b", 64)); !errors.Is(err, ErrState) {
		t.Fatal("catalog rewrote lost history", err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != string(damaged) {
		t.Fatal("damaged history overwritten")
	}
}

func TestMissingExistingHistoryIsNotFirstUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	if err := s.Verified(strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := OpenState(path).Check(); !errors.Is(err, ErrState) {
		t.Fatal("lost history reset to first use", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("lost history silently replaced", err)
	}
}

// A file of before, with the system updates then followed, opens: they
// are dropped, the islets alone deciding.
func TestPackagesOfBeforeDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"packagesFirstUnix":1800000000}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := OpenState(path)
	if err := s.Check(); err != nil {
		t.Fatal(err)
	}
	if plan := s.Current(time.Unix(1800000000, 0).Add(time.Hour), policy.Computer{}); plan.Decision != None {
		t.Fatalf("packages of before still decide: %+v", plan)
	}
}

// « Télécharger maintenant » ends the notice and the report of the batch,
// kept after a restart, forgotten with the batch.
func TestDownloadNow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	c := policy.Computer{}
	if _, err := s.Plan(day0, c, []Offer{{Environment: "islet-1", Version: "1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Defer(day0, c); err != nil {
		t.Fatal(err)
	}
	if err := s.DownloadNow(day0.Add(time.Minute), c); err != nil {
		t.Fatal(err)
	}
	if plan := OpenState(path).Current(day0.Add(time.Minute), c); plan.Decision != Download || plan.Deferrable {
		t.Fatalf("still deferred: %+v", plan)
	}
	if _, err := s.Plan(day0.Add(time.Hour), c, nil); err != nil {
		t.Fatal(err)
	}
	if plan, _ := s.Plan(day0.Add(2*time.Hour), c, []Offer{{Environment: "islet-1", Version: "2"}}); plan.Decision != Ask {
		t.Fatalf("the next batch without notice: %+v", plan)
	}
}

func TestDiskTransactionSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	p := Prepared{From: "1", Version: "2", Image: strings.Repeat("a", 64)}
	if err := s.Prepare("islet-1", p); err != nil {
		t.Fatal(err)
	}
	first, _ := s.Prepared("islet-1")
	if len(first.Transaction) != 32 || first.Started {
		t.Fatal("missing operation identity")
	}
	if err := s.Begin("islet-1"); err != nil {
		t.Fatal(err)
	}
	s = OpenState(path)
	if err := s.Prepare("islet-1", p); err != nil {
		t.Fatal(err)
	}
	again, _ := s.Prepared("islet-1")
	if !again.Started || again.Transaction != first.Transaction {
		t.Fatal("retry replaced operation identity")
	}
	p.Version = "3"
	if err := s.Prepare("islet-1", p); err == nil {
		t.Fatal("unfinished substitution overwritten")
	}
}
