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
	if plan, err := s.Plan(day0, c, offers); err != nil || plan.Decision != Ask || !plan.Deferrable || !plan.DeferredUntil.Equal(day0.Add(time.Hour)) {
		t.Fatalf("initial notice: %+v %v", plan, err)
	}

	until, err := s.Defer(day0.Add(time.Minute), c)
	if err != nil || !until.Equal(day0.Add(policy.DefaultUpdateDeferral*day+time.Minute)) {
		t.Fatalf("deferred until %v, %v", until, err)
	}
	s = OpenState(path)
	if plan := currentPlan(t, s, day0.Add(day), c); plan.Decision != Deferred || plan.Deferrable || !plan.DeferredUntil.Equal(until) {
		t.Fatalf("shared deferral after restart: %+v", plan)
	}
	if _, err := s.Defer(day0.Add(day), c); !errors.Is(err, ErrNotDeferrable) {
		t.Fatalf("the same batch was deferred twice: %v", err)
	}
	if plan := currentPlan(t, s, until, c); plan.Decision != Download {
		t.Fatalf("automatic after deferral: %+v", plan)
	}
	noDeferral := policy.Computer{UpdateDownloadDeferral: &policy.Setting[int]{Value: 0}}
	if plan := currentPlan(t, s, day0.Add(day), noDeferral); plan.Decision != Download || plan.Deferrable {
		t.Fatalf("a forbidden deferral survived: %+v", plan)
	}
	if plan := currentPlan(t, s, day0.Add(policy.DefaultUpdateMaxAge*day), c); plan.Decision != Download || !plan.Overdue {
		t.Fatalf("deadline: %+v", plan)
	}
}

func TestDownloadNoticeUsesFirstOfferAndCurrentPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	offers := []Offer{{Environment: "islet-1", Version: "1"}}
	if _, err := s.Plan(day0, policy.Computer{}, offers); err != nil {
		t.Fatal(err)
	}
	c := policy.Computer{UpdateNoticeMinutes: &policy.Setting[int]{Value: 5, Imposed: true}}
	end := day0.Add(5 * time.Minute)
	if plan := currentPlan(t, s, end.Add(-time.Second), c); plan.Decision != Ask || !plan.DeferredUntil.Equal(end) {
		t.Fatalf("shorter notice: %+v", plan)
	}
	if _, err := s.Defer(end, c); !errors.Is(err, ErrNotDeferrable) {
		t.Fatalf("late deferral: %v", err)
	}
	if plan := currentPlan(t, s, end, c); plan.Decision != Download {
		t.Fatalf("expired notice: %+v", plan)
	}
}

func TestShorterNoticeCapsExistingDeferral(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	c := policy.Computer{}
	if _, err := s.Plan(day0, c, []Offer{{Environment: "islet-1", Version: "1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Defer(day0.Add(40*time.Minute), c); err != nil {
		t.Fatal(err)
	}
	c.UpdateNoticeMinutes = &policy.Setting[int]{Value: 10}
	end := day0.Add(policy.DefaultUpdateDeferral*day + 10*time.Minute)
	s = OpenState(path)
	if plan := currentPlan(t, s, end.Add(-time.Second), c); plan.Decision != Deferred || !plan.DeferredUntil.Equal(end) {
		t.Fatalf("deferral after restart: %+v", plan)
	}
	if plan := currentPlan(t, s, end, c); plan.Decision != Download {
		t.Fatalf("expired deferral: %+v", plan)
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
	if plan := currentPlan(t, s, deadline, c); plan.Decision != Download {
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
	if r := currentPlan(t, s, time.Now(), computer).Rules; r.DownloadDeferral != 1 || r.MaxAge != policy.DefaultUpdateMaxAge {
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
	if plan := currentPlan(t, s, time.Unix(1800000000, 0).Add(time.Hour), policy.Computer{}); plan.Decision != None {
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
	if plan := currentPlan(t, OpenState(path), day0.Add(time.Minute), c); plan.Decision != Download || plan.Deferrable {
		t.Fatalf("still deferred: %+v", plan)
	}
	if _, err := s.Plan(day0.Add(time.Hour), c, nil); err != nil {
		t.Fatal(err)
	}
	if plan, _ := s.Plan(day0.Add(2*time.Hour), c, []Offer{{Environment: "islet-1", Version: "2"}}); plan.Decision != Ask {
		t.Fatalf("the next batch without notice: %+v", plan)
	}
}

// An islet whose offer was left out keeps what was seen of it: neither
// withdrawn nor offered anew, the choice to download now kept.
func TestKeptOfferUnchanged(t *testing.T) {
	s := OpenState(filepath.Join(t.TempDir(), "updates.json"))
	c := policy.Computer{}
	if _, err := s.Plan(day0, c, []Offer{{Environment: "islet-1", Version: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.DownloadNow(day0, c); err != nil {
		t.Fatal(err)
	}
	if plan, err := s.Plan(day0.Add(time.Hour), c, nil, "islet-1", "islet-unknown"); err != nil || plan.Decision != Download {
		t.Fatalf("a kept offer changed: %+v %v", plan, err)
	}
	if plan, err := s.Plan(day0.Add(2*time.Hour), c, nil); err != nil || plan.Decision != None {
		t.Fatalf("an offer no longer named: %+v %v", plan, err)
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

func TestSearches(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	c := policy.Computer{}
	none := func(time.Duration) time.Duration { return 0 }
	if next := s.NextSearch(day0, c); !next.Equal(day0.Add(SearchFirst)) {
		t.Fatalf("never searched: %v", next)
	}
	// Ended well: the frequency of the rules, less 5 % with nothing drawn.
	every := policy.DefaultUpdateCheckHours * time.Hour
	next, err := s.Searched(day0, true, c, none)
	if err != nil || !next.Equal(day0.Add(every-every/20)) {
		t.Fatalf("after a search: %v %v", next, err)
	}
	// Kept for the computer, across a restart of osixia-atoll-agent.
	s = OpenState(path)
	if got := s.NextSearch(day0.Add(time.Hour), c); !got.Equal(next) {
		t.Fatalf("after a restart: %v, not %v", got, next)
	}
	// A restart past its time: SearchFirst after the start.
	late := day0.Add(2 * every)
	if got := s.NextSearch(late, c); !got.Equal(late.Add(SearchFirst)) {
		t.Fatalf("restart past due: %v", got)
	}
	// A shorter frequency set since the last search counts at once.
	hourly := policy.Computer{UpdateCheckHours: &policy.Setting[int]{Value: 1}}
	if got := s.NextSearch(day0, hourly); !got.Equal(day0.Add(time.Hour)) {
		t.Fatalf("frequency shortened: %v", got)
	}
	// Did not end well: again after SearchRetry, the last good one kept.
	failed := day0.Add(every)
	if next, err := s.Searched(failed, false, c, none); err != nil || !next.Equal(failed.Add(SearchRetry)) {
		t.Fatalf("after a failure: %v %v", next, err)
	}
	for _, rules := range []policy.Computer{c, hourly} {
		if got := s.NextSearch(failed.Add(-time.Hour), rules); !got.Equal(failed.Add(SearchRetry)) {
			t.Fatalf("retry brought forward by the frequency: %v", got)
		}
	}
	// The drawn part stays within 10 % of the frequency.
	var span time.Duration
	if _, err := s.Searched(day0, true, c, func(d time.Duration) time.Duration { span = d; return d - 1 }); err != nil || span != every/10 {
		t.Fatalf("drawn over %v: %v", span, err)
	}
}

// A change of the network brings the next search forward only after a
// search that did not end well, never within a minute of it, and is kept.
func TestNetworkChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	c := policy.Computer{}
	none := func(time.Duration) time.Duration { return 0 }
	started := day0.Add(-time.Hour)
	if err := s.NetworkChanged(day0); err != nil {
		t.Fatal(err)
	}
	if next := s.NextSearch(started, c); !next.Equal(started.Add(SearchFirst)) {
		t.Fatalf("never searched: %v", next)
	}
	every := policy.DefaultUpdateCheckHours * time.Hour
	if _, err := s.Searched(day0, true, c, none); err != nil {
		t.Fatal(err)
	}
	if err := s.NetworkChanged(day0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if next := s.NextSearch(started, c); !next.Equal(day0.Add(every - every/20)) {
		t.Fatalf("ended well, brought forward: %v", next)
	}
	failed := day0.Add(2 * time.Hour)
	if _, err := s.Searched(failed, false, c, none); err != nil {
		t.Fatal(err)
	}
	if err := s.NetworkChanged(failed.Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if next := s.NextSearch(started, c); !next.Equal(failed.Add(SearchAfterNetwork)) {
		t.Fatalf("within a minute of the failure: %v", next)
	}
	if err := s.NetworkChanged(failed.Add(5 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	if next := s.NextSearch(started, c); !next.Equal(failed.Add(SearchAfterNetwork)) {
		t.Fatalf("pushed back by a later change: %v", next)
	}
	if next := OpenState(path).NextSearch(started, c); !next.Equal(failed.Add(SearchAfterNetwork)) {
		t.Fatalf("not kept: %v", next)
	}
}

func TestNetworkRetryLeavesAFullMinute(t *testing.T) {
	s := OpenState(filepath.Join(t.TempDir(), "updates.json"))
	c := policy.Computer{UpdateCheckHours: &policy.Setting[int]{Value: 1}}
	if _, err := s.Searched(day0, true, c, func(time.Duration) time.Duration { return 0 }); err != nil {
		t.Fatal(err)
	}
	// A manual search failed just before the regular one was due.
	failed := day0.Add(time.Hour - 30*time.Second + time.Millisecond)
	if _, err := s.Searched(failed, false, c, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.NetworkChanged(failed.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if delay := s.NextSearch(day0, c).Sub(failed); delay < time.Minute || delay >= time.Minute+time.Second {
		t.Fatalf("retry after %v", delay)
	}
}

// The history names the islets it keeps a version seen or a replacement
// prepared for; unreadable, none.
func TestMentions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "islet-updates.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"seen":{"islet-aaaaaaa1":{"version":"2","firstUnix":1}},"pending":{"islet-aaaaaaa2":{"from":"1","version":"2"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := OpenState(path)
	if !s.Mentions("islet-aaaaaaa1") || !s.Mentions("islet-aaaaaaa2") || s.Mentions("islet-aaaaaaa3") {
		t.Fatal("mentions")
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if OpenState(path).Mentions("islet-aaaaaaa1") {
		t.Fatal("an unreadable history names an islet")
	}
}

func TestSharedSystemDownloadSchedule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "schedule")
	s := OpenState(path)
	c := policy.Computer{UpdateNoticeMinutes: &policy.Setting[int]{Value: 5}}
	if err := s.SetSystem(day0, "../invalid"); err == nil {
		t.Fatal("invalid version")
	}
	if err := s.SetSystem(day0, "2026.12.3"); err != nil {
		t.Fatal(err)
	}
	if got := currentPlan(t, s, day0, c); got.SystemOffer != "2026.12.3" || got.Decision != Ask || !got.DeferredUntil.Equal(day0.Add(time.Hour)) {
		t.Fatal(got)
	}
	offers := []Offer{{Environment: "islet-1", Version: "2"}}
	if got, err := s.Plan(day0, c, offers); err != nil || !got.DeferredUntil.Equal(day0.Add(5*time.Minute)) {
		t.Fatal(got, err)
	}
	until, err := s.Defer(day0, c)
	if err != nil {
		t.Fatal(err)
	}
	s = OpenState(path)
	if got, err := s.Plan(day0, c, nil); err != nil || got.Decision != Deferred || !got.DeferredUntil.Equal(until) {
		t.Fatal(got, err)
	}
	if err = s.DownloadNow(day0, c); err != nil {
		t.Fatal(err)
	}
	if got := currentPlan(t, s, day0, c); got.Decision != Download {
		t.Fatal(got)
	}
	if err = s.SetSystem(day0, ""); err != nil {
		t.Fatal(err)
	}
	if got := currentPlan(t, s, day0, c); got.Decision != None {
		t.Fatal(got)
	}
	if got, err := s.Plan(day0, c, offers); err != nil || got.Decision != Ask {
		t.Fatal(got, err)
	}
}

func currentPlan(t *testing.T, s *State, now time.Time, c policy.Computer) Plan {
	t.Helper()
	plan, err := s.Current(now, c)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestDownloadDeadlineSurvivesClockRollback(t *testing.T) {
	for _, kind := range []string{"notice", "deferral", "system"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "updates.json")
			s := OpenState(path)
			c := policy.Computer{}
			offers := []Offer{{Environment: "islet-1", Version: "2"}}
			if kind == "system" {
				if err := s.SetSystem(day0, "2026.12.3"); err != nil {
					t.Fatal(err)
				}
			} else if _, err := s.Plan(day0, c, offers); err != nil {
				t.Fatal(err)
			}
			end := day0.Add(time.Hour)
			if kind != "notice" {
				until, err := s.Defer(day0, c)
				if err != nil {
					t.Fatal(err)
				}
				end = until
			}
			if p := currentPlan(t, s, end, c); p.Decision != Download {
				t.Fatal(p)
			}
			s = OpenState(path)
			if p := currentPlan(t, s, day0, c); p.Decision != Download || p.Deferrable {
				t.Fatal(p)
			}
			if _, err := s.Defer(day0, c); !errors.Is(err, ErrNotDeferrable) {
				t.Fatalf("deferral after rollback: %v", err)
			}
		})
	}
}

func TestPartialSearchKeepsOnlyDateOfMissingOffer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	c := policy.Computer{}
	a := Offer{Environment: "islet-1", Version: "2"}
	b := Offer{Environment: "islet-2", Version: "2"}
	if _, err := s.Plan(day0, c, []Offer{a}); err != nil {
		t.Fatal(err)
	}
	now := day0.Add(2 * time.Hour)
	if p, err := s.Plan(now, c, []Offer{b}); err != nil || p.Decision != Ask || !p.DeferredUntil.Equal(now.Add(time.Hour)) {
		t.Fatal(p, err)
	}
	s = OpenState(path)
	if err := s.PrepareAutomaticRenewal(a.Environment, Prepared{From: "1", Version: "2", Renew: true}, now.Add(time.Hour), c); err == nil {
		t.Fatal("missing offer authorized")
	}
	if p, err := s.Plan(now, c, []Offer{a, b}); err != nil || p.Decision != Download || s.f.Seen[a.Environment].FirstUnix != day0.Unix() {
		t.Fatal(p, err)
	}
	if err := s.Updated(a.Environment); err != nil {
		t.Fatal(err)
	}
	if s.Mentions(a.Environment) {
		t.Fatal("applied offer retained")
	}
}

func TestDownloadDeadlineMustBeSavedBeforeDownload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	c := policy.Computer{}
	if _, err := s.Plan(day0, c, []Offer{{Environment: "islet-1", Version: "2"}}); err != nil {
		t.Fatal(err)
	}
	s.path = filepath.Join(path, "unwritable")
	if p, err := s.Current(day0.Add(time.Hour), c); err == nil || p.Decision == Download || s.f.DownloadNow {
		t.Fatal("download allowed without recording the deadline")
	}
	s.path = path
	if p := currentPlan(t, s, day0.Add(time.Hour), c); p.Decision != Download {
		t.Fatal("deadline not retried")
	}
	if p := currentPlan(t, OpenState(path), day0, c); p.Decision != Download {
		t.Fatal("retried decision not durable")
	}
}

// No UI timer observes the expiry while the session is down. Seeing the
// same offer on return must not create another notice or deferral.
func TestReturnAfterDownloadDeferral(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	c := policy.Computer{}
	offers := []Offer{{Environment: "islet-1", Version: "2"}}
	if _, err := s.Plan(day0, c, offers); err != nil {
		t.Fatal(err)
	}
	until, err := s.Defer(day0, c)
	if err != nil {
		t.Fatal(err)
	}
	returned := until.Add(time.Hour)
	s = OpenState(path)
	p, err := s.Plan(returned, c, offers)
	if err != nil || p.Decision != Download || p.Deferrable {
		t.Fatalf("new delay on return: %+v, %v", p, err)
	}
	if _, err := s.Defer(returned, c); !errors.Is(err, ErrNotDeferrable) {
		t.Fatalf("deferral renewed: %v", err)
	}
}

// The MDM asks for a search now: at once, across a restart, but never in
// the minute that follows a failure.
func TestSearchAsked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	c := policy.Computer{}
	none := func(time.Duration) time.Duration { return 0 }
	s := OpenState(path)
	if _, err := s.Searched(day0, true, c, none); err != nil {
		t.Fatal(err)
	}
	now := day0.Add(time.Hour)
	if err := s.SearchAsked(now); err != nil {
		t.Fatal(err)
	}
	if got := OpenState(path).NextSearch(day0, c); !got.Equal(now) {
		t.Fatalf("not at once: %v", got)
	}
	// Asked again while it runs: its end answers both.
	if err := s.SearchAsked(now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if next, err := s.Searched(now.Add(time.Minute), true, c, none); err != nil || !s.NextSearch(day0, c).Equal(next) || !next.After(now.Add(time.Hour)) {
		t.Fatalf("searched twice: %v %v", next, err)
	}
	now = now.Add(2 * time.Hour)
	if _, err := s.Searched(now, false, c, none); err != nil {
		t.Fatal(err)
	}
	if err := s.SearchAsked(now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := s.NextSearch(day0, c); got.Before(now.Add(SearchAfterNetwork)) || got.After(now.Add(SearchRetry)) {
		t.Fatalf("after a failure: %v", got)
	}
}
