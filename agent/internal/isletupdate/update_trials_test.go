package isletupdate

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

// A renewal can be the only offer in the batch. Stopping the interface
// must not allow the disk to be replaced early or renew the deferral.
func TestUpdateTrialsDeferredRenewalAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	c := policy.Computer{}
	const id = "islet-1"
	if _, err := s.Plan(day0, c, []Offer{{Environment: id, Version: "2"}}); err != nil {
		t.Fatal(err)
	}
	until, err := s.Defer(day0, c)
	if err != nil {
		t.Fatal(err)
	}
	p := Prepared{From: "1", Version: "2", Renew: true, Keep: true}
	s = OpenState(path)
	if err := s.PrepareAutomaticRenewal(id, p, until.Add(-time.Second), c); err == nil {
		t.Fatal("renewal before the deadline")
	}
	if _, ok := OpenState(path).Prepared(id); ok {
		t.Fatal("early authorization persisted")
	}
	s = OpenState(path)
	if err := s.PrepareAutomaticRenewal(id, p, until, c); err != nil {
		t.Fatal(err)
	}
	if got, ok := OpenState(path).Prepared(id); !ok || !got.Keep || got.Version != "2" || !got.Renew {
		t.Fatalf("missing renewal at deadline: %+v", got)
	}
}

// A policy revoking a shared deferral takes effect while the interface
// is away. Restoring the previous policy cannot defer this batch again.
func TestUpdateTrialsRevokedSharedDeferral(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	c := policy.Computer{}
	if err := s.SetSystem(day0, "2026.12.3"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Plan(day0, c, []Offer{{Environment: "islet-1", Version: "2"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Defer(day0, c); err != nil {
		t.Fatal(err)
	}
	revoked := policy.Computer{UpdateDownloadDeferral: &policy.Setting[int]{Value: 0, Imposed: true}}
	now := day0.Add(time.Minute)
	if p := currentPlan(t, OpenState(path), now, revoked); p.Decision != Download || p.SystemOffer != "2026.12.3" {
		t.Fatal(p)
	}
	s = OpenState(path)
	if err := s.SetSystem(now, ""); err != nil {
		t.Fatal(err)
	}
	if p := currentPlan(t, OpenState(path), now, c); p.Decision != Download || p.Deferrable || p.SystemOffer != "" {
		t.Fatal(p)
	}
}

// A missing catalog is not authorization to renew an islet, even if the
// system download is due. A different version also needs its own offer.
func TestUpdateTrialsMissingRenewalDuringSystemDownload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	s := OpenState(path)
	c := policy.Computer{}
	if err := s.SetSystem(day0, "2026.12.3"); err != nil {
		t.Fatal(err)
	}
	const id = "islet-1"
	offer := Offer{Environment: id, Version: "2"}
	if _, err := s.Plan(day0, c, []Offer{offer}); err != nil {
		t.Fatal(err)
	}
	now := day0.Add(2 * time.Hour)
	if p, err := s.Plan(now, c, nil); err != nil || p.Decision != Download {
		t.Fatal(p, err)
	}
	s = OpenState(path)
	p := Prepared{From: "1", Version: "2", Renew: true}
	if err := s.PrepareAutomaticRenewal(id, p, now, c); err == nil {
		t.Fatal("inactive renewal authorized")
	}
	offer.Version = "3"
	if _, err := s.Plan(now, c, []Offer{offer}); err != nil {
		t.Fatal(err)
	}
	if err := s.PrepareAutomaticRenewal(id, p, now, c); err == nil {
		t.Fatal("superseded version authorized")
	}
	p.Version = "3"
	if err := s.PrepareAutomaticRenewal(id, p, now, c); err != nil {
		t.Fatal(err)
	}
}

// The first restoration can come well after the one-minute floor. A
// second interruption starts its own floor, independent of the first.
func TestUpdateTrialsRepeatedNetworkLoss(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	c := policy.Computer{}
	s := OpenState(path)
	start := day0.Add(-time.Hour)
	if _, err := s.Searched(day0, false, c, nil); err != nil {
		t.Fatal(err)
	}
	online := day0.Add(3 * time.Minute)
	if err := s.NetworkChanged(online); err != nil {
		t.Fatal(err)
	}
	s = OpenState(path)
	if next := s.NextSearch(start, c); !next.Equal(online) {
		t.Fatal(next)
	}
	failed := online.Add(2 * time.Second)
	if _, err := s.Searched(failed, false, c, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.NetworkChanged(failed.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	next := OpenState(path).NextSearch(start, c)
	if !next.Equal(failed.Add(time.Minute)) {
		t.Fatal(next)
	}
	planned, err := s.Searched(next, true, c, func(time.Duration) time.Duration { return 0 })
	if err != nil {
		t.Fatal(err)
	}
	s = OpenState(path)
	if err := s.NetworkChanged(next.Add(2 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := s.NextSearch(start, c); !got.Equal(planned) {
		t.Fatalf("network event after success: %v, want %v", got, planned)
	}
}
