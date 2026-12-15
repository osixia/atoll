package main

import (
	"context"
	"errors"
	"testing"
)

func TestParseDomainMemory(t *testing.T) {
	out := []byte(`Domain: 'osixia-atoll-netvm'
  balloon.current=524288
  balloon.maximum=524288
  balloon.rss=310000

Domain: 'osixia-atoll-islet-00000001'
  balloon.current=4194304
  balloon.maximum=4194304
  balloon.rss=4300000
`)
	domains, err := parseDomainMemory(out)
	if err != nil {
		t.Fatal(err)
	}
	want := []domainMemory{{"osixia-atoll-netvm", 524288, 310000}, {"osixia-atoll-islet-00000001", 4194304, 4300000}}
	if len(domains) != len(want) || domains[0] != want[0] || domains[1] != want[1] {
		t.Fatalf("got %+v", domains)
	}
	for _, bad := range []string{
		"Domain: 'osixia-atoll-netvm'\n  balloon.rss=1\n",
		"Domain: 'osixia-atoll-netvm'\n  balloon.maximum=-1\n",
		"Domain: osixia-atoll-netvm\n  balloon.maximum=1\n",
		"Domain: 'a'\nDomain: 'b'\n  balloon.maximum=1\n",
	} {
		if _, err := parseDomainMemory([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if domains, err := parseDomainMemory(nil); err != nil || len(domains) != 0 {
		t.Fatalf("empty: %v %v", domains, err)
	}
}

func TestCountedMemory(t *testing.T) {
	domains := []domainMemory{
		{"osixia-atoll-netvm", 512 << 10, 300 << 10},            // system VM: what it really uses
		{"osixia-atoll-portal", 2048 << 10, 0},                  // no rss read: what it was given
		{"osixia-atoll-islet-00000001", 4096 << 10, 5000 << 10}, // islet: what it was given
		{"osixia-atoll-islet-00000002", 8192 << 10, 100 << 10},  // in standby
		{"osixia-atoll-islet-00000003", 2048 << 10, 0},          // asking
	}
	got := counted(domains, map[string]bool{"osixia-atoll-islet-00000002": true}, "osixia-atoll-islet-00000003")
	if want := 300 + 2048 + 4096 + 100; got != want {
		t.Fatalf("counted %d MiB, want %d", got, want)
	}
	// Without its standby known, after a restart of osixia-atoll-agent, it counts
	// whole.
	if got := counted(domains, nil, "osixia-atoll-islet-00000003"); got != 300+2048+4096+8192 {
		t.Fatalf("counted %d MiB without standby", got)
	}
}

func TestFits(t *testing.T) {
	for _, c := range []struct {
		total, reserve, used, demand int
		want                         bool
	}{
		{16384, 2048, 4096, 10240, true},
		{16384, 2048, 4096, 10241, false},
		{16384, 8192, 4096, 4097, false},
		{4096, 2048, 2048, 1, false},
	} {
		if got := fits(c.total, c.reserve, c.used, c.demand); got != c.want {
			t.Errorf("fits(%+v) = %v", c, got)
		}
	}
}

func TestAdmit(t *testing.T) {
	first := domainMemory{name: "osixia-atoll-islet-00000001", givenKiB: 8192 << 10}
	standby := map[string]bool{}
	b := &memoryBudget{
		standby: func() map[string]bool { return standby },
		read: func(context.Context) ([]domainMemory, int, error) {
			return []domainMemory{first}, 16384, nil
		},
	}
	kept := reserveMiB
	t.Cleanup(func() { reserveMiB = kept })
	reserveMiB = func() int { return 2048 }
	if _, err := b.admit(context.Background(), "osixia-atoll-islet-00000002", 8192, errMemoryIslet); err == nil || err.Error() != errMemoryIslet {
		t.Fatalf("admitted beyond the budget: %v", err)
	}
	// Standby may have reclaimed too little. Without a reading keep
	// counting the full allocation, even for the portal.
	standby[first.name] = true
	for _, rss := range []uint64{0, (6144 << 10) + 1} {
		first.rssKiB = rss
		if release, err := b.admit(context.Background(), "osixia-atoll-portal", 8192, errMemoryPortal); err == nil {
			release()
			t.Errorf("admitted portal with %d KiB still resident", rss)
		}
	}
	// Resuming the same islet replaces its resident memory in the budget.
	release, err := b.admit(context.Background(), first.name, 8192, errMemoryIslet)
	if err != nil {
		t.Fatal(err)
	}
	release()
	first.rssKiB = 6144 << 10
	release, err = b.admit(context.Background(), "osixia-atoll-islet-00000002", 8192, errMemoryIslet)
	if err != nil {
		t.Fatal(err)
	}
	// Held until the start is done.
	if b.mu.TryLock() {
		t.Fatal("budget not held until release")
	}
	release()
	// A larger reserve refuses.
	reserveMiB = func() int { return 8192 + 1 }
	if _, err := b.admit(context.Background(), "osixia-atoll-islet-00000002", 8192, errMemoryIslet); err == nil {
		t.Fatal("admitted within the reserve")
	}
	// A state that cannot be read refuses.
	reserveMiB = func() int { return 2048 }
	b.read = func(context.Context) ([]domainMemory, int, error) { return nil, 0, errors.New("libvirt") }
	if _, err := b.admit(context.Background(), "osixia-atoll-portal", 2048, errMemoryPortal); err == nil || err.Error() != errMemoryUnread {
		t.Fatalf("admitted with an unknown state, or refused for lack of memory: %v", err)
	}
	if !b.mu.TryLock() {
		t.Fatal("budget held after a refusal")
	}
	b.mu.Unlock()
}

func TestAdmitIsletSeparated(t *testing.T) {
	other := domainMemory{name: "osixia-atoll-islet-00000002", givenKiB: 1024 << 10}
	stranger := domainMemory{name: "osixia-atoll-islet-00000003", givenKiB: 1024 << 10}
	standby := map[string]bool{}
	together := true
	m := &managedIslets{
		domains: map[string]*managedIslet{
			"islet-00000001": {owner: "lucie"}, "islet-00000002": {owner: "lucie"}, "islet-00000003": {owner: "paul"},
		},
		cohabit: func(a, b string) bool { return together },
	}
	m.budget = &memoryBudget{
		standby: func() map[string]bool { return standby },
		read: func(context.Context) ([]domainMemory, int, error) {
			return []domainMemory{other, stranger}, 16384, nil
		},
	}
	resume := func() error {
		release, err := m.admitIslet(context.Background(), "islet-00000001", m.domains["islet-00000001"], "resume", false, errMemoryIslet)
		if err == nil {
			release()
		}
		return err
	}
	if err := resume(); err != nil {
		t.Fatalf("refused beside an islet it may stay open with: %v", err)
	}
	together = false
	if err := resume(); err == nil || err.Error() != errApart {
		t.Fatalf("resumed beside a separated archipelago in memory: %v", err)
	}
	if !m.budget.mu.TryLock() {
		t.Fatal("budget held after a refusal")
	}
	m.budget.mu.Unlock()
	// In standby, it no longer keeps the other from opening; an islet of
	// another person is not of these archipelagos.
	standby[other.name] = true
	if err := resume(); err != nil {
		t.Fatalf("refused beside an islet in standby: %v", err)
	}
}
