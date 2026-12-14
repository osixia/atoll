package vpn

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestRetryDelayGrowsUpToAMinute(t *testing.T) {
	for tries, want := range []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute} {
		if got := retryDelay(tries); got != want {
			t.Fatalf("after %d tries, %v, want %v", tries, got, want)
		}
	}
	if retryDelay(1000) != time.Minute {
		t.Fatal("no ceiling")
	}
}

// A tunnel down tries again later and later, stays failed meanwhile, says
// why from what the computer knows, and tries again at once on another
// network (ARCHITECTURE.md 9.3).
func TestTunnelDownTriesAgain(t *testing.T) {
	vm := &fakeVM{handshakes: map[string]int64{}}
	resolves, found := 0, true
	diagnosis := ""
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: &fakeFirewall{},
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			resolves++
			if !found {
				return nil, errors.New("no such host")
			}
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		},
		Diagnose: func() string { return diagnosis }}
	v := testVPN()
	v.Id = "010203040506"
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	vpns := []*agentv1.Vpn{v}
	ctx := context.Background()
	if err := l.Apply(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if v.Link != "connecting" || resolves != 1 {
		t.Fatalf("link %s after %d resolutions", v.Link, resolves)
	}
	// No handshake for 20 s: failed, the server not answering.
	l.since[v.Id] = time.Now().Add(-21 * time.Second)
	if err := l.Refresh(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if v.Link != "failed" || v.Failure != "Le serveur ne répond pas." || resolves != 1 {
		t.Fatalf("link %s (%q) after %d resolutions", v.Link, v.Failure, resolves)
	}
	// Tried again after 10 s, then 20 s: failed all along.
	for i, wait := range []time.Duration{10 * time.Second, 20 * time.Second} {
		l.lastTry[v.Id] = time.Now().Add(-wait + time.Second)
		if err := l.Refresh(ctx, vpns); err != nil {
			t.Fatal(err)
		}
		if resolves != 1+i {
			t.Fatalf("tried again before %v", wait)
		}
		l.lastTry[v.Id] = time.Now().Add(-wait)
		if err := l.Refresh(ctx, vpns); err != nil {
			t.Fatal(err)
		}
		if resolves != 2+i || v.Link != "failed" {
			t.Fatalf("after %v: %d resolutions, link %s", wait, resolves, v.Link)
		}
	}
	// The name of the server not found, then a network that says why.
	found = false
	l.lastTry[v.Id] = time.Now().Add(-time.Minute)
	if err := l.Refresh(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if v.Failure != "Le nom du serveur n’a pas été trouvé." {
		t.Fatalf("failure %q", v.Failure)
	}
	diagnosis = "Le réseau demande de se connecter sur sa page."
	if err := l.Refresh(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if v.Failure != diagnosis {
		t.Fatalf("failure %q", v.Failure)
	}
	// Another network: connecting again, tried at once, the delay from the
	// start again.
	found, diagnosis = true, ""
	l.Retry()
	before := resolves
	if err := l.Refresh(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if resolves != before+1 || v.Link != "connecting" || v.Failure != "" || l.tries[v.Id] != 1 {
		t.Fatalf("after another network: %d resolutions, link %s (%q), %d tries", resolves-before, v.Link, v.Failure, l.tries[v.Id])
	}
	// Up: nothing more is tried.
	vm.handshakes[v.Id] = time.Now().Unix()
	l.lastTry[v.Id] = time.Time{}
	before = resolves
	if err := l.Refresh(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if v.Link != "on" || resolves != before || l.tries[v.Id] != 0 {
		t.Fatalf("up: link %s, %d resolutions, %d tries", v.Link, resolves-before, l.tries[v.Id])
	}
}

// A server whose name is not found when the tunnel is prepared is said so,
// and prepared again later and later.
func TestUnresolvedServerPreparedAgain(t *testing.T) {
	l := &Linux{Environments: []string{"debian"}, VM: &fakeVM{handshakes: map[string]int64{}}, Firewall: &fakeFirewall{},
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return nil, errors.New("no such host")
		}}
	v := testVPN()
	v.Id = "010203040506"
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	vpns := []*agentv1.Vpn{v}
	ctx := context.Background()
	if err := l.Apply(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if v.Link != "failed" || v.Failure != "Le nom du serveur n’a pas été trouvé." {
		t.Fatalf("link %s (%q)", v.Link, v.Failure)
	}
	if err := l.Refresh(ctx, vpns); err != nil {
		t.Fatalf("prepared again at once: %v", err)
	}
	l.lastTry[v.Id] = time.Now().Add(-10 * time.Second)
	if err := l.Refresh(ctx, vpns); !errors.Is(err, errNeedsApply) {
		t.Fatalf("not prepared again after 10 s: %v", err)
	}
	if err := l.Apply(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	l.lastTry[v.Id] = time.Now().Add(-19 * time.Second)
	if err := l.Refresh(ctx, vpns); err != nil {
		t.Fatalf("prepared again before 20 s: %v", err)
	}
}

// The network changed: the tunnels try again at the next refresh, without
// waiting for its tick.
func TestNetworkChangedRetries(t *testing.T) {
	refreshPeriod = time.Hour
	t.Cleanup(func() { refreshPeriod = 5 * time.Second })
	d := &fakeDriver{}
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian"}, d)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- s.Run(ctx) }()
	s.NetworkChanged()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		retries := d.retries
		s.mu.Unlock()
		if retries == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d tries again", retries)
		}
	}
	// A mere wake, as another way, tries nothing again.
	s.Wake()
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if d.retries != 1 {
		t.Fatalf("%d tries again", d.retries)
	}
}
