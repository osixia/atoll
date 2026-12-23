package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// withdrawn is a computer whose policies and islets are real, libvirt left
// out: closing and erasing are told, in their order.
type withdrawnComputer struct {
	*withdrawals
	islets   *islets
	policies *policystore.Store
	private  ed25519.PrivateKey
	isOpen   bool
	done     []string
	fail     error
}

func newWithdrawnComputer(t *testing.T) *withdrawnComputer {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(nil)
	s, _, _ := testIslets(t, true)
	policies, err := policystore.Open(filepath.Join(t.TempDir(), "policies"))
	if err != nil {
		t.Fatal(err)
	}
	c := &withdrawnComputer{withdrawals: newWithdrawals(), islets: s, policies: policies, private: private, isOpen: true}
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	s.applied = func() policy.Policy { return policies.Effective(s.person()) }
	s.allowed = func() bool { return !s.applied().IsletChangesRefused() }
	c.trusted, c.person, c.policy = s.trusted, func() string { return s.person() }, policies.Effective
	c.open = func() bool { return c.isOpen }
	c.work = newStationLock(nil, nil, nil).beginWork
	c.changed = func() {}
	c.close = func(_ context.Context, id string) error { c.done = append(c.done, "close "+id); return nil }
	s.removeManaged = func(_ context.Context, e envlist.Entry) error {
		c.done = append(c.done, "files "+e.ID)
		return c.fail
	}
	c.erase = s.removeWithdrawn
	policies.OnPresenceLifted(recordLifted(s.trusted, c.wake))
	return c
}

func (c *withdrawnComputer) set(t *testing.T, p policy.Policy) {
	t.Helper()
	if _, err := c.policies.SetConfirmed(c.islets.person(), p); err != nil {
		t.Fatal(err)
	}
}

// add adds the islet, for the instance when named, with a VM.
func (c *withdrawnComputer) add(t *testing.T, instance string, uid int) string {
	t.Helper()
	id, err := c.islets.add(context.Background(), testManifest, isletfile.Sign(testManifest, c.private), instance)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.trusted.BindDomain(id, c.islets.person(), "aaaaaaaa-bbbb-cccc-dddd-0000000"+strconv.Itoa(uid), uid); err != nil {
		t.Fatal(err)
	}
	return id
}

func (c *withdrawnComputer) here(id string) bool { _, ok := c.trusted.Index(id); return ok }

func imposed(closed bool, keys ...string) policy.Policy {
	p := policy.Policy{Islets: map[string]policy.Islet{}}
	for _, k := range keys {
		p.Islets[k] = policy.Islet{Image: "osixia/internet", Installed: &policy.Setting[bool]{Value: true, Imposed: true}}
	}
	if closed {
		p.IsletChanges = &policy.Setting[policy.Permission]{Value: false, Imposed: true}
	}
	return p
}

// Only imposed islets: one no longer imposed is closed, then erased, with
// nobody asked, and its person told by whom; the others stay.
func TestIsletWithdrawn(t *testing.T) {
	c := newWithdrawnComputer(t)
	ctx := context.Background()
	c.set(t, imposed(false, "travail", "web"))
	own := c.add(t, "", 64001)
	c.set(t, imposed(true, "travail", "web"))
	gone, kept := c.add(t, "travail", 64002), c.add(t, "web", 64003)
	if _, by := withdrawalsOf(c.trusted, "p1"); !slices.Equal(by, []string{gone, kept}) {
		t.Fatalf("by the policy: %v", by)
	}
	c.set(t, imposed(true, "web"))
	select {
	case <-c.woken:
	default:
		t.Fatal("not woken")
	}
	if !c.trusted.Withdrawing(gone) || !c.pass(ctx) {
		t.Fatal("not withdrawn")
	}
	if c.here(gone) || !c.here(kept) || !c.here(own) || !slices.Equal(c.done, []string{"close " + gone, "files " + gone}) {
		t.Fatalf("done %v", c.done)
	}
	told, _ := withdrawalsOf(c.trusted, "p1")
	if len(told) != 1 || told[0].Environment != gone || !told[0].Removed || told[0].Organization {
		t.Fatalf("told %v", told)
	}
	if other, _ := withdrawalsOf(c.trusted, "p2"); len(other) != 0 {
		t.Fatal("another person told")
	}
	if err := c.trusted.WithdrawnSeen(gone, "p2"); err != nil || len(c.trusted.Withdrawn("p1")) != 1 {
		t.Fatal("seen by another person", err)
	}
	if err := c.trusted.WithdrawnSeen(gone, "p1"); err != nil || len(c.trusted.Withdrawn("p1")) != 0 {
		t.Fatal("still told", err)
	}
}

// Nothing is erased, whatever the policy that comes.
func TestIsletNotWithdrawn(t *testing.T) {
	refused := imposed(true, "travail")
	refused.Islets["travail"] = policy.Islet{Image: "osixia/internet", Installed: &policy.Setting[bool]{Value: false, Imposed: true}}
	image := imposed(true, "travail")
	image.Islets["travail"] = policy.Islet{Image: "osixia/debian", Tag: "13", Installed: &policy.Setting[bool]{Value: true, Imposed: true}, Name: &policy.Setting[string]{Value: "Bureau"}}
	for name, changes := range map[string][]policy.Policy{
		"she may add and remove islets":           {imposed(false)},
		"closed once it is hers":                  {imposed(false), imposed(true)},
		"another image and name for the same key": {image},
		"refused":                          {refused},
		"the same again":                   {imposed(true, "travail")},
		"another imposed, then not":        {imposed(true, "travail", "web"), imposed(true, "travail")},
		"no longer imposed, then so again": {imposed(true), imposed(true, "travail")},
		"no longer imposed, then opened":   {imposed(true), imposed(false)},
	} {
		t.Run(name, func(t *testing.T) {
			c := newWithdrawnComputer(t)
			c.set(t, imposed(true, "travail"))
			id := c.add(t, "travail", 64001)
			for _, p := range changes {
				c.set(t, p)
			}
			if !c.pass(context.Background()) || !c.here(id) || c.trusted.Withdrawing(id) || len(c.done) != 0 {
				t.Fatalf("done %v", c.done)
			}
		})
	}
}

// Never an islet its person added, even imposed since; an archipelago fixed
// then opened again, which imposes it then no longer, leaves it.
func TestAddedIsletNeverWithdrawn(t *testing.T) {
	c := newWithdrawnComputer(t)
	id := c.add(t, "", 64001)
	key := c.trusted.Instances("p1")[id]
	fixed := imposed(true, key)
	fixed.Archipelagos = map[string]policy.Archipelago{"travail": {Name: "Travail", Cohabitation: policy.CohabitationNone, Islets: []policy.IsletRef{{Key: key, Image: "osixia/internet"}}}}
	c.set(t, fixed)
	c.set(t, imposed(true))
	if !c.pass(context.Background()) || !c.here(id) || c.trusted.Withdrawing(id) {
		t.Fatal("an islet of the person withdrawn")
	}
}

// One made again from an export may hold the work of the person: imposed
// too, it is not taken for one the policy alone brought.
func TestRestoredIsletNeverWithdrawn(t *testing.T) {
	c := newWithdrawnComputer(t)
	m, err := isletfile.ParseManifest(testManifest)
	if err != nil {
		t.Fatal(err)
	}
	p := imposed(true, "travail")
	entry := p.Islets["travail"]
	entry.InitialImage = m.Disk.SHA256
	p.Islets["travail"] = entry
	c.set(t, p)
	id := c.add(t, "travail", 64001)
	c.set(t, imposed(true))
	if !c.pass(context.Background()) || !c.here(id) || c.trusted.Withdrawing(id) {
		t.Fatal("an islet made again from an export withdrawn")
	}
}

// A policy that erases islets needs the administrator to have been told.
func TestWithdrawalConfirmed(t *testing.T) {
	c := newWithdrawnComputer(t)
	c.set(t, imposed(true, "travail"))
	id := c.add(t, "travail", 64001)
	if _, err := c.policies.Set("p1", imposed(true)); !errors.Is(err, errWithdrawalUnconfirmed) {
		t.Fatalf("not refused: %v", err)
	}
	if c.trusted.Withdrawing(id) || !c.policies.Effective("p1").RequiresKey("travail") {
		t.Fatal("something changed")
	}
	// Nothing to erase, nothing to confirm.
	if _, err := c.policies.Set("p1", imposed(false)); err != nil {
		t.Fatal(err)
	}
}

// The space closed, or another person there, it waits, never opening; a
// failure leaves it to erase, taken up again.
func TestWithdrawalWaits(t *testing.T) {
	c := newWithdrawnComputer(t)
	ctx := context.Background()
	c.set(t, imposed(true, "travail"))
	id := c.add(t, "travail", 64001)
	c.set(t, imposed(true))
	c.isOpen = false
	if !c.pass(ctx) || !c.here(id) || len(c.done) != 0 {
		t.Fatal("erased, the space closed")
	}
	c.isOpen = true
	c.islets.person = func() string { return "p2" }
	if !c.pass(ctx) || len(c.done) != 0 || c.islets.removeWithdrawn(ctx, id) == nil {
		t.Fatal("erased for another person")
	}
	c.islets.person = func() string { return "p1" }
	c.fail = errors.New("libvirt unavailable")
	if c.pass(ctx) || !c.here(id) || !c.trusted.Withdrawing(id) || len(c.trusted.Withdrawn("p1")) != 0 {
		t.Fatal("a failure taken for done")
	}
	m := &managedIslets{}
	if err := m.register(id + "=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee1=p1"); err != nil {
		t.Fatal(err)
	}
	call := withManagedIslets(nil, m, c.trusted, c.person, func() bool { return true }, newStationLock(nil, nil, nil), managedUSBAccess{}, c.islets.applied, nil)
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_START, Environment: id}); r.Error != errIsletWithdrawn.Error() {
		t.Fatalf("started: %q", r.Error)
	}
	c.fail = nil
	if !c.pass(ctx) || c.here(id) {
		t.Fatal("not taken up again")
	}
}

// Written before the policy, a mark a cut left without it erases nothing.
func TestWithdrawalOfUnwrittenPolicy(t *testing.T) {
	c := newWithdrawnComputer(t)
	c.set(t, imposed(true, "travail"))
	id := c.add(t, "travail", 64001)
	if _, err := c.trusted.Lift("p1", envlist.ByOrganization, []string{id}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.islets.removeWithdrawn(context.Background(), id); !errors.Is(err, errWithdrawalOff) {
		t.Fatalf("erased: %v", err)
	}
	if !c.here(id) || c.trusted.Withdrawing(id) || len(c.done) != 0 {
		t.Fatal("the mark acted on")
	}
	// Still brought by the policy: lifted for good, it leaves.
	c.set(t, imposed(true))
	if !c.pass(context.Background()) || c.here(id) {
		t.Fatal("not withdrawn")
	}
}

// Marked and wakened from the policy, one pass runs; a failure is tried
// again by itself, and the end of the agent ends it.
func TestWithdrawalsRun(t *testing.T) {
	withdrawalRetry = time.Millisecond
	defer func() { withdrawalRetry = 15 * time.Second }()
	c := newWithdrawnComputer(t)
	c.set(t, imposed(true, "travail"))
	id := c.add(t, "travail", 64001)
	var mu sync.Mutex
	tries := 0
	c.islets.removeManaged = func(context.Context, envlist.Entry) error {
		mu.Lock()
		defer mu.Unlock()
		if tries++; tries < 3 {
			return errors.New("libvirt unavailable")
		}
		return nil
	}
	c.close = func(context.Context, string) error { return nil }
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { c.run(ctx); close(ended) }()
	c.set(t, imposed(true))
	for end := time.Now().Add(5 * time.Second); c.here(id); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not erased")
		}
	}
	cancel()
	<-ended
}

// Open, the islet is asked to stop cleanly, then cut at the end of its
// time; locked, it is left as it is.
func TestCloseWithdrawn(t *testing.T) {
	closePoll = time.Millisecond
	defer func() { closePoll = 500 * time.Millisecond }()
	state := "1"
	var commands []string
	m := &managedIslets{domain: func(context.Context, string, string) (func(context.Context, string) ([]byte, error), error) {
		return func(_ context.Context, command string) ([]byte, error) {
			if command != "domstats" {
				commands = append(commands, command)
			}
			if command == "destroy" {
				state = "5"
			}
			return []byte("state.state=" + state + "\n"), nil
		}, nil
	}}
	if err := m.register("islet-00000001=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee1=p1"); err != nil {
		t.Fatal(err)
	}
	m.registered("islet-00000001").ready.Store(true)
	l := newStationLock(nil, nil, nil)
	l.phase = agentv1.StationLock_PHASE_LOCKED
	if err := m.closeWithdrawn(context.Background(), l, "islet-00000001", time.Minute); !errors.Is(err, errStationLocked) || len(commands) != 0 {
		t.Fatalf("locked: %v, %v", err, commands)
	}
	l.phase = agentv1.StationLock_PHASE_UNSPECIFIED
	if err := m.closeWithdrawn(context.Background(), l, "islet-00000001", 20*time.Millisecond); err != nil || !slices.Equal(commands, []string{"shutdown", "destroy"}) {
		t.Fatalf("%v, %v", err, commands)
	}
}
