package main

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// A change of policy alone must cut the relay even if the personal
// archipelagos and the clipboard settings never change.
func TestClipboardArchipelagoPolicyTransition(t *testing.T) {
	for _, phase := range []string{"prepared", "sending", "delivered"} {
		t.Run(phase, func(t *testing.T) {
			store, err := policystore.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			islands := openArchipelagos(testFiles(t, filepath.Join(t.TempDir(), "archipelagos.pb")))
			islands.applied = func() policy.Policy { return store.Effective("1000") }
			islands.names = func() func(string) policy.Named { return func(id string) policy.Named { return policy.Named{Key: id} } }
			s, guest := clipTest(t)
			s.applied = islands.applied
			s.cohabit = islands.cohabit
			if err := s.setRules(&agentv1.FileSending{Enabled: true}); err != nil {
				t.Fatal(err)
			}
			call := withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, s.recheck)
			set := func(doc string) {
				t.Helper()
				r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_POLICY, Policy: []byte(doc)})
				if r.Error != "" {
					t.Fatal(r.Error)
				}
			}
			offer := clipPrepare(t, s)
			dial := s.dial
			var pending chan error
			var peer *net.UnixConn
			switch phase {
			case "sending":
				entered := make(chan struct{})
				pending = make(chan error, 1)
				s.dial = func(ctx context.Context, _ string) (*net.UnixConn, error) {
					close(entered)
					<-ctx.Done()
					return nil, ctx.Err()
				}
				go func() { pending <- s.send(t.Context(), offer) }()
				select {
				case <-entered:
				case err := <-pending:
					t.Fatalf("send ended before connection: %v", err)
				case <-time.After(3 * time.Second):
					t.Fatal("destination not contacted")
				}
			case "delivered":
				if err := s.send(t.Context(), offer); err != nil {
					t.Fatal(err)
				}
				guest.mu.Lock()
				peer = guest.peers[len(guest.peers)-1]
				guest.mu.Unlock()
			}
			set(`{"archipelagos":{"bureau":{"name":"Bureau","cohabitation":"stop","islets":[{"key":"travail"}]}}}`)
			if islands.cohabit(offer.Source, offer.Destination) {
				t.Fatal("policy did not separate the islets")
			}
			if pending != nil {
				select {
				case err := <-pending:
					if err == nil {
						t.Fatal("write succeeded")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("policy did not interrupt the connection")
				}
			}
			if peer != nil {
				if err := peer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("destination did not see the relay close: %v", err)
				}
			}
			s.dial = dial
			// Lifting the restriction must not bring an old offer back.
			set("{}")
			if !islands.cohabit(offer.Source, offer.Destination) {
				t.Fatal("restriction not lifted")
			}
			if err := s.send(t.Context(), offer); err == nil {
				t.Fatal("old offer usable after separation")
			}
		})
	}
}

// A long poll may end by timeout without a state notification. Run the
// added-session pipeline with two real person records and a simulated seat.
func TestAddedSessionWatchExpiresOffScreen(t *testing.T) {
	p, err := openPersons(filepath.Join(t.TempDir(), "persons.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ServeAccount(1000); err != nil {
		t.Fatal(err)
	}
	first, _, err := p.AccountPerson()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ServeAccount(1001); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		seat := &fakeScreen{}
		changes := newChanges()
		calls := 0
		session := withAccountPerson(func(context.Context, *agentv1.Request) *agentv1.Response {
			calls++
			return &agentv1.Response{PolicyRevision: p.Current()}
		}, p, nil)
		call := withWatch(withScreen(seat, fixedAccount(1001), func(context.Context) (int32, bool) { return 42, true }, session), changes)
		snapshot := func() *agentv1.Response {
			return call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
		}
		if r := snapshot(); r.Error != errNotOnScreen || calls != 0 || p.Current() != "" {
			t.Fatal("a background request created a person")
		}
		seat.shown = true
		current := snapshot()
		if current.Error != "" || current.PolicyRevision == first || current.PolicyRevision == "" {
			t.Fatal("wrong person")
		}
		done := make(chan *agentv1.Response, 1)
		go func() {
			done <- call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_WATCH, Instance: current.Instance, Revision: current.Revision})
		}()
		synctest.Wait()
		changes.mu.Lock()
		if changes.waiting != 1 {
			changes.mu.Unlock()
			t.Fatal("watch was not pending")
		}
		seat.shown = false
		changes.mu.Unlock()
		time.Sleep(watchLimit)
		r := <-done
		if r.Error != errNotOnScreen || r.PolicyRevision != "" || calls != 1 {
			t.Fatal("background session received a snapshot on timeout")
		}
		seat.shown = true
		if r := snapshot(); r.Error != "" || r.PolicyRevision != current.PolicyRevision || calls != 2 {
			t.Fatal("returning session lost its own state")
		}
	})
}
