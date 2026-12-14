package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"sync/atomic"

	"github.com/osixia/atoll/agent/internal/accounts"
	"github.com/osixia/atoll/agent/internal/logind"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// exitOtherAccount is the status osixia-atoll-agent ends with to be started
// again for the account of another person on the screen: not 0, for
// Restart=on-failure of its unit.
const exitOtherAccount = 75

// servedAccount is the Linux account whose session osixia-atoll-agent serves
// (ARCHITECTURE.md 6.2): in an added session, the one whose session is shown
// on the screen when it starts, by logind, looked up once: another account
// on the screen, the agent starts again for it. On our ISO, the account of
// the person, bound once she is chosen, without starting again
// (session_binding.go). Everything that depends on the account takes it
// from here.
type servedAccount struct {
	uid, gid int
	// name is the name of the account.
	name string
}

// lookupServedAccount reads the account uid from the system.
func lookupServedAccount(uid int) (servedAccount, error) {
	if uid < 1 {
		return servedAccount{}, fmt.Errorf("invalid session account %d", uid)
	}
	account, err := accounts.LookupId(strconv.Itoa(uid))
	if err != nil {
		return servedAccount{}, err
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return servedAccount{}, err
	}
	return servedAccount{uid: uid, gid: gid, name: account.Username}, nil
}

// uid32 is the uid of the account, as the system calls take it.
func (a servedAccount) uid32() uint32 { return uint32(a.uid) }

// boundAccount is the account served once known: at the start in an added
// session, once the person is chosen on our ISO.
type boundAccount struct{ v atomic.Pointer[servedAccount] }

func (b *boundAccount) set(a servedAccount) { b.v.Store(&a) }

func (b *boundAccount) get() (servedAccount, bool) {
	if a := b.v.Load(); a != nil {
		return *a, true
	}
	return servedAccount{}, false
}

// uid32 is the uid of the account, false before it is bound.
func (b *boundAccount) uid32() (uint32, bool) {
	a, ok := b.get()
	return a.uid32(), ok
}

// errNoAccount: ctx ended before an account could be served.
var errNoAccount = errors.New("no session on the screen")

// waitServedAccount waits for a session osixia-atoll-agent may serve on the
// screen (logind.Servable), as on the login screen, and reads its account.
func waitServedAccount(ctx context.Context, seat *logind.Seat) (servedAccount, error) {
	waiting := false
	for {
		uid, ok, err := seat.Active(ctx)
		if err != nil {
			return servedAccount{}, err
		}
		if ok {
			return lookupServedAccount(int(uid))
		}
		if !waiting {
			log.Print("waiting for the session of a person on the screen")
			waiting = true
		}
		if !seat.Wait(ctx) {
			if ctx.Err() != nil {
				return servedAccount{}, errNoAccount
			}
			return servedAccount{}, errors.New("logind lost")
		}
	}
}

// screen tells whether a process is in the session shown on the screen
// (logind.Seat).
type screen interface {
	Shows(ctx context.Context, pid int32, uid uint32) (bool, error)
}

// errNotOnScreen answers a session no longer on the screen; no one sees it.
const errNotOnScreen = "Cette session n’est plus à l’écran."

// withScreen refuses every request of a process outside the session shown
// on the screen (ARCHITECTURE.md 6.2): the Osixia Atoll session left in the
// background, while another account is on the screen, does nothing until it
// is back; its islets keep what they hold.
// peer is agentipc.PeerPID, the process that sent the request.
// account is the account served, none before it is bound.
func withScreen(s screen, account func() (uint32, bool), peer func(context.Context) (int32, bool), call func(context.Context, *agentv1.Request) *agentv1.Response) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, request *agentv1.Request) *agentv1.Response {
		pid, ok := peer(ctx)
		uid, bound := account()
		if !ok || !bound {
			return &agentv1.Response{Error: errNotOnScreen}
		}
		if shown, err := s.Shows(ctx, pid, uid); err != nil || !shown {
			return &agentv1.Response{Error: errNotOnScreen}
		}
		return call(ctx, request)
	}
}
