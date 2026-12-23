package main

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/osixia/atoll/agent/internal/admin"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The key of the administrator in the session (ARCHITECTURE.md 12.10, « Clé
// de sécurité de l’administrateur »): registering and removing one, and the
// gestures of the administrator code that ask it, the administrator mode and
// the recovery of the computer locked. Each is asked first by the code
// alone; right, the answer says the key is what is missing, then the gesture
// is asked again with both, checked as ever. Nothing is kept in between.

// adminKeyGestures lets a gesture under way be given up, and says when the
// key of the person takes the place of that of the administrator.
type adminKeyGestures struct {
	// changed tells that the state did; nil tells nobody.
	changed func()

	mu sync.Mutex
	// cancels end the proofs and registrations under way.
	cancels map[*context.CancelFunc]struct{}
	// givenUp counts the gestures given up: a request that came before one
	// asks no key any more.
	givenUp uint64
	person  bool
}

// adminKeyRequest follows a request that may ask a key of the
// administrator, in its context: asked, once a key was asked, the
// administrator code right before, until it proved; givenUp, that of
// adminKeyGestures when the request came.
type adminKeyRequest struct {
	asked   atomic.Bool
	givenUp uint64
}

type adminKeyRequestKey struct{}

func adminKeyRequestOf(ctx context.Context) *adminKeyRequest {
	r, _ := ctx.Value(adminKeyRequestKey{}).(*adminKeyRequest)
	return r
}

// askedAdminKey notes in the request of ctx whether a key is what is missing.
func askedAdminKey(ctx context.Context, asked bool) {
	if r := adminKeyRequestOf(ctx); r != nil {
		r.asked.Store(asked)
	}
}

// during is ctx for a proof or a registration, ended when it is given up, at
// once when it was since the request came; the function ends it.
func (g *adminKeyGestures) during(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	g.mu.Lock()
	defer g.mu.Unlock()
	if r := adminKeyRequestOf(ctx); r != nil && r.givenUp != g.givenUp {
		cancel()
	}
	if g.cancels == nil {
		g.cancels = map[*context.CancelFunc]struct{}{}
	}
	g.cancels[&cancel] = struct{}{}
	return ctx, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		delete(g.cancels, &cancel)
		cancel()
	}
}

func (g *adminKeyGestures) giveUp() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.givenUp++
	for cancel := range g.cancels {
		(*cancel)()
	}
}

// forPerson says whether the key of the person is waited for now.
func (g *adminKeyGestures) forPerson(on bool) {
	g.mu.Lock()
	g.person = on
	g.mu.Unlock()
	if g.changed != nil {
		g.changed()
	}
}

func (g *adminKeyGestures) state() (givenUp uint64, person bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.givenUp, g.person
}

// withAdminKeyGestures says, with an error, that the administrator code was
// right and the key is what is missing or failed: the screen then asks the
// key alone. It gives up the gesture under way (ACTION_CANCEL_ADMIN_KEY).
// Outside the lock of the computer, whose recovery asks a key too.
func withAdminKeyGestures(call func(context.Context, *agentv1.Request) *agentv1.Response, v *vaults) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action == agentv1.Action_ACTION_CANCEL_ADMIN_KEY {
			v.keyGestures.giveUp()
		}
		asked := &adminKeyRequest{}
		asked.givenUp, _ = v.keyGestures.state()
		response := call(context.WithValue(ctx, adminKeyRequestKey{}, asked), r)
		response.AdminKeyNeeded = response.Error != "" && asked.asked.Load()
		if response.Admin != nil {
			response.Admin.KeyOffered = v.adminKeyOffered()
			if _, person := v.keyGestures.state(); person {
				response.Admin.KeyWait = agentv1.AdminKeyWait_ADMIN_KEY_WAIT_PERSON
			}
		}
		return response
	}
}

// withAdminKeys registers and removes the security keys of the administrator
// (ACTION_ADD_ADMIN_KEY, ACTION_REMOVE_ADMIN_KEY), around withAdmin, which
// gives the state of the mode in the response; register makes one on the key
// plugged in, none of those known (vaults.registerAdminKey).
func withAdminKeys(call func(context.Context, *agentv1.Request) *agentv1.Response, a *admin.Admin, register func(ctx context.Context, pin string, known []admin.SecurityKey) (admin.SecurityKey, error)) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var err error
		switch r.Action {
		case agentv1.Action_ACTION_ADD_ADMIN_KEY:
			if err = a.CheckGeneration(); err == nil {
				err = a.AddKey(r.AdminCode, func() (admin.SecurityKey, error) {
					return register(ctx, adminKeyPIN(r), a.SecurityKeys())
				})
			}
		case agentv1.Action_ACTION_REMOVE_ADMIN_KEY:
			if err = a.CheckGeneration(); err == nil {
				err = a.RemoveKey(r.Id)
			}
		default:
			return call(ctx, r)
		}
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
}
