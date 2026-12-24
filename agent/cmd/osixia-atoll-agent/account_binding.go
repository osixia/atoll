package main

import (
	"context"
	"errors"
	"log"
	"sync"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// accountBinding binds, on our ISO, the account osixia-atoll-agent serves
// once the person is known, without starting again (ARCHITECTURE.md 6.2):
// at the start when there is one person or a ticket, else when the start
// window chooses her. Once only: another person needs a new start, as
// persons.Choose already holds; but an organization file taken at the
// welcome screen of a new computer, before anything of anyone is served,
// whose people replace the person of the account (afterOrganizationFile).
// Every request of both sockets is served under mu read, the binding under
// mu write: no request sees half an account.
type accountBinding struct {
	mu      sync.RWMutex
	account boundAccount
	// bind gives a to everything that serves the account; unbind takes
	// back what bind started for a that another binding does not replace.
	bind   func(servedAccount) error
	unbind func(servedAccount)
	// lookup is the account of a person, an error when she has none ready.
	lookup func(person string) (servedAccount, error)
}

var (
	errAccountBound    = errors.New("account already bound")
	errAccountNotReady = "Cette personne ne peut pas être ouverte sur cet ordinateur pour le moment. Redémarrez-le."
)

// bindTo binds a, unless an account is bound already: the same is nothing
// more, another is refused.
func (b *accountBinding) bindTo(a servedAccount) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if bound, ok := b.account.get(); ok {
		if bound == a {
			return nil
		}
		return errAccountBound
	}
	if err := b.bind(a); err != nil {
		return err
	}
	b.account.set(a)
	log.Printf("osixia-atoll-agent serves the account %d of the person chosen", a.uid)
	return nil
}

// serve serves call under the read lock of the binding.
func (b *accountBinding) serve(call func(context.Context, *agentv1.Request) *agentv1.Response) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		b.mu.RLock()
		defer b.mu.RUnlock()
		return call(ctx, r)
	}
}

// choose binds the account of the person the start window chooses, before
// the choice: what the choice opens is hers from the first moment. Outside
// serve, the binding waiting for no request.
func (b *accountBinding) choose(call func(context.Context, *agentv1.Request) *agentv1.Response) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action == agentv1.Action_ACTION_CHOOSE_PERSON {
			if _, bound := b.account.get(); !bound {
				a, err := b.lookup(r.PersonId)
				if errors.Is(err, errPersonUnknown) {
					return &agentv1.Response{Error: errPersonUnknown.Error()}
				}
				if err == nil {
					err = b.bindTo(a)
				}
				if err != nil {
					log.Printf("account of the person chosen: %v", err)
					return &agentv1.Response{Error: errAccountNotReady}
				}
			}
		}
		return call(ctx, r)
	}
}

// afterOrganizationFile follows an organization file taken at the welcome
// screen of a new computer, which may change its people
// (useOrganizationFile): the account served is that of the person of this
// start, as at a start. That of a person gone is let go, nothing of hers
// served yet, no vault nor session (useOrganizationFile held them); the
// people gone are cleaned (clean); the account of the only person left is
// bound, she chosen (chosen) as on « Qui êtes-vous ? ». Outside serve, as
// choose.
func (b *accountBinding) afterOrganizationFile(call func(context.Context, *agentv1.Request) *agentv1.Response, current func() string, clean func(context.Context) error, chosen func(id string)) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_USE_ORGANIZATION_FILE {
			return call(ctx, r)
		}
		before := current()
		response := call(ctx, r)
		id := current()
		if response.GetError() != "" && before == id {
			return response
		}
		// A failure after the registry rename can still retire the
		// account we serve. Release it before another person is chosen.
		b.mu.Lock()
		if bound, ok := b.account.get(); ok {
			want, err := servedAccount{}, errPersonUnknown
			if id != "" {
				want, err = b.lookup(id)
			}
			if err != nil || want != bound {
				if b.unbind != nil {
					b.unbind(bound)
				}
				b.account.v.Store(nil)
				log.Printf("osixia-atoll-agent no longer serves the account %d: its person is gone with the organization file", bound.uid)
			}
		}
		b.mu.Unlock()
		if response.GetError() != "" {
			return response
		}
		if clean != nil {
			if err := clean(ctx); err != nil {
				log.Printf("people gone with the organization file: %v", err)
			}
		}
		if _, bound := b.account.get(); id == "" || bound {
			return response
		}
		a, err := b.lookup(id)
		if err == nil {
			err = b.bindTo(a)
		}
		if err != nil {
			log.Printf("account of the person of the organization file: %v", err)
		} else if chosen != nil {
			chosen(id)
		}
		return response
	}
}

// personAccounts tells the accounts of the people published and checked in
// this start (preparePersonAccount): only those may be bound.
type personAccounts struct {
	mu    sync.Mutex
	ready map[int]bool
}

func (p *personAccounts) published(uid int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ready == nil {
		p.ready = map[int]bool{}
	}
	p.ready[uid] = true
}

// lookup is the account of person, its group its own, of the same number.
func (p *personAccounts) lookup(people *persons, person string) (servedAccount, error) {
	uid := people.Account(person)
	if uid == 0 {
		return servedAccount{}, errPersonUnknown
	}
	name, ok := personAccountName(person)
	p.mu.Lock()
	ready := p.ready[uid]
	p.mu.Unlock()
	if !ok || !ready {
		return servedAccount{}, errors.New("account of the person not published")
	}
	return servedAccount{uid: uid, gid: uid, name: name}, nil
}

// bindAccount gives the space the account uid.
func (p *personalSpace) bindAccount(uid int) {
	p.following.Lock()
	defer p.following.Unlock()
	p.uid = uid
}

// account is the account of the vaults: the one bound, else uid.
func (v *vaults) account() uint32 {
	if v.bound != nil {
		if uid, ok := v.bound.uid32(); ok {
			return uid
		}
	}
	return v.uid
}

// setUID gives the system VMs the account bound: those of now, and those
// started after, at a change of holder. Under mu, after a change under
// way.
func (s *stack) setUID(uid int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uid = uid
	if usb := s.USB(); usb != nil {
		usb.SetSessionUID(uid)
	}
	if bt := s.Bluetooth(); bt != nil {
		bt.SetSessionUID(uid)
	}
}
