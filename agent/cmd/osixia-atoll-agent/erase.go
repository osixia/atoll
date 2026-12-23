package main

import (
	"context"
	"errors"
	"log"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/diskerase"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Erasing this computer for good (ARCHITECTURE.md 6.0, « Effacer cet
// ordinateur »): osixia-atoll-agent authorizes it, has the plan written in
// root by osixia-atoll-erase.service, then turns the computer off. The
// erasing itself comes after the last service, out of its reach. From the
// plan on, nothing stops it: a start again takes it up.

const (
	eraseUnit = "osixia-atoll-erase.service"
	// eraseTime bounds the plan, a few reads and one file.
	eraseTime = 30 * time.Second
)

var (
	errEraseAbsent  = errors.New("Cet ordinateur ne peut pas être effacé d’ici.")
	errEraseBattery = errors.New("Branchez d’abord cet ordinateur : l’effacement peut prendre plusieurs heures.")
	errEraseFailed  = errors.New("L’effacement n’a pas pu commencer : rien n’a été effacé. Réessayez ; si cela continue, contactez l’assistance.")
	errEraseUnder   = errors.New("L’effacement de cet ordinateur a déjà commencé.")
	// errEraseUnknown: the plan may be written, the answer lost.
	errEraseUnknown = errors.New("L’effacement a peut-être commencé : éteignez cet ordinateur, puis rallumez-le pour le savoir.")
)

type computerErase struct {
	iso       bool
	admin     *admin.Admin
	closed    func() bool // no space is open
	onBattery func() bool
	encrypted func() (bool, error)
	prepare   func(context.Context) error
	changed   func()
	// turnOff turns the computer off, set once it can be.
	turnOff atomic.Pointer[func()]
	// whole: the disk is not encrypted, read once, it does not change.
	whole func() bool

	mu    sync.Mutex
	under bool
}

func newComputerErase(iso bool, a *admin.Admin, closed, onBattery func() bool, changed func()) *computerErase {
	e := &computerErase{iso: iso, admin: a, closed: closed, onBattery: onBattery, changed: changed,
		encrypted: diskerase.Host.Encrypted, prepare: func(ctx context.Context) error {
			return exec.CommandContext(ctx, "/usr/bin/systemctl", "start", eraseUnit).Run()
		}}
	e.whole = sync.OnceValue(func() bool {
		encrypted, err := e.encrypted()
		if err != nil {
			log.Printf("erase: encryption of the disk not read: %v", err)
		}
		return !encrypted
	})
	return e
}

// ask authorizes the erasing and starts it. The mode is open (withAdmin);
// its code, where there is one, is asked again and counted as any try, the
// mode left open by someone else not being enough to erase everyone.
func (e *computerErase) ask(ctx context.Context, code string) error {
	switch {
	case !e.iso:
		return errEraseAbsent
	case !e.admin.Allowed():
		return errReserved
	case e.closed():
		return errVaultLocked
	case e.whole() && e.onBattery():
		return errEraseBattery
	}
	turnOff := e.turnOff.Load()
	if turnOff == nil {
		return errEraseFailed
	}
	if e.admin.State().Protected {
		if err := e.admin.Check(code); err != nil {
			return err
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.under {
		return errEraseUnder
	}
	e.admin.Audit("computer-erase", "")
	// Not the request's: given up by the interface, it would leave the
	// plan written and the computer on.
	prepare, cancel := context.WithTimeout(context.WithoutCancel(ctx), eraseTime)
	defer cancel()
	if err := e.prepare(prepare); err != nil {
		log.Printf("erase: not prepared: %v", err)
		if prepare.Err() != nil {
			return errEraseUnknown
		}
		return errEraseFailed
	}
	e.under = true
	(*turnOff)()
	return nil
}

func (e *computerErase) state() *agentv1.ComputerErase {
	if !e.iso {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return &agentv1.ComputerErase{WholeDisk: e.whole(), UnderWay: e.under}
}

// withComputerErase answers ACTION_ERASE_COMPUTER, under withAdmin, which
// passes it on in the administrator mode alone, and tells its state in
// every response.
func withComputerErase(call func(context.Context, *agentv1.Request) *agentv1.Response, e *computerErase) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_ERASE_COMPUTER {
			response := call(ctx, r)
			response.ComputerErase = e.state()
			return response
		}
		err := e.ask(ctx, r.AdminCode)
		if err == nil {
			e.changed()
		}
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			response.Error = err.Error()
		}
		response.ComputerErase = e.state()
		return response
	}
}
