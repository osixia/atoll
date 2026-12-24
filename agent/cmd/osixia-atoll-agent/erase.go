package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"strings"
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
// plan on, nothing stops it: a start again takes it up. So the plan alone
// tells whether it has begun, not how its service ended, nor the memory of
// an agent that may have been started again since.

const (
	eraseUnit = "osixia-atoll-erase.service"
	// eraseTime bounds how long an answer waits for the plan, a few reads
	// and one file; what was asked goes on after it.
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
	// prepare has the service make the plan, or waits for it when it is at
	// it already; it is bounded by the times of the service.
	prepare func(context.Context) error
	// rest waits for the service to be neither starting nor stopping.
	rest func(context.Context)
	// planned tells whether the plan is there.
	planned func() (bool, error)
	// wait is eraseTime.
	wait    time.Duration
	changed func()
	// turnOff turns the computer off, or restarts it, set once it can be.
	turnOff atomic.Pointer[func(restart bool)]
	// whole: the disk is not encrypted, read once, it does not change.
	whole func() bool

	// mu is never held during a call: state takes it for every answer.
	mu sync.Mutex
	// busy: the plan is being made, or looked for; under: it is there.
	busy, under bool
}

func newComputerErase(iso bool, a *admin.Admin, closed, onBattery func() bool, changed func()) *computerErase {
	e := &computerErase{iso: iso, admin: a, closed: closed, onBattery: onBattery, changed: changed, wait: eraseTime,
		encrypted: diskerase.Host.Encrypted, prepare: func(ctx context.Context) error {
			return exec.CommandContext(ctx, "/usr/bin/systemctl", "start", eraseUnit).Run()
		}, rest: restEraseUnit, planned: func() (bool, error) { return planAt(diskerase.PlanPath) }}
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
	if err := e.begin(); err != nil {
		return err
	}
	e.admin.Audit("computer-erase")
	// Not the request's: given up by the interface, it would leave the
	// plan written and the computer on.
	settled := make(chan error, 1)
	go func() { settled <- e.settle(context.WithoutCancel(ctx), *turnOff) }()
	select {
	case err := <-settled:
		return err
	case <-time.After(e.wait):
		log.Printf("erase: the plan still not made after %v", e.wait)
		return errEraseUnknown
	}
}

// begin takes the only erasing there is.
func (e *computerErase) begin() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case e.under:
		return errEraseUnder
	case e.busy:
		return errEraseUnknown
	}
	e.busy = true
	return nil
}

// settle has the plan made after begin, and turns the computer off as soon
// as it is there, whatever the service said: it may have failed, or been
// stopped, right after writing it. Nothing is said not erased but without a
// plan.
func (e *computerErase) settle(ctx context.Context, turnOff func(restart bool)) error {
	seen := false
	for range 2 {
		err := e.prepare(ctx)
		if err != nil {
			log.Printf("erase: not prepared: %v", err)
		}
		there, look := e.planned()
		if look != nil {
			log.Printf("erase: plan not looked for: %v", look)
		}
		switch {
		case err == nil && (there || look != nil):
			turnOff(false)
			e.end(true)
			return nil
		case look != nil && !seen:
			e.end(false)
			return errEraseUnknown
		case look == nil && !there:
			e.end(false)
			return errEraseFailed
		}
		seen = true
		// The plan without its service: systemd runs the stop of a service
		// only once started, and its stop puts the erasing at the end of
		// the computer. Started again, it makes the plan again.
	}
	// Turned off, the computer would look erased and not be: restarted, it
	// takes the erasing up from the plan.
	log.Print("erase: planned, but its service does not start: the computer restarts to erase")
	turnOff(true)
	e.end(true)
	return nil
}

// end says how settle ended.
func (e *computerErase) end(under bool) {
	e.mu.Lock()
	e.busy, e.under = false, under
	e.mu.Unlock()
	e.changed()
}

// takeUp goes on, once turnOff is set, with an erasing that an agent before
// this one was asked for: authorized then, it only has to end.
func (e *computerErase) takeUp(ctx context.Context) {
	turnOff := e.turnOff.Load()
	if !e.iso || turnOff == nil || e.begin() != nil {
		return
	}
	go func() {
		// The service first, never started here without a plan: the one it
		// was making is there once it ended.
		e.rest(ctx)
		there, err := e.planned()
		if err != nil {
			log.Printf("erase: plan not looked for: %v", err)
		}
		if !there {
			e.end(false)
			return
		}
		log.Print("erase: asked before this start of the agent, taken up")
		_ = e.settle(ctx, *turnOff)
	}()
}

// restEraseUnit asks again every second, only when an agent stopped while
// the service was making the plan: the times of the service bound it.
func restEraseUnit(ctx context.Context) {
	for ctx.Err() == nil {
		out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=ActiveState", "--value", eraseUnit).Output()
		if err != nil {
			log.Printf("erase: state of the service not read: %v", err)
			return
		}
		if state := strings.TrimSpace(string(out)); state != "activating" && state != "deactivating" {
			return
		}
		time.Sleep(time.Second)
	}
}

// planAt tells whether a plan is at path, whatever it holds: a start that
// finds one does not open data (osixia-atoll-erase-resume.service).
func planAt(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (e *computerErase) state() *agentv1.ComputerErase {
	if !e.iso {
		return nil
	}
	whole := e.whole()
	e.mu.Lock()
	defer e.mu.Unlock()
	return &agentv1.ComputerErase{WholeDisk: whole, UnderWay: e.under}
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
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			response.Error = err.Error()
		}
		response.ComputerErase = e.state()
		return response
	}
}
