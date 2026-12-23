package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"sync"
	"syscall"
	"time"

	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
	"github.com/osixia/atoll/contracts/installipc"
	"google.golang.org/protobuf/proto"
)

// The window of the installation (ARCHITECTURE.md 6.0, « Ce que démarre
// l’ISO »): osixia-atoll-ui, without privilege under the account of the
// start window, reads the state here and passes the choices on; every
// choice is checked here, by check, before the installation takes it.

// startAccount is the account of the start window (agentipc.StartAccount).
const startAccount = "osixia-atoll-start"

// window is the state the window reads, and what it asked.
type window struct {
	mu      sync.Mutex
	state   *installv1.State
	changed chan struct{}
	// check checks the choices against the disks offered, then gives them
	// to the installation, once.
	check  func(*installv1.Choices) error
	chosen chan *installv1.Choices
	// repairs: true to repair the Osixia Atoll found, false to install
	// anew (repair.go).
	repairs chan bool
	off     chan struct{}
	offOnce sync.Once
	// interrupt turns the computer off before the end, from the question
	// of the power key (ARCHITECTURE.md 11.1.2, « Bouton d’alimentation »):
	// systemd stops the installation, to do again.
	interrupt func() error
}

func newWindow() *window {
	return &window{state: &installv1.State{Generation: 1, Phase: installv1.Phase_PHASE_CHECKING},
		changed: make(chan struct{}), chosen: make(chan *installv1.Choices, 1), repairs: make(chan bool, 1), off: make(chan struct{}),
		interrupt: func() error { return exec.Command("/usr/bin/systemctl", "poweroff", "--no-block").Run() }}
}

// update changes the state and wakes the window.
func (w *window) update(change func(*installv1.State)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	change(w.state)
	w.state.Generation++
	close(w.changed)
	w.changed = make(chan struct{})
}

func (w *window) snapshot() (*installv1.State, chan struct{}) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return proto.Clone(w.state).(*installv1.State), w.changed
}

// progress tells how far the installation is.
func (w *window) progress(percent uint32) {
	w.update(func(s *installv1.State) { s.Percent = percent })
}

// exportProgress tells how far the copy of the export folder of the
// organization file is, in percent; -1, ended.
func (w *window) exportProgress(percent int) {
	w.update(func(s *installv1.State) {
		s.ExportPercent = nil
		if percent >= 0 {
			s.ExportPercent = proto.Uint32(uint32(min(percent, 100)))
		}
	})
}

// protectProgress tells how far the preparation of the authenticated disk
// is, in percent, and the minutes left, 0 unknown; -1, ended.
func (w *window) protectProgress(percent int, minutes uint32) {
	w.update(func(s *installv1.State) {
		s.ProtectPercent, s.ProtectMinutes = nil, 0
		if percent >= 0 {
			s.ProtectPercent, s.ProtectMinutes = proto.Uint32(uint32(min(percent, 100))), minutes
		}
	})
}

// stop shows why the installation stopped, and whether something was
// written.
func (w *window) stop(err error) {
	var s *stopError
	if !errors.As(err, &s) {
		s = &stopError{Kind: installv1.StopKind_STOP_KIND_UNSPECIFIED, Title: "L’installation n’a pas pu se faire",
			Text: "Éteignez l’ordinateur, puis recommencez. Si cela se reproduit, la clé d’installation est peut-être abîmée : refaites-la.", err: err}
	}
	w.update(func(st *installv1.State) {
		st.Phase = installv1.Phase_PHASE_STOPPED
		st.StopTitle, st.StopText, st.StopKind, st.Written = s.Title, s.Text, s.Kind, s.Written
	})
}

// call answers the window.
func (w *window) call(ctx context.Context, r *installv1.Request) *installv1.Response {
	switch r.Action {
	case installv1.Action_ACTION_STATE:
		st, changed := w.snapshot()
		if r.Generation != 0 && r.Generation == st.Generation {
			wait := time.NewTimer(installipc.WaitTime)
			defer wait.Stop()
			select {
			case <-changed:
			case <-wait.C:
			case <-ctx.Done():
			}
			st, _ = w.snapshot()
		}
		return &installv1.Response{State: st}
	case installv1.Action_ACTION_INSTALL:
		w.mu.Lock()
		questions := w.state.Phase == installv1.Phase_PHASE_QUESTIONS
		w.mu.Unlock()
		if !questions || w.check == nil {
			return w.refuse("L’installation n’attend pas de choix.")
		}
		if err := w.check(r.Choices); err != nil {
			return w.refuse(err.Error())
		}
		select {
		case w.chosen <- r.Choices:
		default:
			return w.refuse("L’installation a déjà commencé.")
		}
		w.update(func(s *installv1.State) { s.Phase, s.Percent = installv1.Phase_PHASE_INSTALLING, 0 })
		st, _ := w.snapshot()
		return &installv1.Response{State: st}
	case installv1.Action_ACTION_REPAIR, installv1.Action_ACTION_REINSTALL:
		repair := r.Action == installv1.Action_ACTION_REPAIR
		st, _ := w.snapshot()
		if st.Phase != installv1.Phase_PHASE_REPAIR {
			return w.refuse("Aucune réparation n’est proposée.")
		}
		if repair && st.SecureBootOff {
			return w.refuse("Secure Boot se rallume dans les réglages de l’ordinateur.")
		}
		select {
		case w.repairs <- repair:
		default:
			return w.refuse("Le choix est déjà fait.")
		}
		st, _ = w.snapshot()
		return &installv1.Response{State: st}
	case installv1.Action_ACTION_POWER_OFF:
		st, _ := w.snapshot()
		if st.Phase != installv1.Phase_PHASE_DONE && st.Phase != installv1.Phase_PHASE_REPAIR {
			// Before the end, at any step: the installation stops with the
			// computer.
			fmt.Fprintln(os.Stderr, "osixia-atoll-install: turned off from the window before the end")
			if err := w.interrupt(); err != nil {
				return w.refuse("L’ordinateur ne peut pas s’éteindre.")
			}
			return &installv1.Response{State: st}
		}
		w.offOnce.Do(func() { close(w.off) })
		return &installv1.Response{State: st}
	}
	return w.refuse("Demande inconnue.")
}

func (w *window) refuse(message string) *installv1.Response {
	st, _ := w.snapshot()
	return &installv1.Response{State: st, Error: message}
}

// serve opens the socket of the window, reserved to the account of the
// start window: its directory to root and that account's group, the
// socket to that account, and each connection checked by the kernel.
// Without that account, nothing is served: false.
func (w *window) serve() (func(), bool, error) {
	account, err := user.Lookup(startAccount)
	if err != nil {
		return func() {}, false, nil
	}
	uid, err1 := strconv.ParseUint(account.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(account.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 {
		return nil, false, fmt.Errorf("account %s: %s:%s", startAccount, account.Uid, account.Gid)
	}
	if err := os.RemoveAll(installipc.Dir); err != nil {
		return nil, false, err
	}
	if err := os.Mkdir(installipc.Dir, 0o700); err != nil {
		return nil, false, err
	}
	if err := os.Chown(installipc.Dir, 0, int(gid)); err != nil {
		return nil, false, err
	}
	if err := os.Chmod(installipc.Dir, 0o710); err != nil {
		return nil, false, err
	}
	old := syscall.Umask(0o177)
	l, err := net.Listen("unix", installipc.Socket)
	syscall.Umask(old)
	if err != nil {
		return nil, false, err
	}
	if err := os.Chown(installipc.Socket, int(uid), int(gid)); err != nil {
		l.Close()
		return nil, false, err
	}
	server := installipc.Handler(uint32(uid), w.call)
	go func() { _ = server.Serve(l) }()
	return func() { server.Close(); os.RemoveAll(installipc.Dir) }, true, nil
}

// stopError is a stop of the installation in words for the person.
type stopError struct {
	Kind        installv1.StopKind
	Title, Text string
	// Written: something was already written on the disk.
	Written bool
	err     error
}

func (e *stopError) Error() string {
	if e.err != nil {
		return e.Title + ": " + e.err.Error()
	}
	return e.Title
}

func (e *stopError) Unwrap() error { return e.err }

func stopped(kind installv1.StopKind, title, text string, err error) error {
	return &stopError{Kind: kind, Title: title, Text: text, err: err}
}
