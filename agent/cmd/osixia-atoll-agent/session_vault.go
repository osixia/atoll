package main

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// leftWithin bounds the wait for the interface that said its session ends:
// it waits up to 90 seconds for the computer to get everything back, then
// quits (ui/internal/desktop/api.go, giveBackWithin).
const leftWithin = 2 * time.Minute

// sessionVault closes the vault of the person once the last Osixia Atoll
// session is over, in an added session (ARCHITECTURE.md 11.1.2): the next
// one asks the code of unlocking again, never the password of the Linux
// alone. osixia-atoll-agent decides, the interface asks nothing.
type sessionVault struct {
	// known tells whether an Osixia Atoll session counts again.
	known func() bool
	// begin admits work on the vault, refused while the computer is locked
	// (stationLock.beginWork).
	begin func() (func(), error)
	// open tells whether the vault is open.
	open func() bool
	// close closes it; locked and changed tell the islets as withVault does.
	close   func(context.Context) error
	locked  func() bool
	changed func()
	// closeIslets closes the islets of the person still on, nobody there:
	// each asked to stop cleanly, cut at the end of its time
	// (unattendedOff); until ctx ends. Nil before it is set.
	closeIslets func(ctx context.Context)

	mu sync.Mutex
	// closing: the islets are being closed for the vault to close.
	closing bool
}

// knownPoll is how often a session that counts again is looked for while
// the islets close at the end of the session: only during that closing.
const knownPoll = time.Second

// left is told when the interface of process pid says the last session
// ends (ACTION_HOLDER_LEAVE_SESSION): the vault closes once that process is
// gone, the files of the space no longer open by it, within leftWithin.
// Opened at once, the pidfd names that process, not a later one with its
// number.
func (s *sessionVault) left(ctx context.Context, pid int32) {
	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		log.Printf("vault: end of the session not followed: %v", err)
		return
	}
	go func() {
		defer unix.Close(fd)
		if !waitExit(fd, leftWithin) {
			log.Print("vault: the interface did not end, the vault stays open")
			return
		}
		s.ended(ctx)
	}()
}

// ended closes the vault, unless an Osixia Atoll session counts again or
// the computer is locked: its vault may be suspended, and the lock keeps
// the islets in pause on it (ARCHITECTURE.md 11.1.3).
func (s *sessionVault) ended(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.known() || !s.open() {
		return
	}
	end, err := s.begin()
	if err != nil {
		log.Printf("vault: not closed at the end of the session: %v", err)
		return
	}
	defer end()
	locked := s.locked()
	err = s.close(ctx)
	if s.locked() != locked {
		s.changed()
	}
	switch {
	case errors.Is(err, errVaultBusy) && s.closeIslets != nil && !s.closing:
		// An islet still on (the session ended otherwise than by « Fermer
		// la session »): closed as at a turning off without anybody, then
		// the vault (ARCHITECTURE.md 11.1.2).
		log.Print("vault: still in use at the end of the session: the islets closed, then the vault")
		s.closing = true
		go s.closeThen(ctx)
	case errors.Is(err, errVaultBusy):
		log.Print("vault: still in use at the end of the session, it stays open")
	case err != nil:
		log.Printf("vault: not closed at the end of the session: %v", err)
	default:
		log.Print("vault: closed at the end of the session")
	}
}

// closeThen closes the islets, then the vault; a session that counts again
// meanwhile stops it, the islets still on staying on.
func (s *sessionVault) closeThen(ctx context.Context) {
	// A session may have returned between the busy reply and this
	// goroutine starting. Do not send a first shutdown in that gap.
	s.mu.Lock()
	if ctx.Err() != nil || s.known() {
		s.closing = false
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	closing, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		t := time.NewTicker(knownPoll)
		defer t.Stop()
		for {
			select {
			case <-closing.Done():
				return
			case <-t.C:
				if s.known() {
					log.Print("vault: a session counts again, the islets no longer closed")
					cancel()
					return
				}
			}
		}
	}()
	s.closeIslets(closing)
	cancel()
	s.ended(ctx)
	s.mu.Lock()
	s.closing = false
	s.mu.Unlock()
}

// waitExit waits within d for the process of the pidfd fd to end, and tells
// whether it did.
func waitExit(fd int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		wait := time.Until(deadline)
		if wait <= 0 {
			return false
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, int(wait/time.Millisecond)+1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err == nil && n > 0
	}
}
