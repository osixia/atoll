package vpn

import (
	"errors"
	"log"
	"os"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/strict"
)

// The part of the person of the state that does not read, even for a
// moment, or is refused is never written over (ARCHITECTURE.md 9,
// « Réglages du réseau illisibles »): their keys, accounts and choices are
// nowhere else. While it is unread, nothing of it is in force and what they chose is
// not known: their islets have no network, every change is refused, and it
// is read again at each refresh, change of the policy and request.

// errUnread refuses a change meanwhile.
var errUnread = errors.New("Vos réglages du réseau n’ont pas pu être relus. Rien n’est changé, et le réseau reste coupé. Réessayez dans un instant, ou redémarrez cet ordinateur. Si cela recommence, demandez de l’aide.")

// unreadToldAfter is how long the part of the person does not read before
// they are told: a moment, it comes back by itself.
var unreadToldAfter = 10 * time.Second

// takePersonal puts the part of the person read from files over that of
// the computer; unread, none is in force. With s.mu held, or before s is
// shared.
func (s *Service) takePersonal(files personaldir.Files) {
	computer, _ := splitState(s.state)
	person, err := readPersonal(files)
	if err == nil {
		err = s.take(mergeState(computer, person))
	}
	_, closed := files.(personaldir.Closed)
	s.choicesReadable = err == nil && !closed
	if err == nil {
		s.unread, s.unreadTold = false, false
		return
	}
	if !s.unread {
		log.Printf("network: part of the person not read, kept as it is, their islets closed: %v", err)
		s.unreadSince = time.Now()
	}
	s.unread = true
	// Told at a new reading only: the loop then sees it change (Run). A
	// space paused reads again once unlocked.
	s.unreadTold = !errors.Is(err, personaldir.ErrPaused) && (s.unreadTold || time.Since(s.unreadSince) >= unreadToldAfter)
	if err := s.take(mergeState(computer, nil)); err != nil {
		log.Printf("network: part of the computer: %v", err)
	}
}

// readPersonal reads the part of the person, nil when they have none yet.
func readPersonal(files personaldir.Files) (*agentv1.StoredState, error) {
	data, err := files.Read(personalFile, 256<<10)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	person := &agentv1.StoredState{}
	return person, strict.Unmarshal(data, person)
}

// reread reads again the part of the person that did not read, and tells
// whether it is now in force, for the next Apply. Called with s.mu held.
func (s *Service) reread() bool {
	s.takePersonal(s.personal)
	if s.unread {
		return false
	}
	log.Printf("network: part of the person read again")
	s.dropComputerUses()
	if changed, err := s.reconcileGiven(); err != nil {
		log.Printf("network: private networks of the policy: %v", err)
	} else if changed {
		if err := s.save(); err != nil {
			log.Printf("network: private networks of the policy not kept: %v", err)
		}
	}
	if err := s.derive(); err != nil {
		log.Printf("network: private networks not derived again: %v", err)
	}
	return true
}
