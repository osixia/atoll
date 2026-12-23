package main

import (
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// closeReason is why a vault closed, in the audit journal (ARCHITECTURE.md
// 13.2).
type closeReason string

const (
	closeAsked      closeReason = "asked"
	closeSessionEnd closeReason = "session-end"
	closeShutdown   closeReason = "shutdown"
	// The computer locked past the time of the policy, turned off.
	closeLockDelay closeReason = "lock-delay"
	closeBattery   closeReason = "battery"
	// Found closed without having been closed by osixia-atoll-agent: a power
	// cut, a crash. When it closed is not known.
	closeUnknown closeReason = "unknown"
)

// vaultMarks keeps which vaults are open across the starts of
// osixia-atoll-agent and of the computer: an empty file per person in dir, of
// root alone, there from the opening to the closing written in the audit
// journal. One still there with the vault closed is a closing nobody wrote.
// Never a decision: only what the journal says.
type vaultMarks struct{ dir string }

func (m *vaultMarks) path(person string) string { return filepath.Join(m.dir, person) }

// follow writes the closing of the vault of person, now open or not, if it
// was open the last time; why, empty when osixia-atoll-agent did not close it.
func (m *vaultMarks) follow(person string, open bool, why closeReason) {
	if m == nil || !validPersonID(person) {
		return
	}
	_, err := os.Lstat(m.path(person))
	marked := err == nil
	switch {
	case open && !marked:
		if err := m.mark(person); err != nil {
			log.Printf("vault: opening not marked, a closing without osixia-atoll-agent will not be told: %v", err)
		}
	case !open && marked:
		if why == "" {
			why = closeUnknown
		}
		// Written before the mark goes: a cut between the two tells the
		// closing twice, never hides it.
		log.Printf("vault-closed session=%s reason=%s", person, why)
		if err := os.Remove(m.path(person)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("vault: mark of the opening not removed: %v", err)
		}
	}
}

func (m *vaultMarks) mark(person string) error {
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(m.path(person), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return syncTransferDirectory(m.dir)
}

// follow is told each state the service answers. With v.mu held.
func (v *vaults) follow(response *vaultv1.Response) {
	v.marks.follow(v.person(), response.Exists && response.Open, v.closingFor)
}

// auditCreated writes that the vault of the person was made, which opens it.
func (v *vaults) auditCreated() {
	if person := v.person(); validPersonID(person) {
		log.Printf("vault-created session=%s", person)
	}
}
