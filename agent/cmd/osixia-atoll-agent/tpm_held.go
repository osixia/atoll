package main

import (
	"crypto"
	"errors"
	"log"
	"os"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/enrollment"
)

// The TPM held by the first start (ARCHITECTURE.md 6.0.1, « Premier
// démarrage »). On our ISO, until the first start is over, neither the
// signed lock nor the note of the clear in the header of root, the next
// start may clear the TPM: osixia-atoll-agent writes nothing else in it,
// neither its counters, nor the authorization of its lockout, nor the
// key of a vault, nor the key of the computer, nor the recovery key of
// the administrator. What would need them is refused, said by
// errTPMHeld: no vault is made, the computer stays in preparation. Each
// start tries the first start again (sealDisks); once over, all goes on.
// An added session, a computer without TPM or without encrypted root is
// never held.

// tpmHeld is set once at the start of osixia-atoll-agent, before anything
// is served, and never changes while it runs.
var tpmHeld bool

// errTPMHeld refuses what would write in the TPM while the first start is
// not over: the words of the start window (vault-page.tsx).
var errTPMHeld = errors.New("Cet ordinateur n’arrive pas à terminer la protection de son disque. Demandez à l’administrateur.")

// heldAtStart tells, on our ISO, whether the first start is not over: the
// mark ready not written by the sealing of this start (sealDisks).
func heldAtStart(iso bool, ready string) bool {
	if !iso {
		return false
	}
	_, err := os.Lstat(ready)
	if err == nil {
		return false
	}
	if !errors.Is(err, os.ErrNotExist) {
		log.Printf("TPM: mark of the TPM ready: %v", err)
	}
	log.Printf("TPM: first start not over, nothing written in the TPM")
	return true
}

// heldCounter opens no security counter: the administrator protection
// stays closed (openAdministrator), with no file written.
func heldCounter(bool) (admin.Counter, error) { return nil, errTPMHeld }

// heldKeys refuses to make the key of the computer in the TPM, never
// falling back on a key in software; a key kept loads as before.
type heldKeys struct{ enrollment.DeviceKeys }

func (heldKeys) Create() ([]byte, []byte, error) { return nil, nil, errTPMHeld }

func (k heldKeys) Load(public, private []byte) (crypto.Signer, error) {
	return k.DeviceKeys.Load(public, private)
}

// heldError gives the words of errTPMHeld to the refusal of the closed
// administrator protection, while the TPM is held.
func heldError(message string) string {
	if tpmHeld && message == admin.ErrUnavailable.Error() {
		return errTPMHeld.Error()
	}
	return message
}
