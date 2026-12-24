package enrollment

import (
	"crypto"
	"crypto/sha256"
)

// ErrKeyLost is the signing key of an enrolled computer gone with its TPM:
// only a new enrollment gives it another (ARCHITECTURE.md 6.1).
var ErrKeyLost = errKeyLost

// Identity is what an enrolled computer proves itself to its MDM with
// (ARCHITECTURE.md 6.0, « Retour du réseau »).
type Identity struct {
	Signer crypto.Signer
	// Computer is the name the MDM knows it by, Inventory its identifier
	// for people, Request the digest of the request approved.
	Computer, Inventory string
	Request             [sha256.Size]byte
}

// Identity gives that of this computer, its enrollment applied.
func (o *Offline) Identity() (*Identity, error) {
	if o == nil {
		return nil, ErrNoEnrollment
	}
	return o.store.identity()
}

func (s *Store) identity() (*Identity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.read()
	if err != nil {
		return nil, err
	}
	if state.AppliedRevision == 0 {
		return nil, ErrNoEnrollment
	}
	signer, err := s.signer(state)
	if err != nil {
		return nil, err
	}
	return &Identity{Signer: signer, Computer: state.Computer, Inventory: state.InventoryId, Request: sha256.Sum256(state.Request)}, nil
}
