package enrollment

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"

	"github.com/osixia/atoll/agent/internal/tpmkey"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
)

// The signing key of the computer (ARCHITECTURE.md 6.1): ECDSA P-256, born
// in its TPM and never out of it; without a TPM, a software key kept in
// the store, which root alone reads. The request tells the MDM which. The
// encryption key of the request stays in software: TPMs do not do ML-KEM.

// DeviceKeys makes the signing key of the computer and loads it again from
// the two parts the store keeps.
type DeviceKeys interface {
	Create() (public, private []byte, err error)
	Load(public, private []byte) (crypto.Signer, error)
}

// errKeyLost is a key the computer no longer holds: its TPM cleared or
// replaced, or no TPM any more.
var errKeyLost = errors.New("clé du poste perdue")

// TPMKeys keeps the key in the TPM.
type TPMKeys struct{ TPM tpmkey.TPM }

func (k TPMKeys) Create() ([]byte, []byte, error) { return k.TPM.Create() }

func (k TPMKeys) Load(public, private []byte) (crypto.Signer, error) {
	key, err := k.TPM.Load(public, private)
	if errors.Is(err, tpmkey.ErrLost) {
		return nil, errKeyLost
	}
	if err != nil {
		return nil, err
	}
	return key, nil
}

// softwareKeys keeps the scalar of the key, without a public part.
type softwareKeys struct{}

func (softwareKeys) Create() ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	private, err := key.Bytes()
	return nil, private, err
}

func (softwareKeys) Load(public, private []byte) (crypto.Signer, error) {
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), private)
	if err != nil || len(public) != 0 {
		return nil, errState
	}
	return key, nil
}

const (
	storageTPM      = enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_TPM
	storageSoftware = enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_SOFTWARE
)

// validKey checks the shape of the kept key; the TPM checks the rest.
func validKey(state *enrollmentv1.EnrollmentState) bool {
	switch state.DeviceSigningStorage {
	case storageTPM:
		return len(state.DeviceSigningTpmPublic) != 0 && len(state.DeviceSigningPrivateKey) != 0
	case storageSoftware:
		return len(state.DeviceSigningTpmPublic) == 0 && len(state.DeviceSigningPrivateKey) == 32
	}
	return false
}

// signer loads the kept key. One kept by a TPM that is gone is lost, never
// replaced by a software key under the same request.
func (s *Store) signer(state *enrollmentv1.EnrollmentState) (crypto.Signer, error) {
	if state.DeviceSigningStorage == storageSoftware {
		return softwareKeys{}.Load(state.DeviceSigningTpmPublic, state.DeviceSigningPrivateKey)
	}
	if s.tpm == nil {
		return nil, errKeyLost
	}
	return s.tpm.Load(state.DeviceSigningTpmPublic, state.DeviceSigningPrivateKey)
}

// newKeys makes the keys of a new enrollment: the signing key in the TPM
// when the computer has one and its owner hierarchy is free, as on our ISO;
// one the Linux of an added session protects by a value Atoll does not know
// leaves a software key, said in the request. Any other failure of the TPM
// is an error to retry, never a reason to fall back on software.
func (s *Store) newKeys(organization []byte) (*enrollmentv1.EnrollmentState, crypto.Signer, error) {
	var keys DeviceKeys = softwareKeys{}
	storage := storageSoftware
	if s.tpm != nil {
		keys, storage = s.tpm, storageTPM
	}
	public, private, err := keys.Create()
	if errors.Is(err, tpmkey.ErrOwnerAuth) {
		keys, storage = softwareKeys{}, storageSoftware
		public, private, err = keys.Create()
	}
	if err != nil {
		return nil, nil, err
	}
	signer, err := keys.Load(public, private)
	if err != nil {
		return nil, nil, err
	}
	encryption, err := kem.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	raw, err := encryption.Bytes()
	if err != nil {
		return nil, nil, err
	}
	return &enrollmentv1.EnrollmentState{
		Organization: organization, DeviceSigningStorage: storage,
		DeviceSigningTpmPublic: public, DeviceSigningPrivateKey: private, DeviceEncryptionPrivateKey: raw,
	}, signer, nil
}
