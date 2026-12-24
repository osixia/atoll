package enrollment

import (
	"time"

	contract "github.com/osixia/atoll/contracts/enrollment"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/policy"
)

// ReadFolder reads raw, the file of a folder the MDM prepared for this
// computer (contract.ReadFolder), by the encryption key it enrolled with.
func (o *Offline) ReadFolder(raw []byte, anchor policy.MDMAnchor, lists *orgca.Lists, now time.Time) (*contract.Folder, error) {
	if o == nil {
		return nil, ErrNoEnrollment
	}
	s := o.store
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.read()
	if err != nil {
		return nil, err
	}
	if state.AppliedRevision == 0 || state.Computer != anchor.Computer {
		return nil, ErrNoEnrollment
	}
	defer clear(state.DeviceEncryptionPrivateKey)
	device, err := kem.NewPrivateKey(state.DeviceEncryptionPrivateKey)
	if err != nil {
		return nil, errState
	}
	return contract.ReadFolder(raw, anchor, lists, device, now)
}
