package enrollment

import (
	"time"

	contract "github.com/osixia/atoll/contracts/enrollment"
)

// Check tells, before Respond, why a response read on a key would be
// refused, without keeping nor decrypting anything (contract.CheckResponse):
// another request (contract.ErrForeign), past its date (ErrExpired), the
// clock behind (ErrClock), else contract.ErrInvalid; ErrNoEnrollment when no
// request waits. nil does not accept it: Respond checks it again, whole.
// The responses of other computers beside it on a key are told apart so,
// by their signed content, never by their name.
func (o *Offline) Check(raw []byte) error {
	if len(raw) == 0 || len(raw) > contract.MaxResponse {
		return contract.ErrInvalid
	}
	if o.Phase() != PhasePending {
		return ErrNoEnrollment
	}
	return o.store.check(raw, o.now())
}

func (s *Store) check(raw []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.read()
	if err != nil {
		return err
	}
	org, fingerprint, err := ReadOrganization(state.Organization, now)
	if err != nil {
		return err
	}
	return contract.CheckResponse(raw, state.Request, fingerprint, org.Authorities, now)
}

// Code is the code of the request waiting or accepted, which the computer
// shows for the service of the organization to compare (contract.Code).
func (o *Offline) Code() (string, error) {
	digest, err := o.RequestDigest()
	if err != nil {
		return "", err
	}
	return contract.Code(digest), nil
}
