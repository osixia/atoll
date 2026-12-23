package diskerase

import (
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/osixia/atoll/agent/internal/tpmclear"
	"github.com/osixia/atoll/agent/internal/tpmcounter"
)

// LockoutIndexes are the two NV indexes of the authorization of the
// lockout (tpm_lockout.go of osixia-atoll-agent).
var LockoutIndexes = [2]uint32{0x01800A72, 0x01800A73}

// indexes are the NV indexes Osixia Atoll makes in the TPM: its two
// counters, then those of the lockout.
var indexes = [...]uint32{tpmcounter.Index, tpmcounter.SecurityIndex, LockoutIndexes[0], LockoutIndexes[1]}

// ClearTPM takes out of the TPM what Osixia Atoll put there. Cleared whole
// where the TPM still lets the system do it, nothing sealed under it opens
// any more, not even from an old copy of the disk. Once that is forbidden,
// at the first start of our ISO, only the firmware can: the indexes are
// removed one by one, and cleared is false.
func ClearTPM(t transport.TPM) (cleared bool, err error) {
	forbidden, err := tpmclear.Forbidden(t)
	if err != nil {
		return false, err
	}
	held, err := tpmclear.LockoutHeld(t)
	if err != nil {
		return false, err
	}
	if !forbidden && !held && tpmclear.Clear(t) == nil {
		return true, nil
	}
	var failures []error
	for _, index := range indexes {
		if err := undefine(t, index); err != nil {
			failures = append(failures, fmt.Errorf("index %#x: %w", index, err))
		}
	}
	return false, errors.Join(failures...)
}

func undefine(t transport.TPM, index uint32) error {
	r, err := tpm2.NVReadPublic{NVIndex: tpm2.TPMHandle(index)}.Execute(t)
	if errors.Is(err, tpm2.TPMRCHandle) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = tpm2.NVUndefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    tpm2.NamedHandle{Handle: tpm2.TPMHandle(index), Name: r.NVName},
	}.Execute(t)
	return err
}
