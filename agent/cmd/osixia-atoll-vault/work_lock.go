package main

import (
	"errors"
	"regexp"

	"github.com/osixia/atoll/agent/internal/vault"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/agent/internal/vaultwork"
)

// workDir is where the locks of the work on the spaces are; moved by tests.
var workDir = vaultwork.Dir

// workShares is what this request holds of the work on spaces, handed
// down to its workers: one request per process.
var workShares *vaultwork.Shares

// isletStorageDisk reads the person of the disk of a managed islet,
// always published under the islet storage of its person.
var isletStorageDisk = regexp.MustCompile(`^/run/osixia-atoll/islet-storage/([a-z0-9]{1,32})/[^/]+/[^/]+$`)

// workPersons names the people whose space r works on: their work lock is
// held for the whole request (ARCHITECTURE.md 11.1.3). The operations on
// the vault itself, its opening, closing, codes and state, hold none: the
// lock of the computer never stops the code of unlocking.
func workPersons(r *vaultv1.Request) ([]string, error) {
	ofDisk := func(b *vaultv1.ManagedBackup) (string, error) {
		m := isletStorageDisk.FindStringSubmatch(b.GetDisk())
		if m == nil {
			return "", errors.New("the disk of this islet is not in the space of a person")
		}
		return m[1], nil
	}
	switch r.Operation {
	case vaultv1.Operation_OPERATION_MANAGED_BACKUP:
		person, err := ofDisk(r.ManagedBackup)
		return []string{person}, err
	case vaultv1.Operation_OPERATION_MANAGED_FIRMWARE_COPY:
		from, err := ofDisk(r.ManagedBackup)
		if err != nil {
			return nil, err
		}
		to, err := ofDisk(r.ManagedTarget)
		return []string{from, to}, err
	case vaultv1.Operation_OPERATION_MANAGED_RESTORE:
		to, err := ofDisk(r.ManagedBackup)
		return []string{r.Person, to}, err
	case vaultv1.Operation_OPERATION_PUBLISH_ISLET_STORAGE, vaultv1.Operation_OPERATION_UNPUBLISH_ISLET_STORAGE,
		vaultv1.Operation_OPERATION_REMOVE_ISLET_STORAGE, vaultv1.Operation_OPERATION_PUBLISH_PERSON_REFERENCES:
		return []string{r.Person}, nil
	case vaultv1.Operation_OPERATION_INSPECT_IMAGE:
		// Without a person, an image common to the people, in no vault.
		if r.Person != "" {
			return []string{r.Person}, nil
		}
	}
	return nil, nil
}

// holdWork takes the work locks of r, without waiting: nil and the answer
// to give when it cannot, osixia-atoll-agent holding one, the computer locked.
func holdWork(r *vaultv1.Request) (*vaultwork.Shares, *vaultv1.Response, error) {
	persons, err := workPersons(r)
	if err != nil {
		return nil, &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}, err
	}
	if len(persons) == 0 {
		return nil, nil, nil
	}
	shares, err := vaultwork.Share(workDir, persons...)
	if errors.Is(err, vaultwork.ErrLocked) {
		refused := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_BUSY}
		// Only a backup answer has the room for a message.
		if r.Operation == vaultv1.Operation_OPERATION_MANAGED_BACKUP {
			refused.BackupError = lockedMessage
		}
		return nil, refused, err
	}
	if err != nil {
		return nil, &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}, err
	}
	return shares, nil, nil
}

// lockedMessage is told to the work refused while the computer is locked;
// only a backup answer has the room for it.
const lockedMessage = "Cet ordinateur est verrouillé. Déverrouillez-le avant de continuer."

// refuseSuspended gives the answer to r when it must not be done: a work on
// a space whose vault is suspended (ARCHITECTURE.md 11.1.3), which would
// wait on its device until the key comes back, or a suspension asked while
// osixia-atoll-agent does not hold the work lock of the space, the proof that no
// work of this service runs on it any more. Nil when r goes on.
func refuseSuspended(vaults *vault.Vaults, r *vaultv1.Request) (*vaultv1.Response, error) {
	persons, err := workPersons(r)
	if err != nil {
		return nil, nil // holdWork refuses it
	}
	if vaults.RefusedWhileSuspended(r, persons) {
		refused := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_BUSY, Suspended: true}
		if r.Operation == vaultv1.Operation_OPERATION_MANAGED_BACKUP {
			refused.BackupError = lockedMessage
		}
		return refused, errors.New("the vault is suspended")
	}
	if r.Operation == vaultv1.Operation_OPERATION_SUSPEND {
		if err := workLockHeld(r.Person); err != nil {
			return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}, err
		}
	}
	return nil, nil
}

// workLockHeld tells whether osixia-atoll-agent holds the work lock of person
// exclusive: a shared lock is then refused at once. Obtained, it is let go
// at once, and the suspension refused.
func workLockHeld(person string) error {
	shares, err := vaultwork.Share(workDir, person)
	if errors.Is(err, vaultwork.ErrLocked) {
		return nil
	}
	if err != nil {
		return err
	}
	shares.Close()
	return errors.New("osixia-atoll-agent does not hold the work lock of this space")
}
