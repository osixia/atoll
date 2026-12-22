package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/tpmkey"
	"github.com/osixia/atoll/contracts/orgfile"
)

// The offline enrollment of a new computer by a key (ARCHITECTURE.md 6.0,
// « Inscription hors ligne par clé USB »; enrollment.Offline), kept in its
// own folder of the agent's. The organization file kept on a new computer
// that no MDM manages begins it when it names an MDM, at each start and
// once one brought on a key replaces it; one without an MDM abandons it
// while no response is accepted. While it is under way, nothing turns the
// computer off (start_off.go).
//
// A response, its initial configuration read and its documents checked
// before it is kept, is applied by installing these documents in the
// policy store, as the MDM's (enrollment.InstallDocuments): the computer is
// then managed by the MDM of its organization file. The secrets of the
// organization are not in it yet (contracts/enrollment).

// offlineEnrollment is the enrollment of this computer, nil until opened.
var offlineEnrollment atomic.Pointer[enrollment.Offline]

const enrollmentDir = "enrollment"

// enrollmentTPM is the TPM that holds the signing key of the computer
// (ARCHITECTURE.md 6.1), on our ISO as in a session added to a Linux: the
// key is an object of its own under the storage key of the owner, that
// changes nothing in the TPM. Empty in tests.
var enrollmentTPM = "/dev/tpmrm0"

// deviceKeys is the TPM of the computer, nil without one: the key is then
// kept in software, and the request says so.
func deviceKeys() enrollment.DeviceKeys {
	if enrollmentTPM == "" {
		return nil
	}
	if _, err := os.Stat(enrollmentTPM); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return enrollment.TPMKeys{TPM: tpmkey.TPM{Path: enrollmentTPM}}
}

// openOfflineEnrollment opens the enrollment kept in agentDir, whose
// responses installer applies, ends the application of a response a cut
// interrupted, then follows the kept organization file in organizationDir
// when eligible: a new computer that no MDM manages. A failure is said and
// leaves no enrollment.
func openOfflineEnrollment(ctx context.Context, agentDir, organizationDir string, installer enrollment.Installer, eligible bool) *enrollment.Offline {
	dir := filepath.Join(agentDir, enrollmentDir)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		log.Printf("enrollment: %v", err)
		return nil
	}
	// The mark of the request written on a key (enrollment_key.go).
	enrollmentScreen.setDir(dir)
	store, err := enrollment.OpenStoreWithTPM(dir, deviceKeys())
	if err != nil {
		log.Printf("enrollment: %v", err)
		return nil
	}
	o, err := enrollment.NewOffline(store, enrollment.InstallDocuments(installer), nil)
	if err != nil {
		store.Close()
		log.Printf("enrollment: %v", err)
		return nil
	}
	if err := o.Resume(ctx); err != nil {
		log.Printf("enrollment: resuming the application: %v", err)
	}
	if err := followKeptOrganization(o, organizationDir, eligible); err != nil {
		log.Printf("enrollment: %v", err)
	}
	return o
}

// followKeptOrganization begins or takes up the enrollment with the kept
// organization file when it names an MDM, and abandons one with no
// response accepted when it does not or is gone. Not eligible, or with a
// response accepted, nothing changes.
func followKeptOrganization(o *enrollment.Offline, organizationDir string, eligible bool) error {
	if o == nil || !eligible {
		return nil
	}
	// The step and the code shown may change.
	defer enrollmentScreen.changed()
	switch o.Phase() {
	case enrollment.PhaseAccepted, enrollment.PhaseApplied:
		return nil
	}
	raw, err := readKept(filepath.Join(organizationDir, orgfile.Name))
	if errors.Is(err, fs.ErrNotExist) {
		return o.Abandon()
	}
	if err != nil {
		return err
	}
	file, err := orgfile.Read(raw, time.Now())
	if err != nil {
		return err
	}
	if file.Mdm == nil {
		return o.Abandon()
	}
	return o.Begin(raw)
}
