package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/tpmkey"
	contract "github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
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
// then managed by the MDM of its organization file. Then its people are
// made, on our ISO, each ready for her first start (enrolledPeople).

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
// responses apply applies, ends the application of a response a cut
// interrupted, then follows the kept organization file in organizationDir
// when eligible: a new computer that no MDM manages. A failure is said and
// leaves no enrollment.
func openOfflineEnrollment(ctx context.Context, agentDir, organizationDir string, apply enrollment.Applier, eligible bool) *enrollment.Offline {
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
	o, err := enrollment.NewOffline(store, apply, nil)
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

// enrolledPeople applies a response: its documents by documents, then, on
// our ISO, its people (ARCHITECTURE.md 6.0, « Premier démarrage et
// inscription »). Each person keeps the identifier the MDM gives her, that
// of her policy, as hers on the computer: her policy, her vault and her
// admission are named by it, and the documents of the MDM that follow find
// her by it. For each, in this order, so that she never exists without
// what keeps her closed: the print of her activation code waited for
// (admissions), her secrets waiting, sealed under that code
// (pendingImports.AdoptEnrolled), then herself (persons.AddEnrolled), her
// account given on our ISO. One already there was done whole. Then the
// unnamed person a new computer starts with, and the people of an
// organization file before, none of them started, go
// (persons.RemoveForFile): a person exists only if the MDM or the
// administrator added her. Again after a cut, nothing is made twice. In
// an added session, a person is an account of the Linux: none is made,
// the documents alone apply.
type enrolledPeople struct {
	documents enrollment.Installer
	iso       bool
	people    *persons
	admitted  *admissions
	pending   *pendingImports
}

func (e enrolledPeople) Apply(ctx context.Context, response *enrollmentv1.EnrollmentResponse, c *contract.Configuration) error {
	if err := enrollment.InstallDocuments(e.documents).Apply(ctx, response, c); err != nil {
		return err
	}
	if !e.iso || len(c.People) == 0 {
		return nil
	}
	for _, p := range c.People {
		if e.people.Enrolled(p.ID) {
			continue
		}
		if e.people.WasRemoved(p.ID) {
			return fmt.Errorf("person %s removed before", p.ID)
		}
		if err := e.admitted.SetActivationPrint(p.ID, p.Activation[:]); err != nil {
			return err
		}
		if s := p.Secrets; s != nil {
			if err := e.pending.AdoptEnrolled(p.ID, p.Activation[:], s.Manifest, s.Nonce, s.Wrapped); err != nil {
				return err
			}
		}
		if err := e.people.AddEnrolled(p.ID, p.Name); err != nil {
			return err
		}
	}
	gone := e.people.OfFile("")
	if id := e.people.Default(); id != "" {
		gone = append(gone, id)
	}
	for _, id := range gone {
		if err := e.people.RemoveForFile(id); err != nil {
			return err
		}
	}
	return nil
}
