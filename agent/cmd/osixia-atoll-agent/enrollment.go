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
	"github.com/osixia/atoll/agent/internal/firmware"
	"github.com/osixia/atoll/agent/internal/tpmkey"
	"github.com/osixia/atoll/contracts/buildinfo"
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
// On our ISO only: an MDM manages no session added to a Linux
// (ARCHITECTURE.md 2.1, « Gestion par un MDM »). There, no enrollment is
// ever opened, and an organization file that names an MDM is refused
// (errFileSession).
//
// A response, its initial configuration read and its documents checked
// before it is kept, is applied by installing these documents in the
// policy store, as the MDM's (enrollment.InstallDocuments): the computer is
// then managed by the MDM of its organization file. Then its people are
// made, each ready for her first start (enrolledPeople).

// offlineEnrollment is the enrollment of this computer, nil until opened.
var offlineEnrollment atomic.Pointer[enrollment.Offline]

const enrollmentDir = "enrollment"

// errEnrollmentSession refuses an enrollment in a session added to a Linux.
var errEnrollmentSession = errors.New("inscription refusée : un MDM ne gère que les ordinateurs installés avec l’ISO d’Osixia Atoll")

// enrollmentTPM is the TPM that holds the signing key of the computer
// (ARCHITECTURE.md 6.1): the key is an object of its own under the storage
// key of the owner, that changes nothing in the TPM. Empty in tests.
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
	keys := enrollment.TPMKeys{TPM: tpmkey.TPM{Path: enrollmentTPM}}
	if tpmHeld {
		// Not made in a TPM the first start may still clear (tpm_held.go).
		return heldKeys{keys}
	}
	return keys
}

// openOfflineEnrollment opens the enrollment kept in agentDir, whose
// responses apply applies, ends the application of a response a cut
// interrupted, then follows the kept organization file in organizationDir
// when eligible: a new computer that no MDM manages. iso: on our ISO, which
// its requests say (deviceFacts); elsewhere, none is opened, begun nor
// resumed, whatever the folders hold. A failure is said and leaves no
// enrollment.
func openOfflineEnrollment(ctx context.Context, agentDir, organizationDir string, apply enrollment.Applier, eligible, iso bool) *enrollment.Offline {
	if !iso {
		return nil
	}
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
	store.SetFacts(func() *enrollmentv1.DeviceFacts {
		return deviceFacts(iso, newDiskSeal(), firmware.System, enrollment.DMIDir)
	})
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

// deviceFacts is what this computer says of itself in a request
// (ARCHITECTURE.md 7.3, « Ce que l’ordinateur donne au MDM »), read when
// one is signed, from what the agent knows: its version; our ISO or an
// added session; the strengthened chain and the disk encryption as the
// sealing sees them (diskseal.go), on our ISO; the TPM 2.0 as the
// firmware shows it (firmware.Read); the manufacturer, the model and the
// serial number of the firmware (enrollment.DMI). What it cannot tell
// stays unknown, never guessed. Declarations, never proofs: a computer
// changed can say anything.
func deviceFacts(iso bool, seal diskSeal, fw firmware.Paths, dmi string) *enrollmentv1.DeviceFacts {
	f := &enrollmentv1.DeviceFacts{
		Installation: enrollmentv1.Installation_INSTALLATION_SESSION,
		Tpm:          tpmFact(firmware.Read(fw).TPM),
		// In an added session, Atoll neither installs the chain of the
		// start nor knows how the person's Linux keeps its disk.
		StrengthenedChain: enrollmentv1.DeviceFact_DEVICE_FACT_NO,
	}
	if v := buildinfo.Version(); contract.ValidDeviceText(v, contract.MaxVersion) {
		f.AtollVersion = v
	}
	if iso {
		f.Installation = enrollmentv1.Installation_INSTALLATION_ISO
		f.DiskEncrypted = diskEncrypted(seal)
		f.StrengthenedChain = strengthenedChain(seal, f.DiskEncrypted)
	}
	f.Manufacturer, f.Model, f.SerialNumber = enrollment.DMI(dmi)
	return f
}

// diskEncrypted: root and data each opened over one encrypted partition
// (diskSeal.backing); either absent, not encrypted (the installation
// without the strengthened chain leaves both in clear); unknown otherwise.
// dataVolume is the name under which the crypttab opens data, by its key
// kept in root (ARCHITECTURE.md 6.0.1, « Liaison au TPM »).
const dataVolume = "osixia-atoll-data"

func diskEncrypted(seal diskSeal) enrollmentv1.DeviceFact {
	_, root := seal.backing(sealedVolumes[0])
	_, data := seal.backing(dataVolume)
	switch {
	case errors.Is(root, fs.ErrNotExist) || errors.Is(data, fs.ErrNotExist):
		return enrollmentv1.DeviceFact_DEVICE_FACT_NO
	case root == nil && data == nil:
		return enrollmentv1.DeviceFact_DEVICE_FACT_YES
	}
	return enrollmentv1.DeviceFact_DEVICE_FACT_UNSPECIFIED
}

// strengthenedChain: Secure Boot active under the product's keys alone,
// as the sealing requires them (diskSeal.productKeysOnly), with the disk
// encrypted.
func strengthenedChain(seal diskSeal, disk enrollmentv1.DeviceFact) enrollmentv1.DeviceFact {
	if ok, _ := seal.productKeysOnly(); !ok {
		return enrollmentv1.DeviceFact_DEVICE_FACT_NO
	}
	return disk
}

// tpmFact: a TPM 2.0, the only one Atoll uses; an older one counts as
// none.
func tpmFact(s firmware.State) enrollmentv1.DeviceFact {
	switch s {
	case firmware.On:
		return enrollmentv1.DeviceFact_DEVICE_FACT_YES
	case firmware.Off, firmware.Absent:
		return enrollmentv1.DeviceFact_DEVICE_FACT_NO
	}
	return enrollmentv1.DeviceFact_DEVICE_FACT_UNSPECIFIED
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

// enrolledPeople applies a response: its documents by documents, then its
// people (ARCHITECTURE.md 6.0, « Premier démarrage et
// inscription »). Each person keeps the identifier the MDM gives her, that
// of her policy, as hers on the computer: her policy, her vault and her
// admission are named by it, and the documents of the MDM that follow find
// her by it. For each, in this order, so that she never exists without
// what keeps her closed: the print of her activation code waited for
// (admissions), her secrets waiting, sealed under that code
// (pendingImports.AdoptEnrolled). Then, once all are ready, themselves, in
// one write (persons.Enroll), their accounts given. One already
// there was done whole. The unnamed person a new computer starts with, and
// the people of an organization file before, none of them started, go in
// that same write, and stay until then: a person exists only if the MDM or
// the administrator added her. Again after a cut, nothing is made twice.
// In an added session, nothing applies: an MDM does not manage it.
type enrolledPeople struct {
	documents enrollment.Installer
	iso       bool
	people    *persons
	admitted  *admissions
	pending   *pendingImports
}

// add adds p, made ready for her first start as told above, since the
// enrollment, by the document whose digest is addition (mdm_addition.go).
// One already there is left as she is.
func (e enrolledPeople) add(p contract.Person, addition []byte) error {
	if err := e.prepare(p); err != nil {
		return err
	}
	return e.people.AddEnrolled(p.ID, p.Name, addition)
}

// prepare keeps what p needs for her first start, before she is there.
func (e enrolledPeople) prepare(p contract.Person) error {
	if e.people.Enrolled(p.ID) {
		return nil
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
	return nil
}

func (e enrolledPeople) Apply(ctx context.Context, response *enrollmentv1.EnrollmentResponse, c *contract.Configuration) error {
	if !e.iso {
		return errEnrollmentSession
	}
	if err := enrollment.InstallDocuments(e.documents).Apply(ctx, response, c); err != nil {
		return err
	}
	if len(c.People) == 0 {
		return nil
	}
	for _, p := range c.People {
		if err := e.prepare(p); err != nil {
			return err
		}
	}
	return e.people.Enroll(c.People)
}
