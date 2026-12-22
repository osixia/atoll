package enrollment

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"

	contract "github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// Offline drives the offline enrollment of a new computer by a key
// (ARCHITECTURE.md 6.0, « Inscription hors ligne par clé USB », and 6.0.2):
// the organization file read on a key begins it, the signed request is
// written on a key, the response brought back is checked, kept, then
// applied, again after a cut until it is done. Everything that comes from a
// key is untrusted: bounded here, then decoded strictly and checked by the
// contract (contracts/enrollment) before it is kept; a file is known by its
// content alone, never by its name. The caller checks beforehand that the
// computer is new and not enrolled.
type Offline struct {
	store *Store
	// apply applies the initial configuration of a response; nil, no
	// response is accepted.
	apply Applier
	// done follows the application, once.
	done func()
	now  func() time.Time

	// op serializes the operations; phase and appliedNow are read without
	// it, by the start screen left alone, while a response applies.
	op         sync.Mutex
	phase      atomic.Int32
	appliedNow atomic.Bool
}

// Applier applies the initial configuration of an accepted response, read
// and its documents checked (contract.ReadConfiguration). Apply must be
// idempotent: after a cut, it is called again with the same response, and
// ends what was begun without doing it twice.
type Applier interface {
	Apply(ctx context.Context, response *enrollmentv1.EnrollmentResponse, configuration *contract.Configuration) error
}

// Installer installs the signed documents of the MDM for the MDM of anchor
// (policystore.Store.InstallMDM), with the revocation lists that came with
// them, checked at now: each checked again, none written unless all are,
// the same documents again changing nothing.
type Installer interface {
	InstallMDM(anchor policy.MDMAnchor, documents, lists [][]byte, now time.Time) (bool, error)
}

// InstallDocuments is the Applier of osixia-atoll-agent: the documents of
// the initial configuration (the organization, the computer, the policy
// of each person) installed by installer, as the MDM's, for the name it
// knows this computer by and the CAs of the organization file, with the
// revocation lists of the response, kept from then on, at the time the
// response was accepted: a certificate that expires meanwhile does not
// stop an application cut. Installed in one go, then the same again after
// a cut: nothing is left half applied, nor applied twice.
func InstallDocuments(installer Installer) Applier { return documentInstaller{installer} }

type documentInstaller struct{ installer Installer }

func (d documentInstaller) Apply(_ context.Context, _ *enrollmentv1.EnrollmentResponse, c *contract.Configuration) error {
	_, err := d.installer.InstallMDM(c.Anchor, c.Documents, c.At.Lists.All(), c.At.Now)
	return err
}

var (
	// ErrNoEnrollment: no request waits for a response.
	ErrNoEnrollment = errors.New("Aucune inscription n’est en cours sur cet ordinateur.")
	// ErrUnsupported: this computer cannot apply a response yet.
	ErrUnsupported = errors.New("Cet ordinateur ne sait pas encore appliquer une réponse d’inscription.")
	// ErrResponse refuses a response, without saying why: for another
	// computer, used, expired, altered or not a response at all.
	ErrResponse = errors.New("Ce fichier n’est pas une réponse d’inscription valable pour cet ordinateur.")
	// ErrOrganization refuses an organization file for an enrollment.
	ErrOrganization = errors.New("Ce fichier d’organisation ne permet pas d’inscrire cet ordinateur.")
)

// NewOffline drives the enrollment kept in store. apply nil refuses every
// response; done, which may be nil, follows the application.
func NewOffline(store *Store, apply Applier, done func()) (*Offline, error) {
	o := &Offline{store: store, apply: apply, done: done, now: time.Now}
	phase, _, err := store.Status()
	if err != nil {
		return nil, err
	}
	o.phase.Store(int32(phase))
	return o, nil
}

// Phase is where the enrollment is.
func (o *Offline) Phase() Phase { return Phase(o.phase.Load()) }

// Enrolling tells whether an enrollment is under way: begun and not
// applied, or applied since this start, the computer not handed over yet.
// Nothing turns the computer off meanwhile (ARCHITECTURE.md 6.0.1,
// « Écran laissé seul »).
func (o *Offline) Enrolling() bool {
	if o == nil {
		return false
	}
	switch o.Phase() {
	case PhasePending, PhaseAccepted:
		return true
	}
	return o.appliedNow.Load()
}

// Begin begins the enrollment with organization, an organization file that
// names an MDM, or takes it up again: the same request while it holds, a
// new one once expired or for another file, as long as no response is
// accepted.
func (o *Offline) Begin(organization []byte) error {
	o.op.Lock()
	defer o.op.Unlock()
	if len(organization) == 0 || len(organization) > MaxOrganization {
		return ErrOrganization
	}
	if _, err := o.store.Start(organization, o.now()); err != nil {
		if errors.Is(err, contract.ErrInvalid) {
			return ErrOrganization
		}
		return err
	}
	o.phase.Store(int32(PhasePending))
	return nil
}

// Abandon forgets an enrollment whose response is not accepted yet: the
// organization file that began it was replaced by one without an MDM, or
// is gone. Accepted or applied, it stays.
func (o *Offline) Abandon() error {
	o.op.Lock()
	defer o.op.Unlock()
	if o.Phase() != PhasePending {
		return nil
	}
	if err := o.store.Discard(); err != nil {
		return err
	}
	o.phase.Store(int32(PhaseNone))
	return nil
}

// RequestFile is the request waiting for its response and the name to
// write it under on a key: a help to tell requests apart there, never what
// tells the computer.
func (o *Offline) RequestFile() (string, []byte, error) {
	o.op.Lock()
	defer o.op.Unlock()
	request, err := o.store.Request()
	if err != nil {
		return "", nil, err
	}
	if request == nil {
		return "", nil, ErrNoEnrollment
	}
	digest := sha256.Sum256(request)
	return "osixia-atoll-" + hex.EncodeToString(digest[:8]) + RequestExtension, request, nil
}

// WriteRequest writes the request on a key by write, which creates a new
// file and gives its path (usbvm.Write.Write). A key taken out meanwhile
// fails the writing and changes nothing: the same request is written again.
func (o *Offline) WriteRequest(write func(name string, data []byte) (string, error)) (string, error) {
	name, request, err := o.RequestFile()
	if err != nil {
		return "", err
	}
	return write(name, request)
}

// RequestDigest is the digest of the request waiting or accepted, which
// the computer shows for the operator to compare with the console of the
// MDM.
func (o *Offline) RequestDigest() ([sha256.Size]byte, error) {
	_, digest, err := o.store.Status()
	return digest, err
}

// Respond checks raw, a response read on a key, against the request
// waiting, keeps it, then applies it. The same response again, after a cut
// during its application, ends it. A response for another computer or
// request, one already applied, expired, altered or too large is refused
// before anything is kept.
func (o *Offline) Respond(ctx context.Context, raw []byte) error {
	o.op.Lock()
	defer o.op.Unlock()
	if len(raw) == 0 || len(raw) > contract.MaxResponse {
		return ErrResponse
	}
	switch o.Phase() {
	case PhaseNone:
		return ErrNoEnrollment
	case PhaseApplied:
		return ErrResponse
	}
	if o.apply == nil {
		return ErrUnsupported
	}
	if err := o.store.Accept(raw, o.now()); err != nil {
		log.Printf("enrollment: response refused: %v", err)
		return ErrResponse
	}
	o.phase.Store(int32(PhaseAccepted))
	return o.finish(ctx)
}

// Resume ends, at a start, the application of a response accepted before a
// cut. Without one, it does nothing.
func (o *Offline) Resume(ctx context.Context) error {
	o.op.Lock()
	defer o.op.Unlock()
	if o.Phase() != PhaseAccepted {
		return nil
	}
	if o.apply == nil {
		return ErrUnsupported
	}
	return o.finish(ctx)
}

// finish applies the accepted response, then records it applied: the
// response and its configuration are dropped, the inventory identifier
// kept. Cut before the record, the next Resume applies it again. The
// caller holds o.op.
func (o *Offline) finish(ctx context.Context) error {
	response, configuration, err := o.store.Accepted()
	if err != nil {
		return err
	}
	if err := o.apply.Apply(ctx, response, configuration); err != nil {
		return err
	}
	var digest [sha256.Size]byte
	copy(digest[:], response.RequestDigest)
	if err := o.store.MarkApplied(digest, response.Revision); err != nil {
		return err
	}
	o.appliedNow.Store(true)
	o.phase.Store(int32(PhaseApplied))
	log.Printf("enrollment: applied, revision %d", response.Revision)
	if o.done != nil {
		o.done()
	}
	return nil
}
