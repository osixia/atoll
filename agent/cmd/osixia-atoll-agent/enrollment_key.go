package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/enrollment"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	contract "github.com/osixia/atoll/contracts/enrollment"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The screen of the offline enrollment by a key, at the first start of a
// new computer (ARCHITECTURE.md 6.0, « Inscription hors ligne par clé
// USB »): one screen that follows its steps, the request written on the key
// of the organization, its code compared by the service of the
// organization, the response brought back on a key, read, checked and
// applied, then the computer ready (Response.enrollment).
//
// The interface designates neither key nor file (ACTION_ENROLLMENT_*):
// osixia-atoll-agent writes the request on a key that carries an
// organization file, the key of the organization, and reads the responses
// of the keys, of this computer or of others beside it, telling them apart
// by their content signed by the MDM, never by their name. Everything read
// is untrusted: bounded by its kind (fileKinds), then checked by the
// contract (enrollment.Offline.Check, then Respond) before anything is
// kept. Both actions are refused but on a new computer that no MDM
// manages, while its request waits for its response.

// enrollmentWrittenName marks, in the folder of the enrollment, the request
// written on a key, by its digest: the screen waits for its response, after
// a restart too. Another request (expired, another organization file)
// makes it moot.
const enrollmentWrittenName = "request-written"

// maxResponsesRead bounds the responses read on the keys at one reading,
// those of other computers included: 1 MiB each at most. The next reading
// goes on with those after them (enrollmentKeys.passed).
const maxResponsesRead = 16

var (
	errEnrollmentRefused = errors.New("Cet ordinateur n’attend pas de réponse d’inscription.")
	errEnrollmentNoKey   = errors.New("Branchez la clé de votre organisation, celle qui porte son fichier, puis réessayez.")
	errEnrollmentRemoved = errors.New("Clé retirée trop tôt, rebranchez-la.")
	errEnrollmentNone    = errors.New("Aucune réponse sur la clé. Rebranchez la clé avec la réponse, puis réessayez.")
	errEnrollmentForeign = errors.New("Cette réponse est pour un autre ordinateur. Vérifiez le code avec votre service informatique.")
	errEnrollmentMore    = errors.New("Il y a beaucoup de réponses sur la clé, et celle de cet ordinateur n’a pas encore été trouvée. Réessayez pour lire les suivantes.")
	errEnrollmentApply   = errors.New("La réponse n’a pas pu être appliquée. Réessayez.")
)

// enrollmentKeys is the state of the screen: the last failure, by the step
// it happened at, and the step and code shown, read again only when they
// may have changed.
type enrollmentKeys struct {
	// op serializes the writings and readings.
	op sync.Mutex
	// listed are the responses on the keys at the last reading, by key,
	// path and size, and passed how many of the first were read, none for
	// this computer: the next reading goes on after them, while the keys
	// hold the same. With op held.
	listed []string
	passed int

	mu sync.Mutex
	// dir is the folder of the enrollment, where the mark of the request
	// written is; empty, none is kept.
	dir      string
	failure  string
	failedAt agentv1.EnrollmentStep
	// revision changes with the enrollment; shown is valid for shownAt.
	revision, shownAt uint64
	shownPhase        enrollment.Phase
	shown             *agentv1.Enrollment
	// reading: a response found on a key is being read, checked and
	// applied.
	reading bool
	// following: the keys plugged in are followed (followKeys).
	following bool
}

var enrollmentScreen enrollmentKeys

// changed makes the step and the code read again.
func (k *enrollmentKeys) changed() {
	k.mu.Lock()
	k.revision++
	k.mu.Unlock()
}

// setDir sets the folder of the enrollment.
func (k *enrollmentKeys) setDir(dir string) {
	k.mu.Lock()
	k.dir = dir
	k.revision++
	k.mu.Unlock()
}

// view is where the enrollment of o is, for the start window: nil unless
// one is under way on a new computer. Without a change since the last
// view, nothing is read again.
func (k *enrollmentKeys) view(o *enrollment.Offline, newComputer func() bool) *agentv1.Enrollment {
	if !o.Enrolling() || !newComputer() {
		return nil
	}
	phase := o.Phase()
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.shown == nil || k.shownAt != k.revision || k.shownPhase != phase {
		shown := &agentv1.Enrollment{}
		switch phase {
		case enrollment.PhasePending, enrollment.PhaseAccepted:
			digest, err := o.RequestDigest()
			if err != nil {
				log.Printf("enrollment: %v", err)
				return nil
			}
			shown.Code = contract.Code(digest)
			shown.Step = agentv1.EnrollmentStep_ENROLLMENT_STEP_APPLYING
			if phase == enrollment.PhasePending {
				shown.Step = agentv1.EnrollmentStep_ENROLLMENT_STEP_WRITE
				if k.written(digest) {
					shown.Step = agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE
				}
			}
		default:
			shown.Step = agentv1.EnrollmentStep_ENROLLMENT_STEP_READY
		}
		k.shown, k.shownAt, k.shownPhase = shown, k.revision, phase
	}
	out := &agentv1.Enrollment{Step: k.shown.Step, Code: k.shown.Code, Reading: k.reading}
	if k.failedAt == out.Step {
		out.Error = k.failure
	}
	return out
}

// setReading tells the start window that a response is being read, or
// no longer.
func (k *enrollmentKeys) setReading(on bool) {
	k.mu.Lock()
	k.reading = on
	k.mu.Unlock()
	stateChanges.bump()
}

// written tells whether the request of digest was written on a key. The
// caller holds k.mu.
func (k *enrollmentKeys) written(digest [sha256.Size]byte) bool {
	if k.dir == "" {
		return false
	}
	mark, err := readKept(filepath.Join(k.dir, enrollmentWrittenName))
	return err == nil && string(mark) == hex.EncodeToString(digest[:])
}

// markWritten keeps, or forgets with nil, the request written.
func (k *enrollmentKeys) markWritten(digest *[sha256.Size]byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.revision++
	if k.dir == "" {
		return
	}
	path := filepath.Join(k.dir, enrollmentWrittenName)
	if digest == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("enrollment: %v", err)
		}
		return
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(hex.EncodeToString(digest[:])), 0o600); err != nil {
		log.Printf("enrollment: %v", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		log.Printf("enrollment: %v", err)
	}
}

// fail keeps the failure of the step at, or forgets it with nil.
func (k *enrollmentKeys) fail(at agentv1.EnrollmentStep, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.failure, k.failedAt = "", agentv1.EnrollmentStep_ENROLLMENT_STEP_UNSPECIFIED
	if err != nil {
		k.failure, k.failedAt = err.Error(), at
	}
}

// enrollmentAction tells an action of the enrollment by a key.
func enrollmentAction(a agentv1.Action) bool {
	return a == agentv1.Action_ACTION_ENROLLMENT_WRITE_REQUEST || a == agentv1.Action_ACTION_ENROLLMENT_READ_RESPONSE
}

// serve writes the request or reads the response for r on the keys of
// side: allowed only on a new computer that no MDM manages (eligible),
// while the request of o waits. organizationDir is the folder of the kept
// organization file, which makes a request past its date again.
func (k *enrollmentKeys) serve(ctx context.Context, r *agentv1.Request, side storageFiles, o *enrollment.Offline, eligible bool, organizationDir string) error {
	k.op.Lock()
	defer k.op.Unlock()
	if !eligible || o == nil || o.Phase() != enrollment.PhasePending {
		return errEnrollmentRefused
	}
	if r.Action == agentv1.Action_ACTION_ENROLLMENT_WRITE_REQUEST {
		// The same request while it holds, a new one past its date.
		if err := followKeptOrganization(o, organizationDir, true); err != nil {
			log.Printf("enrollment: %v", err)
		}
		if o.Phase() != enrollment.PhasePending {
			return errEnrollmentRefused
		}
		err := agentipc.Tell("enrollment request", "La demande n’a pas pu être écrite sur la clé. Vérifiez la clé, puis réessayez.", k.writeRequest(side, o))
		k.fail(agentv1.EnrollmentStep_ENROLLMENT_STEP_WRITE, err)
		return err
	}
	_, err := k.read(ctx, side, o, false)
	return err
}

// read reads the response of o on the keys of side, applies it, and keeps
// the failure for the screen. auto: for a key just plugged in, which may
// carry anything; without a response on the keys, or with the keys not
// listed, nothing is kept nor said. found: a response was on the keys,
// for this computer or not. The caller holds k.op.
func (k *enrollmentKeys) read(ctx context.Context, side storageFiles, o *enrollment.Offline, auto bool) (found bool, err error) {
	err = k.readResponse(ctx, side, o, func() {
		found = true
		k.setReading(true)
	})
	if found {
		defer k.setReading(false)
	}
	if auto && !found {
		return false, nil
	}
	at := agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE
	if errors.Is(err, contract.ErrExpired) {
		// A new request to write, its step telling it.
		k.markWritten(nil)
		at = agentv1.EnrollmentStep_ENROLLMENT_STEP_WRITE
	}
	if err != nil {
		err = agentipc.Tell("enrollment response", errEnrollmentApply.Error(), enrollmentWords(err, time.Now()))
	}
	k.fail(at, err)
	k.changed()
	return found, err
}

// writeRequest writes the request of o on a key that carries an
// organization file, the first that takes it.
func (k *enrollmentKeys) writeRequest(side storageFiles, o *enrollment.Offline) error {
	if side == nil {
		return errNoKeys
	}
	kind := fileKinds[agentv1.FileKind_FILE_KIND_ORGANIZATION_BOOTSTRAP]
	files, _, err := side.Files(kind.extensions, kind.maxSize)
	if err != nil {
		return err
	}
	var buses []string
	for _, f := range files {
		if !slices.Contains(buses, f.BusId) {
			buses = append(buses, f.BusId)
		}
	}
	if len(buses) == 0 {
		return errEnrollmentNoKey
	}
	for _, bus := range buses {
		w, werr := side.NewWrite(bus, "")
		if err = werr; err != nil {
			continue
		}
		if _, err = o.WriteRequest(w.Write); err == nil {
			digest, derr := o.RequestDigest()
			if derr != nil {
				return derr
			}
			k.markWritten(&digest)
			return nil
		}
		log.Printf("enrollment: request on %s: %v", bus, err)
		if keyGone(side, bus, kind.extensions, kind.maxSize) {
			err = errEnrollmentRemoved
		}
	}
	return err
}

// readResponse reads the responses of the keys and applies the one of this
// computer. Those of other computers are passed over; none for it, the
// most telling refusal is said, or that more responses are to be read at
// the next try. found is called once responses are listed, before they are
// read. The caller holds k.op.
func (k *enrollmentKeys) readResponse(ctx context.Context, side storageFiles, o *enrollment.Offline, found func()) error {
	if side == nil {
		return errNoKeys
	}
	kind := fileKinds[agentv1.FileKind_FILE_KIND_ENROLLMENT_RESPONSE]
	files, _, err := side.Files(kind.extensions, kind.maxSize)
	if err != nil {
		return keyReadError{err}
	}
	if len(files) == 0 {
		return errEnrollmentNone
	}
	found()
	files, more := k.nextResponses(files)
	var refusal error
	for _, f := range files {
		// By parts: a response is larger than a file read whole.
		raw, err := readWhole(ctx, usbKeys{side}, f.BusId, f.Path, int(kind.maxSize))
		if err != nil {
			log.Printf("enrollment: response %s: %v", f.Path, err)
			if keyGone(side, f.BusId, kind.extensions, kind.maxSize) {
				k.listed = nil
				return errEnrollmentRemoved
			}
			refusal = cmpRefusal(refusal, keyReadError{err})
			continue
		}
		if err := o.Check(raw); err != nil {
			refusal = cmpRefusal(refusal, err)
			continue
		}
		// Its own: not applied, the next try reads it again.
		k.passed -= len(files)
		return o.Respond(ctx, raw)
	}
	if more && refusalRank(refusal) <= refusalRank(contract.ErrForeign) {
		return errEnrollmentMore
	}
	return refusal
}

// nextResponses are the responses of files to read now, maxResponsesRead at
// most: those after the ones already read, from the first again once all
// were or once the keys hold others. more tells that some are left for the
// next reading. The caller holds k.op.
func (k *enrollmentKeys) nextResponses(files []*usbvmv1.File) (next []*usbvmv1.File, more bool) {
	files = slices.SortedFunc(slices.Values(files), func(a, b *usbvmv1.File) int {
		return cmp.Or(cmp.Compare(a.BusId, b.BusId), cmp.Compare(a.Path, b.Path))
	})
	listed := make([]string, len(files))
	for i, f := range files {
		listed[i] = fmt.Sprintf("%s\x00%s\x00%d", f.BusId, f.Path, f.Size)
	}
	if k.passed >= len(files) || !slices.Equal(k.listed, listed) {
		k.passed = 0
	}
	k.listed = listed
	next = files[k.passed:min(k.passed+maxResponsesRead, len(files))]
	k.passed += len(next)
	return next, k.passed < len(files)
}

// refusalRank orders the refusals by what they tell: past its date or a
// clock behind, then a response unreadable, then for another computer,
// then one that is no response.
func refusalRank(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, contract.ErrExpired), errors.Is(err, contract.ErrClock):
		return 4
	case errors.Is(err, contract.ErrForeign):
		return 2
	case errors.Is(err, contract.ErrInvalid):
		return 1
	}
	return 3
}

// cmpRefusal keeps the refusal that tells most.
func cmpRefusal(kept, err error) error {
	if refusalRank(err) > refusalRank(kept) {
		return err
	}
	return kept
}

// enrollmentWords says err in everyday words, the time of the computer with
// an error of time (ARCHITECTURE.md 6.0, « Heure »).
func enrollmentWords(err error, now time.Time) error {
	at := now.Local().Format("02/01/2006 à 15:04")
	switch {
	case errors.Is(err, contract.ErrExpired):
		return fmt.Errorf("Cette réponse a expiré, refaites la demande. Cet ordinateur indique le %s : si ce n’est pas l’heure qu’il est, faites-la corriger par votre service informatique.", at)
	case errors.Is(err, contract.ErrClock):
		return fmt.Errorf("L’heure de cet ordinateur est fausse : il indique le %s. Faites-la corriger par votre service informatique, puis réessayez.", at)
	case errors.Is(err, contract.ErrForeign):
		return errEnrollmentForeign
	case errors.Is(err, contract.ErrInvalid):
		return enrollment.ErrResponse
	case errors.Is(err, errEnrollmentRemoved), errors.Is(err, errEnrollmentNone), errors.Is(err, errEnrollmentMore), errors.Is(err, errNoKeys),
		errors.Is(err, enrollment.ErrUnsupported), errors.Is(err, enrollment.ErrResponse), errors.Is(err, enrollment.ErrNoEnrollment):
		return err
	}
	// The key could not be read: as the side that holds the USB says it.
	var key keyReadError
	if errors.As(err, &key) {
		return key.error
	}
	// The application failed.
	log.Printf("enrollment: response: %v", err)
	return errEnrollmentApply
}

// keyReadError is a failure to read a key, told as the side that holds the
// USB says it (usbvm), in everyday words.
type keyReadError struct{ error }

func (e keyReadError) Unwrap() error { return e.error }

// keyGone tells whether the key bus is no longer plugged in: neither its
// files of the kind nor the key unreadable are listed any more.
func keyGone(side storageFiles, bus string, extensions []string, maxSize uint64) bool {
	files, unreadable, err := side.Files(extensions, maxSize)
	if err != nil {
		return false
	}
	return !slices.ContainsFunc(files, func(f *usbvmv1.File) bool { return f.BusId == bus }) && !slices.Contains(unreadable, bus)
}
