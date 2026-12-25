package islets

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/strictjson"
)

// An islet of a publisher in its state of base takes his new version
// (ARCHITECTURE.md 12.9 and 13.3): nothing of the person in it, its disk is
// made again over the new image, its record and its VM too, its name, its
// colour, its icon, its identifier and its instance of the policy kept.
// osixia-atoll-agent decides: Authorize asks it, with the disk read before a layer
// gets its parent here.

// Authorize asks osixia-atoll-agent whether the islet id may take the version of
// manifest and signature; disk is its disk downloaded, empty when its image
// is already here, which osixia-atoll-agent read then.
type Authorize func(ctx context.Context, id string, manifest, signature []byte, disk string) error

// ErrNotUpdatable refuses a version that is not one of the islet.
var ErrNotUpdatable = errors.New("Cet îlot ne peut pas prendre cette version.")

// nextSuffix marks the disk and the record of the new version, until they
// replace the former ones; Load finishes or forgets them.
const nextSuffix = ".next"

// previousRecordFile is the record of the former version a renewal kept, to
// go back to it (ARCHITECTURE.md 12.9, « Îlot utilisé »).
const previousRecordFile = "record.previous.json"

// Update gives the islet id, stopped, the version of the islet file src,
// checked against expect as an import, authorized by authorize.
func (s *Store) Update(ctx context.Context, id string, src io.Reader, expect func(isletfile.Manifest, bool) error, authorize Authorize, report func(Progress), proofs ...*agentv1.SignedCatalog) (Record, error) {
	return s.update(ctx, id, src, expect, authorize, report, false, false, proofs...)
}

// Renew is Update for an islet worked in, as the person asked: made again
// over its new version, emptied; keep keeps its former version aside,
// osixia-atoll-agent moving its disk, its boot variables and its TPM, its record
// kept here, to go back to it (Revert). authorize asks the renewal.
func (s *Store) Renew(ctx context.Context, id string, src io.Reader, expect func(isletfile.Manifest, bool) error, authorize Authorize, report func(Progress), keep bool, proofs ...*agentv1.SignedCatalog) (Record, error) {
	return s.update(ctx, id, src, expect, authorize, report, true, keep, proofs...)
}

func (s *Store) update(ctx context.Context, id string, src io.Reader, expect func(isletfile.Manifest, bool) error, authorize Authorize, report func(Progress), renew, keep bool, proofs ...*agentv1.SignedCatalog) (Record, error) {
	if !s.importing.TryLock() {
		return Record{}, ErrBusy
	}
	defer s.importing.Unlock()
	if len(proofs) > 0 {
		s.sourceProof = proofs[0]
	}
	defer func() { s.sourceProof = nil }()
	if _, err := s.resumeUpdate(ctx, id); err != nil {
		return Record{}, err
	}
	former, ok := s.find(id)
	if !ok {
		return Record{}, ErrUnknown
	}
	if former.UpdatePending {
		if err := s.completeUpdate(ctx, &former); err != nil {
			return Record{}, err
		}
	}
	if !former.Verified || former.Publisher == "" {
		return Record{}, ErrNotUpdatable
	}
	prepared := filepath.Join(s.Dir, preparation)
	if err := os.RemoveAll(prepared); err != nil {
		return Record{}, err
	}
	if err := os.MkdirAll(prepared, 0o700); err != nil {
		return Record{}, err
	}
	defer os.RemoveAll(prepared)
	f, err := isletfile.Open(src, s.keys())
	if err != nil {
		log.Printf("islets: update: %v", err)
		return Record{}, ErrRefused
	}
	m := f.Manifest
	if err := s.checkRevocations(m, f.Signature); err != nil {
		return Record{}, err
	}
	if m.Architecture != former.Arch() || !f.Verified || m.Publisher == nil || m.Publisher.ID != former.Publisher || m.Publisher.Islet != former.PublisherIslet {
		return Record{}, ErrNotUpdatable
	}
	if expect != nil {
		if err := expect(m, true); err != nil {
			log.Printf("islets: update: not what was announced: %v", err)
			return Record{}, ErrRefused
		}
	}
	if m.Version == former.Version {
		return former, nil
	}
	parent := ""
	if m.From != nil {
		if !s.HasParent(*m.From) {
			return Record{}, ErrNoParent{Parent: *m.From}
		}
		parent = m.From.SHA256
	}
	allow := func(disk string) error { return authorize(ctx, id, f.Raw, f.Signature, disk) }
	if s.hasImage(m.Disk.SHA256) && !(s.KeepSource != nil && s.personalSource(m) && !exists(filepath.Join(s.Dir, "references", "images", m.Disk.SHA256, referenceFile))) {
		if err := allow(""); err != nil {
			return Record{}, err
		}
	} else if err := s.importImage(ctx, f, parent, filepath.Join(prepared, imageDir), report, allow); err != nil {
		return Record{}, err
	}
	r := record(id, m, true, former.Name)
	r.Instance, r.ImageName, r.AddedUnixNano = former.Instance, former.ImageName, former.AddedUnixNano
	r.UpdatePending = s.CommitUpdate != nil
	r.KeyID = isletfile.SignerID(f.Signature)
	r.Image = m.Disk.SHA256
	if m.From != nil {
		r.Parent = m.From.SHA256
	}
	report(Progress{Phase: PhaseFinish, Done: m.Disk.Size, Total: m.Disk.Size})
	intent := versionIntent{Kind: "switch", Record: r, Renew: renew}
	if renew && keep {
		intent.Previous = &former
	}
	if err := s.switchTo(ctx, intent); err != nil {
		// A partially renamed transaction may already use the new image.
		// Load resolves its journal before pruning anything.
		return Record{}, err
	}
	s.pruneImages()
	if err := s.completeUpdate(ctx, &r); err != nil {
		return Record{}, err
	}
	return r, nil
}

// completeUpdate is idempotent across a lost reply or a restart. The marker
// belongs to the new record and cannot precede the durable disk substitution.
func (s *Store) completeUpdate(ctx context.Context, r *Record) error {
	if !r.UpdatePending {
		return nil
	}
	if s.CommitUpdate == nil {
		return errors.New("Le service doit confirmer la mise à jour. Réessayez.")
	}
	dir := filepath.Join(s.Dir, r.ID)
	if err := syncUpdateDir(dir); err != nil {
		return err
	}
	if err := s.CommitUpdate(ctx, r.ID, r.Version); err != nil {
		return err
	}
	done := *r
	done.UpdatePending = false
	raw, err := json.Marshal(done)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, recordFile)
	tmp, err := os.CreateTemp(dir, ".update-commit-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if err := syncUpdateDir(dir); err != nil {
		return err
	}
	*r = done
	s.mu.Lock()
	for i := range s.records {
		if s.records[i].ID == r.ID {
			s.records[i] = done
		}
	}
	s.mu.Unlock()
	return nil
}

// switchTo persists the target before asking the service to substitute the
// disk, boot variables and TPM. Load resumes the same operation after failure.
func (s *Store) switchTo(ctx context.Context, intent versionIntent) error {
	if s.SwitchVersion == nil {
		return errors.New("Cet îlot ne peut pas prendre cette version.")
	}
	if err := s.saveVersionIntent(intent.Record.ID, intent); err != nil {
		return err
	}
	_, err := s.finishUpdate(ctx, intent.Record.ID)
	return err
}

// neverBegun is a change of version osixia-atoll-agent refused before it
// began it, its intent forgotten here.
type neverBegun struct{ error }

func (e neverBegun) Unwrap() error { return e.error }

// resumeUpdate ends the change of version left by an earlier try, if any:
// one refused and forgotten leaves the islet as it was, and stops nothing.
func (s *Store) resumeUpdate(ctx context.Context, id string) (bool, error) {
	resumed, err := s.finishUpdate(ctx, id)
	var refused neverBegun
	if errors.As(err, &refused) {
		log.Printf("islets: %s: change of version forgotten: %v", id, err)
		return false, nil
	}
	return resumed, err
}

// forgetIntent forgets the intent of a change of version refused with err,
// never begun by osixia-atoll-agent.
func forgetIntent(dir string, err error) error {
	if forgetErr := os.Remove(filepath.Join(dir, versionIntentFile)); forgetErr != nil && !errors.Is(forgetErr, os.ErrNotExist) {
		return errors.Join(err, forgetErr)
	}
	if forgetErr := syncUpdateDir(dir); forgetErr != nil {
		return errors.Join(err, forgetErr)
	}
	return neverBegun{err}
}

// finishUpdate reconciles an intent before publishing its record. Worker
// receipts make both operations idempotent even when their reply was lost.
func (s *Store) finishUpdate(ctx context.Context, id string) (bool, error) {
	dir := filepath.Join(s.Dir, id)
	path := filepath.Join(dir, versionIntentFile)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		next := filepath.Join(dir, recordFile+nextSuffix)
		if !exists(next) {
			return false, nil
		}
		if err := os.Rename(next, filepath.Join(dir, recordFile)); err != nil {
			return false, err
		}
		return true, syncUpdateDir(dir)
	}
	if err != nil {
		return false, err
	}
	var intent versionIntent
	if len(raw) > 64<<10 || strictjson.Unmarshal(raw, &intent) != nil || intent.Record.ID != id {
		return false, errors.New("Le changement de version enregistré n’est pas lisible.")
	}
	switch intent.Kind {
	case "switch":
		if s.SwitchVersion == nil {
			return false, errors.New("Le service doit reprendre le changement de version.")
		}
		err = s.SwitchVersion(ctx, id)
		// Replayed after such a refusal, it would erase what the person
		// did since, told that nothing had changed. Any other failure, a
		// lost reply first, keeps it: the disk may be the new one.
		switch agentipc.ErrorCodeOf(err) {
		case agentv1.ErrorCode_ERROR_CODE_SWITCH_REFUSED, agentv1.ErrorCode_ERROR_CODE_NO_ROOM:
			return false, forgetIntent(dir, err)
		}
	case "revert":
		if s.RevertVersion == nil {
			return false, errors.New("Le service doit reprendre le retour à l’ancienne version.")
		}
		err = s.RevertVersion(ctx, id, intent.Record.Version, intent.Record.Image)
		// Refused for good by osixia-atoll-agent, which never began it:
		// forgotten rather than replayed. Any other failure keeps it.
		if agentipc.ErrorCodeOf(err) == agentv1.ErrorCode_ERROR_CODE_REVERT_REFUSED {
			return false, forgetIntent(dir, err)
		}
	default:
		return false, errors.New("Changement de version inconnu.")
	}
	if err != nil {
		return false, err
	}
	// The former version kept, or no longer, follows the disk: a change
	// refused leaves the one kept before.
	if intent.Renew {
		if err = s.savePrevious(dir, intent.Previous); err != nil {
			return false, err
		}
	}
	target := intent.Record
	b, err := json.Marshal(target)
	if err != nil {
		return false, err
	}
	next := filepath.Join(dir, recordFile+nextSuffix)
	if err = os.Remove(next); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err = writeSynced(next, b); err != nil {
		return false, err
	}
	if err = os.Rename(next, filepath.Join(dir, recordFile)); err != nil {
		return false, err
	}
	if err = syncUpdateDir(dir); err != nil {
		return false, err
	}
	if intent.Kind == "revert" {
		if err = os.Remove(filepath.Join(dir, previousRecordFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	if err = os.Remove(path); err != nil {
		return false, err
	}
	if err = syncUpdateDir(dir); err != nil {
		return false, err
	}
	s.mu.Lock()
	for i := range s.records {
		if s.records[i].ID == id {
			s.records[i] = target
		}
	}
	s.mu.Unlock()
	return true, nil
}

const versionIntentFile = "version-change.json"

type versionIntent struct {
	Kind   string `json:"kind"`
	Record Record `json:"record"`
	// Renew: the change replaces the former version kept aside by Previous,
	// or by none.
	Renew    bool    `json:"renew,omitempty"`
	Previous *Record `json:"previous,omitempty"`
}

// savePrevious keeps aside in dir the record of the former version, or
// forgets it without one. It may run again after an interruption.
func (s *Store) savePrevious(dir string, former *Record) error {
	path := filepath.Join(dir, previousRecordFile)
	if former == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := json.Marshal(former)
	if err != nil {
		return err
	}
	if err := os.Remove(path + nextSuffix); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeSynced(path+nextSuffix, b); err != nil {
		return err
	}
	return os.Rename(path+nextSuffix, path)
}

func (s *Store) saveVersionIntent(id string, intent versionIntent) error {
	dir := filepath.Join(s.Dir, id)
	if exists(filepath.Join(dir, versionIntentFile)) {
		return errors.New("Un changement de version doit d’abord se terminer.")
	}
	raw, err := json.Marshal(intent)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".version-change-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	_, err = temp.Write(raw)
	if err == nil {
		err = temp.Sync()
	}
	err = errors.Join(err, temp.Close())
	if err != nil {
		return err
	}
	if err = os.Rename(temp.Name(), filepath.Join(dir, versionIntentFile)); err != nil {
		return err
	}
	return syncUpdateDir(dir)
}

func syncUpdateDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ReconcileUpdates resumes durable intents and pending acknowledgements.
// Service receipts prevent a completed disk substitution from running twice.
func (s *Store) ReconcileUpdates(ctx context.Context) error {
	if !s.importing.TryLock() {
		return ErrBusy
	}
	defer s.importing.Unlock()
	for _, id := range s.ids() {
		if _, err := s.resumeUpdate(ctx, id); err != nil {
			return err
		}
	}
	s.mu.Lock()
	records := append([]Record(nil), s.records...)
	s.mu.Unlock()
	for _, r := range records {
		if r.UpdatePending {
			if err := s.completeUpdate(ctx, &r); err != nil {
				return err
			}
		}
	}
	return nil
}

// Revert puts the stopped islet id back on the former version its renewal
// kept: revert has osixia-atoll-agent put back its disk, boot variables and TPM,
// then its record follows, its name, colour and icon those of now.
func (s *Store) Revert(ctx context.Context, id string, revert func(context.Context, string, string, string) error) (Record, error) {
	if !s.importing.TryLock() {
		return Record{}, ErrBusy
	}
	defer s.importing.Unlock()
	s.RevertVersion = revert
	resumed, err := s.resumeUpdate(ctx, id)
	if err != nil {
		return Record{}, err
	}
	current, ok := s.find(id)
	if !ok {
		return Record{}, ErrUnknown
	}
	if resumed {
		return current, nil
	}
	previous, err := readRecord(filepath.Join(s.Dir, id, previousRecordFile), id)
	if err != nil {
		return Record{}, errors.New("Aucune ancienne version de cet îlot n’est gardée.")
	}
	previous.Name = current.Name
	previous.UpdatePending = false
	if err = s.saveVersionIntent(id, versionIntent{Kind: "revert", Record: previous}); err != nil {
		return Record{}, err
	}
	if _, err = s.finishUpdate(ctx, id); err != nil {
		return Record{}, err
	}
	return previous, nil
}

// DropPrevious drops the former version kept of the islet id: drop has
// osixia-atoll-agent remove it, then its record here goes.
func (s *Store) DropPrevious(ctx context.Context, id string, drop func(context.Context, string) error) error {
	if err := drop(ctx, id); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(s.Dir, id, previousRecordFile))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	s.pruneImages()
	return err
}
