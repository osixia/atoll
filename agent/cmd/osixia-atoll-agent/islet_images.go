package main

import (
	"context"
	"errors"
	"log"
	"maps"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
)

// keepImage answers ACTION_KEEP_ISLET_IMAGE: the image of an islet kept in
// the images common to the people of the computer (ARCHITECTURE.md 2.1),
// its manifest verified here and its disk copied here, kept only if it is
// the one of the manifest. A layer needs the islet it is over kept first,
// each admitted as if added alone, isletfile.MaxChain under it at most
// (ARCHITECTURE.md 12.9). Kept: an image signed by a publisher trusted, which costs only
// room; one an islet of this computer stands on, its manifest verified when
// it was added, or the new version of one; else only where adding an islet is
// allowed. The copy runs on its own (imageKeeper): the answer tells where it
// is, asked again once a change came.
func (s *islets) keepImage(r *agentv1.Request) (*agentv1.IsletImageKeep, error) {
	var keys []isletfile.Key
	if s.keys != nil {
		keys = s.keys()
	}
	m, verified, err := isletfile.VerifyManifest(r.IsletManifest, r.IsletSignature, keys)
	if err != nil {
		log.Printf("islets: image manifest refused: %v", err)
		return nil, errors.New("Ce fichier d’îlot n’est pas valide.")
	}
	if isletfile.RevokedID(isletfile.SignerID(r.IsletSignature), s.revocations()) {
		return nil, isletfile.ErrRevoked
	}
	if !verified && s.verifiedOnly != nil && s.verifiedOnly() {
		return nil, errors.New("Cet ordinateur n’accepte que des îlots d’un éditeur de confiance.")
	}

	personal, proof, err := s.imageStorage(m, r.IsletCatalogs)
	if err != nil {
		return nil, err
	}
	if personal && s.privateSpace == nil {
		return nil, errors.New("L’espace personnel n’est pas disponible.")
	}
	dir := s.images
	who := ""
	if s.person != nil {
		who = s.person()
	}
	space := ""
	if personal {
		space, err = s.privateSpace(who)
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(space, "islets", "references", "images")
	}
	if dir == "" {
		return nil, errors.New("Les îlots ne sont pas disponibles.")
	}
	if !verified && !s.standsOn(m.Disk.SHA256) && !s.allowed() {
		return nil, errors.New("Ajouter un îlot n’est pas permis sur cet ordinateur.")
	}
	manifest, signature, path, session := r.IsletManifest, r.IsletSignature, r.IsletDiskPath, s.session
	// An image nobody trusted signed, and each of those under it, is kept
	// only once inspected (ARCHITECTURE.md 12.5): one already here that is
	// not yet goes through the work below, which then copies nothing.
	trusted, inspect := trustedImage(keys), imageInspector(who, s.callVault)
	already := func() bool {
		return isletimages.Has(dir, m.Disk.SHA256) &&
			!errors.Is(isletimages.InspectChain(context.Background(), dir, s.images, m.Disk.SHA256, trusted, nil), isletimages.ErrUninspected)
	}
	if isletimages.Has(dir, m.Disk.SHA256) {
		if err := isletimages.CheckRevocations(dir, s.images, m.Disk.SHA256, s.revocations()); err != nil {
			return nil, imageUnchecked(err)
		}
	}
	if verified {
		s.mu.Lock()
		err := s.endorseKept(m, r.IsletManifest, r.IsletSignature, who, keys)
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	// A registry proof is persisted even when the immutable disk was already here.
	if !personal && isletimages.Has(dir, m.Disk.SHA256) {
		if err := isletimages.RegistryProof(dir, m.Disk.SHA256, proof.Catalog, proof.Signature); err != nil {
			return nil, imageUnchecked(err)
		}
	}
	needs := computerRoom.common(uint64(m.Disk.Size))
	if personal {
		needs = computerRoom.own(uint64(m.Disk.Size))
	}
	return s.keeper.keepScoped(who, dir, m.Disk.SHA256, m.Disk.Size, needs, already, func(ctx context.Context, progress func(int64)) error {
		target := dir
		if personal {
			current, err := s.privateSpace(who)
			if err != nil || current != space {
				return errVaultLocked
			}
			roots, err := isletimages.OpenPrivate(space, session)
			if err != nil {
				return err
			}
			defer roots.Close()
			target = roots.Images()
			if m.From != nil && !isletimages.Has(target, m.From.SHA256) {
				if err := roots.UseCommon(s.images, m.From.SHA256); err != nil {
					return isletimages.ErrChain
				}
			}
		} else if m.From != nil && !isletimages.Has(s.images, m.From.SHA256) {
			return errors.New("Une image commune doit partir d’une image commune.")
		}
		if m.From != nil {
			// Read by its path: the manifests are not read through a
			// descriptor (RESOLVE_NO_MAGICLINKS).
			chain, err := isletimages.ParentChain(dir, s.images, m)
			if err != nil || len(chain) >= isletfile.MaxChain {
				return isletimages.ErrChain
			}
			if err := isletimages.InspectChain(ctx, dir, s.images, m.From.SHA256, trusted, inspect); err != nil {
				return err
			}
		}
		// The signer of the image, of its proof and of every image under
		// it: checked before the copy, and again once it is complete,
		// before it is published, trust being withdrawn meanwhile.
		revocation := func() error {
			revoked := s.revocations()
			if isletfile.RevokedID(isletfile.SignerID(signature), revoked) ||
				proof != nil && isletfile.RevokedID(isletfile.SignerID(proof.Signature), revoked) {
				return isletfile.ErrRevoked
			}
			if m.From != nil {
				return isletimages.CheckRevocations(dir, s.images, m.From.SHA256, revoked)
			}
			return nil
		}
		if err := revocation(); err != nil {
			return err
		}
		before := inspect
		if verified {
			before = nil
		}
		err := isletimages.KeepChecked(ctx, target, m, manifest, signature, path, session, progress, revocation, before)
		if err == nil {
			// Already kept, it was not copied.
			err = isletimages.InspectChain(ctx, dir, s.images, m.Disk.SHA256, trusted, inspect)
		}
		if err == nil {
			// Its own stored signature too, when it was already kept.
			err = isletimages.CheckRevocations(dir, s.images, m.Disk.SHA256, s.revocations())
		}
		if err == nil && proof != nil {
			err = isletimages.RegistryProof(target, m.Disk.SHA256, proof.Catalog, proof.Signature)
		}
		if err == nil && verified && s.updates != nil {
			err = s.updates.state.Verified(m.Disk.SHA256)
		}
		return err
	}), nil
}

// endorseKept gives the disk of m, when it is already kept from a file nobody
// trusted signed, for everyone or for the person who, the manifest and the
// signature just verified: the islet of its publisher is made over what the
// image says of itself, and would be refused. Never the reverse, and not
// while an islet without publisher stands on it, which that manifest no
// longer describes (ARCHITECTURE.md 12.7). The interface copies nothing
// again for a disk already here: this is asked when the islet is added or
// updated, not only when an image comes. The caller holds s.mu.
func (s *islets) endorseKept(m isletfile.Manifest, manifest, signature []byte, who string, keys []isletfile.Key) error {
	trusted := trustedImage(keys)
	// dir is read, target written: the same, but for the personal images
	// their pinned directory (personalImages).
	endorse := func(dir, target, owner string) error {
		unsigned, err := isletimages.Unsigned(dir, m.Disk.SHA256, trusted)
		if err != nil {
			return imageUnchecked(err)
		}
		if !unsigned {
			return nil
		}
		// A revoked signature found here still refuses: it is not erased.
		if err := isletimages.CheckSigner(dir, m.Disk.SHA256, s.revocations()); err != nil {
			return imageUnchecked(err)
		}
		if s.withoutPublisher(m.Disk.SHA256, owner) {
			return errors.New("Cet îlot est déjà sur cet ordinateur, ajouté depuis un fichier non vérifié. Vous pouvez continuer à l’utiliser. Pour le remplacer par celui-ci, copiez d’abord ailleurs ce que vous voulez garder, puis retirez-le.")
		}
		// Its print was computed when it was kept.
		if s.updates != nil {
			if err := s.updates.state.Verified(m.Disk.SHA256); err != nil {
				return imageUnchecked(err)
			}
		}
		if err := isletimages.Endorse(dir, target, m, manifest, signature); err != nil {
			return imageUnchecked(err)
		}
		log.Printf("islets: image %s now has the manifest of %s", m.Disk.SHA256, m.Publisher.ID)
		return nil
	}
	if s.images != "" {
		if err := endorse(s.images, s.images, ""); err != nil {
			return err
		}
	}
	if s.privateSpace == nil || who == "" {
		return nil
	}
	space, err := s.privateSpace(who)
	if err != nil || !isletimages.Has(personalImages(space), m.Disk.SHA256) {
		return nil
	}
	roots, err := isletimages.OpenPrivate(space, s.session)
	if err != nil {
		return imageUnchecked(err)
	}
	defer roots.Close()
	return endorse(personalImages(space), roots.Images(), who)
}

// withoutPublisher tells whether an islet without publisher stands on the
// image of print, or is still to be made over it by a policy: one of the
// person, or of anyone when empty. The caller holds s.mu.
func (s *islets) withoutPublisher(print, person string) bool {
	for _, e := range s.trusted.Entries() {
		if e.Islet && e.Publisher == "" && e.Image == print && (person == "" || e.Person == person) {
			return true
		}
	}
	promised := false
	if person == "" {
		if s.initialImages != nil {
			s.initialImages(func(images map[string]bool) { promised = images[print] })
		}
	} else if s.applied != nil {
		for _, rule := range s.applied().Islets {
			promised = promised || rule.Image == "" && rule.InitialImage == print
		}
	}
	return promised
}

// imageUnchecked is err for the person: the words of the checks of an image
// are theirs, the rest is technical.
func imageUnchecked(err error) error {
	for _, said := range []error{isletfile.ErrRevoked, isletimages.ErrChain, isletimages.ErrDisk, isletimages.ErrInspection, isletimages.ErrUninspected} {
		if errors.Is(err, said) {
			return err
		}
	}
	return agentipc.Explain("islets: image", isletimages.ErrUninspected.Error(), err)
}

// standsOn tells whether an islet of this computer stands on the image of
// print, or on a layer directly over it, or its new version prepared does.
func (s *islets) standsOn(print string) bool {
	for _, e := range s.trusted.Entries() {
		if e.Image == print || e.Parent == print {
			return true
		}
		if s.updates != nil {
			if p, ok := s.updates.state.Prepared(e.ID); ok && (p.Image == print || p.Parent == print) {
				return true
			}
		}
	}
	return false
}

// imageKeeper runs the copies of images, one at a time, each once: a copy of
// several gigabytes outlasts a request. Its progress, at most once a second,
// and its end are changes (changed), after which the interface asks again.
type imageKeeper struct {
	accept  func(string) bool
	mu      sync.Mutex
	jobs    map[string]*keepJob
	turn    sync.Mutex
	changed func()
}

type keepJob struct {
	owner       string
	cancel      context.CancelFunc
	ended       chan struct{}
	done, total int64
	finished    bool
	err         error
}

// keep starts the copy of print into dir, unless it runs or is kept, and
// tells where it is; a copy finished is told once, then forgotten.
func (k *imageKeeper) keep(dir, print string, total int64, copy func(progress func(int64)) error) *agentv1.IsletImageKeep {
	return k.keepScoped("", dir, print, total, computerRoom.common(uint64(max(total, 0))), func() bool { return isletimages.Has(dir, print) }, func(_ context.Context, progress func(int64)) error { return copy(progress) })
}

func (k *imageKeeper) keepScoped(owner, dir, print string, total int64, needs []roomNeed, already func() bool, copy func(context.Context, func(int64)) error) *agentv1.IsletImageKeep {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.accept != nil && !k.accept(owner) {
		return &agentv1.IsletImageKeep{Sha256: print, Finished: true, Error: "Votre espace est en cours de fermeture."}
	}
	jobKey := owner + "\x00" + filepath.Clean(dir) + "\x00" + print
	if j, ok := k.jobs[jobKey]; ok {
		state := &agentv1.IsletImageKeep{Sha256: print, Done: j.done, Total: j.total, Finished: j.finished}
		if j.finished {
			if errors.Is(j.err, context.Canceled) {
				state.Error = "La copie a été annulée."
			} else if j.err != nil {
				state.Error, state.ErrorCode = agentipc.Tell("islets: image", "Cet îlot n’a pas pu être ajouté. Réessayez.", j.err).Error(), agentipc.ErrorCodeOf(j.err)
			}
			delete(k.jobs, jobKey)
		}
		return state
	}
	if already() {
		return &agentv1.IsletImageKeep{Sha256: print, Done: total, Total: total, Finished: true}
	}
	if k.jobs == nil {
		k.jobs = map[string]*keepJob{}
	}
	if len(k.jobs) >= 64 {
		return &agentv1.IsletImageKeep{Sha256: print, Finished: true, Error: "Trop d’ajouts sont en cours. Attendez leur fin, puis réessayez."}
	}
	// Held from now on, a copy waiting for its turn too.
	held, hold, err := computerRoom.take(context.Background(), needs...)
	if err != nil {
		return &agentv1.IsletImageKeep{Sha256: print, Finished: true, Error: err.Error(), ErrorCode: agentipc.ErrorCodeOf(err)}
	}
	jobCtx, cancel := context.WithCancel(held)
	j := &keepJob{total: total, owner: owner, cancel: cancel, ended: make(chan struct{})}
	k.jobs[jobKey] = j
	changed := k.changed
	if changed == nil {
		changed = func() {}
	}
	go func() {
		k.turn.Lock()
		defer k.turn.Unlock()
		defer close(j.ended)
		defer cancel()
		var told time.Time
		err := jobCtx.Err()
		if err == nil {
			err = copy(jobCtx, func(done int64) {
				hold.done(done, total)
				k.mu.Lock()
				j.done = done
				k.mu.Unlock()
				if time.Since(told) >= time.Second {
					told = time.Now()
					changed()
				}
			})
		}
		err = hold.end(err)
		k.mu.Lock()
		j.finished, j.err = true, err
		k.mu.Unlock()
		if errors.Is(err, context.Canceled) {
			log.Printf("islets: image %s copy cancelled", print)
		} else if err != nil {
			log.Printf("islets: image %s not kept: %v", print, err)
		}
		changed()
	}()
	return &agentv1.IsletImageKeep{Sha256: print, Total: total}
}

// pruneImages removes the images common to the people that no islet of
// this computer stands on any more, even under a layer, nor the new version prepared of
// one, nor a copy running (ARCHITECTURE.md 2.1): osixia-atoll-agent alone knows the
// islets of every person, whose spaces may be closed. An islet whose image is
// unknown, added before it was kept, keeps them all, rather than lose the
// disk it stands on.
func (s *islets) pruneImages() {
	// Only unpublished transfer preparations may be reclaimed automatically.
	// Installed immutable references remain, even without an instance.
	s.pruneCache(true, nil)
}

// releaseImages removes the common images of prints an islet just left for
// another version of itself, and those under them (ARCHITECTURE.md 11.2.1,
// 12.9), unless an
// islet of anyone, a former version kept, a new version prepared or a copy
// running still stands on them. An image no islet ever left, preloaded or
// copied before use, stays.
func (s *islets) releaseImages(prints ...string) {
	released := map[string]bool{}
	for _, print := range prints {
		if print == "" {
			continue
		}
		released[print] = true
		chain, _ := isletimages.Chain(s.images, s.images, print)
		for _, under := range chain {
			released[under] = true
		}
	}
	if len(released) > 0 {
		s.pruneCache(true, released)
	}
}

func (s *islets) pruneCache(onlyPortable bool, released map[string]bool) {
	s.withImageUsage(func(used map[string]bool, keepPortable bool) {
		s.pruneUnusedImages(used, keepPortable, onlyPortable, released)
	})
}

// withImageUsage holds the islet and import policy locks through the operation.
// If a dependency cannot be determined the operation is never called.
func (s *islets) withImageUsage(use func(map[string]bool, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.images == "" || s.importingImages != 0 || s.updates != nil && s.updates.state.Check() != nil {
		return
	}
	used := map[string]bool{}
	// parents are those the list knows of the images it names.
	parents := map[string]string{}
	stands := func(image, parent string) {
		used[image], used[parent] = true, true
		parents[image] = parent
	}
	for _, e := range s.trusted.Entries() {
		if !e.Islet {
			continue
		}
		if e.Image == "" {
			log.Printf("islets: images kept, that of %s unknown", e.ID)
			return
		}
		stands(e.Image, e.Parent)
		if e.Previous != nil {
			if e.Previous.Image == "" {
				return
			}
			stands(e.Previous.Image, e.Previous.Parent)
		}
		if s.updates != nil {
			if p, ok := s.updates.state.Prepared(e.ID); ok {
				if p.Image == "" {
					return
				}
				stands(p.Image, p.Parent)
			}
		}
	}
	prune := func(initial map[string]bool) {
		for print := range initial {
			used[print] = true
		}
		// What a layer stands on, down its chain: a common image whose chain
		// cannot be read, or a personal one, perhaps in a closed vault, over
		// a common image not known, keeps them all.
		for print := range maps.Clone(used) {
			if print == "" {
				continue
			}
			if !isletimages.Has(s.images, print) {
				if _, known := parents[print]; !known {
					log.Printf("islets: images kept, what %s stands on unknown", print)
					return
				}
				continue
			}
			chain, err := isletimages.Chain(s.images, s.images, print)
			if err != nil {
				log.Printf("islets: images kept, what %s stands on unknown: %v", print, err)
				return
			}
			for _, under := range chain {
				used[under] = true
			}
		}
		use(used, initial == nil)
	}
	if s.initialImages == nil {
		prune(nil)
	} else {
		s.initialImages(prune)
	}
}

func (s *islets) pruneUnusedImages(used map[string]bool, keepPortable, onlyPortable bool, released map[string]bool) {
	for _, dir := range []string{s.images} {
		for _, print := range isletimages.List(dir) {
			if used[print] || s.keeper.running(print) {
				continue
			}
			preloaded := isletimages.Portable(dir, print)
			if preloaded && keepPortable || onlyPortable && !preloaded && !released[print] {
				continue
			}
			if err := isletimages.Remove(dir, print); err != nil {
				log.Printf("islets: image %s: %v", print, err)
			} else {
				log.Printf("islets: image %s removed, no islet stands on it", print)
			}
		}
	}
}

// Keep preloaded images until the import has published its policies or
// rolled back. Pruning itself holds mu, so it cannot race an incoming copy.
func (s *islets) beginImageImport() func() {
	s.mu.Lock()
	s.importingImages++
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		s.importingImages--
		s.mu.Unlock()
		s.pruneCache(true, nil)
	}
}

// running tells whether the copy of print runs.
func (k *imageKeeper) running(print string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	for key, j := range k.jobs {
		if strings.HasSuffix(key, "\x00"+print) && !j.finished {
			return true
		}
	}
	return false
}

// StopPerson releases every file and mount held by that person's copies before
// a vault closes. Waiting jobs are cancelled too, with no idle polling.
func (k *imageKeeper) StopPerson(ctx context.Context, person string) error {
	k.mu.Lock()
	var jobs []*keepJob
	for _, j := range k.jobs {
		if j.owner == person && !j.finished {
			j.cancel()
			jobs = append(jobs, j)
		}
	}
	k.mu.Unlock()
	for _, j := range jobs {
		select {
		case <-j.ended:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	k.mu.Lock()
	for key, j := range k.jobs {
		if j.owner == person {
			delete(k.jobs, key)
		}
	}
	k.mu.Unlock()
	return nil
}
