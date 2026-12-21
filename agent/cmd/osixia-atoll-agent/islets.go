package main

import (
	"context"
	"encoding/hex"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// islets adds and removes islets while osixia-atoll-agent runs (ARCHITECTURE.md
// 12.10), one at a time. allowed tells whether the computer allows it: in
// the administrator mode when the computer has its code, and unless the
// policy refuses it (isletChanges).
type islets struct {
	// createManaged defines the managed islet of e over the reference print,
	// its image or a frozen image above it.
	createManaged func(ctx context.Context, e envlist.Entry, reference string) error
	// removeManaged undefines a managed islet and removes its storage,
	// before anything else of it is forgotten.
	removeManaged func(context.Context, envlist.Entry) error
	// managed are the islets piloted in the libvirt of the system, whose
	// files are their own accounts' (transfers read them there).
	managed      *managedIslets
	privateSpace func(string) (string, error)
	mu           sync.Mutex
	allowed      func() bool
	// keys are those osixia-atoll-agent trusts for the files of islets: the
	// catalogs trusted, without the keys revoked (ARCHITECTURE.md 12.9);
	// verifiedOnly refuses an islet whose manifest none of them signed,
	// when the organisation gives a catalog or the policy refuses such
	// files (policy.UnverifiedAccepted, ARCHITECTURE.md 12.7).
	keys         func() []isletfile.Key
	commonKeys   func() []isletfile.Key
	verifiedOnly func() bool
	revokedKeys  func() []string
	// applied is the policy that applies, nil without: an islet it requires
	// is not removed, one it refuses not added.
	applied        func() policy.Policy
	consumeInitial func([]string) error
	// computer is the configuration of the computer, nil without: the
	// rules of the updates.
	computer func() policy.Computer
	trusted  *envlist.List
	network  *vpn.Service
	// firewall is the firewall VM, nil without its image: the islets then
	// run without network.
	firewall     *fwvm.Manager
	files        *fileSends
	clipboard    *clipboardSends
	devices      *deviceRules
	archipelagos *archipelagos
	// deleteTap removes the tap of an environment on the host.
	deleteTap func(ctx context.Context, index int) error
	// updates are the new versions of the islets in their state of base
	// (islet_updates.go).
	updates *isletUpdates
	// images keeps the images of the islets common to the people
	// (isletimages.Images), copied from the files of the session account
	// session (islet_images.go).
	images          string
	session         int
	keeper          imageKeeper
	initialImages   func(func(map[string]bool))
	importingImages int // protected by mu
	// person is the one of this start (persons.go): an islet added is
	// theirs.
	person func() string
}

func (s *islets) revocations() []string {
	if s.revokedKeys != nil {
		return s.revokedKeys()
	}
	return nil
}

// add trusts one islet more: its manifest and its signature verified here,
// by the keys of osixia-atoll-agent, the publisher and the islet they name kept
// with it, never what the interface says; the instance name of the policy
// it is made for, when it asks one, kept only for an entry of the policy
// that names this image and is not refused, and an islet verified
// (ARCHITECTURE.md 12.11); its identifier and its index,
// chosen here and written first; its tap and a plan that names it, closed;
// its link in the firewall VM, then a plan again, which the VM serves the
// link at; the sends of files and text then know it. A step that fails
// undoes those before it: no islet half joined.
func (s *islets) add(ctx context.Context, manifest, signature []byte, instance string, evidence ...*agentv1.SignedCatalog) (string, error) {
	return s.addFollowing(ctx, manifest, signature, instance, "", evidence...)
}

// addFollowing adds as add an islet that follows tag, chosen by the person
// (ARCHITECTURE.md 12.9, « Étiquettes »): a tag of a catalog, latest when
// empty, kept for an islet of a publisher only.
func (s *islets) addFollowing(ctx context.Context, manifest, signature []byte, instance, tag string, evidence ...*agentv1.SignedCatalog) (string, error) {
	return s.addLike(ctx, manifest, signature, instance, tag, "", evidence...)
}

// addLike adds as addFollowing; without a tag, the islet follows that of
// the islet tagOf when there is one, kept in this list for the same islet
// of the same publisher: « Ajouter un autre îlot » (ARCHITECTURE.md 12.9,
// « Étiquettes »).
func (s *islets) addLike(ctx context.Context, manifest, signature []byte, instance, tag, tagOf string, evidence ...*agentv1.SignedCatalog) (string, error) {
	if tag == catalog.Latest {
		tag = ""
	}
	if tag != "" && !catalog.TagPattern.MatchString(tag) {
		return "", errors.New("Cette étiquette n’est pas valide.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var keys []isletfile.Key
	if s.keys != nil {
		keys = s.keys()
	}
	m, signer, err := isletfile.VerifyManifestKey(manifest, signature, keys)
	verified := signer != nil
	if err != nil {
		log.Printf("islets: manifest refused: %v", err)
		return "", errors.New("Ce fichier d’îlot n’est pas valide.")
	}
	if err := manifestRunsHere(m); err != nil {
		return "", err
	}
	revoked := s.revocations()
	if isletfile.RevokedID(isletfile.SignerID(signature), revoked) {
		return "", isletfile.ErrRevoked
	}
	// Reservation precedes the disk copy. A retained image may have a
	// signature even when the caller provides none.
	if dir := s.referenceDirectory(m.Disk.SHA256); dir != "" && isletimages.Has(dir, m.Disk.SHA256) {
		if err := isletimages.CheckRevocations(dir, s.images, m.Disk.SHA256, revoked); err != nil {
			return "", err
		}
	} else if m.From != nil {
		parent := m.From.SHA256
		if err := isletimages.CheckRevocations(s.referenceDirectory(parent), s.images, parent, revoked); err != nil {
			return "", err
		}
	}
	if !verified && s.verifiedOnly != nil && s.verifiedOnly() {
		return "", errors.New("Cet ordinateur n’accepte que des îlots d’un éditeur de confiance.")
	}
	// The date of the signed catalog that offered this version is kept from
	// the addition: no update then comes from an older catalog
	// (ARCHITECTURE.md 12.9, « Contre le retour à une ancienne version »).
	var generated int64
	if len(evidence) > 0 {
		_, proof, err := s.imageStorage(m, evidence)
		if err != nil {
			return "", err
		}
		if c, err := catalog.Parse(proof.Catalog, proof.Signature, keys); verified && err == nil {
			generated = c.Generated.Unix()
		}
	}
	owner := s.person()
	if verified && tag == "" && tagOf != "" {
		// Only an islet of the person opened: that of another would tell its tag.
		for _, e := range s.trusted.Entries() {
			if e.ID == tagOf && e.Person == owner && e.Publisher == m.Publisher.ID && e.PublisherIslet == m.Publisher.Islet {
				tag = e.Tag
			}
		}
	}
	// An islet made again from an export follows the tag the person had
	// chosen for it, which the policy kept with its image.
	if verified && tag == "" && instance != "" && s.applied != nil {
		named := policy.Named{Key: instance, Image: m.Publisher.ID + "/" + m.Publisher.Islet}
		if p := s.applied(); p.Initial(named, m.Disk.SHA256) {
			if given := p.IsletOf(named).InitialTag; given != catalog.Latest && catalog.TagPattern.MatchString(given) {
				tag = given
			}
		}
	}
	var identity envlist.Identity
	if verified {
		identity = envlist.Identity{Publisher: m.Publisher.ID, PublisherKey: hex.EncodeToString(signer.Public), Islet: m.Publisher.Islet, Version: m.Version, Tag: tag, CatalogGenerated: generated, Ephemeral: m.Wishes.Ephemeral}
	}
	identity.Image, identity.System, identity.Person = m.Disk.SHA256, m.System, owner
	identity.Architecture = m.Architecture
	identity.Backups = m.Wishes.Backups
	if m.From != nil {
		identity.Parent = m.From.SHA256
	}
	// An instance the policy requires is made by the system, whatever the
	// administrator mode and isletChanges; anything else needs them.
	required := verified && instance != "" && s.applied != nil && (s.applied().Required(policy.Named{Key: instance, Image: identity.Publisher + "/" + identity.Islet}) || s.applied().Initial(policy.Named{Key: instance, Image: identity.Publisher + "/" + identity.Islet}, m.Disk.SHA256))
	unverifiedInitial := false
	if !verified && instance != "" && s.applied != nil {
		p := s.applied()
		unverifiedInitial = !p.IsletChangesRefused() && p.Initial(policy.Named{Key: instance}, m.Disk.SHA256)
		if unverifiedInitial {
			unverifiedInitial = matchesTransferManifest(s.referenceDirectory(m.Disk.SHA256), m.Disk.SHA256, manifest, signature)
		}
		if unverifiedInitial && m.From != nil {
			dir := filepath.Join(s.referenceDirectory(m.From.SHA256), m.From.SHA256)
			raw, manifestErr := readSmall(filepath.Join(dir, "manifest.json"), 64<<10)
			sig, signatureErr := readSmall(filepath.Join(dir, "manifest.sig"), 4096)
			parent, trusted, verifyErr := isletfile.VerifyManifest(raw, sig, keys)
			unverifiedInitial = manifestErr == nil && signatureErr == nil && verifyErr == nil && trusted &&
				parent.Architecture == m.Architecture && parent.Disk.SHA256 == m.From.SHA256 && parent.Disk.Capacity == m.From.Capacity
		}
	}
	if !required && !unverifiedInitial && !s.allowed() {
		return "", errors.New("Ajouter un îlot n’est pas permis sur cet ordinateur.")
	}
	if instance != "" {
		if !unverifiedInitial {
			if err := s.forInstance(instance, identity, verified); err != nil {
				return "", err
			}
		}
		identity.Instance = instance
	}
	// An identifier never given again: none of the list, none the history
	// of the updates still names when it reads; unreadable, it does not
	// block the addition (ARCHITECTURE.md 11.2.4, 12.10).
	var known func(string) bool
	if s.updates != nil {
		known = s.updates.state.Mentions
	}
	e, err := s.trusted.Add(identity, known)
	if errors.Is(err, envlist.ErrInstanceTaken) {
		return "", errors.New("Cet îlot est déjà sur cet ordinateur.")
	}
	if err != nil {
		return "", errors.New("Il n’y a plus de place pour un autre îlot.")
	}
	undo := func(cause error) (string, error) {
		_ = s.network.RemoveEnvironment(context.WithoutCancel(ctx), e.ID)
		if s.firewall != nil {
			_ = s.firewall.RemoveLink(context.WithoutCancel(ctx), e.Index)
		}
		_ = s.deleteTap(context.WithoutCancel(ctx), e.Index)
		_ = s.trusted.Remove(e.ID)
		log.Printf("islets: %s not added: %v", e.ID, cause)
		return "", errors.New("L’îlot n’a pas pu être ajouté.")
	}
	if err := s.network.AddEnvironment(ctx, e.ID, e.Index); err != nil {
		return undo(err)
	}
	if s.firewall != nil {
		if err := s.firewall.AddLink(ctx, e.Index); err != nil {
			return undo(err)
		}
		if err := s.network.Reapply(ctx); err != nil {
			return undo(err)
		}
	}
	s.files.envs.add(e.ID)
	if verified {
		log.Printf("islets: %s added at link %d, %s/%s, instance %q", e.ID, e.Index, identity.Publisher, identity.Islet, identity.Instance)
	} else {
		log.Printf("islets: %s added at link %d, unverified", e.ID, e.Index)
	}
	return e.ID, nil
}

// forInstance refuses to make the islet of identity the instance named
// instance: an islet not verified, or no entry of the policy by this name,
// one for another image, or one the policy keeps from being made.
func (s *islets) forInstance(instance string, identity envlist.Identity, verified bool) error {
	refused := errors.New("Cet îlot n’est pas celui que demande cet ordinateur.")
	if !verified || s.applied == nil {
		return refused
	}
	p := s.applied()
	named := policy.Named{Key: instance, Image: identity.Publisher + "/" + identity.Islet}
	if entry, ok := p.Islets[instance]; !ok || entry.Image != named.Image {
		log.Printf("islets: instance %q refused for %s: not in the policy", instance, named.Image)
		return refused
	}
	if p.Refused(named) {
		return errors.New("Cet îlot n’est pas permis sur cet ordinateur.")
	}
	return nil
}

// remove no longer trusts an islet added: the sends forget it, the plan no
// longer names it, so that the firewall VM no longer serves its link,
// which is then unplugged; its tap goes, then its index is freed.
func (s *islets) remove(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.allowed() {
		return errors.New("Retirer un îlot n’est pas permis sur cet ordinateur.")
	}
	entry, ok := s.entry(id)
	if !ok && managedIsletID.MatchString(id) {
		return nil // already removed here, as in authorizeRemoval
	}
	if !ok || !entry.Islet || s.person != nil && entry.Person != s.person() {
		return errors.New("Îlot inconnu.")
	}
	if s.applied != nil && s.applied().Required(policy.NamedIslet(entry.ID, entry.Instance, entry.Publisher, entry.PublisherIslet, true)) {
		return errors.New("Cet îlot est imposé sur cet ordinateur : il ne peut pas être retiré.")
	}
	// A VM bound, or one whose creation stopped before (Defining): its
	// domain and its directory go first.
	if s.removeManaged != nil && (entry.DomainUUID != "" || entry.Defining) {
		if err := s.removeManaged(ctx, entry); err != nil {
			log.Printf("islets: managed %s not removed: %v", id, err)
			return errors.New("Cet îlot n’a pas pu être retiré. Fermez-le, puis réessayez.")
		}
	}
	if s.consumeInitial != nil {
		if err := s.consumeInitial([]string{id}); err != nil {
			return err
		}
	}
	if s.devices != nil {
		if err := s.devices.forget(id); err != nil {
			return err
		}
	}
	if s.archipelagos != nil {
		next := s.archipelagos.current()
		delete(next.Islets, id)
		if err := s.archipelagos.set(next); err != nil {
			return err
		}
	}
	// An unreadable history stays untouched: the identifier is never
	// given again anyway.
	if s.updates != nil && s.updates.state.Check() == nil {
		if err := s.updates.state.Updated(id); err != nil {
			return err
		}
	}
	files, _ := s.files.snapshot()
	if err := s.files.setRules(withoutIslet(files, id)); err != nil {
		return err
	}
	if err := s.clipboard.setRules(withoutIslet(s.clipboard.current(), id)); err != nil {
		return err
	}
	s.files.envs.remove(id)
	if err := s.network.RemoveEnvironment(ctx, id); err != nil {
		return err
	}
	if s.firewall != nil {
		if err := s.firewall.RemoveLink(ctx, entry.Index); err != nil {
			return err
		}
	}
	if err := s.deleteTap(ctx, entry.Index); err != nil {
		log.Printf("islets: tap of %s: %v", id, err)
	}
	if err := s.trusted.Remove(id); err != nil {
		return err
	}
	log.Printf("islets: %s removed, link %d free", id, entry.Index)
	return nil
}

func (s *islets) entry(id string) (envlist.Entry, bool) {
	for _, e := range s.trusted.Entries() {
		if e.ID == id {
			return e, true
		}
	}
	return envlist.Entry{}, false
}

// authorizeReset keeps the decision here, without releasing the slot or
// changing any of its network, device or sharing permissions.
func (s *islets) authorizeReset(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkReset(id)
}

// checkReset runs under s.mu, including when completing a reset.
func (s *islets) checkReset(id string) error {
	if !s.allowed() {
		return errors.New("Réinitialiser un îlot n’est pas permis sur cet ordinateur.")
	}
	entry, ok := s.entry(id)
	if !ok || !entry.Islet || entry.Person != s.person() {
		return errors.New("Îlot inconnu.")
	}
	if !entry.AllowsBackups() {
		return errors.New("Cet îlot ne peut pas être réinitialisé.")
	}
	return nil
}

// Removal is independent of backup support. The interface may also need
// to remove a local record for which the agent has no disk or VM.
func (s *islets) authorizeRemoval(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.allowed() {
		return errors.New("Retirer un îlot n’est pas permis sur cet ordinateur.")
	}
	entry, known := s.entry(id)
	if known && !entry.Islet || !known && !managedIsletID.MatchString(id) {
		return errors.New("Îlot inconnu.")
	}
	return nil
}

// withoutIslet gives rules of sends that no longer name id.
func withoutIslet(r *agentv1.FileSending, id string) *agentv1.FileSending {
	r = proto.Clone(r).(*agentv1.FileSending)
	drop := func(list []string) []string { return slices.DeleteFunc(list, func(e string) bool { return e == id }) }
	r.NoSend, r.NoReceive, r.OpenUrls = drop(r.NoSend), drop(r.NoReceive), drop(r.OpenUrls)
	return r
}

// withIslets adds the islets added and removed to the local API, call.
func withIslets(call func(context.Context, *agentv1.Request) *agentv1.Response, s *islets) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		switch r.Action {
		case agentv1.Action_ACTION_SNAPSHOT:
			response := call(ctx, r)
			// A watch needs only the deadline, even when the network
			// change is otherwise invisible to the interface.
			if s.updates != nil && response.Error == "" {
				response.IsletUpdatePlan = &agentv1.IsletUpdatePlan{NextSearchUnix: s.nextSearchUnix()}
			}
			return response
		case agentv1.Action_ACTION_MANAGED_ISLET_CREATE:
			s.mu.Lock()
			defer s.mu.Unlock()
			e, ok := s.entry(r.Environment)
			// r.Id is its image, or a frozen image above it, checked when defined.
			if !ok || s.createManaged == nil || e.Person != s.person() || !e.Islet || !e.Fresh || r.Id == "" || !s.allowed() {
				return &agentv1.Response{Error: "La création de cet îlot n’est pas autorisée."}
			}
			if err := s.createManaged(ctx, e, r.Id); err != nil {
				if errors.Is(err, isletfile.ErrRevoked) {
					return &agentv1.Response{Error: isletfile.ErrRevoked.Error()}
				}
				log.Printf("managed catalogue creation %s: %v", e.ID, err)
				return &agentv1.Response{Error: "Cet îlot n’a pas pu être créé."}
			}
			return &agentv1.Response{}
		case agentv1.Action_ACTION_USB_ATTACH:
			s.mu.Lock()
			defer s.mu.Unlock()
			if _, ok := s.trusted.Index(r.Environment); !ok {
				return &agentv1.Response{Error: "Îlot inconnu."}
			}
		case agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET, agentv1.Action_ACTION_COMPLETE_ISLET_RESET:
			var err error
			switch {
			case r.Action == agentv1.Action_ACTION_COMPLETE_ISLET_RESET:
				s.mu.Lock()
				if err = s.checkReset(r.Environment); err == nil {
					if s.updates != nil && s.updates.isRunning(r.Environment) {
						err = errIsletRunning
					} else {
						err = s.trusted.Reset(r.Environment)
					}
				}
				s.mu.Unlock()
			case r.ConfirmIsletReset:
				err = s.authorizeReset(r.Environment)
			default:
				err = s.authorizeRemoval(r.Environment)
			}
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			}
			return response
		case agentv1.Action_ACTION_ADD_ISLET:
			id, err := s.addLike(ctx, r.IsletManifest, r.IsletSignature, r.IsletInstance, r.IsletTag, r.IsletTagOf, r.IsletCatalogs...)
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			}
			response.Islet = id
			return response
		case agentv1.Action_ACTION_SET_RUNNING:
			s.mu.Lock()
			defer s.mu.Unlock()
			// The agent records first use of managed islets itself.
			// This list still tells which islets are busy and which
			// tunnels to keep, and records first use for the others.
			// started names them all, their network cut or not; running,
			// those whose tunnels are kept, among them.
			started := append(slices.Clone(r.Started), r.Running...)
			if err := s.trusted.Opened(started); err != nil {
				log.Printf("islets: %v", err)
			}
			if s.consumeInitial != nil {
				if err := s.consumeInitial(started); err != nil {
					log.Printf("islets: initial images not consumed: %v", err)
				}
			}
			if s.updates != nil {
				s.updates.setRunning(started)
			}
		case agentv1.Action_ACTION_ISLET_UPDATES, agentv1.Action_ACTION_UPDATE_ISLET, agentv1.Action_ACTION_COMMIT_ISLET_UPDATE, agentv1.Action_ACTION_DEFER_ISLET_UPDATES, agentv1.Action_ACTION_DOWNLOAD_UPDATES_NOW, agentv1.Action_ACTION_ISLET_UPDATES_SEARCHED:
			if s.updates == nil {
				return &agentv1.Response{Error: "Les mises à jour des îlots ne sont pas disponibles."}
			}
			var candidates []*agentv1.IsletUpdateCandidate
			var plan *agentv1.IsletUpdatePlan
			var err error
			u := s.updates
			switch r.Action {
			case agentv1.Action_ACTION_ISLET_UPDATES:
				candidates, plan, err = s.isletUpdates(r)
			case agentv1.Action_ACTION_COMMIT_ISLET_UPDATE:
				err = s.commitIsletUpdate(r.Environment, r.IsletUpdateVersion)
			case agentv1.Action_ACTION_UPDATE_ISLET:
				if err = s.updateIslet(r); err != nil {
					log.Printf("islets: update of %s refused: %v", r.Environment, err)
				}
			case agentv1.Action_ACTION_DEFER_ISLET_UPDATES:
				_, err = u.state.Defer(u.clock(), s.computerNow())
			case agentv1.Action_ACTION_DOWNLOAD_UPDATES_NOW:
				err = u.state.DownloadNow(u.clock(), s.computerNow())
			case agentv1.Action_ACTION_ISLET_UPDATES_SEARCHED:
				_, err = u.state.Searched(u.clock(), u.searchEnded(r.IsletUpdatesEnded), s.computerNow(), drawSearch)
			}
			if plan == nil {
				current, planErr := u.state.Current(u.clock(), s.computerNow())
				if planErr == nil {
					plan = s.planOf(current)
				} else if err == nil {
					err = planErr
				}
			}
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			response.IsletUpdateCandidates, response.IsletUpdatePlan = candidates, plan
			// The former versions kept by renewals, of the open person;
			// those past the days of the policy marked, to be dropped.
			for _, e := range s.trusted.Entries() {
				if e.Previous != nil && e.Person == s.person() {
					expired := previousExpired(s.policyNow(), e, u.clock())
					response.IsletPrevious = append(response.IsletPrevious, &agentv1.IsletPrevious{Environment: e.ID, Version: e.Previous.Version, KeptUnix: e.Previous.KeptUnix, Expired: expired})
				}
			}
			if err != nil {
				response.Error = err.Error()
			}
			return response
		case agentv1.Action_ACTION_PREVIEW_ISLET_CLEANUP, agentv1.Action_ACTION_CLEAN_ISLET_IMAGES:
			result, err := s.cleanupImages(ctx, r.Action == agentv1.Action_ACTION_CLEAN_ISLET_IMAGES, r.IsletCleanupToken)
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			} else {
				response.IsletCleanup = result
			}
			return response
		case agentv1.Action_ACTION_KEEP_ISLET_IMAGE:
			keep, err := s.keepImage(r)
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			response.IsletImageKeep = keep
			if err != nil {
				log.Printf("islets: image not kept: %v", err)
				response.Error = err.Error()
			}
			return response
		case agentv1.Action_ACTION_REMOVE_ISLET:
			err := s.remove(ctx, r.Environment)
			if err == nil {
				s.pruneImages()
			}
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			}
			return response
		}
		return call(ctx, r)
	}
}

// removePerson removes only network resources owned by a retired person. It
// never writes the current person's settings, nor prunes shared image files.
func (s *islets) removePerson(ctx context.Context, person string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.trusted.Entries() {
		if !e.Islet || e.Person != person {
			continue
		}
		if err := s.network.ForgetEnvironment(ctx, e.ID); err != nil {
			return err
		}
		if s.firewall != nil {
			if err := s.firewall.RemoveLink(ctx, e.Index); err != nil {
				return err
			}
		}
		if s.deleteTap != nil {
			if _, err := os.Stat(filepath.Join("/sys/class/net", vpn.Tap(e.Index))); err == nil {
				if err := s.deleteTap(ctx, e.Index); err != nil {
					return err
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if s.files != nil {
			s.files.envs.remove(e.ID)
		}
		// Its domain goes with it; its files go with the person's spaces.
		if (e.DomainUUID != "" || e.Defining) && s.managed != nil {
			if err := s.managed.forget(ctx, e, uint32(s.session)); err != nil {
				return err
			}
		}
		if err := s.trusted.Remove(e.ID); err != nil {
			return err
		}
	}
	return nil
}

// referenceDirectory is where the image of print is kept: the images of
// the person when they keep it, else the common ones.
func (s *islets) referenceDirectory(print string) string {
	common := s.images
	if s.privateSpace != nil && s.person != nil {
		if space, err := s.privateSpace(s.person()); err == nil {
			private := filepath.Join(space, "islets", "references", "images")
			if isletimages.Has(private, print) {
				return private
			}
		}
	}
	return common
}
