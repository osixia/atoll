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
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/agentipc"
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
	// checkUnmade refuses unless the islet recorded has neither VM nor
	// disk (managedIslets.checkUnmade); nil, none is taken up.
	checkUnmade func(context.Context, envlist.Entry) error
	// managedByMDM tells whether an MDM manages the computer: it is then
	// told of the islets the policy had erased; nil, none.
	managedByMDM func() bool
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
	withPresence   func(string, func(policy.Policy) error) error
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
	// callVault asks osixia-atoll-vault to inspect an image nobody trusted
	// signed (image_inspection.go), callVault when nil.
	callVault func(context.Context, *vaultv1.Request) (*vaultv1.Response, error)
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
			return "", imageUnchecked(err)
		}
	} else if m.From != nil {
		parent := m.From.SHA256
		if err := isletimages.CheckRevocations(s.referenceDirectory(parent), s.images, parent, revoked); err != nil {
			return "", imageUnchecked(err)
		}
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
	identity.Backups, identity.Limits = m.Wishes.Backups, m.Wishes.Limits
	if m.From != nil {
		identity.Parent = m.From.SHA256
	}
	admitted, err := s.admit(instance, identity, manifest, signature)
	if err != nil {
		return "", err
	}
	if verified {
		if err := s.endorseKept(m, manifest, signature, owner, keys); err != nil {
			return "", err
		}
	}
	identity.Instance, identity.Imposed = instance, admitted.imposed
	// An islet the policy has the system make, whose creation failed or was
	// cut: a new try takes it up, without removing anything.
	if e, ok := s.unmadeInstance(instance, owner); ok && admitted.system {
		return s.retake(ctx, e, identity)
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

// unmadeInstance is the islet recorded for instance and person whose VM was
// never bound to it.
func (s *islets) unmadeInstance(instance, person string) (envlist.Entry, bool) {
	for _, e := range s.trusted.Entries() {
		if instance != "" && person != "" && e.Instance == instance && e.Person == person && e.Unmade() {
			return e, true
		}
	}
	return envlist.Entry{}, false
}

// retake gives a new try of an islet the policy has the system make the
// entry e of the one before, already joined to the network, only once it is
// certain that nothing was made of it: a VM or a disk there, or a doubt,
// refuses. Another image takes the place of the one recorded. The caller
// holds s.mu; identity is admitted.
func (s *islets) retake(ctx context.Context, e envlist.Entry, identity envlist.Identity) (string, error) {
	taken := errors.New("Cet îlot est déjà sur cet ordinateur.")
	if s.checkUnmade == nil {
		return "", taken
	}
	if err := s.checkUnmade(ctx, e); err != nil {
		log.Printf("islets: %s, recorded without its VM, not taken up: %v", e.ID, err)
		return "", taken
	}
	next, err := s.trusted.Retake(e.ID, identity)
	if errors.Is(err, envlist.ErrInstanceTaken) {
		return "", taken
	}
	if err != nil {
		log.Printf("islets: %s not taken up: %v", e.ID, err)
		return "", errors.New("L’îlot n’a pas pu être ajouté.")
	}
	log.Printf("islets: %s taken up, its VM not made before, image %s, before %s, instance %q", next.ID, next.Image, e.Image, next.Instance)
	return next.ID, nil
}

// admission is by what an islet may be made here: system, the policy has
// the system make it, whatever the administrator mode and isletChanges;
// imposed, because it imposes the islet, one made again from an export
// included: it leaves with the policy (withdrawals.go).
type admission struct{ system, imposed bool }

// admit tells whether the islet of identity may be made here for instance,
// empty for one of the person, by the policy in force at the call: when the
// islet is added, and again when its VM is made (ARCHITECTURE.md 12.10,
// « Ajouts figés »). An islet without publisher is not verified; manifest
// and signature are then those of its image. The caller holds s.mu.
func (s *islets) admit(instance string, identity envlist.Identity, manifest, signature []byte) (admission, error) {
	verified := identity.Publisher != ""
	if !verified && s.verifiedOnly != nil && s.verifiedOnly() {
		return admission{}, errors.New("Cet ordinateur n’accepte que des îlots d’un éditeur de confiance.")
	}
	var a admission
	unverifiedInitial := false
	if instance != "" && s.applied != nil {
		p := s.applied()
		if verified {
			named := policy.Named{Key: instance, Image: identity.Publisher + "/" + identity.Islet}
			required, initial := p.Required(named), p.Initial(named, identity.Image)
			a = admission{system: required || initial, imposed: required}
		} else {
			unverifiedInitial = !p.IsletChangesRefused() && p.Initial(policy.Named{Key: instance}, identity.Image) &&
				s.keptUnverified(identity.Image, manifest, signature)
			a.system = unverifiedInitial
		}
	}
	if !a.system && !s.allowed() {
		return admission{}, errors.New("Ajouter un îlot n’est pas permis sur cet ordinateur.")
	}
	if instance != "" && !unverifiedInitial {
		if err := s.forInstance(instance, identity, verified); err != nil {
			return admission{}, err
		}
	}
	return a, nil
}

// keptUnverified tells whether manifest and signature are, byte for byte,
// those of the image kept here under print, unverified, the image under it
// being kept too, of a trusted publisher.
func (s *islets) keptUnverified(print string, manifest, signature []byte) bool {
	var keys []isletfile.Key
	if s.keys != nil {
		keys = s.keys()
	}
	m, verified, err := isletfile.VerifyManifest(manifest, signature, keys)
	if err != nil || verified || m.Disk.SHA256 != print || !matchesTransferManifest(s.referenceDirectory(print), print, manifest, signature) {
		return false
	}
	if m.From == nil {
		return true
	}
	raw, sig, err := s.keptManifest(m.From.SHA256)
	if err != nil || sig == nil {
		return false
	}
	parent, trusted, err := isletfile.VerifyManifest(raw, sig, keys)
	return err == nil && trusted && parent.Architecture == m.Architecture && parent.Disk.SHA256 == m.From.SHA256 && parent.Disk.Capacity == m.From.Capacity
}

// keptManifest reads the manifest of the image kept here under print, and
// its signature, nil without.
func (s *islets) keptManifest(print string) (manifest, signature []byte, err error) {
	dir := s.referenceDirectory(print)
	if dir == "" {
		return nil, nil, os.ErrNotExist
	}
	dir = filepath.Join(dir, print)
	if manifest, err = readSmall(filepath.Join(dir, "manifest.json"), 64<<10); err != nil {
		return nil, nil, err
	}
	signature, err = readSmall(filepath.Join(dir, "manifest.sig"), 4096)
	if errors.Is(err, os.ErrNotExist) {
		return manifest, nil, nil
	}
	return manifest, signature, err
}

// admitCreation tells whether the VM of the islet added e may be made now
// over the image reference: what admits its addition, asked again, since
// the policy may have changed in between. The caller holds s.mu.
func (s *islets) admitCreation(e envlist.Entry, reference string) error {
	// Every islet has an instance name, drawn when none was asked: one the
	// policy does not name is an islet of the person, as is one without
	// publisher the policy only sets, neither refusing nor making it.
	instance := ""
	if s.applied != nil {
		p := s.applied()
		rule, named := p.Islets[e.Instance]
		if named && (e.Publisher != "" || rule.Image != "" || rule.InitialImage == e.Image || p.Refused(policy.Named{Key: e.Instance})) {
			instance = e.Instance
		}
	}
	var manifest, signature []byte
	if e.Publisher == "" && instance != "" {
		var err error
		if manifest, signature, err = s.keptManifest(e.Image); err != nil {
			return err
		}
	}
	a, err := s.admit(instance, envlist.Identity{Publisher: e.Publisher, Islet: e.PublisherIslet, Image: e.Image}, manifest, signature)
	if err != nil {
		return err
	}
	// The system makes its islet over the image the policy names, never over
	// one the person froze above it, which only she may ask.
	if a.system && reference != e.Image && !s.allowed() {
		return errors.New("not the image of the policy")
	}
	return nil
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
	entry, ok := s.entry(id)
	if !ok && managedIsletID.MatchString(id) {
		return nil // already removed here, as in authorizeRemoval
	}
	if !s.allowed() {
		return errors.New("Retirer un îlot n’est pas permis sur cet ordinateur.")
	}
	if !ok || !entry.Islet || s.person != nil && entry.Person != s.person() {
		return errors.New("Îlot inconnu.")
	}
	if s.applied != nil && s.applied().Required(policy.NamedIslet(entry.ID, entry.Instance, entry.Publisher, entry.PublisherIslet, true)) {
		return errors.New("Cet îlot est imposé sur cet ordinateur : il ne peut pas être retiré.")
	}
	if err := s.removalRefusal(entry); err != nil {
		return err
	}
	return s.erase(ctx, entry, s.trusted.Remove)
}

// erase forgets the islet of entry everywhere, its files first, then has
// the list forget it by forget. Each step may be done again. The caller
// holds s.mu.
func (s *islets) erase(ctx context.Context, entry envlist.Entry, forget func(string) error) error {
	id := entry.ID
	// A VM bound, or one whose creation stopped before (Defining): its
	// domain and its directory go first.
	if s.removeManaged != nil && (entry.DomainUUID != "" || entry.Defining) {
		if err := s.removeManaged(ctx, entry); err != nil {
			log.Printf("islets: managed %s not removed: %v", id, err)
			return errors.New("Cet îlot n’a pas pu être retiré. Fermez-le, puis réessayez.")
		}
	}
	return agentipc.Explain("islets: "+id+" not removed", "Cet îlot n’a pas pu être entièrement retiré. Réessayez.", s.eraseSettings(ctx, entry, forget))
}

// eraseSettings is erase once its files are gone.
func (s *islets) eraseSettings(ctx context.Context, entry envlist.Entry, forget func(string) error) error {
	id := entry.ID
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
	if err := s.files.forget(id); err != nil {
		return err
	}
	if err := s.clipboard.forgetIslet(id); err != nil {
		return err
	}
	s.files.envs.remove(id)
	if err := s.network.ForgetEnvironment(ctx, id); err != nil {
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
	if err := forget(id); err != nil {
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
// changing any of its network, device or sharing permissions. Asked with the
// islet held (managedIslet.op), it never takes s.mu: a removal holds s.mu,
// then waits for the islet.
func (s *islets) authorizeReset(id string) error {
	return s.checkReset(id)
}

// checkReset reads only what keeps its own lock; completing a reset, it runs
// under s.mu with what follows it.
func (s *islets) checkReset(id string) error {
	entry, ok := s.entry(id)
	if !ok || !entry.Islet || entry.Person != s.person() {
		return errors.New("Îlot inconnu.")
	}
	if !entry.AllowsBackups() {
		return errors.New("Cet îlot ne peut pas être réinitialisé.")
	}
	return s.resetRefusal(entry)
}

// resetRefusal refuses to empty the islet of entry, by a reset or a renewal
// asked for, as the policy, or its file unless the policy lifts it, forbids
// it (ARCHITECTURE.md 11.2).
func (s *islets) resetRefusal(entry envlist.Entry) error {
	if !s.allowed() {
		return errors.New("Réinitialiser un îlot n’est pas permis sur cet ordinateur.")
	}
	p, named := s.policyNow(), policy.NamedIslet(entry.ID, entry.Instance, entry.Publisher, entry.PublisherIslet, true)
	if p.ResetRefused(named) {
		return errors.New("La réinitialisation de cet îlot est interdite " + refusedBy(p, "isletResets", p.IsletResetsRefused()) + ".")
	}
	if p.ResetForbiddenByFile(named, entry.Limits) {
		return errors.New("Le fichier de cet îlot interdit de le réinitialiser.")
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
	if !known {
		return nil
	}
	return s.removalRefusal(entry)
}

// removalRefusal refuses the removal of the islet of entry by its person,
// as the policy, or its file unless the policy lifts it, forbids it
// (ARCHITECTURE.md 11.2); never an addition whose VM was not made, which the
// interface then takes back. The removals osixia-atoll-agent decides go by
// erase, not by here.
func (s *islets) removalRefusal(entry envlist.Entry) error {
	if entry.Unmade() {
		return nil
	}
	p, named := s.policyNow(), policy.NamedIslet(entry.ID, entry.Instance, entry.Publisher, entry.PublisherIslet, true)
	if p.RemovalRefused(named) {
		return errors.New("Le retrait de cet îlot est interdit " + refusedBy(p, "isletRemovals", p.IsletRemovalsRefused()) + ".")
	}
	if p.RemovalForbiddenByFile(named, entry.Limits) {
		return errors.New("Le fichier de cet îlot interdit de le retirer.")
	}
	return nil
}

// refusedBy says who set a refusal of p: of the rule key of every islet
// when all, else of the rules of this one (ARCHITECTURE.md 8.2).
func refusedBy(p policy.Policy, key string, all bool) string {
	if !all {
		key = "islets"
	}
	return policy.SetBy(p.Locked, key)
}

// withoutIslet gives rules of sends that no longer name id.
func withoutIslet(r *agentv1.FileSending, id string) *agentv1.FileSending {
	r = proto.Clone(r).(*agentv1.FileSending)
	drop := func(list []string) []string { return slices.DeleteFunc(list, func(e string) bool { return e == id }) }
	r.NoSend, r.NoReceive, r.OpenUrls, r.MakeSafe = drop(r.NoSend), drop(r.NoReceive), drop(r.OpenUrls), drop(r.MakeSafe)
	r.ChosenIslets = drop(r.ChosenIslets)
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
			if !ok || s.createManaged == nil || e.Person != s.person() || !e.Islet || !e.Fresh || e.Withdraw != "" || r.Id == "" {
				return &agentv1.Response{Error: "La création de cet îlot n’est pas autorisée."}
			}
			if err := s.admitCreation(e, r.Id); err != nil {
				log.Printf("managed catalogue creation %s refused: %v", e.ID, err)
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
						err = agentipc.Explain("islets: reset", "La réinitialisation de cet îlot n’a pas pu être enregistrée.", s.trusted.Reset(r.Environment))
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
				auditIsletUpdate("islet", "commit", r.Environment, err)
			case agentv1.Action_ACTION_UPDATE_ISLET:
				if err = s.updateIslet(r); err != nil {
					log.Printf("islets: update of %q refused: %q", r.Environment, err)
					auditIsletUpdate("islet", "prepare", r.Environment, err)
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
		case agentv1.Action_ACTION_FORGET_GUEST_SERVICE:
			// Behind the administrator mode (withAdmin), unlike the actions
			// withManagedIslets answers itself.
			err := errors.New("Îlot inconnu.")
			if s.managed != nil {
				err = agentipc.Tell("islets: guest service", agentipc.NotSaved, s.managed.forgetGuestService(r.Environment, s.person()))
			}
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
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
		case agentv1.Action_ACTION_ISLET_WITHDRAWAL_SEEN:
			err := s.trusted.WithdrawnSeen(r.Environment, s.person())
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				log.Printf("islets: %v", err)
				response.Error = "Osixia Atoll n’a pas pu l’enregistrer. Réessayez."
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
	return s.trusted.ForgetWithdrawn(person)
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
