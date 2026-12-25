package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/transferfiles"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// archive is what s exports; local, for a duplication on this computer
// (person_duplicate.go).
func (t *policyTransfer) archive(s *agentv1.TransferSelection, omitted *referenceOmissions, local bool) (policybundle.Archive, error) {
	if s == nil {
		return policybundle.Archive{}, errors.New("Choisissez ce que vous voulez exporter.")
	}
	a := policybundle.Archive{Purpose: s.Purpose, BaseState: s.BaseState}
	if s.Organization {
		o := t.store.Organization()
		a.Organization = &o
	}
	if s.Computer {
		c := t.store.Computer()
		// Those of this computer alone, from its MDM (ARCHITECTURE.md 9.5).
		c.FixedAddresses = nil
		if !s.PublicName {
			c.PublicName = nil
		}
		if !s.InventoryNumber {
			c.InventoryNumber = nil
		}
		if t.start != nil {
			startAccessibilityProposed(&c, t.start())
		}
		a.Computer = &c
	}
	seen := map[string]bool{}
	for _, p := range s.People {
		if p == nil || seen[p.Key] || t.people == nil || !t.people.Known(p.Key) {
			return a, errPersonUnknown
		}
		seen[p.Key] = true
		v, err := t.store.Get(p.Key)
		if err != nil {
			return a, err
		}
		if !p.Policy {
			v = policy.Policy{}
		}
		name := p.Name
		if name == "" {
			for _, person := range t.people.List() {
				if person.Id == p.Key {
					name = person.Name
				}
			}
		}
		// The document of the MDM that holds her, as signed, for a copy at
		// the import (ARCHITECTURE.md 8.2, « Personne ajoutée sur place,
		// avec un MDM »): with her policy alone; out of this computer, only
		// when every secret of her policy is chosen, the signed bytes
		// carrying them all.
		var mdm []byte
		if p.Policy && (local || len(policybundle.WithSecrets(v, p.Secrets).WiFiNetworks) == len(v.WiFiNetworks)) {
			mdm = t.store.MDMDocument(p.Key)
		}
		v = policybundle.WithSecrets(v, p.Secrets)
		person := policybundle.Person{Key: p.Key, Name: name, Policy: v, MDM: mdm, RequestedSecrets: slices.Clone(p.Secrets), RequestedCatalogs: p.Catalogs, Secrets: slices.DeleteFunc(slices.Clone(p.Secrets), func(key string) bool { return !policybundle.PolicySecret(key) }), Settings: p.Settings}
		if err := t.addBaseIslets(&person, p.Islets); err != nil {
			return a, err
		}
		person.Policy = portablePolicy(person.Policy, person.SourceIslets, omitted)
		a.People = append(a.People, person)
	}
	return a, a.ValidateSelection()
}

// summary contains no secrets and no paths of the source computer.
func summary(a policybundle.Archive) *agentv1.TransferSelection {
	s := &agentv1.TransferSelection{Purpose: a.Purpose, BaseState: a.BaseState, Organization: a.Organization != nil, Computer: a.Computer != nil}
	if a.Computer != nil {
		s.PublicName = a.Computer.PublicName != nil
		s.InventoryNumber = a.Computer.InventoryNumber != nil
	}
	for _, p := range a.People {
		person := &agentv1.TransferPerson{Key: p.Key, Name: p.Name, Policy: true, Settings: p.Settings, Catalogs: p.Catalogs != nil, Islets: p.Islets, IsletNames: map[string]string{}, Secrets: p.Secrets, SecretNames: map[string]string{}}
		for _, key := range p.Islets {
			rule := p.Policy.Islets[key]
			name := rule.Image
			if shown := p.Policy.IsletOf(policy.Named{Key: key, Image: rule.Image}).FirstName(); shown != "" {
				name = shown
			}
			if name == "" {
				name = "Îlot"
			}
			person.IsletNames[key] = name
		}
		for key, name := range policybundle.PolicySecrets(p.Policy) {
			person.SecretNames[key] = name
		}
		if names, err := p.Agent.Secrets(); err == nil {
			for key, name := range names {
				person.SecretNames[key] = name
			}
		}
		s.People = append(s.People, person)
	}
	return s
}

// applyArchive applies what s chooses of a, an export the administrator
// imports: refused when the import is forbidden, or over the organization
// of another.
func (t *policyTransfer) applyArchive(ctx context.Context, a policybundle.Archive, s *agentv1.TransferSelection, omitted *referenceOmissions, prepare ...func(context.Context, string, policybundle.Person) error) error {
	// Checked against the destination BEFORE any configuration from the key.
	if !t.store.Computer().ImportAllowed() {
		return t.forbidden(errImportForbidden, "import", "L’import est interdit")
	}
	return t.applyChosen(ctx, a, s, omitted, false, prepare...)
}

// applyFileArchive is applyArchive for the export of the organization file
// kept, which its caller checked: whatever the rule of the import
// (ARCHITECTURE.md 8.6), its organization in place of the one there, in one
// write. Never with an MDM, whose rules are its own.
func (t *policyTransfer) applyFileArchive(ctx context.Context, a policybundle.Archive, s *agentv1.TransferSelection, omitted *referenceOmissions, prepare ...func(context.Context, string, policybundle.Person) error) error {
	if t.store.Managed() {
		return errFileFromMDM
	}
	return t.applyChosen(ctx, a, s, omitted, true, prepare...)
}

// importedOrganization is the configuration of the organization of a as this
// computer keeps it once imported, the keys revoked here kept: refused over
// another, which only an organization file replaces, ofFile.
func (t *policyTransfer) importedOrganization(a policybundle.Archive, ofFile bool) (policy.Organization, error) {
	if a.Organization == nil {
		return policy.Organization{}, errors.New("Cet export ne contient pas d’organisation.")
	}
	now := t.store.Organization()
	if !ofFile && !reflect.DeepEqual(now, policy.Organization{}) && !reflect.DeepEqual(now, *a.Organization) {
		return policy.Organization{}, errors.New("Cet ordinateur appartient déjà à une organisation : ses réglages ne sont pas remplacés par un export.")
	}
	return policystore.KeepRevoked(*a.Organization, now), nil
}

// applyChosen applies what s chooses of a, an export the administrator
// imports or, ofFile, that of the organization file.
func (t *policyTransfer) applyChosen(ctx context.Context, a policybundle.Archive, s *agentv1.TransferSelection, omitted *referenceOmissions, ofFile bool, prepare ...func(context.Context, string, policybundle.Person) error) error {
	if s == nil || !s.Apply {
		return errors.New("Choisissez les éléments à importer.")
	}
	if len(s.People) > 0 && !t.iso {
		return errOnePerson
	}
	if s.Purpose != a.Purpose {
		return errors.New("Le choix ne correspond pas à cet export.")
	}
	if a.Purpose == "model" && len(s.People) != 1 {
		return errors.New("Choisissez la personne à créer depuis ce modèle.")
	}
	if len(s.People) > 0 && t.people == nil {
		return errPersonUnknown
	}
	// Without an MDM, the folder replaces the choices of the administrator,
	// who imports it; what the MDM of this computer locks stays, the folder
	// never lifting it (ARCHITECTURE.md 8.6).
	oldComputer, oldOrganization := t.store.Computer(), t.store.Organization()
	var c *policy.Computer
	if s.Computer {
		if a.Computer == nil {
			return errors.New("Cet export ne contient pas les réglages de l’ordinateur.")
		}
		next := *a.Computer
		if !s.PublicName {
			next.PublicName = oldComputer.PublicName
		}
		if !s.InventoryNumber {
			next.InventoryNumber = oldComputer.InventoryNumber
		}
		next, err := t.store.ImportedComputer(next)
		if err != nil {
			return err
		}
		c = &next
	}
	var o *policy.Organization
	if s.Organization {
		next, err := t.importedOrganization(a, ofFile)
		if err != nil {
			return err
		}
		o = &next
	}
	// This computer has its own private network, that of the import included:
	// nobody gives it another one (ARCHITECTURE.md 9).
	ownNetwork := oldComputer.ComputerVPNNow() != nil
	if c != nil {
		ownNetwork = c.ComputerVPNNow() != nil
	}
	selected := []policybundle.Person{}
	seen := map[string]bool{}
	for _, p := range s.People {
		if p == nil || seen[p.Key] {
			return errPersonUnknown
		}
		seen[p.Key] = true
		found := false
		for _, from := range a.People {
			if from.Key == p.Key {
				name, ok := cleanName(p.Name)
				if !ok {
					return errPersonName
				}
				from.Name = name
				if !p.Policy {
					// The chosen islets still need their exact signed image
					// and instance key. Only carry their installation data.
					islets := make(map[string]policy.Islet, len(p.Islets))
					for _, key := range p.Islets {
						if rule, ok := from.Policy.Islets[key]; ok {
							islets[key] = policy.Islet{Image: rule.Image, InitialImage: rule.InitialImage, InitialName: rule.InitialName, InitialTag: rule.InitialTag}
						}
					}
					from.Policy = policy.Policy{Islets: islets}
					from.MDM = nil
				}
				if p.Settings && !from.Settings || p.Catalogs && from.Catalogs == nil {
					return errors.New("Choix indisponible dans cet export.")
				}
				if !p.Catalogs {
					from.Catalogs = nil
				}
				from.Files = slices.Clone(from.Files)
				from.Files = slices.DeleteFunc(from.Files, func(file transferfiles.File) bool { return !portableSelected(file, from, p.Settings, p.Islets) })
				from.Settings = p.Settings
				var stateErr error
				from.Agent, stateErr = from.Agent.Filter(p.Settings, p.Secrets)
				if stateErr != nil {
					return stateErr
				}
				from.SourceIslets = maps.Clone(from.SourceIslets)
				from.SourceLayers = maps.Clone(from.SourceLayers)
				for key := range from.SourceIslets {
					if !slices.Contains(p.Islets, key) {
						delete(from.SourceIslets, key)
						delete(from.SourceLayers, key)
					}
				}
				for _, key := range p.Islets {
					if !hasIslet(from, key) {
						return errors.New("Îlot inconnu dans cet export.")
					}
				}
				ids := make(map[string]string, len(from.SourceIslets))
				for _, id := range from.SourceIslets {
					ids[id] = id
				}
				var skipped bool
				from.Agent, skipped, stateErr = from.Agent.Remap(ids)
				if stateErr != nil {
					return stateErr
				}
				omitted.personal = omitted.personal || skipped
				var dropped bool
				if ownNetwork {
					from.Agent, dropped, stateErr = from.Agent.WithoutComputerUses()
				} else {
					from.Agent, dropped, stateErr = from.Agent.WithoutFormerComputerUses(t.mark())
				}
				if stateErr != nil {
					return stateErr
				}
				omitted.computer = omitted.computer || dropped
				for _, secret := range p.Secrets {
					if !slices.Contains(from.Secrets, secret) {
						return errors.New("Secret inconnu dans cet export.")
					}
				}
				from.Policy = policybundle.WithSecrets(from.Policy, p.Secrets)
				from.Secrets = slices.Clone(p.Secrets)
				from.Policy.Islets = maps.Clone(from.Policy.Islets)
				for _, key := range from.Islets {
					if !slices.Contains(p.Islets, key) {
						delete(from.Policy.Islets, key)
					}
				}
				from.Policy = portablePolicy(from.Policy, from.SourceIslets, omitted)
				from.Islets = slices.Clone(p.Islets)
				selected = append(selected, from)
				found = true
				break
			}
		}
		if !found {
			return errPersonUnknown
		}
	}
	if !s.Computer && !s.Organization && len(selected) == 0 {
		return errors.New("Choisissez au moins un élément à importer.")
	}
	release := t.store.PinFiles(oldOrganization.Files())
	keepPinned := false
	defer func() {
		if !keepPinned {
			release()
		}
	}()
	rollback := func() error {
		var failures []error
		if c != nil && reflect.DeepEqual(t.store.Computer(), *c) {
			_, err := t.store.ImportComputer(oldComputer)
			failures = append(failures, err)
		}
		if o != nil && reflect.DeepEqual(t.store.Organization(), *o) {
			_, err := t.store.ImportOrganization(oldOrganization)
			failures = append(failures, err)
		}
		return errors.Join(failures...)
	}
	writingDocuments := false
	journalWritten := false
	publishDocuments := func(ids []string) error {
		if err := t.publishTransfer(ctx); err != nil {
			return err
		}
		if !reflect.DeepEqual(oldComputer, t.store.Computer()) || !reflect.DeepEqual(oldOrganization, t.store.Organization()) {
			return errors.New("Les réglages de cet ordinateur ont changé pendant l’import. Relisez le contenu avant de réessayer.")
		}
		if len(ids) > 0 && (o != nil || c != nil) && t.journal != "" {
			record := transferCommit{People: ids, Computer: c, Organization: o, OldComputer: oldComputer, OldOrganization: oldOrganization}
			if err := record.write(t.journal); err != nil {
				return err
			}
			journalWritten = true
			keepPinned = true
		}
		writingDocuments = o != nil || c != nil
		if o != nil {
			if _, err := t.store.ImportOrganization(*o); err != nil {
				return err
			}
		}
		if c != nil {
			_, err := t.store.ImportComputer(*c)
			return err
		}
		return nil
	}
	var err error
	if len(selected) > 0 {
		// The data of all the people chosen, held before any is written.
		var needed uint64
		for _, person := range selected {
			n, err := pendingRoom(person, a.Images)
			if err != nil {
				return err
			}
			needed += n
		}
		held, hold, refused := computerRoom.take(ctx, computerRoom.common(needed)...)
		if refused != nil {
			return refused
		}
		var each []func(string, policybundle.Person) error
		for _, p := range prepare {
			each = append(each, func(id string, person policybundle.Person) error { return p(held, id, person) })
		}
		err = t.people.Import(selected, t.store, s.OperationId, publishDocuments, each...)
		// Once the registry is visible, the imported documents go with
		// it. Recovery decides which to keep after a power cut.
		if errors.Is(err, errRegistrySync) {
			hold.end(nil)
			return err
		}
		err = hold.end(err)
	} else {
		err = publishDocuments(nil)
	}
	if err != nil && writingDocuments {
		if failure := rollback(); failure != nil {
			return errors.Join(err, failure)
		}
	}
	if journalWritten {
		if err != nil {
			return errors.Join(agentipc.Tell("transfer", errTransfer, err), errors.New("Redémarrez cet ordinateur pour vérifier la reprise avant de relancer l’import."))
		}
		failure := syncTransferDirectory(filepath.Dir(t.people.path))
		if failure == nil {
			failure = clearTransferCommit(t.journal)
		}
		if failure != nil {
			// Once the person exists, the commit is already durable.
			// Startup will verify it and retry cleaning the journal.
			log.Printf("imports: commit journal: %v", failure)
		} else {
			keepPinned = false
		}
	}
	return err
}

// startAccessibilityProposed gives c, for the export, what the window of
// the start applies as values proposed (ARCHITECTURE.md 8.6, 10.8): the
// computer that takes the configuration starts its window as this one,
// whoever reads it with the screen reader finding it again, and what is
// chosen there replaces them. What c imposes stays.
func startAccessibilityProposed(c *policy.Computer, now *agentv1.StartAccessibility) {
	if now == nil {
		return
	}
	if !policy.Imposed(c.StartScreenReader, c.Imposed) {
		c.StartScreenReader = &policy.Setting[bool]{Value: now.ScreenReader}
	}
	if !policy.Imposed(c.StartVoiceSpeed, c.Imposed) && policy.ValidVoiceSpeed(int(now.VoiceSpeed)) {
		c.StartVoiceSpeed = &policy.Setting[int]{Value: int(now.VoiceSpeed)}
	}
	if !policy.Imposed(c.StartHighContrast, c.Imposed) {
		c.StartHighContrast = &policy.Setting[bool]{Value: now.HighContrast}
	}
}

// Import publishes all new people together, only after their policies are
// durable. A failure before publication leaves at most inaccessible policies,
// never a partly prepared person or an overwritten existing account.
func (p *persons) Import(from []policybundle.Person, store interface {
	ImportPersonFrom(string, policy.Policy, []byte) (bool, error)
}, operation string, beforePublish func([]string) error, prepare ...func(string, policybundle.Person) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var fresh []*personEntry
	for _, person := range from {
		if operation == "" || !slices.ContainsFunc(p.f.People, func(e *personEntry) bool { return e.ImportID == operation+":"+person.Key }) {
			fresh = append(fresh, &personEntry{})
		}
	}
	// The people of an organization file take the place of those there.
	var leaving []*personEntry
	if slices.Contains(p.f.FileImports, operation) {
		leaving = p.replaceable(operation)
	}
	if err := p.room(leaving, fresh...); err != nil {
		return err
	}
	for _, e := range fresh {
		id, err := p.freshID()
		if err != nil {
			return err
		}
		e.ID = id
	}
	if p.drawn != nil {
		ids := make([]string, 0, len(fresh))
		for _, e := range fresh {
			ids = append(ids, e.ID)
		}
		if err := p.drawn(ids); err != nil {
			return err
		}
	}
	entries := make([]*personEntry, 0, len(from))
	for _, person := range from {
		importID := ""
		if operation != "" {
			importID = operation + ":" + person.Key
		}
		if importID != "" && slices.ContainsFunc(p.f.People, func(e *personEntry) bool { return e.ImportID == importID }) {
			continue
		}
		id := fresh[len(entries)].ID
		// On a computer an MDM manages, she holds a copy of the rules of
		// the MDM of the person copied, if it checks here.
		if _, err := store.ImportPersonFrom(id, person.Policy, person.MDM); err != nil {
			return agentipc.Explain("import: rules of a person", fmt.Sprintf("Les règles de %s n’ont pas pu être préparées.", person.Name), err)
		}
		if len(prepare) > 0 {
			if err := prepare[0](id, person); err != nil {
				return err
			}
		}
		entries = append(entries, &personEntry{ID: id, Name: person.Name, ImportID: importID})
	}
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, e.ID)
	}
	if err := beforePublish(ids); err != nil {
		return err
	}
	return p.replace(leaving, entries...)
}

func (t *policyTransfer) options() *agentv1.TransferSelection {
	s := &agentv1.TransferSelection{Purpose: "restore", Organization: true, Computer: true, BaseState: true}
	if t.people == nil {
		return s
	}
	for _, person := range t.people.List() {
		p := &agentv1.TransferPerson{Key: person.Id, Name: person.Name, Policy: true, Settings: true, RecoveryRequired: t.needsRecovery(person.Id), IsletNames: map[string]string{}, SecretNames: map[string]string{}}
		if t.islets != nil {
			for _, e := range t.islets.trusted.Entries() {
				if e.Person == person.Id && e.Islet {
					p.Islets = append(p.Islets, e.ID)
					p.IsletNames[e.ID] = e.PublisherIslet
					if p.IsletNames[e.ID] == "" {
						p.IsletNames[e.ID] = "Îlot"
					}
				}
			}
		}
		v, _ := t.store.Get(person.Id)
		for secret, name := range policybundle.PolicySecrets(v) {
			p.Secrets = append(p.Secrets, secret)
			p.SecretNames[secret] = name
		}
		slices.Sort(p.Secrets)
		s.People = append(s.People, p)
	}
	return s
}

// Initial images prepare a person's workspace once. They do not turn a
// freely removable source islet into an imposed one. Consumed in the
// policy of the administrator alone: one the MDM gives is its own
// (ARCHITECTURE.md 8.2), neither changed nor copied here.
func consumeInitialSettings(store *policystore.Store, entries *envlist.List, person func() string, changed func()) func([]string) error {
	return func(ids []string) error {
		done, err := store.UpdateLocal(person(), func(p *policy.Policy) bool {
			dirty := false
			for _, e := range entries.Entries() {
				if e.Person != person() || !slices.Contains(ids, e.ID) {
					continue
				}
				r, ok := p.Islets[e.Instance]
				if ok && r.InitialImage != "" {
					r.InitialImage = ""
					r.InitialName = ""
					r.InitialTag = ""
					p.Islets[e.Instance] = r
					dirty = true
				}
			}
			return dirty
		})
		if done && changed != nil {
			changed()
		}
		return err
	}
}

type referenceOmissions struct {
	archipelago, startup, home, personal, computer bool
}

func (o referenceOmissions) message() string {
	var details []string
	if o.archipelago {
		details = append(details, "Certains archipels ont perdu les îlots non sélectionnés. Les archipels devenus vides ont été laissés de côté.")
	}
	if o.startup {
		details = append(details, "Le choix de l’îlot à ouvrir au démarrage a été laissé de côté.")
	}
	if o.home {
		details = append(details, "L’ordre de l’accueil a été adapté aux îlots sélectionnés.")
	}
	if o.personal {
		details = append(details, "Les réglages personnels qui concernaient des îlots non sélectionnés ont été laissés de côté.")
	}
	if o.computer {
		details = append(details, "Cet ordinateur a, ou a eu, son propre réseau privé : ceux que des personnes choisies lui donnaient ne lui sont plus attribués.")
	}
	return strings.Join(details, " ")
}

// Keep only references with a destination in this selection. This also
// prevents an unselected imposed islet from being fetched automatically.
func portablePolicy(p policy.Policy, selected map[string]string, omitted *referenceOmissions) policy.Policy {
	p.Islets = maps.Clone(p.Islets)
	for key := range p.Islets {
		if _, ok := selected[key]; !ok {
			delete(p.Islets, key)
		}
	}
	reference := func(ref policy.IsletRef) (policy.IsletRef, bool) {
		if _, ok := selected[ref.Key]; ok {
			image := p.Islets[ref.Key].Image
			return policy.IsletRef{Key: ref.Key, Image: image}, ref.Image == "" || ref.Image == image
		}
		for key, id := range selected {
			if ref.Key == id {
				image := p.Islets[key].Image
				return policy.IsletRef{Key: key, Image: image}, ref.Image == "" || ref.Image == image
			}
		}
		return policy.IsletRef{}, false
	}
	p.Archipelagos = maps.Clone(p.Archipelagos)
	for key, group := range p.Archipelagos {
		var refs []policy.IsletRef
		for _, ref := range group.Islets {
			if next, ok := reference(ref); ok {
				refs = append(refs, next)
			} else {
				omitted.archipelago = true
			}
		}
		if len(refs) == 0 {
			delete(p.Archipelagos, key)
		} else {
			group.Islets = refs
			p.Archipelagos[key] = group
		}
	}
	if p.DefaultIslet != nil {
		if ref, ok := reference(p.DefaultIslet.Value); ok {
			copy := *p.DefaultIslet
			copy.Value = ref
			p.DefaultIslet = &copy
		} else {
			p.DefaultIslet = nil
			omitted.startup = true
		}
	}
	if p.HomeEnvironmentOrder != nil {
		copy := *p.HomeEnvironmentOrder
		copy.Value = nil
		for _, id := range p.HomeEnvironmentOrder.Value {
			if ref, ok := reference(policy.IsletRef{Key: id}); ok {
				copy.Value = append(copy.Value, ref.Key)
			} else {
				omitted.home = true
			}
		}
		p.HomeEnvironmentOrder = &copy
	}
	return p
}
