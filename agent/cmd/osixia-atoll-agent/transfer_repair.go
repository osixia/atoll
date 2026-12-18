package main

import (
	"crypto/hpke"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/secretcode"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"golang.org/x/sys/unix"
)

func (p *pendingImports) orphanOptions(administratorCode string) ([]*agentv1.TransferPerson, error) {
	if administratorCode == "" {
		return nil, errors.New("Confirmez le code administrateur.")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	entries, err := os.ReadDir(p.dir)
	if err != nil {
		return nil, err
	}
	var options []*agentv1.TransferPerson
	var private hpke.PrivateKey
	for _, dir := range entries {
		id, ok := strings.CutPrefix(dir.Name(), ".orphan-")
		if !ok || !dir.IsDir() || !validPersonID(id) {
			continue
		}
		path := filepath.Join(p.dir, dir.Name())
		entry, err := readPendingImport(path)
		if err != nil {
			return nil, err
		}
		if p.recovery == nil || len(entry.ticket.Recovery) == 0 {
			continue
		}
		if private == nil {
			private, err = p.recovery.private(administratorCode)
			if err != nil {
				return nil, err
			}
		}
		person, key, err := openOrphan(path, id, entry, private)
		clear(key)
		if err != nil {
			return nil, err
		}
		options = append(options, &agentv1.TransferPerson{Key: id, Name: person.Name})
	}
	return options, nil
}

func openOrphan(path, id string, entry *pendingImport, private hpke.PrivateKey) (policybundle.Person, []byte, error) {
	content, err := recoverykey.Open(private, entry.ticket.Recovery)
	if err != nil {
		return policybundle.Person{}, nil, err
	}
	person, err := readOrphanPerson(path, id, content)
	if err != nil {
		clear(content)
		return policybundle.Person{}, nil, err
	}
	return person, content, nil
}

func readOrphanPerson(path, id string, content []byte) (policybundle.Person, error) {
	header, err := readSmall(filepath.Join(path, policybundle.FileName), policybundle.MaxFile)
	if err != nil {
		return policybundle.Person{}, err
	}
	bundle, err := policybundle.Open(header, string(content))
	if err != nil {
		return policybundle.Person{}, err
	}
	if len(bundle.Archive.People) != 1 || bundle.Archive.People[0].Key != id {
		return policybundle.Person{}, errPersonUnknown
	}
	return bundle.Archive.People[0], nil
}

func (p *pendingImports) prepareOrphan(id, administratorCode string) (person policybundle.Person, code string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	path := filepath.Join(p.dir, ".orphan-"+id)
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return person, "", errPersonUnknown
	}
	entry, err := readPendingImport(path)
	if err != nil {
		return person, "", err
	}
	if p.recovery == nil || len(entry.ticket.Recovery) == 0 {
		return person, "", errors.New("Ces données ne peuvent pas être récupérées avec le code administrateur. Reprenez depuis la clé d’origine.")
	}
	private, err := p.recovery.private(administratorCode)
	if err != nil {
		return person, "", err
	}
	person, content, err := openOrphan(path, id, entry, private)
	if err != nil {
		return person, "", err
	}
	defer clear(content)
	code, err = p.replaceOrphanActivation(path, id, content)
	return person, code, err
}

func (p *pendingImports) replaceOrphanActivation(path, id string, content []byte) (string, error) {
	code, err := secretcode.New()
	if err != nil {
		return "", err
	}
	ticket, err := p.ticket(id, code, string(content))
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(ticket)
	if err != nil {
		return "", err
	}
	if err := writePending(filepath.Join(path, "activation.json"), raw); err != nil {
		return "", err
	}
	return code, nil
}

func (p *pendingImports) prepareOrphanWithActivation(typed string) (policybundle.Person, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	code, ok := secretcode.Normalize(typed)
	if !ok {
		return policybundle.Person{}, "", errAdmissionWrong
	}
	fingerprint := sha256.Sum256([]byte(code))
	entries, err := os.ReadDir(p.dir)
	if err != nil {
		return policybundle.Person{}, "", err
	}
	for _, dir := range entries {
		id, ok := strings.CutPrefix(dir.Name(), ".orphan-")
		if !ok || !dir.IsDir() || !validPersonID(id) {
			continue
		}
		path := filepath.Join(p.dir, dir.Name())
		entry, err := readPendingImport(path)
		if err != nil {
			return policybundle.Person{}, "", err
		}
		if subtle.ConstantTimeCompare(fingerprint[:], entry.ticket.Fingerprint) != 1 {
			continue
		}
		aead, err := activationAEAD(id, code)
		if err != nil {
			return policybundle.Person{}, "", err
		}
		content, err := aead.Open(nil, entry.ticket.Nonce, entry.ticket.Wrapped, []byte(id))
		if err != nil {
			return policybundle.Person{}, "", errAdmissionWrong
		}
		defer clear(content)
		person, err := readOrphanPerson(path, id, content)
		if err != nil {
			return person, "", err
		}
		// Keep the original code for this path. It may be the only key
		// available if the registry write fails again.
		return person, code, nil
	}
	return policybundle.Person{}, "", errAdmissionWrong
}

func (p *pendingImports) makeOrphanPending(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.entries[id] != nil {
		return errPersonUnknown
	}
	source := filepath.Join(p.dir, ".orphan-"+id)
	entry, err := readPendingImport(source)
	if err != nil {
		return err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, source, unix.AT_FDCWD, filepath.Join(p.dir, id), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	p.entries[id] = entry
	p.quarantined.Add(-1)
	p.publish()
	return syncTransferDirectory(p.dir)
}

func (t *policyTransfer) repairPendingImport(id, administratorCode, activation string) (*agentv1.TransferActivation, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.iso {
		return nil, errOnePerson
	}
	if t.pending == nil || t.admitted == nil || t.people == nil || activation == "" && (!validPersonID(id) || t.people.Known(id) || t.people.WasRemoved(id)) {
		return nil, errPersonUnknown
	}
	if !t.store.Computer().ImportAllowed() {
		return nil, t.forbidden(errImportForbidden, "import", "L’import est interdit")
	}
	if administratorCode == "" && activation == "" {
		return nil, errors.New("Confirmez le code administrateur.")
	}
	var person policybundle.Person
	var code string
	var err error
	if activation == "" {
		person, code, err = t.pending.prepareOrphan(id, administratorCode)
	} else {
		person, code, err = t.pending.prepareOrphanWithActivation(activation)
		id = person.Key
	}
	if err != nil {
		return nil, err
	}
	if t.people.Known(id) || t.people.WasRemoved(id) {
		return nil, errPersonUnknown
	}
	for _, rule := range person.Policy.Islets {
		if rule.InitialImage != "" && (t.islets == nil || !isletimages.Has(t.islets.images, rule.InitialImage)) {
			return nil, errors.New("Une image nécessaire manque. Reprenez depuis la clé d’origine.")
		}
	}
	person.Policy.Vault = &policy.Setting[bool]{Value: true, Imposed: true}
	if _, err := t.store.ImportPerson(id, person.Policy); err != nil {
		return nil, err
	}
	if err := t.admitted.SetActivation(id, code); err != nil {
		return nil, err
	}
	if err := syncTransferDirectory(filepath.Dir(t.admitted.path)); err != nil {
		return nil, err
	}
	if !t.store.Computer().ImportAllowed() {
		return nil, t.forbidden(errImportForbidden, "import", "L’import est interdit")
	}
	if err := t.pending.makeOrphanPending(id); err != nil {
		return nil, errors.Join(err, t.pending.ReconcilePeople(t.people.Known))
	}
	if err := t.people.restoreImportedPerson(id, person.Name); err != nil {
		return nil, errors.Join(err, t.pending.ReconcilePeople(t.people.Known))
	}
	return &agentv1.TransferActivation{Person: id, Name: person.Name, Code: code}, nil
}
