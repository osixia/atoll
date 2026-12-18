package main

import (
	"errors"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
)

// imageStorage never trusts a scope chosen by the UI. Only a trusted signed
// registry entry naming this exact disk authorizes common storage. A file
// imported without registry evidence is always personal.
func (s *islets) imageStorage(m isletfile.Manifest, proofs []*agentv1.SignedCatalog) (bool, *agentv1.SignedCatalog, error) {
	if len(proofs) == 0 {
		return true, nil, nil
	}
	if len(proofs) != 1 || proofs[0] == nil || m.Publisher == nil {
		return false, nil, errors.New("L’origine de cette image n’est pas vérifiable.")
	}
	var keys []isletfile.Key
	if s.keys != nil {
		keys = s.keys()
	}
	proof := proofs[0]
	if isletfile.RevokedID(isletfile.SignerID(proof.Signature), s.revocations()) {
		return false, nil, isletfile.ErrRevoked
	}
	c, err := catalog.Parse(proof.Catalog, proof.Signature, keys)
	if err != nil || c.Publisher != m.Publisher.ID {
		return false, nil, errors.New("Le registre de cette image n’est pas vérifié.")
	}
	found := false
	personal := true
	for _, it := range c.Items {
		if it.Architecture != m.Architecture || it.Version != m.Version || it.Disk != m.Disk.SHA256 || it.Islet != "" && it.Islet != m.Publisher.Islet {
			continue
		}
		if found && personal != it.Personal() {
			return false, nil, errors.New("Ce registre donne deux emplacements différents à la même image.")
		}
		found = true
		personal = it.Personal()
	}
	if !found {
		return false, nil, errors.New("Le registre doit être republié avec l’empreinte du disque de cette image.")
	}
	return personal, proof, nil
}
