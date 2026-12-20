package main

import (
	"errors"
	"slices"

	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
)

// imageStorage determines scope locally. The signature proves the publisher
// and disk, never who may share them. No catalog means a personal file.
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
	for _, it := range c.Items {
		if it.Architecture != m.Architecture || it.Version != m.Version || it.Disk != m.Disk.SHA256 || it.Islet != "" && it.Islet != m.Publisher.Islet {
			continue
		}
		// Each publisher has one trusted key. Match the entire key as well
		// as the publisher, including across a change of organization.
		if s.commonKeys != nil {
			for _, k := range s.commonKeys() {
				if k.Publisher == c.Publisher && slices.ContainsFunc(keys, func(t isletfile.Key) bool {
					return t.Publisher == k.Publisher && slices.Equal(t.Public, k.Public)
				}) {
					return false, proof, nil
				}
			}
		}
		return true, proof, nil
	}
	return false, nil, errors.New("Le registre doit être republié avec l’empreinte du disque de cette image.")
}
