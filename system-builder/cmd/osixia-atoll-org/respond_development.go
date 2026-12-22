//go:build development

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

// respond plays the MDM of an offline enrollment for a trial (ARCHITECTURE.md
// 6.0, « Inscription hors ligne par clé USB »), the MDM not existing yet: it
// approves a request written by a computer on a key and signs its response
// with a TEST key, that of an organization file made with it for the trial.
// Its initial configuration is made of trial files, JSON documents as the
// agent keeps them (contracts/policy), without locks: the configuration of
// the organization, that of the computer and the policy of each person,
// each signed by the same key for the name given to the computer, with
// the revision of the response. Only in a development build
// (-tags development):
//
//	go build -tags development -o bin/osixia-atoll-org ./system-builder/cmd/osixia-atoll-org
//	osixia-atoll-org respond -key FICHIER -file osixia-atoll.atollorg -request X.atollreq
//	                         -inventory ID -computer NOM -organization FICHIER.json
//	                         -computer-configuration FICHIER.json [-person ID=FICHIER.json]...
//	                         [-revision N] -out X.atollrsp
func init() { developmentCommands["respond"] = respond }

// people are the policies of persons given on the command line, by the
// identifier the MDM gives each.
type people map[string]string

func (p people) String() string { return "" }

func (p people) Set(value string) error {
	id, path, ok := strings.Cut(value, "=")
	if !ok || id == "" || path == "" {
		return errors.New("ID=FICHIER attendu")
	}
	if _, dup := p[id]; dup {
		return fmt.Errorf("personne %s donnée deux fois", id)
	}
	p[id] = path
	return nil
}

func respond(args []string) error {
	fs := flag.NewFlagSet("respond", flag.ExitOnError)
	keyFile := fs.String("key", "", "clé d’essai de l’organisation, celle qui a signé son fichier (keygen)")
	orgFile := fs.String("file", "", "fichier d’organisation donné au poste, "+orgfile.Name)
	requestFile := fs.String("request", "", "demande écrite par le poste sur la clé ("+enrollment.RequestExtension+")")
	inventory := fs.String("inventory", "", "identifiant d’inventaire attribué au poste")
	computer := fs.String("computer", "", "nom technique que le MDM donne au poste, auquel ses documents sont destinés")
	organization := fs.String("organization", "", "configuration de l’organisation (JSON)")
	computerConfiguration := fs.String("computer-configuration", "", "configuration de l’ordinateur (JSON)")
	persons := people{}
	fs.Var(persons, "person", "politique d’une personne, ID=FICHIER (JSON), répétable")
	revision := fs.Uint64("revision", 1, "révision de la réponse et de ses documents")
	out := fs.String("out", "", "réponse à écrire ("+enrollment.ResponseExtension+")")
	fs.Parse(args)
	if *keyFile == "" || *orgFile == "" || *requestFile == "" || *inventory == "" || *computer == "" ||
		*organization == "" || *computerConfiguration == "" || *out == "" || fs.NArg() != 0 {
		fs.Usage()
		os.Exit(2)
	}
	key, err := readKey(*keyFile)
	if err != nil {
		return err
	}
	now := time.Now()
	org, err := readBounded(*orgFile, orgfile.Max)
	if err != nil {
		return err
	}
	file, err := orgfile.Read(org, now)
	if err != nil {
		return fmt.Errorf("%s : %w", *orgFile, err)
	}
	if file.Mdm == nil {
		return errors.New("Ce fichier d’organisation ne nomme pas de MDM : il ne sert pas à une inscription.")
	}
	if !bytes.Equal(key.Public().(ed25519.PublicKey), file.SigningKey) {
		return errors.New("Cette clé n’est pas celle qui a signé le fichier d’organisation.")
	}
	raw, err := readBounded(*requestFile, enrollment.MaxRequest)
	if err != nil {
		return err
	}
	request, err := enrollment.VerifyRequest(raw, sha256.Sum256(org), now)
	if err != nil {
		return fmt.Errorf("%s : demande invalide, expirée ou pour un autre fichier d’organisation.", *requestFile)
	}
	sign := func(kind, person, path string) ([]byte, error) {
		document, err := readBounded(path, policy.MaxSize)
		if err != nil {
			return nil, err
		}
		signed, err := policy.SignMDM(policy.MDMDocument{Computer: *computer, Kind: kind, Person: person, Revision: *revision, Document: document}, key)
		if err != nil {
			return nil, fmt.Errorf("%s : %w", path, err)
		}
		return signed, nil
	}
	var documents [][]byte
	for _, d := range []struct{ kind, person, path string }{
		{policy.MDMOrganization, "", *organization},
		{policy.MDMComputer, "", *computerConfiguration},
	} {
		signed, err := sign(d.kind, d.person, d.path)
		if err != nil {
			return err
		}
		documents = append(documents, signed)
	}
	for _, id := range slices.Sorted(maps.Keys(persons)) {
		signed, err := sign(policy.MDMPerson, id, persons[id])
		if err != nil {
			return err
		}
		documents = append(documents, signed)
	}
	config, err := enrollment.NewConfiguration(*computer, documents, file.SigningKey)
	if err != nil {
		return fmt.Errorf("configuration initiale : %w", err)
	}
	response, err := enrollment.NewResponse(raw, sha256.Sum256(org), key, *revision, *inventory, config, now, time.Unix(request.ExpiresUnix, 0))
	if err != nil {
		return err
	}
	if err := writeNew(*out, string(response), 0o644); err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	// What the computer declares, nothing attests it yet.
	storage := "dans son TPM"
	if request.DeviceKeyStorage == enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_SOFTWARE {
		storage = "logicielle, sans TPM"
	}
	fmt.Printf("demande %x (code %s) approuvée, inventaire %s, poste %s, clé du poste %s selon lui\n", digest, spacedCode(raw), *inventory, *computer, storage)
	return nil
}

// readBounded reads a file of at most max bytes.
func readBounded(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, fmt.Errorf("%s est trop gros.", path)
	}
	return b, nil
}
