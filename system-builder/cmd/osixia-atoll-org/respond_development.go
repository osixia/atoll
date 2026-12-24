//go:build development

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/enrollment"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// respond plays the MDM of an offline enrollment for a trial (ARCHITECTURE.md
// 6.0, « Inscription hors ligne par clé USB »), the MDM not existing yet: it
// approves a request written by a computer on a key and signs its response
// with a TEST key, which a CA of the organization file made for the trial
// certifies, the revocation lists of its CAs given with it.
// Its initial configuration is made of trial files, JSON documents as the
// agent keeps them (contracts/policy), without locks: the configuration of
// the organization, that of the computer and the policy of each person,
// each signed by the same key, its certificate with them, for the name
// given to the computer, with
// the revision of the response. Each person has her name and her
// activation code, whose print alone goes in the response, and, if given,
// a trial folder of her secrets, sealed under that code
// (enrollment.SealSecrets): the files osixia-atoll-agent keeps them in
// (network-state.pb, wifi.pb, catalog-tokens.json,
// given-catalog-tokens.json). Only in a development build
// (-tags development):
//
//	go build -tags development -o bin/osixia-atoll-org ./system-builder/cmd/osixia-atoll-org
//	osixia-atoll-org respond -key FICHIER -certificate FICHIER.crt [-revocation-list FICHIER.crl]...
//	                         -file osixia-atoll.atollorg -request X.atollreq
//	                         -inventory ID -computer NOM -organization FICHIER.json
//	                         -computer-configuration FICHIER.json
//	                         [-person ID=FICHIER.json -person-name ID=NOM -person-code ID=CODE
//	                          [-person-secrets ID=DOSSIER]]...
//	                         [-revision N] -out X.atollrsp
func init() { developmentCommands["respond"] = respond }

// people are values given on the command line for persons, by the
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
	keyFile := fs.String("key", "", "clé d’essai du MDM (keygen)")
	certificateFile := fs.String("certificate", "", "certificat de cette clé, par une CA que nomme le fichier d’organisation (certify)")
	var lists files
	fs.Var(&lists, "revocation-list", "liste de révocation d’une CA de l’organisation (revoke), donnée avec la réponse, répétable")
	orgFile := fs.String("file", "", "fichier d’organisation donné au poste, "+orgfile.Name)
	requestFile := fs.String("request", "", "demande écrite par le poste sur la clé ("+enrollment.RequestExtension+")")
	inventory := fs.String("inventory", "", "identifiant d’inventaire attribué au poste")
	computer := fs.String("computer", "", "nom technique que le MDM donne au poste, auquel ses documents sont destinés")
	organization := fs.String("organization", "", "configuration de l’organisation (JSON)")
	computerConfiguration := fs.String("computer-configuration", "", "configuration de l’ordinateur (JSON)")
	persons := people{}
	fs.Var(persons, "person", "politique d’une personne, ID=FICHIER (JSON), répétable")
	names, codes, secrets := people{}, people{}, people{}
	fs.Var(names, "person-name", "nom d’une personne, ID=NOM, pour chaque -person")
	fs.Var(codes, "person-code", "code d’activation d’une personne, ID=CODE, pour chaque -person")
	fs.Var(secrets, "person-secrets", "dossier des secrets d’essai d’une personne, ID=DOSSIER, facultatif")
	revision := fs.Uint64("revision", 1, "révision de la réponse et de ses documents")
	out := fs.String("out", "", "réponse à écrire ("+enrollment.ResponseExtension+")")
	fs.Parse(args)
	if *keyFile == "" || *certificateFile == "" || *orgFile == "" || *requestFile == "" || *inventory == "" || *computer == "" ||
		*organization == "" || *computerConfiguration == "" || *out == "" || fs.NArg() != 0 {
		fs.Usage()
		os.Exit(2)
	}
	key, err := readSigner(*keyFile, *certificateFile)
	if err != nil {
		return err
	}
	var revocations [][]byte
	for _, path := range lists {
		der, err := readPEMOrDER(path, revocationBlock)
		if err != nil {
			return err
		}
		revocations = append(revocations, der)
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
	if !orgca.Certifies(file.Authorities, key.Certificate) {
		return errors.New("Aucune CA que nomme le fichier d’organisation ne certifie cette clé.")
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
	enrolled, err := enrolledPeople(persons, names, codes, secrets)
	if err != nil {
		return err
	}
	config, err := enrollment.NewConfiguration(*computer, documents, file.Authorities, now, enrolled...)
	if err != nil {
		return fmt.Errorf("configuration initiale : %w", err)
	}
	response, err := enrollment.NewResponse(raw, sha256.Sum256(org), key, file.Authorities, revocations, *revision, *inventory, config, now, time.Unix(request.ExpiresUnix, 0))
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
	fmt.Print(describeFacts(request.Facts))
	return nil
}

// describeFacts tells what a computer said of itself in its request,
// checked printable and bounded by VerifyRequest: declarations, nothing
// attests them yet.
func describeFacts(f *enrollmentv1.DeviceFacts) string {
	text := func(s string) string {
		if s == "" {
			return "inconnu"
		}
		return s
	}
	fact := func(v enrollmentv1.DeviceFact) string {
		switch v {
		case enrollmentv1.DeviceFact_DEVICE_FACT_YES:
			return "oui"
		case enrollmentv1.DeviceFact_DEVICE_FACT_NO:
			return "non"
		}
		return "inconnu"
	}
	installation := "inconnu"
	switch f.GetInstallation() {
	case enrollmentv1.Installation_INSTALLATION_ISO:
		installation = "notre ISO"
	case enrollmentv1.Installation_INSTALLATION_SESSION:
		installation = "session ajoutée, qu’un MDM ne gère pas : demande à refuser"
	}
	return fmt.Sprintf("selon le poste, sans preuve :\n"+
		"  version d’Atoll : %s\n  installation : %s\n  chaîne renforcée : %s\n  TPM 2.0 : %s\n  disque chiffré : %s\n"+
		"  fabricant : %s\n  modèle : %s\n  numéro de série : %s\n",
		text(f.GetAtollVersion()), installation, fact(f.GetStrengthenedChain()), fact(f.GetTpm()), fact(f.GetDiskEncrypted()),
		text(f.GetManufacturer()), text(f.GetModel()), text(f.GetSerialNumber()))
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

// enrolledPeople are the people of the response: for each policy, her
// name, the print of her activation code and her secrets, sealed under it.
func enrolledPeople(policies, names, codes, secrets people) ([]*enrollmentv1.EnrolledPerson, error) {
	// A computer an organization enrolls is never taken by whoever starts
	// it first (ARCHITECTURE.md 6.0): the computer refuses a response
	// without anyone.
	if len(policies) == 0 {
		return nil, errors.New("aucune personne (-person) : le poste refuse une réponse sans personne")
	}
	for _, given := range []people{names, codes, secrets} {
		for id := range given {
			if _, ok := policies[id]; !ok {
				return nil, fmt.Errorf("personne %s sans politique (-person)", id)
			}
		}
	}
	var enrolled []*enrollmentv1.EnrolledPerson
	for _, id := range slices.Sorted(maps.Keys(policies)) {
		print, ok := enrollment.ActivationPrint(codes[id])
		if !ok {
			return nil, fmt.Errorf("personne %s : code d’activation manquant ou invalide (-person-code, 24 caractères)", id)
		}
		p := &enrollmentv1.EnrolledPerson{Id: id, Name: names[id], ActivationCode: print[:]}
		if dir := secrets[id]; dir != "" {
			state, keys, err := readSecrets(dir)
			if err != nil {
				return nil, fmt.Errorf("personne %s : %w", id, err)
			}
			if p.Secrets, err = enrollment.SealSecrets(id, codes[id], state, keys); err != nil {
				return nil, fmt.Errorf("personne %s : secrets : %w", id, err)
			}
		}
		enrolled = append(enrolled, p)
	}
	return enrolled, nil
}

// maxSecrets bounds the files of a trial folder of secrets, as
// osixia-atoll-agent bounds the settings of a person (transferstate).
const maxSecrets = 512 << 10

// readSecrets reads a trial folder of the secrets of a person: the files
// osixia-atoll-agent keeps them in, no other, and the key of each secret
// they hold, as it lists them (transferstate.State.Secrets): it checks the
// content again when her code opens it.
func readSecrets(dir string) (map[string][]byte, []string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	state, total := map[string][]byte{}, 0
	var keys []string
	for _, e := range entries {
		name := e.Name()
		raw, err := readBounded(filepath.Join(dir, name), maxSecrets)
		if err != nil {
			return nil, nil, err
		}
		if total += len(raw); total > maxSecrets {
			return nil, nil, errors.New("secrets trop gros")
		}
		var found []string
		switch name {
		case "network-state.pb":
			var stored agentv1.StoredState
			if err := proto.Unmarshal(raw, &stored); err != nil {
				return nil, nil, fmt.Errorf("%s illisible", name)
			}
			for _, v := range stored.Vpns {
				found = append(found, "vpn:"+v.Id)
			}
		case "wifi.pb":
			if found, err = wifiSecrets(raw); err != nil {
				return nil, nil, fmt.Errorf("%s illisible", name)
			}
		case "catalog-tokens.json", "given-catalog-tokens.json":
			var tokens map[string]string
			if err := json.Unmarshal(raw, &tokens); err != nil {
				return nil, nil, fmt.Errorf("%s illisible", name)
			}
			prefix := "catalog:"
			if name == "given-catalog-tokens.json" {
				prefix = "given-catalog:"
			}
			for address := range tokens {
				sum := sha256.Sum256([]byte(address))
				found = append(found, prefix+hex.EncodeToString(sum[:]))
			}
		default:
			return nil, nil, fmt.Errorf("%s : fichier inconnu (network-state.pb, wifi.pb, catalog-tokens.json, given-catalog-tokens.json)", name)
		}
		state[name] = raw
		keys = append(keys, found...)
	}
	if len(state) == 0 {
		return nil, nil, errors.New("dossier de secrets vide")
	}
	return state, keys, nil
}

// wifiSecrets lists the secrets of wifi.pb, the configuration of the
// network VM (agent/proto/osixia/atoll/netvm/v1, Config), read by its
// fields, the agent's types being its own: each Wi-Fi of the person with a
// password or an 802.1X account (connections, 3: id 1, password 4,
// enterprise 5, organization 8), each cable with an 802.1X account (wired,
// 8: mac 1, enterprise 3).
func wifiSecrets(raw []byte) ([]string, error) {
	var keys []string
	err := fields(raw, func(n protowire.Number, v []byte, _ uint64) error {
		switch n {
		case 3:
			var id string
			var secret, organization bool
			if err := fields(v, func(n protowire.Number, v []byte, x uint64) error {
				switch n {
				case 1:
					id = string(v)
				case 4:
					secret = secret || len(v) != 0
				case 5:
					secret = true
				case 8:
					organization = x != 0
				}
				return nil
			}); err != nil {
				return err
			}
			if secret && !organization {
				keys = append(keys, "personal-wifi:"+id)
			}
		case 8:
			var mac string
			var enterprise bool
			if err := fields(v, func(n protowire.Number, v []byte, _ uint64) error {
				switch n {
				case 1:
					mac = string(v)
				case 3:
					enterprise = true
				}
				return nil
			}); err != nil {
				return err
			}
			if enterprise {
				keys = append(keys, "wired:"+mac)
			}
		}
		return nil
	})
	return keys, err
}

// fields gives each field of the message raw to field: its bytes, or its
// number for a varint.
func fields(raw []byte, field func(protowire.Number, []byte, uint64) error) error {
	for len(raw) > 0 {
		n, kind, size := protowire.ConsumeTag(raw)
		if size < 0 {
			return protowire.ParseError(size)
		}
		raw = raw[size:]
		var value []byte
		var number uint64
		switch kind {
		case protowire.BytesType:
			value, size = protowire.ConsumeBytes(raw)
		case protowire.VarintType:
			number, size = protowire.ConsumeVarint(raw)
		default:
			size = protowire.ConsumeFieldValue(n, kind, raw)
		}
		if size < 0 {
			return protowire.ParseError(size)
		}
		raw = raw[size:]
		if err := field(n, value, number); err != nil {
			return err
		}
	}
	return nil
}
