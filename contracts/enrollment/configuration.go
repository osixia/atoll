package enrollment

import (
	"crypto/ed25519"
	"fmt"
	"strings"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The initial configuration a response carries (ARCHITECTURE.md 6.0,
// « Fichiers et vérifications »): the name the MDM knows the computer by
// and its documents, as it signs them, for that name (policy.ReadMDM), and
// the people of the computer, their secrets sealed (people.go).
// Sealed for the computer by NewResponse, opened by OpenResponse, then
// read here, strictly, its documents checked one by one before anything
// of it is kept: the same file whether a key or the network brings it.

// MaxDocuments bounds the documents of an initial configuration: the
// organization, the computer and one per person, as many as
// osixia-atoll-agent keeps (policystore).
const MaxDocuments = 2 + 1024

// Configuration is an initial configuration read by ReadConfiguration:
// Anchor checks its documents, the key of the organization file and the
// name of the computer, as the agent keeps them (policystore.InstallMDM).
type Configuration struct {
	Anchor    policy.MDMAnchor
	Documents [][]byte
	// People are the people of the computer (people.go).
	People []Person
}

// NewConfiguration encodes the initial configuration of computer, for the
// MDM to give NewResponse: documents signed by key, for computer, and its
// people, checked as the computer will check them.
func NewConfiguration(computer string, documents [][]byte, key ed25519.PublicKey, people ...*enrollmentv1.EnrolledPerson) ([]byte, error) {
	raw, err := encoding.Marshal(&enrollmentv1.InitialConfiguration{Computer: computer, Documents: documents, People: people})
	if err != nil {
		return nil, err
	}
	if _, err := ReadConfiguration(raw, key); err != nil {
		return nil, err
	}
	return raw, nil
}

// ReadConfiguration reads raw, an initial configuration opened from a
// response, strictly: bounded, in its canonical encoding, a valid name,
// each document signed by key, the key of the organization file, for that
// name, of a known kind, given once, the configurations of the
// organization and of the computer both there; its people as readPeople
// reads them. Its revisions are the agent's to compare with what it keeps.
func ReadConfiguration(raw []byte, key ed25519.PublicKey) (*Configuration, error) {
	c := new(enrollmentv1.InitialConfiguration)
	if len(raw) == 0 || len(raw) > MaxConfiguration || !canonical(raw, c) || len(c.Documents) > MaxDocuments {
		return nil, errArtifact
	}
	anchor := policy.MDMAnchor{Key: key, Computer: c.Computer}
	if err := anchor.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", errArtifact, err)
	}
	seen := map[string]bool{}
	for i, doc := range c.Documents {
		checked, err := policy.ReadMDM(doc, anchor)
		if err != nil {
			return nil, fmt.Errorf("%w: document %d: %v", errArtifact, i+1, err)
		}
		id := checked.Kind + "/" + checked.Person
		if seen[id] {
			return nil, fmt.Errorf("%w: document %d given twice", errArtifact, i+1)
		}
		seen[id] = true
	}
	if !seen[policy.MDMOrganization+"/"] || !seen[policy.MDMComputer+"/"] {
		return nil, fmt.Errorf("%w: configuration of the organization or of the computer missing", errArtifact)
	}
	policies := map[string]bool{}
	for id := range seen {
		if person, ok := strings.CutPrefix(id, policy.MDMPerson+"/"); ok {
			policies[person] = true
		}
	}
	people, err := readPeople(c, policies)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errArtifact, err)
	}
	return &Configuration{Anchor: anchor, Documents: c.Documents, People: people}, nil
}
