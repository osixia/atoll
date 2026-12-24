package enrollment

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/policy"
)

// A person the MDM adds to a computer already enrolled (ARCHITECTURE.md
// 8.2, « Personne ajoutée par le MDM »): one signed document that carries
// what an enrollment gives of a person (people.go), and her policy, as the
// MDM signs any (policy.SignMDM). That policy names the computer, the person
// and the revision of the addition; the signature of the addition covers it
// with the rest: neither goes with another. It travels as a response does
// (SignedEnrollment), signed under its own context, without revocation
// lists: the computer checks it against those it keeps.

const (
	// MaxPersonAddition bounds a person added: her secrets and her policy,
	// as a whole initial configuration, and the certificate of the key.
	MaxPersonAddition = MaxConfiguration + 4<<10 + orgca.MaxCertificate
	additionDomain    = "osixia-atoll person addition v1\x00"
)

// PersonAddition is a person added, read by ReadPersonAddition.
type PersonAddition struct {
	Person Person
	// Policy is her policy as signed, for policystore.Store.InstallMDM;
	// Revision, its revision, is that of the addition.
	Policy   []byte
	Revision uint64
	// Digest is the SHA-256 of the exact document: the same received again.
	Digest [sha256.Size]byte
}

// NewPersonAddition makes the document by which the MDM adds person, made
// as for NewConfiguration (ActivationPrint, SealSecrets), to the computer of
// anchor, with document, her policy signed by policy.SignMDM for that
// computer and that person, its revision higher than any the MDM gave this
// computer for her. signer is the key of the MDM. It is checked as the
// computer will check it, at at: what the computer would refuse is not made,
// but for what the computer alone knows (its people, its revisions).
func NewPersonAddition(person *enrollmentv1.EnrolledPerson, document []byte, signer orgca.Signer, anchor policy.MDMAnchor, at orgca.At) ([]byte, error) {
	if signer.Check() != nil || person == nil {
		return nil, errArtifact
	}
	payload, err := encoding.Marshal(&enrollmentv1.PersonAddition{Person: person, Policy: document})
	if err != nil {
		return nil, err
	}
	raw, err := encoding.Marshal(&enrollmentv1.SignedEnrollment{
		Payload: payload, Signature: ed25519.Sign(signer.Key, message(additionDomain, payload)), Certificate: signer.Certificate,
	})
	if err != nil {
		return nil, err
	}
	if _, err := ReadPersonAddition(raw, anchor, at); err != nil {
		return nil, err
	}
	return raw, nil
}

// ReadPersonAddition reads raw, untrusted until then, strictly: bounded, in
// its canonical encoding, signed by a key that a CA of anchor certifies,
// checked at at (the clock of the computer and the revocation lists it
// keeps); her policy, checked the same way, for the computer of anchor; the
// person as readPeople reads one, that of her policy. Whether she is here
// already and her revision are the agent's to compare.
func ReadPersonAddition(raw []byte, anchor policy.MDMAnchor, at orgca.At) (*PersonAddition, error) {
	if err := anchor.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", errArtifact, err)
	}
	envelope := new(enrollmentv1.SignedEnrollment)
	if len(raw) == 0 || len(raw) > MaxPersonAddition || !canonical(raw, envelope) || len(envelope.RevocationLists) != 0 {
		return nil, errArtifact
	}
	key, err := orgca.Verify(envelope.Certificate, anchor.Authorities, at)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errArtifact, err)
	}
	if !ed25519.Verify(key, message(additionDomain, envelope.Payload), envelope.Signature) {
		return nil, errArtifact
	}
	a := new(enrollmentv1.PersonAddition)
	if len(envelope.Payload) > MaxConfiguration || !canonical(envelope.Payload, a) {
		return nil, errArtifact
	}
	checked, err := policy.ReadMDM(a.Policy, anchor, at)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errArtifact, err)
	}
	if checked.Kind != policy.MDMPerson {
		return nil, fmt.Errorf("%w: not the policy of a person", errArtifact)
	}
	people, err := readPeople(&enrollmentv1.InitialConfiguration{People: []*enrollmentv1.EnrolledPerson{a.Person}}, map[string]bool{checked.Person: true})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errArtifact, err)
	}
	return &PersonAddition{Person: people[0], Policy: a.Policy, Revision: checked.Revision, Digest: sha256.Sum256(raw)}, nil
}
