package vpn

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/ikealgo"
	"github.com/osixia/atoll/contracts/policy"
)

// The connections of IPsec/IKEv2 of the person (ARCHITECTURE.md 9), beside
// those of the organisation (given.go): the server by its address, its
// identity and the certificate of its authority, from a key or typed in;
// this computer by her account (EAP). strongSwan runs them in the VPN VM
// alone (linux.go).

// MaxCA bounds the certificate of an authority, as the VPN VM does.
const MaxCA = 16 << 10

// ikePort is the port of IKE, the server's when none is given.
const ikePort = "500"

var errCA = errors.New("Ce fichier n’est pas le certificat d’un serveur. Choisissez-en un autre.")

// CanonicalCA decodes the certificate of an authority, one PEM block or
// DER, and writes it again as PEM: nothing else of the file goes on.
func CanonicalCA(data []byte) (string, error) {
	if len(data) == 0 || len(data) > MaxCA {
		return "", errCA
	}
	der := data
	if block, rest := pem.Decode(data); block != nil {
		if block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return "", errCA
		}
		der = block.Bytes
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return "", errCA
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// prepareIKEv2 makes v, saved by the person, a connection of IKEv2: without
// keys of WireGuard nor addresses, its server on the port of IKE unless
// another is given, the identity of the server its name unless another is
// given, the certificate and the password of old kept when none comes.
func prepareIKEv2(v, old *agentv1.Vpn) error {
	i := v.Ikev2
	i.ServerId, i.Identity = strings.TrimSpace(i.ServerId), strings.TrimSpace(i.Identity)
	v.PrivateKey, v.PublicKey, v.PeerKey, v.PresharedKey, v.Addresses = "", "", "", "", nil
	endpoint := strings.TrimSpace(v.Endpoint)
	if endpoint != "" && !strings.Contains(endpoint, ":") {
		endpoint = net.JoinHostPort(endpoint, ikePort)
	}
	v.Endpoint = endpoint
	if i.ServerId == "" {
		if host, _, err := net.SplitHostPort(endpoint); err == nil {
			i.ServerId = host
		}
	}
	if old != nil && old.Ikev2 != nil {
		if i.Ca == "" {
			i.Ca = old.Ikev2.Ca
		}
		if i.Password == "" {
			i.Password = old.Ikev2.Password
		}
	}
	switch {
	case i.Ca == "":
		return errors.New("Choisissez le certificat du serveur, sur une clé USB.")
	case !policy.ValidIKEv2ID(i.ServerId):
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_SERVER_ID, "Ce nom du serveur dans son certificat n’est pas accepté.")
	case !policy.ValidIKEv2ID(i.Identity):
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_IDENTITY, "Cet identifiant n’est pas accepté : des lettres sans accent, des chiffres et . _ @ - seulement.")
	case i.Password == "" || len(i.Password) > MaxPassword || !utf8.ValidString(i.Password) || strings.ContainsRune(i.Password, 0):
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PASSWORD, "Indiquez votre mot de passe, de 256 caractères au plus.")
	}
	ca, err := CanonicalCA([]byte(i.Ca))
	if err != nil {
		return err
	}
	i.Ca = ca
	return prepareAlgorithms(i)
}

// algorithmsOf gives the algorithms a connection keeps to, as the contract
// carries them, nil without any.
func algorithmsOf(a *ikealgo.Algorithms) *agentv1.IkeAlgorithms {
	if a == nil || a.Empty() {
		return nil
	}
	return &agentv1.IkeAlgorithms{Ike: slices.Clone(a.IKE), Esp: slices.Clone(a.ESP), Signatures: slices.Clone(a.Signatures)}
}

// policyAlgorithms is the reverse, for the policy.
func policyAlgorithms(a *agentv1.IkeAlgorithms) *ikealgo.Algorithms {
	p := ikealgo.Algorithms{IKE: slices.Clone(a.GetIke()), ESP: slices.Clone(a.GetEsp()), Signatures: slices.Clone(a.GetSignatures())}
	if p.Empty() {
		return nil
	}
	return &p
}

// prepareAlgorithms checks the algorithms the person typed in, none being
// those of strongSwan, each error under its value.
func prepareAlgorithms(i *agentv1.Ikev2) error {
	a := policyAlgorithms(i.Algorithms)
	i.Algorithms = algorithmsOf(a)
	if a == nil {
		return nil
	}
	if err := ikealgo.CheckIKE(a.IKE); err != nil {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_IKE_ALGORITHMS, err.Error())
	}
	if err := ikealgo.CheckESP(a.ESP); err != nil {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_ESP_ALGORITHMS, err.Error())
	}
	if err := ikealgo.CheckSignatures(a.Signatures); err != nil {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_SIGNATURES, err.Error())
	}
	if err := a.Check(); err != nil {
		field := agentv1.ErrorField_ERROR_FIELD_IKE_ALGORITHMS
		if len(a.ESP) == 0 {
			field = agentv1.ErrorField_ERROR_FIELD_ESP_ALGORITHMS
		}
		return agentipc.FieldError(field, err.Error())
	}
	return nil
}

// checkStoredIKEv2 checks credentials from disk or an export, including
// pending enrolments that effective() leaves out of the running tunnels.
// No WireGuard fields may be silently dropped on import.
func checkStoredIKEv2(v *agentv1.Vpn, place *agentv1.Place) error {
	i := v.Ikev2
	invalid := errors.New("La configuration IKEv2 de cette connexion est invalide.")
	if v.PrivateKey != "" || v.PublicKey != "" || v.PeerKey != "" || v.PresharedKey != "" || len(v.Addresses) != 0 || !policy.ValidIKEv2ID(i.ServerId) {
		return invalid
	}
	ca, err := CanonicalCA([]byte(i.Ca))
	if err != nil {
		return err
	}
	i.Ca = ca
	if prepareAlgorithms(i) != nil {
		return invalid
	}
	if v.Policy != "" && (place == nil || place.Policy != v.Policy) {
		return invalid
	}
	if !i.Computer {
		if i.PrivateKey != "" || i.Certificate != "" || strings.ContainsRune(i.Password, 0) || (i.Identity == "") != (i.Password == "") {
			return invalid
		}
		// A policy connection can still be waiting for the person's account.
		// Validate checks active accounts and the rest of the tunnel.
		return nil
	}
	if v.Policy == "" || i.Identity != "" || i.Password != "" {
		return invalid
	}
	key, err := computerKey(i.PrivateKey)
	if err != nil {
		return invalid
	}
	request, err := x509.ParseCertificateRequest(storedPEM(place.PolicyCertificateRequest, "CERTIFICATE REQUEST"))
	if err != nil || !key.PublicKey.Equal(request.PublicKey) || request.CheckSignature() != nil {
		return invalid
	}
	// Keep expired certificates for the renewal notice. Validity at enrolment
	// is checked by computerCertificate.
	if i.Certificate != "" {
		cert, err := x509.ParseCertificate(storedPEM(i.Certificate, "CERTIFICATE"))
		if err != nil || !key.PublicKey.Equal(cert.PublicKey) {
			return invalid
		}
	}
	return nil
}

func storedPEM(text, kind string) []byte {
	if len(text) > MaxCA {
		return nil
	}
	b, rest := pem.Decode([]byte(text))
	if b == nil || b.Type != kind || len(rest) != 0 || len(b.Headers) != 0 || string(pem.EncodeToMemory(b)) != text {
		return nil
	}
	return b.Bytes
}
