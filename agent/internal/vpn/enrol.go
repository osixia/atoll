package vpn

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The enrolment of this computer in a private network of the organisation
// by computer (ARCHITECTURE.md 9), the same for WireGuard and IKEv2:
// osixia-atoll-agent makes the key of this computer, used by the VPN VM alone
// and copied only on explicit export (section 8.6);
// its request, public, goes to the administrator, on a key
// (OrgRequest) or read on the page; the answer of the organisation comes
// back by ACTION_ENROL_ORG_VPN: the addresses of this computer in a tunnel
// of WireGuard, its certificate for IKEv2. In the administrator mode for
// now; with an MDM, which will fetch the request and give its signed answer
// to the same action.

// RequestFor gives the request of a certificate of a key of this computer,
// ECDSA P-256, that of an IKEv2 connection or the one of its TPM for the
// enterprise networks (netcert), named by the print of the key, which the
// administrator signs.
func RequestFor(key crypto.Signer) (string, error) {
	public, ok := key.Public().(*ecdsa.PublicKey)
	if !ok {
		return "", errors.New("key of this computer not ECDSA")
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: ComputerName(public)}}, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// ComputerName names this computer to the server of a network by the print of
// its key: nothing of its owner nor of its name.
func ComputerName(public *ecdsa.PublicKey) string {
	spki, _ := x509.MarshalPKIXPublicKey(public)
	sum := sha256.Sum256(spki)
	return "osixia-atoll-" + hex.EncodeToString(sum[:6])
}

// newComputerKey makes the key of an IKEv2 connection by this computer,
// PKCS #8 in PEM, and its request.
func newComputerKey() (key, request string, err error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	return keyAndRequest(private)
}

// keyAndRequest gives private, PKCS #8 in PEM, and its request.
func keyAndRequest(private *ecdsa.PrivateKey) (key, request string, err error) {
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return "", "", err
	}
	if request, err = RequestFor(private); err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), request, nil
}

// computerKey reads the key of an IKEv2 connection by this computer.
func computerKey(text string) (*ecdsa.PrivateKey, error) {
	der := storedPEM(text, "PRIVATE KEY")
	if der == nil {
		return nil, errors.New("key of this computer unreadable")
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("key of this computer not ECDSA")
	}
	return ec, nil
}

// errCertificate refuses a certificate that is not the one of this computer.
var errCertificate = errors.New("Ce certificat n’est pas celui de cet ordinateur : donnez à l’administrateur la demande de cet ordinateur, puis choisissez le certificat qu’il vous rend.")

// computerCertificate checks the certificate the organisation gave for key,
// one PEM block or DER: its key, and in force; it gives it in PEM, nothing
// else of the file, and until when it holds.
func computerCertificate(data []byte, key *ecdsa.PrivateKey, now time.Time) (string, time.Time, error) {
	cert, err := certificateOf(data, key)
	if err == nil {
		err = inForce(cert, now)
	}
	if err != nil {
		return "", time.Time{}, err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), cert.NotAfter, nil
}

// certificateOf reads the certificate data, one PEM block or DER, and
// checks that it bears key.
func certificateOf(data []byte, key *ecdsa.PrivateKey) (*x509.Certificate, error) {
	if len(data) == 0 || len(data) > MaxCA {
		return nil, errCertificate
	}
	der := data
	if block, rest := pem.Decode(data); block != nil {
		if block.Type != "CERTIFICATE" || len(trimSpace(rest)) != 0 {
			return nil, errCertificate
		}
		der = block.Bytes
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errCertificate
	}
	if public, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !public.Equal(&key.PublicKey) {
		return nil, errCertificate
	}
	return cert, nil
}

// inForce tells why cert does not hold at now, nil when it does.
func inForce(cert *x509.Certificate, now time.Time) error {
	if now.After(cert.NotAfter) {
		return errors.New("Ce certificat n’est plus valable : demandez-en un nouveau à l’administrateur.")
	}
	if now.Add(24 * time.Hour).Before(cert.NotBefore) {
		return errors.New("Ce certificat n’est pas encore valable : vérifiez la date de cet ordinateur.")
	}
	return nil
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\n' || b[0] == '\r' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

// enrol gives the connection of the private network of the policy key the
// answer of the organisation: addresses for WireGuard, a certificate for
// IKEv2 by this computer.
func (s *Service) enrol(key string, addresses []string, certificate []byte) error {
	i := slices.IndexFunc(s.state.Vpns, func(v *agentv1.Vpn) bool { return v.Policy == key })
	if key == "" || i < 0 {
		return errors.New("Réseau privé de l’organisation inconnu.")
	}
	v := s.state.Vpns[i]
	switch {
	case v.Ikev2 == nil:
		if len(certificate) > 0 {
			return errors.New("Ce réseau privé demande l’adresse de cet ordinateur, pas un certificat.")
		}
		return s.setOrgAddress(key, addresses)
	case !v.Ikev2.Computer:
		return errors.New("Ce réseau privé demande votre compte, pas l’enregistrement de cet ordinateur.")
	case len(addresses) > 0:
		return errors.New("Ce réseau privé donne lui-même l’adresse de cet ordinateur.")
	}
	private, err := computerKey(v.Ikev2.PrivateKey)
	if err != nil {
		return agentipc.Explain("vpn: key of this computer", errComputerKeyLost, err)
	}
	cert, until, err := computerCertificate(certificate, private, time.Now())
	if err != nil {
		return err
	}
	v.Ikev2.Certificate = cert
	if p := placeOf(s.state, v.Place); p != nil {
		p.PolicyPending, p.PolicyCertificateUntil = pending(v), until.Unix()
	}
	return nil
}

// OrgRequest gives the request of this computer for the private network of
// the policy key, or for that of the computer itself (ComputerVPNID),
// public, as a file for its administrator: its name and content.
func (s *Service) OrgRequest(key string) (string, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key == ComputerVPNID {
		return s.computerRequest()
	}
	i := slices.IndexFunc(s.state.Vpns, func(v *agentv1.Vpn) bool { return v.Policy == key })
	if key == "" || i < 0 {
		return "", nil, errors.New("Réseau privé de l’organisation inconnu.")
	}
	v := s.state.Vpns[i]
	p := placeOf(s.state, v.Place)
	switch {
	case p == nil:
		return "", nil, errors.New("Réseau privé de l’organisation inconnu.")
	case v.Ikev2 == nil:
		text := fmt.Sprintf("Réseau privé : %s\nClé publique WireGuard de cet ordinateur : %s\n\nEnregistrez cette clé auprès du serveur, avec l’adresse de cet ordinateur dans le réseau privé, à saisir ensuite sur cet ordinateur.\n", p.Name, v.PublicKey)
		return "osixia-atoll-" + key + "-wireguard.txt", []byte(text), nil
	case v.Ikev2.Computer && p.PolicyCertificateRequest != "":
		return "osixia-atoll-" + key + ".csr", []byte(p.PolicyCertificateRequest), nil
	}
	return "", nil, errors.New("Ce réseau privé ne demande pas l’enregistrement de cet ordinateur.")
}

// EnrolWith enrols this computer in each private network of IKEv2 by
// computer with the one of certs that bears its key, as an export of the
// policy carries them for many computers (policybundle), the others left;
// it tells in how many.
func (s *Service) EnrolWith(ctx context.Context, certs [][]byte) int {
	s.mu.Lock()
	var keys []string
	for _, v := range s.state.Vpns {
		if v.Policy != "" && v.Ikev2 != nil && v.Ikev2.Computer {
			keys = append(keys, v.Policy)
		}
	}
	s.mu.Unlock()
	enrolled := 0
	for _, key := range keys {
		for _, cert := range certs {
			if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: key, VpnCertificate: string(cert)}); r.Error == "" {
				enrolled++
				break
			}
		}
	}
	return enrolled
}
