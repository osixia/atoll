package vpn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log"
	"slices"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/ikealgo"
	"google.golang.org/protobuf/proto"
)

// The private network of the computer itself (ARCHITECTURE.md 9, « Réseau
// privé de l’ordinateur »): given by the configuration of the computer,
// never by a person, its rule holds from the start, but the network, its
// connection included, stays off until a vault opens (2.1). Its
// connection is its own, distinct from those of the persons even towards
// the same server, with the key of this computer, which osixia-atoll-agent
// seals in its TPM and gives the VPN VM alone: of WireGuard, or of
// IPsec/IKEv2 by the certificate of this computer. While the configuration
// gives it, the computer goes out by it alone, kept within its tunnels, its
// exceptions aside (Plan); nobody gives it another one, and its uses in the
// space of a person are erased (dropComputerUses).

// ComputerVPNID is the effective connection of the computer, and what the
// requests about its certificate name, an identifier as the VPN VM takes them that no connection
// of a person has (validID, newID).
const ComputerVPNID = "000000000000"

// ComputerNet is the private network of the computer, as its configuration
// gives it, and its key.
type ComputerNet struct {
	Name, Endpoint, ServerKey   string
	AllowedIPs, DNS, DNSDomains []string
	Keepalive                   uint32
	// Addresses are those of this computer in the tunnel; PrivateKey its
	// key, in base64. Either empty, the connection waits, outside the
	// tunnels, and the computer has its exceptions only.
	Addresses  []string
	PrivateKey string
	// IKEv2, IPsec/IKEv2 by the certificate of this computer instead of
	// WireGuard: ServerKey, Addresses and PrivateKey are then empty.
	IKEv2 *ComputerIKEv2
	// SetBy says who gave it: « par votre organisation » or « par
	// l’administrateur » (policy.SetBy).
	SetBy string
}

// ComputerIKEv2 is how the private network of the computer recognises its
// server and is recognised by it. PrivateKey is the key of this computer,
// PKCS #8 in PEM, and Request that of its certificate, public
// (ComputerKey); Certificate, the one its configuration gives, Installed
// the one its administrator installed on the spot, both checked here at
// each use. Without the key, or a certificate of that key in force, the
// connection waits.
type ComputerIKEv2 struct {
	ServerID, CA                                string
	PrivateKey, Request, Certificate, Installed string
	// Algorithms are those it keeps to, nil for those of strongSwan.
	Algorithms *ikealgo.Algorithms
}

// NewComputerKey makes the key of this computer for a private network of
// IKEv2, short enough for its TPM to seal.
func NewComputerKey() ([]byte, error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return private.Bytes()
}

// ComputerKey gives the key raw of NewComputerKey as the VPN VM takes it,
// PKCS #8 in PEM, and the request of its certificate.
func ComputerKey(raw []byte) (key, request string, err error) {
	private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return "", "", err
	}
	return keyAndRequest(private)
}

// certificate is the certificate of this computer to use at now: of those
// that bear its key, one in force before one that is not, then the one that
// expires last; nil without any. One not in force only tells its end.
func (i *ComputerIKEv2) certificate(now time.Time) *x509.Certificate {
	if i.PrivateKey == "" || i.Certificate == "" && i.Installed == "" {
		return nil
	}
	private, err := computerKey(i.PrivateKey)
	if err != nil {
		return nil
	}
	var best *x509.Certificate
	for _, text := range []string{i.Certificate, i.Installed} {
		cert, err := certificateOf([]byte(text), private)
		if err != nil {
			continue
		}
		if best != nil {
			holds, held := inForce(cert, now) == nil, inForce(best, now) == nil
			if held && !holds || held == holds && !cert.NotAfter.After(best.NotAfter) {
				continue
			}
		}
		best = cert
	}
	return best
}

// ComputerCertificateOf tells whether cert is a certificate of the key of
// this computer, PKCS #8 in PEM.
func ComputerCertificateOf(cert, key string) bool {
	private, err := computerKey(key)
	if err != nil {
		return false
	}
	_, err = certificateOf([]byte(cert), private)
	return err == nil
}

// ready tells whether c has what its connection needs of this computer: its
// key, and its address in the tunnel or a certificate of that key in force
// at now, which it gives.
func (c *ComputerNet) ready(now time.Time) (bool, *x509.Certificate) {
	if c.IKEv2 == nil {
		return c.PrivateKey != "" && len(c.Addresses) != 0, nil
	}
	cert := c.IKEv2.certificate(now)
	if cert == nil || inForce(cert, now) != nil {
		return false, nil
	}
	return true, cert
}

// computerNet is the private network of the computer now, nil without one.
// Called with s.mu held.
func (s *Service) computerNet() *ComputerNet {
	if s.Computer == nil {
		return nil
	}
	return s.Computer()
}

// computerVPN is the effective connection of the private network c of the
// computer, keeping the state of the link of previous; nil while it waits
// for its key, its address or its certificate, or when it does not check.
func computerVPN(c *ComputerNet, previous []*agentv1.Vpn, running func(env string) bool) *agentv1.Vpn {
	if c == nil {
		return nil
	}
	ready, held := c.ready(time.Now())
	if !ready {
		return nil
	}
	e := &agentv1.Vpn{Id: ComputerVPNID, Name: c.Name, Addresses: slices.Clone(c.Addresses), PrivateKey: c.PrivateKey,
		PeerKey: c.ServerKey, Endpoint: c.Endpoint, AllowedIps: slices.Clone(c.AllowedIPs), Dns: slices.Clone(c.DNS),
		DnsDomains: slices.Clone(c.DNSDomains), Keepalive: c.Keepalive,
		Uses: []*agentv1.Use{{Environment: HostEnvironment, Required: true}}, Link: "off"}
	if i := c.IKEv2; i != nil {
		// Written again by osixia-atoll-agent: nothing else of what the
		// configuration carries reaches the VPN VM.
		cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: held.Raw}))
		e.Ikev2 = &agentv1.Ikev2{ServerId: i.ServerID, Ca: i.CA, Computer: true, PrivateKey: i.PrivateKey, Certificate: cert, Algorithms: algorithmsOf(i.Algorithms)}
	} else if err := prepareKeys(e); err != nil {
		log.Printf("network: private network of the computer: %v", err)
		return nil
	}
	for _, old := range previous {
		if old.Id == ComputerVPNID {
			// Of another key, the tunnel is another one, down.
			if old.PrivateKey == e.PrivateKey && old.Ikev2.GetPrivateKey() == e.Ikev2.GetPrivateKey() {
				e.Link, e.Failure, e.Probe = old.Link, old.Failure, old.Probe
			}
		}
	}
	e.Enabled = Wanted(e)
	e.Idle = !running(HostEnvironment)
	if err := Validate(e); err != nil {
		log.Printf("network: private network of the computer: %v", err)
		return nil
	}
	return e
}

// withComputer makes effective carry the private network of the computer,
// when its configuration gives one: its own connection, any use of the
// computer in the space of a person without effect, whether erased yet or
// not (dropComputerUses). Called with s.mu held.
func (s *Service) withComputer(effective []*agentv1.Vpn) []*agentv1.Vpn {
	c := s.computerNet()
	s.computerCertificate = nil
	if c == nil {
		return effective
	}
	_, s.computerCertificate = c.ready(time.Now())
	for _, e := range effective {
		e.Uses = slices.DeleteFunc(e.Uses, hostUse)
		e.Enabled = Wanted(e)
		e.Idle = !slices.ContainsFunc(e.Uses, func(u *agentv1.Use) bool { return (u.Required || u.On) && s.runs(u.Environment) })
	}
	if e := computerVPN(c, s.effective, s.runs); e != nil {
		effective = append(effective, e)
	}
	return effective
}

// computerTurned tells whether the certificate to use for the private
// network of the computer is another one than when the connections were
// derived, one having come into force or expired since: its connection then
// starts, stops or changes certificate by itself, as when the clock of the
// computer is set right after the start. Called with s.mu held.
func (s *Service) computerTurned() bool {
	c := s.computerNet()
	if c == nil || c.IKEv2 == nil {
		return false
	}
	_, held := c.ready(time.Now())
	return !held.Equal(s.computerCertificate)
}

// computerRequest gives the request of the certificate of this computer for
// its own private network. Called with s.mu held.
func (s *Service) computerRequest() (string, []byte, error) {
	c := s.computerNet()
	switch {
	case c == nil:
		return "", nil, errNoComputerNet
	case c.IKEv2 == nil:
		return "", nil, errors.New("Le réseau privé de cet ordinateur demande son adresse, pas un certificat.")
	case c.IKEv2.PrivateKey == "" || c.IKEv2.Request == "":
		return "", nil, errComputerKeyWaits
	}
	private, err := computerKey(c.IKEv2.PrivateKey)
	if err != nil {
		return "", nil, agentipc.Explain("vpn: key of this computer", errComputerKeyLost, err)
	}
	// Named by the print of the key, as its request: those of several
	// computers go on one key.
	return ComputerName(&private.PublicKey) + ".csr", []byte(c.IKEv2.Request), nil
}

// errComputerKeyLost is a key of this computer that no longer reads.
const errComputerKeyLost = "La clé de cet ordinateur ne peut pas être lue. Prévenez l’administrateur."

var (
	errNoComputerNet    = errors.New("Cet ordinateur n’a pas de réseau privé à lui.")
	errComputerKeyWaits = errors.New("La clé de cet ordinateur n’est pas encore prête : réessayez dans une minute, ou redémarrez l’ordinateur.")
)

// CheckComputerCertificate checks the certificate given for the private
// network of the computer, as that of a network of the organisation: of the
// key of this computer, and in force. It gives it written again, to be kept
// beside that key.
func (s *Service) CheckComputerCertificate(data []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.computerNet()
	switch {
	case c == nil:
		return "", errNoComputerNet
	case c.IKEv2 == nil:
		return "", errors.New("Le réseau privé de cet ordinateur demande son adresse, pas un certificat.")
	case c.IKEv2.PrivateKey == "":
		return "", errComputerKeyWaits
	}
	private, err := computerKey(c.IKEv2.PrivateKey)
	if err != nil {
		return "", agentipc.Explain("vpn: key of this computer", errComputerKeyLost, err)
	}
	cert, _, err := computerCertificate(data, private, time.Now())
	return cert, err
}

// computerKept tells that the computer is kept within its private network
// by its configuration, and who decided it. Called with s.mu held.
func (s *Service) computerKept() (bool, string) {
	c := s.computerNet()
	if c == nil {
		return false, ""
	}
	return true, c.SetBy
}

// errComputerKept refuses to give the computer direct Internet back while
// its configuration keeps it within its private network.
func errComputerKept(setBy string) error {
	return errors.New("Cet ordinateur ne sort que par son réseau privé, fixé " + setBy + ".")
}

// errComputerUse refuses to give the computer a private network of the space
// of a person while its configuration gives it its own.
func errComputerUse(setBy string) error {
	return errors.New("Cet ordinateur a son propre réseau privé, fixé " + setBy + " : il n’en utilise pas d’autre.")
}

// dropComputerUses erases the uses of the computer from the state, for good:
// while its configuration gives it its own private network, and those of
// before the last one it had (computer_mark.go). An erasure not saved is
// tried again (Run); until then the uses, gone from the state in force, are
// without effect, and the space still bears its former mark: closed before,
// it is erased at its next opening. Called with s.mu held.
func (s *Service) dropComputerUses() {
	kept, _ := s.computerKept()
	if kept && !s.markGiven {
		// It receives its network, or osixia-atoll-agent starts with it.
		s.mark, s.markUnsaved = newComputerMark(), true
	}
	s.markGiven = kept
	s.saveComputerMark()
	if _, closed := s.personal.(personaldir.Closed); !closed && dropFormerUses(s.state, s.mark, kept) {
		s.dropUnsaved = true
	}
	if !s.dropUnsaved {
		return
	}
	// save clears dropUnsaved.
	if err := s.save(); err != nil {
		if !s.dropFailed {
			log.Printf("network: private networks given to the computer not erased yet: %v", err)
		}
		s.dropFailed = true
	}
}

// dropFormerUses erases from state the uses of the computer when it bears
// another mark than mark, or in any case, and gives it that mark; it tells
// whether it had any. An empty mark erases nothing by itself.
func dropFormerUses(state *agentv1.StoredState, mark string, any bool) bool {
	former := mark != "" && state.ComputerMark != mark
	if !former && !any {
		return false
	}
	had := false
	drop := func(uses []*agentv1.Use) []*agentv1.Use {
		n := len(uses)
		uses = slices.DeleteFunc(uses, hostUse)
		had = had || len(uses) != n
		return uses
	}
	for _, v := range state.Vpns {
		v.Uses = drop(v.Uses)
	}
	for _, p := range state.Places {
		p.Uses = drop(p.Uses)
	}
	if mark != "" {
		state.ComputerMark = mark
	}
	return had
}

// ComputerKeyChanged applies the new key of the computer for its private
// network: its tunnel is first taken away from the VPN VM, with the former
// key and its sessions, then derived again. The computer stays kept within
// its tunnels throughout, an error included.
func (s *Service) ComputerKeyChanged(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.effective = slices.DeleteFunc(s.effective, func(e *agentv1.Vpn) bool { return e.Id == ComputerVPNID })
	if s.stopped {
		return nil
	}
	s.driver.SetTunnelsOnly(s.tunnelsOnly())
	removed := s.driver.Apply(ctx, s.vpns())
	if err := s.derive(); err != nil {
		return errors.Join(removed, err)
	}
	s.driver.Retry()
	// Applied whole, the plan carries the new key alone, whatever became of
	// the first one.
	return s.driver.Apply(ctx, s.vpns())
}

// computerPublic is the connection of the computer as the responses give
// it apart (Response.computer_vpn), its public key, or the request of its certificate and until when that
// one holds, and its state, nil without one: while it waits, its link is
// off, its addresses empty and its certificate missing or out of date.
func (s *Service) computerPublic() *agentv1.Vpn {
	c := s.computerNet()
	if c == nil {
		return nil
	}
	public := &agentv1.Vpn{Name: c.Name, Addresses: slices.Clone(c.Addresses), PeerKey: c.ServerKey,
		Endpoint: c.Endpoint, AllowedIps: slices.Clone(c.AllowedIPs), Dns: slices.Clone(c.DNS), DnsDomains: slices.Clone(c.DNSDomains),
		Keepalive: c.Keepalive, Uses: []*agentv1.Use{{Environment: HostEnvironment, Required: true}}, Link: "off"}
	if i := c.IKEv2; i != nil {
		public.Ikev2 = &agentv1.Ikev2{ServerId: i.ServerID, Ca: i.CA, Computer: true, CertificateRequest: i.Request, Algorithms: algorithmsOf(i.Algorithms)}
		if cert := i.certificate(time.Now()); cert != nil {
			public.Ikev2.CertificateUntil = cert.NotAfter.Unix()
		}
	}
	if c.PrivateKey != "" {
		keyed := &agentv1.Vpn{PrivateKey: c.PrivateKey}
		if err := prepareKeys(keyed); err == nil {
			public.PublicKey = keyed.PublicKey
		}
	}
	if e := s.find(ComputerVPNID); e != nil {
		public.Link, public.Failure, public.Enabled, public.Idle = e.Link, e.Failure, e.Enabled, e.Idle
	}
	return proto.Clone(public).(*agentv1.Vpn)
}

// TakeComputer derives the connections again from the private network of
// the computer, as its configuration gives it now, without applying them:
// at the start, before Run applies everything.
func (s *Service) TakeComputer() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropComputerUses()
	return s.derive()
}
