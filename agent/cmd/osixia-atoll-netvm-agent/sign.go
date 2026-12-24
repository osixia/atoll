package main

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/netvm"
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/p11relay"
	"github.com/osixia/atoll/contracts/policy"
)

// The sign-in by the certificate of the computer (EAP-TLS, ARCHITECTURE.md
// 9.5): its key is not in the VM. wpa_supplicant gets for key the address of
// one in the token of package p11relay, whose signatures osixia-atoll-agent
// gives, for the connection being joined alone.
const (
	sslConfig  = "/etc/osixia-atoll/openssl.cnf"
	signSocket = "/run/osixia-atoll-sign"
	// The provider and the PKCS #11 module of the image
	// (scripts/build-netvm.sh).
	pkcs11Provider = "/usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so"
	pkcs11Module   = "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-client.so"
	// signTime bounds the wait for a signature: wpa_supplicant does nothing
	// else meanwhile.
	signTime = 10 * time.Second
)

// signEnvironment is what makes OpenSSL find that token, for wpa_supplicant
// alone.
var signEnvironment = []string{"OPENSSL_CONF=" + sslConfig, "P11_KIT_SERVER_ADDRESS=unix:path=" + signSocket}

// signKey is a key of the token: the connection it signs for.
type signKey struct {
	name   string
	public *ecdsa.PublicKey
	// ethernet is the MAC address of its card, empty for Wi-Fi.
	ethernet string
}

// signer has osixia-atoll-agent sign for the connections by certificate.
type signer struct {
	mu   sync.Mutex
	keys []signKey
	// As in secretAgent.
	send    func(*netvmv1.VmMessage) error
	status  func() error
	next    uint64
	waiting map[uint64]chan *netvmv1.Signature
}

// listen serves the token, before wpa_supplicant starts, which connects to
// it at once.
func (s *signer) listen() error {
	l, err := net.Listen("unix", signSocket)
	if err != nil {
		return fmt.Errorf("signatures: %w", err)
	}
	if err := os.Chmod(signSocket, 0o600); err != nil {
		return err
	}
	go func() { _ = p11relay.Token{Keys: s.token, Sign: s.sign}.Serve(l) }()
	return nil
}

// follow makes the token hold the keys of the connections of c, checked
// (netvm.ValidateGiven), before NetworkManager gets them.
func (s *signer) follow(c *netvmv1.Config) {
	var keys []signKey
	add := func(name, ethernet string, e *netvmv1.Enterprise) {
		if e.GetMethod() != netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS {
			return
		}
		if cert, err := policy.ReadNetworkCertificate(e.Certificate); err == nil {
			keys = append(keys, signKey{name, cert.PublicKey.(*ecdsa.PublicKey), ethernet})
		}
	}
	for _, n := range c.Connections {
		add(n.Id, "", n.Enterprise)
	}
	for _, w := range c.Wired {
		add(wiredID(w.Mac), w.Mac, w.Enterprise)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = keys
}

// token is what the relay shows.
func (s *signer) token() []p11relay.Key {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []p11relay.Key
	for _, k := range s.keys {
		list = append(list, p11relay.Key{Name: k.name, Public: k.public})
	}
	return list
}

// attach gives the port of osixia-atoll-agent, detach takes it back: the
// signatures waiting fail.
func (s *signer) attach(send func(*netvmv1.VmMessage) error, status func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.send, s.status = send, status
}

func (s *signer) detach() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.send, s.status = nil, nil
	for id, done := range s.waiting {
		done <- nil
		delete(s.waiting, id)
	}
}

// answer gives the answer of osixia-atoll-agent to the request waiting for it.
func (s *signer) answer(a *netvmv1.Signature) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if done, ok := s.waiting[a.Request]; ok {
		done <- a
		delete(s.waiting, a.Request)
	}
}

// sign asks osixia-atoll-agent for the signature of digest for the connection
// name, after the state of the VM: it signs only for a network the VM says it
// joins.
func (s *signer) sign(name string, digest []byte) ([]byte, error) {
	s.mu.Lock()
	var key *signKey
	for i := range s.keys {
		if s.keys[i].name == name {
			key = &s.keys[i]
		}
	}
	if s.send == nil || key == nil {
		s.mu.Unlock()
		return nil, errors.New("no port, or no such connection")
	}
	s.next++
	request := &netvmv1.SignRequest{Id: s.next, Digest: digest, Ethernet: key.ethernet}
	if key.ethernet == "" {
		request.Connection = name
	}
	public := key.public
	done := make(chan *netvmv1.Signature, 1)
	if s.waiting == nil {
		s.waiting = map[uint64]chan *netvmv1.Signature{}
	}
	s.waiting[request.Id] = done
	send, status := s.send, s.status
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.waiting, request.Id)
		s.mu.Unlock()
	}()
	if err := status(); err != nil {
		return nil, err
	}
	if err := send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_SignRequest{SignRequest: request}}); err != nil {
		return nil, err
	}
	select {
	case a := <-done:
		switch {
		case a == nil:
			return nil, errors.New("port closed")
		case a.Refused:
			return nil, errors.New("refused")
		}
		if err := netvm.ValidateSignature(a); err != nil {
			return nil, err
		}
		if !ecdsa.VerifyASN1(public, digest, a.Signature) {
			return nil, errors.New("signature of another key")
		}
		return a.Signature, nil
	case <-time.After(signTime):
		return nil, errors.New("no answer")
	}
}
