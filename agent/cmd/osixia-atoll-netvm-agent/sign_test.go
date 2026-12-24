package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/p11relay"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
)

const (
	signWiFi = "a1b2c3d4e5f6"
	signMAC  = "aa:bb:cc:dd:ee:01"
)

func byCertificate(t *testing.T) (*ecdsa.PrivateKey, *netvmv1.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e := &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS, Identity: "poste.example.org", Domain: "radius.example.org",
		Certificate: authoritytest.Client(t, time.Now(), &key.PublicKey, nil)}
	return key, &netvmv1.Config{Connections: []*netvmv1.Connection{{Id: signWiFi, Ssid: []byte("Bureau"), Security: netvmv1.Security_SECURITY_ENTERPRISE, Enterprise: e}},
		Wired: []*netvmv1.Wired{{Mac: signMAC, Enterprise: e}}}
}

// The certificate, the address of the key and the proof of the server; no
// password, nothing to ask.
func TestSettingsByCertificate(t *testing.T) {
	_, c := byCertificate(t)
	for name, s := range map[string]map[string]map[string]dbus.Variant{signWiFi: settings(c.Connections[0], "", true, ""), wiredID(signMAC): wiredSettings(c.Wired[0], "")} {
		x := s["802-1x"]
		if eap := value[[]string](x, "eap"); len(eap) != 1 || eap[0] != "tls" || value[string](x, "identity") != "poste.example.org" || value[string](x, "domain-suffix-match") != "radius.example.org" || len(value[[]byte](x, "ca-cert")) == 0 {
			t.Fatalf("%s: %v", name, x)
		}
		block, _ := pem.Decode(value[[]byte](x, "client-cert"))
		if block == nil || !bytes.Equal(block.Bytes, c.Connections[0].Enterprise.Certificate) {
			t.Fatalf("%s: certificate", name)
		}
		if !bytes.Equal(value[[]byte](x, "private-key"), p11relay.PEM(name)) || value[uint32](x, "private-key-password-flags") != notRequired {
			t.Fatalf("%s: key", name)
		}
		for _, k := range []string{"password", "password-flags", "phase2-auth"} {
			if _, ok := x[k]; ok {
				t.Fatalf("%s: %s", name, k)
			}
		}
	}
}

func TestSign(t *testing.T) {
	key, c := byCertificate(t)
	s := &signer{}
	digest := sha256.Sum256([]byte("poignée de main"))
	if _, err := s.sign(signWiFi, digest[:]); err == nil {
		t.Fatal("signed without a port")
	}
	s.follow(c)
	if list := s.token(); len(list) != 2 || !list[0].Public.Equal(&key.PublicKey) || list[0].Name != signWiFi || list[1].Name != wiredID(signMAC) {
		t.Fatalf("keys: %v", list)
	}
	var sent []string
	give := func(r *netvmv1.SignRequest) *netvmv1.Signature {
		signature, err := ecdsa.SignASN1(rand.Reader, key, r.Digest)
		if err != nil {
			t.Error(err)
		}
		return &netvmv1.Signature{Request: r.Id, Signature: signature}
	}
	s.attach(func(msg *netvmv1.VmMessage) error {
		r := msg.GetSignRequest()
		sent = append(sent, "request "+r.Connection+r.Ethernet)
		go s.answer(give(r))
		return nil
	}, func() error { sent = append(sent, "status"); return nil })
	for name, asked := range map[string]string{signWiFi: signWiFi, wiredID(signMAC): signMAC} {
		sent = nil
		signature, err := s.sign(name, digest[:])
		if err != nil || !ecdsa.VerifyASN1(&key.PublicKey, digest[:], signature) || len(sent) != 2 || sent[0] != "status" || sent[1] != "request "+asked {
			t.Fatalf("%s: %v %q", name, err, sent)
		}
	}
	if _, err := s.sign("ffffffffffff", digest[:]); err == nil {
		t.Fatal("signed for an unknown connection")
	}
	// Refused, of another key, or the port closed: no signature.
	other, _ := byCertificate(t)
	for name, answer := range map[string]func(r *netvmv1.SignRequest){
		"refused": func(r *netvmv1.SignRequest) { s.answer(&netvmv1.Signature{Request: r.Id, Refused: true}) },
		"empty":   func(r *netvmv1.SignRequest) { s.answer(&netvmv1.Signature{Request: r.Id}) },
		"another key": func(r *netvmv1.SignRequest) {
			signature, _ := ecdsa.SignASN1(rand.Reader, other, r.Digest)
			s.answer(&netvmv1.Signature{Request: r.Id, Signature: signature})
		},
		"closed": func(*netvmv1.SignRequest) { s.detach() },
	} {
		s.attach(func(msg *netvmv1.VmMessage) error { go answer(msg.GetSignRequest()); return nil }, func() error { return nil })
		if _, err := s.sign(signWiFi, digest[:]); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	s.follow(&netvmv1.Config{})
	if len(s.token()) != 0 {
		t.Fatal("key of a connection gone")
	}
}
