package mdmexchange

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	mdmexchangev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmexchange/v1"
	"github.com/osixia/atoll/contracts/orgfile"
	"google.golang.org/protobuf/proto"
)

var link = Link{Origin: "https://mdm.example.org", Computer: "pc-1"}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newKey() *ecdsa.PrivateKey { return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)) }

func newMDM() (hpke.PrivateKey, []byte) {
	k := must(orgfile.KEM.GenerateKey())
	return k, k.PublicKey().Bytes()
}

func TestExchange(t *testing.T) {
	mdm, public := newMDM()
	device := newKey()
	sent := &mdmexchangev1.Exchange{Version: Version, Number: 7, State: []byte("état")}
	raw, pending, err := Seal(link, public, device, sent)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, sent.State) {
		t.Error("the transport reads the message")
	}
	r, err := Open(link, mdm, &device.PublicKey, raw)
	if err != nil || !proto.Equal(r.Exchange, sent) {
		t.Fatal(r, err)
	}
	given := &mdmexchangev1.Answer{Outcome: mdmexchangev1.Outcome_OUTCOME_DONE, Number: 7}
	answer := must(r.Seal(given))
	if got, err := pending.Open(answer); err != nil || !proto.Equal(got, given) {
		t.Fatal(got, err)
	}

	// What a compromised transport may try with the answer.
	_, other, err := Seal(link, public, device, sent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Open(answer); err == nil {
		t.Error("the answer of another exchange was taken")
	}
	for i := range answer {
		answer[i] ^= 1
		if _, err := pending.Open(answer); err == nil {
			t.Fatalf("answer changed at %d taken", i)
		}
		answer[i] ^= 1
	}
	for name, a := range map[string]*mdmexchangev1.Answer{
		"no outcome": {}, "no challenge": {Outcome: mdmexchangev1.Outcome_OUTCOME_CHALLENGE},
		"unknown outcome":  {Outcome: 99},
		"stray challenge":  {Outcome: mdmexchangev1.Outcome_OUTCOME_DONE, Challenge: make([]byte, ChallengeSize)},
		"longer challenge": {Outcome: mdmexchangev1.Outcome_OUTCOME_CHALLENGE, Challenge: make([]byte, 33)},
	} {
		if _, err := pending.Open(must(r.Seal(a))); err == nil {
			t.Error(name, "taken")
		}
	}
}

func TestExchangeRefused(t *testing.T) {
	mdm, public := newMDM()
	device := newKey()
	seal := func(l Link, key *ecdsa.PrivateKey, e *mdmexchangev1.Exchange) []byte {
		raw, _, err := Seal(l, public, key, e)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	e := &mdmexchangev1.Exchange{Version: Version, Number: 1}
	good := seal(link, device, e)
	for i := range good {
		bad := bytes.Clone(good)
		bad[i] ^= 1
		if _, err := Open(link, mdm, &device.PublicKey, bad); err == nil {
			t.Fatalf("message changed at %d taken", i)
		}
	}
	otherMDM, _ := newMDM()
	for name, open := range map[string]func() (*Received, error){
		"another key of the MDM": func() (*Received, error) { return Open(link, otherMDM, &device.PublicKey, good) },
		"another address": func() (*Received, error) {
			return Open(link, mdm, &device.PublicKey, seal(Link{"https://other.example.org", "pc-1"}, device, e))
		},
		"another computer": func() (*Received, error) {
			return Open(link, mdm, &device.PublicKey, seal(Link{link.Origin, "pc-2"}, device, e))
		},
		"forged": func() (*Received, error) { return Open(link, mdm, &device.PublicKey, seal(link, newKey(), e)) },
		"trailing": func() (*Received, error) {
			return Open(link, mdm, &device.PublicKey, append(bytes.Clone(good), 0x28, 1))
		},
		"too large": func() (*Received, error) {
			return Open(link, mdm, &device.PublicKey, make([]byte, Max+1))
		},
	} {
		if _, err := open(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := Seal(link, public, device, &mdmexchangev1.Exchange{Version: Version, State: make([]byte, Max)}); err == nil {
		t.Error("too large a message sent")
	}

	// Another version, with fields this one does not know, is answered.
	raw, pending, err := Seal(link, public, device, &mdmexchangev1.Exchange{Version: Version + 1})
	if err != nil {
		t.Fatal(err)
	}
	r, err := Open(link, mdm, &device.PublicKey, raw)
	if !errors.Is(err, ErrVersion) || r == nil || r.Exchange != nil {
		t.Fatal(r, err)
	}
	if a, err := pending.Open(must(r.Seal(&mdmexchangev1.Answer{Outcome: mdmexchangev1.Outcome_OUTCOME_VERSION_UNKNOWN}))); err != nil || a.Outcome != mdmexchangev1.Outcome_OUTCOME_VERSION_UNKNOWN {
		t.Error(a, err)
	}
}

func TestCertificate(t *testing.T) {
	device, transport, now := newKey(), newKey(), time.Now()
	key := func(l Link) (*ecdsa.PublicKey, error) {
		if l != link {
			return nil, nil
		}
		return &device.PublicKey, nil
	}
	good := must(Certificate(link, device, &transport.PublicKey, now))
	if l, err := CheckCertificate(good, now, key); err != nil || l != link {
		t.Fatal(l, err)
	}
	for name, c := range map[string]struct {
		der  []byte
		now  time.Time
		want error
	}{
		"another address":  {must(Certificate(Link{"https://other.example.org", "pc-1"}, device, &transport.PublicKey, now)), now, ErrInvalid},
		"another computer": {must(Certificate(Link{link.Origin, "pc-2"}, device, &transport.PublicKey, now)), now, ErrInvalid},
		"another key":      {must(Certificate(link, newKey(), &transport.PublicKey, now)), now, ErrInvalid},
		"within the clock": {good, now.Add(14 * time.Minute), nil},
		"late":             {good, now.Add(16 * time.Minute), ErrClock},
		"early":            {good, now.Add(-6 * time.Minute), ErrClock},
		"not one":          {[]byte("x"), now, ErrInvalid},
		"too large":        {make([]byte, MaxCertificate+1), now, ErrInvalid},
	} {
		if _, err := CheckCertificate(c.der, c.now, key); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// TLS itself, where the transport proves its own key.
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	s.Config.ErrorLog = nil
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert, VerifyConnection: func(c tls.ConnectionState) error {
		_, err := CheckCertificate(c.PeerCertificates[0].Raw, time.Now(), key)
		return err
	}}
	s.StartTLS()
	defer s.Close()
	get := func(k *ecdsa.PrivateKey) error {
		c := s.Client().Transport.(*http.Transport).Clone()
		c.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{good}, PrivateKey: k}}
		r, err := (&http.Client{Transport: c}).Get(s.URL)
		if err != nil {
			return err
		}
		defer r.Body.Close()
		_, err = io.Copy(io.Discard, r.Body)
		return err
	}
	if err := get(transport); err != nil {
		t.Error(err)
	}
	if err := get(newKey()); err == nil {
		t.Error("a certificate served with another key")
	}
}
