package fetch

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsletPublicationHTTPS(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	makeChain := func() ([]byte, tls.Certificate) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
		check(err)
		leafPub, leafKey, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, DNSNames: []string{PublicationHost}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		cert, err := x509.CreateCertificate(rand.Reader, leaf, ca, leafPub, priv)
		check(err)
		return der, tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: leafKey}
	}
	ca, cert := makeChain()
	other, _ := makeChain()
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Error("credential on public request")
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://other.example.org/", http.StatusFound)
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	defer server.Close()
	const origin = "https://" + PublicationHost
	request := func(authorities []byte, peer *Peer, path string) error {
		r := Request{Index: &Index{URL: origin + path, Max: 128}, Authorities: authorities, Peer: peer}
		c, err := CatalogClient(r)
		if err != nil {
			return err
		}
		defer c.CloseIdleConnections()
		tr := c.Transport.(*http.Transport)
		if tr.TLSClientConfig.InsecureSkipVerify {
			t.Fatal("chain validation disabled")
		}
		tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != PublicationHost+":443" {
				t.Errorf("unexpected destination %q", address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		}
		resp, err := c.Get(r.Index.URL)
		if resp != nil {
			resp.Body.Close()
		}
		return err
	}
	check(request(ca, nil, "/catalog.json"))
	anonymous := &Peer{Host: PublicationHost}
	check(request(ca, anonymous, "/catalog.json"))
	if request(other, nil, "/catalog.json") == nil || request(other, anonymous, "/catalog.json") == nil || request(ca, &Peer{Host: PublicationHost, Pin: strings.Repeat("a", 64)}, "/catalog.json") == nil {
		t.Fatal("accepted a different authority or key")
	}
	if request(ca, nil, "/redirect") == nil || calls.Load() != 3 {
		t.Fatal("unexpected HTTPS requests", calls.Load())
	}
	for _, r := range []Request{
		{Authorities: ca, Index: &Index{URL: "https://other.example.org/catalog.json", Max: 128}},
		{Authorities: ca, Index: &Index{URL: origin + "/catalog.json", Max: 128}, Auth: &Auth{Host: PublicationHost, User: "user", Secret: "example"}},
		{Authorities: ca, Parts: []Part{{Size: 1, SHA256: strings.Repeat("a", 64), URLs: []string{origin + "/image", "https://other.example.org/image"}}}},
		{Authorities: []byte("invalid"), Index: &Index{URL: origin + "/catalog.json", Max: 128}},
	} {
		if _, err := CatalogClient(r); err == nil {
			t.Fatal("invalid publication request accepted")
		}
	}
}
