package fetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCatalogPeer(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer server.Close()
	leaf := server.Certificate()
	pin := serverPin(leaf)
	peer := &Peer{Host: "example.com"}
	r := Request{Index: &Index{URL: "https://example.com/catalog.json", Max: 128}, Peer: peer}
	out, err := os.CreateTemp(t.TempDir(), "index")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	run := func() (string, error) {
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		c, err := CatalogClient(r)
		if err != nil {
			t.Fatal(err)
		}
		rt := c.Transport
		if a, ok := rt.(authTransport); ok {
			rt = a.base
		}
		transport := rt.(peerTransport).pinned.(*http.Transport)
		defer transport.CloseIdleConnections()
		transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		}
		var seen string
		err = Run(t.Context(), c, out, r, func(s Report) {
			if s.Pin != "" {
				seen = s.Pin
			}
		}, t.Logf)
		return seen, err
	}
	seen, err := run()
	var failure *Error
	if seen != pin || !errors.As(err, &failure) || failure.Reason != ReasonPrivate {
		t.Fatalf("first contact: %s %v", seen, err)
	}
	r.Auth = &Auth{Host: peer.Host, User: "user", Secret: "example"}
	if r.Validate() == nil {
		t.Fatal("unconfirmed token")
	}
	peer.Pin = strings.Repeat("0", 64)
	if _, err := run(); !errors.Is(err, errIdentity) || requests.Load() != 1 {
		t.Fatalf("wrong key: %d %v", requests.Load(), err)
	}
	peer.Pin = pin
	if _, err := run(); err != nil || requests.Load() != 2 {
		t.Fatalf("same key: %v", err)
	}
	for _, test := range []struct {
		host    string
		expired bool
		valid   bool
	}{{"example.com", false, true}, {"other.example.org", false, false}, {"example.com", true, false}} {
		cert := *leaf
		cert.Raw = []byte("renewed")
		if test.expired {
			cert.NotAfter = time.Now().Add(-time.Hour)
		}
		p := Peer{Host: test.host, Pin: pin}
		if (p.verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{&cert}}) == nil) != test.valid {
			t.Errorf("%+v", test)
		}
	}
	r.Auth.Host = "other.example.org"
	if r.Validate() == nil {
		t.Fatal("token for another host")
	}
}
