package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	"github.com/osixia/atoll/contracts/probesign"
)

func dial(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

// The probe gives the key of its server over https, a new session each
// time, and is reachable only with its text when it has one.
func TestFetch(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("Intranet de l’Entreprise")) })
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()
	plain := httptest.NewServer(handler)
	defer plain.Close()
	want := sha256.Sum256(secure.Certificate().RawSubjectPublicKeyInfo)

	key, _, reached, err := fetch(&vpnvmv1.Tunnel{Probe: secure.URL}, nil, dial)
	if err != nil || !bytes.Equal(key, want[:]) {
		t.Fatalf("key %x, %v", key, err)
	}
	if reached != "127.0.0.1" {
		t.Fatalf("address reached %q", reached)
	}
	if key, _, _, err := fetch(&vpnvmv1.Tunnel{Probe: secure.URL, ProbeText: "Intranet"}, nil, dial); err != nil || !bytes.Equal(key, want[:]) {
		t.Fatalf("with its text: key %x, %v", key, err)
	}
	if _, _, _, err := fetch(&vpnvmv1.Tunnel{Probe: secure.URL, ProbeText: "Messagerie"}, nil, dial); err == nil {
		t.Fatal("another page is reachable")
	}
	// Without TLS, no key.
	if key, _, _, err := fetch(&vpnvmv1.Tunnel{Probe: plain.URL, ProbeText: "Intranet"}, nil, dial); err != nil || key != nil {
		t.Fatalf("http: key %x, %v", key, err)
	}
}

// A signed probe is asked with its challenge, its answer given whole;
// a page that says too much or refuses is no answer.
func TestFetchSigned(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		challenge, ok := probesign.Challenge(r.URL.Query())
		if !ok {
			http.Error(w, "no challenge", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(probesign.Answer(ed25519.Sign(private, probesign.Message(r.Host, challenge))))
	}))
	defer server.Close()
	challenge := make([]byte, probesign.ChallengeSize)
	_, _ = rand.Read(challenge)
	tunnel := &vpnvmv1.Tunnel{Probe: server.URL + "/sonde", ProbeSigned: true}
	_, answer, _, err := fetch(tunnel, challenge, dial)
	host, _ := probesign.Host(tunnel.Probe)
	if err != nil || !probesign.Verify(public, host, challenge, answer) {
		t.Fatalf("answer %q, %v", answer, err)
	}
	long := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), probesign.MaxAnswer+1))
	}))
	defer long.Close()
	if _, _, _, err := fetch(&vpnvmv1.Tunnel{Probe: long.URL, ProbeSigned: true}, challenge, dial); err == nil {
		t.Fatal("an answer too long")
	}
}
