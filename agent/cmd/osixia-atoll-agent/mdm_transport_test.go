package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	pb "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmfetch/v1"
	"github.com/osixia/atoll/contracts/mdmexchange"
	"github.com/osixia/atoll/contracts/mdmfetch"
)

// playMDMFetch is a transport whose other end is play.
func playMDMFetch(t *testing.T, play func(net.Conn)) fetchMDMTransport {
	return fetchMDMTransport{dial: func(context.Context) (net.Conn, error) {
		agent, fetch := net.Pipe()
		done := make(chan struct{})
		go func() { defer close(done); defer fetch.Close(); play(fetch) }()
		t.Cleanup(func() { <-done })
		return agent, nil
	}}
}

func TestMDMTransport(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now, NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	authority, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://mdm.example.org:8443"
	certificate := func(k *ecdsa.PublicKey) ([]byte, error) {
		if !k.Equal(&key.PublicKey) {
			t.Error("certificate for another key")
		}
		return []byte("certificate"), nil
	}
	answering := func(r *pb.Result) fetchMDMTransport {
		return playMDMFetch(t, func(c net.Conn) {
			var start pb.Start
			var m pb.Message
			if err := frame.Read(c, &start, mdmfetch.StartSize, nil); err != nil || start.Origin != origin || !bytes.Equal(start.Authority, authority) {
				t.Error("start", err)
			}
			_ = frame.Write(c, &pb.Key{Public: public}, mdmfetch.KeySize)
			if err := frame.Read(c, &m, mdmfetch.MessageSize, nil); err != nil || string(m.Certificate) != "certificate" || string(m.Sealed) != "sealed" {
				t.Error("message", err)
			}
			if r != nil {
				_ = frame.Write(c, r, mdmfetch.ResultSize)
			}
		})
	}
	for _, tc := range []struct {
		r    *pb.Result
		want error
	}{
		{&pb.Result{Outcome: pb.Outcome_OUTCOME_ANSWERED, Answer: []byte("answer")}, nil},
		{&pb.Result{Outcome: pb.Outcome_OUTCOME_UNREACHABLE}, errMDMUnreachable},
		{&pb.Result{Outcome: pb.Outcome_OUTCOME_SERVER}, errMDMServer},
		{&pb.Result{Outcome: pb.Outcome_OUTCOME_CLOCK}, errMDMClock},
		{&pb.Result{Outcome: pb.Outcome_OUTCOME_BUSY, AfterSeconds: 30}, errMDMBusy},
		{&pb.Result{Outcome: pb.Outcome_OUTCOME_TOO_LARGE}, errMDMRefused},
		{&pb.Result{Outcome: pb.Outcome_OUTCOME_REFUSED}, errMDMRefused},
		// Lost, or made up by the transport.
		{nil, errMDMUnreachable},
		{&pb.Result{Outcome: 99}, errMDMUnreachable},
		{&pb.Result{Outcome: pb.Outcome_OUTCOME_BUSY, AfterSeconds: 1 << 30}, errMDMUnreachable},
	} {
		got, err := answering(tc.r).Exchange(t.Context(), origin, authority, certificate, []byte("sealed"))
		if !errors.Is(err, tc.want) || (tc.want == nil) != (string(got) == "answer") {
			t.Errorf("%v: %q, %v", tc.r, got, err)
		}
		if busy := (mdmBusyError{}); errors.Is(err, errMDMBusy) && (!errors.As(err, &busy) || busy.After != 30*time.Second) {
			t.Error(err)
		}
	}

	// Nothing signed for a key that is not one.
	bad := playMDMFetch(t, func(c net.Conn) {
		_ = frame.Read(c, new(pb.Start), mdmfetch.StartSize, nil)
		_ = frame.Write(c, &pb.Key{Public: bytes.Repeat([]byte{4}, 65)}, mdmfetch.KeySize)
	})
	never := func(*ecdsa.PublicKey) ([]byte, error) { t.Error("certificate asked"); return nil, nil }
	if _, err := bad.Exchange(t.Context(), origin, authority, never, []byte("sealed")); !errors.Is(err, errMDMUnreachable) {
		t.Error(err)
	}

	// The failure of the key of the computer is not one of the MDM.
	broken := errors.New("TPM")
	begun := playMDMFetch(t, func(c net.Conn) {
		_ = frame.Read(c, new(pb.Start), mdmfetch.StartSize, nil)
		_ = frame.Write(c, &pb.Key{Public: public}, mdmfetch.KeySize)
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Error("transport left waiting", err)
		}
	})
	if _, err := begun.Exchange(t.Context(), origin, authority, func(*ecdsa.PublicKey) ([]byte, error) { return nil, broken }, []byte("sealed")); err != broken {
		t.Error(err)
	}

	// Given up, the transport is hung up on at once.
	ctx, cancel := context.WithCancel(t.Context())
	stuck := playMDMFetch(t, func(c net.Conn) {
		_ = frame.Read(c, new(pb.Start), mdmfetch.StartSize, nil)
		cancel()
		_, _ = c.Read(make([]byte, 1))
	})
	if _, err := stuck.Exchange(ctx, origin, authority, never, []byte("sealed")); err != context.Canceled {
		t.Error(err)
	}

	// Nothing started for what the agent should not send.
	unused := fetchMDMTransport{dial: func(context.Context) (net.Conn, error) { t.Error("transport started"); return nil, io.EOF }}
	for _, e := range []struct {
		origin            string
		authority, sealed []byte
	}{{"http://mdm.example.org", authority, []byte("m")}, {origin, []byte("x"), []byte("m")}, {origin, authority, nil}, {origin, authority, make([]byte, mdmexchange.Max+1)}} {
		if _, err := unused.Exchange(t.Context(), e.origin, e.authority, never, e.sealed); err == nil {
			t.Error("taken", e.origin)
		}
	}
}

// The socket the agent joins is the one of the unit, under its profile and
// installed with it.
func TestMDMFetchUnit(t *testing.T) {
	for path, want := range map[string]string{
		"../../deploy/osixia-atoll-mdm-fetch.socket":   "ListenStream=" + mdmfetch.Socket + "\n",
		"../../deploy/osixia-atoll-mdm-fetch@.service": "ExecStart=/usr/libexec/osixia-atoll/osixia-atoll-fetch --mdm\n",
		"../../deploy/apparmor/osixia-atoll-agent":     mdmfetch.Socket + " rw,\n",
		"../../../debian/osixia-atoll-agent.install":   "agent/deploy/osixia-atoll-mdm-fetch.socket usr/lib/systemd/system/\nagent/deploy/osixia-atoll-mdm-fetch@.service usr/lib/systemd/system/\n",
	} {
		b, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s: %q absent, %v", path, want, err)
		}
	}
}
