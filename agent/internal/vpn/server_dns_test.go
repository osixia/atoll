package vpn

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	dnsv1 "github.com/osixia/atoll/agent/internal/dnsproto/v1"
	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/contracts/frame"
)

func TestServerDNSTargets(t *testing.T) {
	const stub = "127.0.0.53:53"
	for _, network := range []string{"udp", "tcp"} {
		for _, server := range []string{stub, "[::1]:53", "192.0.2.1:53"} {
			if target, err := dnsTarget(network, server, false); err != nil || target != server {
				t.Fatal(target, err)
			}
			if target, err := dnsTarget(network, server, true); err != nil || target != Gateway(fwvm.HostIndex)+":53" {
				t.Fatal(target, err)
			}
		}
	}
	for _, server := range []string{"", "192.0.2.1:443", "example.org:53", "0.0.0.0:53"} {
		if _, err := dnsTarget("udp", server, false); err == nil {
			t.Fatal("invalid DNS destination accepted")
		}
	}
	if _, err := dnsTarget("unix", stub, true); err == nil {
		t.Fatal("invalid transport accepted")
	}
}

// A tunnel and the clock share the worker. A missing name must not prevent
// the following time server from being resolved by the same worker.
func TestServerDNSBatch(t *testing.T) {
	ctx := t.Context()
	s := (&Linux{NetworkVM: true}).serverDNS()
	if got, err := s.resolveEndpoint(ctx, "192.0.2.5:2000"); got != "192.0.2.5:2000" || err != nil || s.conn != nil {
		t.Fatal(got, err)
	}
	client, worker := net.Pipe()
	defer worker.Close()
	s.conn = client
	defer s.close()
	done := make(chan error, 1)
	var asked []string
	a := netip.MustParseAddr("192.0.2.7")
	go func() {
		defer worker.Close()
		done <- serveServerDNS(worker, func(_ context.Context, host string, behind bool) ([]netip.Addr, error) {
			if !behind {
				return nil, errors.New("wrong resolver")
			}
			asked = append(asked, host)
			if host == "absent.example.org" {
				return nil, errors.New("no answer")
			}
			return []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Loopback(), a, a}, nil
		})
	}()
	got, err := s.resolveEndpoint(ctx, "vpn.example.org:2000")
	if err != nil || got != "192.0.2.7:2000" {
		t.Fatal(got, err)
	}
	names := []string{"absent.example.org", "clock.example.org"}
	if got := s.resolveServers(ctx, append(names, "vpn.example.org")); !slices.Equal(got, []netip.Addr{a}) {
		t.Fatal(got)
	}
	s.close()
	if err := <-done; err != nil || !slices.Equal(asked, append([]string{"vpn.example.org"}, names...)) {
		t.Fatal(err, asked)
	}
}

func TestServerDNSUntrustedReply(t *testing.T) {
	const host = "vpn.example.org"
	a := []byte{192, 0, 2, 7}
	tooMany := make([][]byte, dnsAddresses+1)
	for i := range tooMany {
		tooMany[i] = []byte{192, 0, 2, byte(i + 1)}
	}
	for _, reply := range []*dnsv1.Answer{
		{Host: "other.example.org", Ipv4: [][]byte{a}},
		{Host: host, Ipv4: [][]byte{a, a}},
		{Host: host, Ipv4: [][]byte{a, {127, 0, 0, 1}}},
		{Host: host, Ipv4: [][]byte{{0, 0, 0, 0}}},
		{Host: host, Ipv4: [][]byte{{192, 0, 2}}},
		{Host: host, Ipv4: [][]byte{netip.IPv6Loopback().AsSlice()}},
		{Host: host, Ipv4: tooMany},
	} {
		client, worker := net.Pipe()
		done := make(chan error, 1)
		go func() {
			defer worker.Close()
			q := new(dnsv1.Lookup)
			if err := frame.Read(worker, q, dnsFrame, nil); err != nil {
				done <- err
				return
			}
			done <- frame.Write(worker, reply, dnsFrame)
		}()
		s := &serverDNS{conn: client}
		addresses, err := s.lookup(t.Context(), host)
		if !errors.Is(err, errResolver) || len(addresses) > 0 || s.conn != nil {
			t.Fatal(addresses, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestServerDNSStopsOnDisconnect(t *testing.T) {
	client, worker := net.Pipe()
	defer worker.Close()
	defer client.Close()
	start := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- serveServerDNS(worker, func(ctx context.Context, _ string, _ bool) ([]netip.Addr, error) {
			close(start)
			<-ctx.Done()
			return nil, ctx.Err()
		})
	}()
	if err := frame.Write(client, &dnsv1.Lookup{Host: "vpn.example.org"}, dnsFrame); err != nil {
		t.Fatal(err)
	}
	<-start
	client.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("worker survived its caller")
	}
}

func TestServerDNSRejectsMalformedRequests(t *testing.T) {
	for _, name := range []string{"bad..name", "invalid name", strings.Repeat("x", 254)} {
		client, worker := net.Pipe()
		done := make(chan error, 1)
		go func() {
			defer worker.Close()
			done <- serveServerDNS(worker, func(context.Context, string, bool) ([]netip.Addr, error) {
				t.Error("malformed lookup was sent")
				return nil, io.EOF
			})
		}()
		if err := frame.Write(client, &dnsv1.Lookup{Host: name}, dnsFrame); err != nil {
			t.Fatal(err)
		}
		client.Close()
		if err := <-done; !errors.Is(err, errResolver) {
			t.Fatal(err)
		}
	}
}

func TestServerDNSCancelRead(t *testing.T) {
	client, worker := net.Pipe()
	defer worker.Close()
	s := serverDNS{conn: client}
	defer s.close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := s.lookup(ctx, "vpn.example.org")
		done <- err
	}()
	if err := frame.Read(worker, new(dnsv1.Lookup), dnsFrame, nil); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil || s.conn != nil {
			t.Fatal("cancelled lookup retained worker")
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt lookup")
	}
}

// Names that fail are not kept and may be asked again: past the answers of
// one worker, the next name goes to a new worker rather than failing on the
// end of the first.
func TestServerDNSRenewsSpentWorker(t *testing.T) {
	failing := func(context.Context, string, bool) ([]netip.Addr, error) { return nil, errors.New("no such host") }
	dials := 0
	s := &serverDNS{dial: func(context.Context) (net.Conn, error) {
		dials++
		client, worker := net.Pipe()
		go func() { defer worker.Close(); _ = serveServerDNS(worker, failing) }()
		return client, nil
	}}
	defer s.close()
	for i := 0; i < MaxVPNs+maxTimeServers+1; i++ {
		if _, err := s.lookup(t.Context(), "vpn.example.org"); err == nil || err.Error() != "no DNS answer" {
			t.Fatalf("lookup %d: %v", i, err)
		}
	}
	if dials != 2 {
		t.Fatalf("%d workers", dials)
	}
}
