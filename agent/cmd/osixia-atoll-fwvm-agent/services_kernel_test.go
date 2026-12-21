package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/osixia/atoll/agent/internal/fwvm"
	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/gate"
	"github.com/osixia/atoll/agent/internal/vmtest"
)

func TestGuestServicesPeer(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_WORKER_KERNEL_TEST") != "1" {
		t.Skip("isolated kernel test only")
	}
	if _, err := net.InterfaceByName("remote"); err != nil {
		t.Skip("peer namespace only")
	}
	packet, err := net.ListenPacket("udp4", fwvm.UplinkHost+":53")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		if len(q.Question) == 1 {
			a, _ := dns.NewRR(q.Question[0].Name + " 1 IN A 192.0.2.42")
			r.Answer = []dns.RR{a}
		}
		_ = w.WriteMsg(r)
	})}
	go func() { _ = server.ActivateAndServe() }()
	dnsTCP, err := net.Listen("tcp4", fwvm.UplinkHost+":53")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = (&dns.Server{Listener: dnsTCP, Handler: server.Handler}).ActivateAndServe() }()
	listener, err := net.Listen("tcp4", "0.0.0.0:9000")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	fmt.Println("PEER READY")
	select {}
}

func TestGuestServicesKernel(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_WORKER_KERNEL_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_WORKER_KERNEL_TEST=1 in an isolated container")
	}
	vmtest.Namespace(t, "fw-peer")
	vmtest.Namespace(t, "fw-guest")
	for _, link := range []struct{ name, peer, namespace, mac string }{
		{fwvm.Uplink, "remote", "fw-peer", fwvm.UplinkMAC},
		{gate.Tap(0), "guest", "fw-guest", fwvm.EnvironmentMAC(0)},
	} {
		vmtest.IP(t, "link", "add", link.name, "type", "veth", "peer", "name", link.peer)
		vmtest.IP(t, "link", "set", link.name, "address", link.mac)
		vmtest.IP(t, "link", "set", link.peer, "netns", link.namespace)
		vmtest.IP(t, "-n", link.namespace, "link", "set", link.peer, "up")
	}
	for _, link := range []struct{ name, mac string }{{"clear", fwvm.ClearMAC}, {"encrypted", fwvm.EncryptedMAC}} {
		vmtest.IP(t, "link", "add", link.name, "type", "dummy")
		vmtest.IP(t, "link", "set", link.name, "address", link.mac)
	}
	vmtest.IP(t, "-n", "fw-peer", "addr", "add", fwvm.UplinkHost+"/30", "dev", "remote")
	vmtest.IP(t, "-n", "fw-peer", "addr", "add", "192.0.2.1/32", "dev", "remote")
	vmtest.IP(t, "-n", "fw-guest", "addr", "add", gate.Guest(0)+"/30", "dev", "guest")
	vmtest.IP(t, "-n", "fw-guest", "route", "add", "default", "via", gate.Gateway(0))
	links := pluggedEnvironments()
	if err := setUpLinks(links); err != nil || len(links) != 1 || links[0] != 0 {
		t.Fatalf("setup: %v %v", links, err)
	}
	vmtest.Peer(t, "fw-peer", "TestGuestServicesPeer")
	f := &firewall{gate: &gate.Gate{Links: links, Run: run, Uplink: fwvm.Uplink}}
	if err := f.gate.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	s, err := startGuestServices(links)
	if err != nil {
		t.Fatal(err)
	}
	f.services = s
	p := &fwvmv1.Plan{Generation: 1, Resolvers: []string{fwvm.UplinkHost}, Environments: []*fwvmv1.Environment{{Index: 0, Local: true}}}
	f.apply(p)
	if f.status().GetStatus().Failed {
		t.Fatal("plan failed")
	}
	question := func(network string) {
		t.Helper()
		conn, err := vmtest.DialIn("fw-guest", network, gate.Gateway(0)+":53")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		client := &dns.Client{Net: network, Timeout: 2 * time.Second}
		q := new(dns.Msg)
		q.SetQuestion("intranet.example.", dns.TypeA)
		r, _, err := client.ExchangeWithConn(q, &dns.Conn{Conn: conn})
		if err != nil || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "192.0.2.42" {
			t.Fatalf("DNS %s: %v %v", network, r, err)
		}
	}
	question("udp")
	question("tcp")
	unlock, _ := s.control.Lock(context.Background())
	w := s.worker
	unlock()
	vmtest.CheckWorker(t, w.PID())
	stream, err := vmtest.DialIn("fw-guest", "tcp4", "192.0.2.1:9000")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	echo := func() {
		t.Helper()
		_ = stream.SetDeadline(time.Now().Add(time.Second))
		if _, err := stream.Write([]byte{42}); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(stream, b[:]); err != nil || b[0] != 42 {
			t.Fatalf("forwarding interrupted: %v", err)
		}
	}
	echo()
	w.Stop()
	// The existing stream works throughout the restart, including before
	// a replacement DHCP/DNS worker has acknowledged its current plan.
	for range 10 {
		echo()
		time.Sleep(20 * time.Millisecond)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		unlock, _ := s.control.Lock(context.Background())
		ready := s.worker != nil && s.worker != w
		unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("guest services did not recover")
		}
		time.Sleep(10 * time.Millisecond)
	}
	question("udp")
	question("tcp")
	echo()
	t.Log("UDP/TCP DNS recovered; existing TCP stream remained available while worker restarted")
}
