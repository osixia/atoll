package main

import (
	"bytes"
	"testing"

	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	"github.com/osixia/atoll/contracts/probesign"
	"google.golang.org/protobuf/proto"
)

func TestProbeWorkerNeverReceivesWireGuardSecrets(t *testing.T) {
	private, shared := bytes.Repeat([]byte{0xa5}, 32), bytes.Repeat([]byte{0x5a}, 32)
	tunnel := &vpnvmv1.Tunnel{Id: "a123456789ab", PrivateKey: private, PresharedKey: shared,
		Addresses: []string{"10.8.0.2/24"}, Probe: "https://intranet.example/", Dns: []string{"10.8.0.1"}}
	r, err := probeRequest(tunnel, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := proto.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, private) || bytes.Contains(b, shared) {
		t.Fatal("WireGuard secret passed to parser")
	}
	if r.Address != tunnel.Probe || r.Source != "10.8.0.2" || r.Tunnel != tunnel.Id {
		t.Fatal("wrong probe")
	}
}

func TestProbeWorkerRejectsMalformedResults(t *testing.T) {
	for _, r := range []*vpnvmv1.ProbeReply{{}, {Id: 1, Key: []byte{1}}, {Id: 1, Reached: "::1"},
		{Id: 1, Reached: "127.0.0.1 x"}, {Id: 1, Answer: make([]byte, probesign.MaxAnswer+1)}} {
		if validateProbeReply(r) == nil {
			t.Fatalf("accepted %v", r)
		}
	}
}

func TestOldProbeResultCannotCrossConfiguration(t *testing.T) {
	p := &probes{}
	tunnel := &vpnvmv1.Tunnel{Id: "a123456789ab", Probe: "http://intranet.example/"}
	p.set(0, tunnel, vpnvmv1.Probe_PROBE_REACHABLE, nil, "10.8.0.1")
	if err := p.reset(); err != nil {
		t.Fatal(err)
	}
	p.set(0, tunnel, vpnvmv1.Probe_PROBE_REACHABLE, nil, "10.8.0.1")
	if result, _, address := p.result(tunnel); result != vpnvmv1.Probe_PROBE_UNSPECIFIED || address != "" {
		t.Fatal("old result revived")
	}
	_, _, _, err := p.worker.ask(0, &vpnvmv1.Tunnel{Addresses: []string{"10.8.0.2/24"}}, nil)
	if err == nil {
		t.Fatal("old request restarted after routing changed")
	}
}

func TestProbeContextSurvivesGuestAssignments(t *testing.T) {
	former := &vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{{Id: "a", PrivateKey: bytes.Repeat([]byte{1}, 32),
		PeerKey: bytes.Repeat([]byte{2}, 32), Probe: "http://intranet.example/", Dns: []string{"10.8.0.1"}, Sources: []string{"10.203.0.2"}}}}
	next := proto.Clone(former).(*vpnvmv1.Config)
	next.Generation++
	next.Tunnels[0].Sources = append(next.Tunnels[0].Sources, "10.203.1.2")
	next.Tunnels[0].Keepalive = 25
	if !sameProbeContexts(former, next) {
		t.Fatal("ordinary guest assignment would restart probes")
	}
	next.Tunnels[0].PeerKey[0]++
	if sameProbeContexts(former, next) {
		t.Fatal("new peer kept old probe work")
	}
}
