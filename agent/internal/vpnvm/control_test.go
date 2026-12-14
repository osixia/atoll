package vpnvm

import (
	"context"
	"net"
	"testing"
	"time"

	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// Changing keys for the same identifier must not reuse an old handshake.
func TestConfigureRequiresCurrentGeneration(t *testing.T) {
	for _, outcome := range []string{"applied", "failed", "silent"} {
		t.Run(outcome, func(t *testing.T) {
			host, vm := net.Pipe()
			defer host.Close()
			defer vm.Close()
			old := tunnel()
			m := &Manager{port: host, config: &vpnvmv1.Config{Generation: 1, Tunnels: []*vpnvmv1.Tunnel{old}}, applied: 1, handshakes: map[string]int64{old.Id: time.Now().Unix()}}
			changed := tunnel()
			changed.PeerKey = make([]byte, 32)
			changed.PeerKey[0] = 9
			ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- m.Configure(ctx, &vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{changed}}) }()
			_ = vm.SetReadDeadline(time.Now().Add(time.Second))
			var msg vpnvmv1.HostMessage
			if err := frame.Read(vm, &msg, MaxFrame, nil); err != nil {
				t.Fatal(err)
			}
			generation := msg.GetConfig().Generation
			if generation != 2 || m.Handshake(old.Id) != 0 {
				t.Fatal("old handshake or generation reused")
			}
			if err := m.record(host, &vpnvmv1.Status{Generation: 1, Tunnels: []*vpnvmv1.TunnelStatus{{Id: old.Id, LatestHandshake: time.Now().Unix()}}}); err != nil {
				t.Fatal(err)
			}
			if m.Handshake(old.Id) != 0 {
				t.Fatal("old status revived old peer")
			}
			select {
			case err := <-done:
				t.Fatalf("old generation confirmed configuration: %v", err)
			default:
			}
			if outcome != "silent" {
				if err := m.record(host, &vpnvmv1.Status{Generation: generation, Failed: outcome == "failed"}); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-done:
				if (err == nil) != (outcome == "applied") {
					t.Fatal(outcome, err)
				}
			case <-time.After(time.Second):
				t.Fatal("configuration did not stop")
			}
			if outcome != "applied" {
				if err := m.record(host, &vpnvmv1.Status{Generation: generation}); err == nil {
					t.Fatal("late acknowledgement accepted")
				}
				if m.Handshake(old.Id) != 0 || m.port != nil {
					t.Fatal("failed configuration kept a usable session")
				}
			}
		})
	}
}

// The state the VM sends every 2 s wakes the service only when it changes.
func TestStateChangeWakesTheServiceOnlyOnChange(t *testing.T) {
	host, vm := net.Pipe()
	defer host.Close()
	defer vm.Close()
	tun := tunnel()
	woken := 0
	m := &Manager{port: host, config: &vpnvmv1.Config{Generation: 1, Tunnels: []*vpnvmv1.Tunnel{tun}}, Changed: func() { woken++ }}
	status := func(handshake int64, probe vpnvmv1.Probe) {
		t.Helper()
		if err := m.record(host, &vpnvmv1.Status{Generation: 1, Tunnels: []*vpnvmv1.TunnelStatus{{Id: tun.Id, LatestHandshake: handshake, Probe: probe}}}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Unix()
	status(0, vpnvmv1.Probe_PROBE_UNSPECIFIED)
	if woken != 1 {
		t.Fatalf("first state confirming the generation: %d wakes", woken)
	}
	status(0, vpnvmv1.Probe_PROBE_UNSPECIFIED)
	if woken != 1 {
		t.Fatal("same state woke the service")
	}
	status(now, vpnvmv1.Probe_PROBE_UNSPECIFIED)
	if woken != 2 {
		t.Fatal("handshake did not wake the service")
	}
	status(now, vpnvmv1.Probe_PROBE_REACHABLE)
	if woken != 3 {
		t.Fatal("probe did not wake the service")
	}
	status(now, vpnvmv1.Probe_PROBE_REACHABLE)
	if woken != 3 {
		t.Fatal("heartbeat woke the service")
	}
}
