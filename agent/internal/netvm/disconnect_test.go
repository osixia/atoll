package netvm

import (
	"net"
	"testing"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

func TestDisconnectNotifiesEvenWithoutUplink(t *testing.T) {
	for _, online := range []bool{false, true} {
		port, peer := net.Pipe()
		pending := make(chan netvmv1.Failure, 1)
		m := &Manager{port: port, status: &netvmv1.Status{}, commands: map[uint64]chan netvmv1.Failure{1: pending}}
		if online {
			m.status.Uplink = &netvmv1.Uplink{}
		}
		updates, networks := 0, 0
		m.NetworkChanged = func() { networks++ }
		m.Changed = func() {
			updates++
			if m.Status() != nil || len(pending) != 1 {
				t.Fatal("notification before cleanup")
			}
		}
		port.Close()
		peer.Close()
		m.disconnected()
		m.disconnected()
		wantNetworks := 0
		if online {
			wantNetworks = 1
		}
		if updates != 1 || networks != wantNetworks || <-pending != netvmv1.Failure_FAILURE_FAILED {
			t.Fatalf("online %t: %d updates, %d network changes", online, updates, networks)
		}
	}
}

func TestUSBRelayRequiresCurrentNetworkConfiguration(t *testing.T) {
	events := make(chan bool, 8)
	m, vm, ctx := joined(t, func(m *Manager) {
		m.Config.USB = true
		m.USBReady = func(on bool) {
			_ = m.Running() // The callback must run outside the network lock.
			events <- on
		}
	})
	expect := func(want bool) {
		t.Helper()
		select {
		case got := <-events:
			if got != want {
				t.Fatalf("relay %t, want %t", got, want)
			}
		case <-ctx.Done():
			t.Fatal("no relay update")
		}
	}
	expect(true)
	for _, rules := range []Rules{{ForbidCable: true}, {ForbidRelayed: true}} {
		if err := m.SetRules(ctx, rules); err != nil {
			t.Fatal(err)
		}
		expect(false)
		blocked := <-vm.configs
		if err := m.SetRules(ctx, Rules{}); err != nil {
			t.Fatal(err)
		}
		allowed := <-vm.configs
		vm.send(inRange(blocked.Generation))
		m.syncUSB()
		if len(events) != 0 {
			t.Fatal("relay opened before confirmation")
		}
		vm.send(inRange(allowed.Generation))
		expect(true)
	}
	m.disconnected()
	expect(false)
}
