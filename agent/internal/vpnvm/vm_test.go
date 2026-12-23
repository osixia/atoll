package vpnvm

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestState(t *testing.T) {
	m := &Manager{}
	if err := m.Configure(context.Background(), &vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{tunnel()}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	// A tunnel of an earlier configuration is ignored.
	if err := m.state(&vpnvmv1.Status{Tunnels: []*vpnvmv1.TunnelStatus{{Id: "a1b2c3d4e5f6", LatestHandshake: now}, {Id: "0000000000ff", LatestHandshake: now}}}); err != nil {
		t.Fatal(err)
	}
	if m.Handshake("a1b2c3d4e5f6") != now || m.Handshake("0000000000ff") != 0 {
		t.Fatal("state not kept for the configured tunnel only")
	}
	if err := m.state(&vpnvmv1.Status{Tunnels: []*vpnvmv1.TunnelStatus{{Id: "a1b2c3d4e5f6", LatestHandshake: now, Probe: vpnvmv1.Probe_PROBE_REACHABLE}}}); err != nil || m.Probe("a1b2c3d4e5f6") != vpnvmv1.Probe_PROBE_REACHABLE {
		t.Fatalf("probe not kept: %v", err)
	}
	key := make([]byte, 32)
	challenge := make([]byte, 32)
	challenge[0] = 1
	signed := &vpnvmv1.Status{Tunnels: []*vpnvmv1.TunnelStatus{{Id: "a1b2c3d4e5f6", LatestHandshake: now, Challenge: challenge, Answer: []byte("osixia-atoll-probe-v1 x")}}}
	if err := m.state(signed); err != nil {
		t.Fatal(err)
	}
	first := m.SignedAnswer("a1b2c3d4e5f6")
	if string(first.Body) != "osixia-atoll-probe-v1 x" || first.At.IsZero() {
		t.Fatalf("answer %v", first)
	}
	// Sent again, the answer keeps the time it first came.
	time.Sleep(time.Millisecond)
	if err := m.state(signed); err != nil || !m.SignedAnswer("a1b2c3d4e5f6").At.Equal(first.At) {
		t.Fatalf("answer younger: %v", err)
	}
	if err := m.state(&vpnvmv1.Status{Tunnels: []*vpnvmv1.TunnelStatus{{Id: "a1b2c3d4e5f6", LatestHandshake: now, Probe: vpnvmv1.Probe_PROBE_REACHABLE, ProbeKey: key}}}); err != nil || len(m.ProbeKey("a1b2c3d4e5f6")) != 32 {
		t.Fatalf("key of the probe not kept: %v", err)
	}
	for name, s := range map[string]*vpnvmv1.TunnelStatus{
		"time to come":    {Id: "a1b2c3d4e5f6", LatestHandshake: now + 7200},
		"negative time":   {Id: "a1b2c3d4e5f6", LatestHandshake: -1},
		"bad identifier":  {Id: "../../etc", LatestHandshake: now},
		"unknown probe":   {Id: "a1b2c3d4e5f6", LatestHandshake: now, Probe: 7},
		"short challenge": {Id: "a1b2c3d4e5f6", LatestHandshake: now, Challenge: key[:8]},
		"answer alone":    {Id: "a1b2c3d4e5f6", LatestHandshake: now, Answer: []byte("x")},
		"long answer":     {Id: "a1b2c3d4e5f6", LatestHandshake: now, Challenge: key, Answer: make([]byte, 257)},
		"short key":       {Id: "a1b2c3d4e5f6", LatestHandshake: now, Probe: vpnvmv1.Probe_PROBE_REACHABLE, ProbeKey: key[:16]},
		"key unreachable": {Id: "a1b2c3d4e5f6", LatestHandshake: now, Probe: vpnvmv1.Probe_PROBE_UNREACHABLE, ProbeKey: key},
		"unknown failure": {Id: "a1b2c3d4e5f6", Failure: 9},
	} {
		if err := m.state(&vpnvmv1.Status{Tunnels: []*vpnvmv1.TunnelStatus{s}}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A failure is kept for a tunnel of IKEv2 only.
	if err := m.state(&vpnvmv1.Status{Tunnels: []*vpnvmv1.TunnelStatus{{Id: "a1b2c3d4e5f6", Failure: vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED}}}); err != nil || m.Failure("a1b2c3d4e5f6") != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED {
		t.Fatalf("a failure of IKEv2 for WireGuard: %v", err)
	}
	ike := &vpnvmv1.Tunnel{Id: "0123456789ab", Kind: vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2, Endpoint: "198.51.100.7:500", LocalAddress: "10.203.255.16", AllowedIps: []string{"10.0.0.0/8"},
		Ikev2: &vpnvmv1.Ikev2{ServerId: "vpn.test", Ca: []byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"), Identity: "marie", Password: []byte("secret")}}
	if err := m.Configure(context.Background(), &vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{ike}}); err != nil {
		t.Fatal(err)
	}
	if err := m.state(&vpnvmv1.Status{Tunnels: []*vpnvmv1.TunnelStatus{{Id: ike.Id, Failure: vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED}}}); err != nil || m.Failure(ike.Id) != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED {
		t.Fatalf("failure of IKEv2 not kept: %v", err)
	}
	if err := m.Configure(context.Background(), &vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{{Id: "x"}}}); err == nil {
		t.Error("an invalid configuration is given to the VM")
	}
}

func TestDomainXML(t *testing.T) {
	x := DomainXML(Config{Name: "osixia-atoll-vpn", Kernel: "/img/vmlinuz", Initramfs: "/img/a&b.cpio", Console: "/log/c.log", MemoryMiB: 128})
	for _, want := range []string{"<target dev='at-vpnc' managed='no'/>", "<mac address='" + EncryptedMAC + "'/>", "a&amp;b.cpio", "<rng model='virtio'>", "name='" + Port + "'"} {
		if !strings.Contains(x, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(x, "<disk") || strings.Contains(x, "<graphics") {
		t.Error("a disk or a display in the VPN VM")
	}
}

// The VM starts with the first tunnel only, and stops Linger after the last.
func TestStartedOnDemand(t *testing.T) {
	var mu sync.Mutex
	checks := 0
	m := &Manager{Linger: 100 * time.Millisecond, Config: Config{Name: "test", Kernel: "/nonexistent/vmlinuz", Initramfs: "/nonexistent/initramfs.cpio"},
		Virsh: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			if args[0] == "list" {
				mu.Lock()
				checks++
				mu.Unlock()
			}
			return nil, nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	state := func(want agentv1.DiagnosticState, why string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); m.DiagnosticState() != want; {
			if time.Now().After(deadline) {
				t.Fatalf("%s: state %v, want %v", why, m.DiagnosticState(), want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	state(agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED, "no tunnel")
	if err := m.Configure(ctx, &vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{tunnel()}}); err != nil {
		t.Fatal(err)
	}
	state(agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE, "a tunnel: starting")
	if err := m.Configure(ctx, &vpnvmv1.Config{}); err != nil {
		t.Fatal(err)
	}
	// Still wanted during Linger.
	time.Sleep(30 * time.Millisecond)
	if m.DiagnosticState() == agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED {
		t.Fatal("stopped before Linger")
	}
	state(agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED, "the last tunnel gone")
	mu.Lock()
	if checks < 2 {
		t.Error("idle without checking for a remaining VM")
	}
	mu.Unlock()
	// Hold starts it without a tunnel, for a while.
	m.Hold(100 * time.Millisecond)
	state(agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE, "held")
	state(agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED, "held no longer")
}

func TestIdleRequiresConfirmedStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls atomic.Int32
		m := &Manager{Config: Config{Name: "test"}, Virsh: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			calls.Add(1)
			if args[0] == "destroy" {
				return nil, errors.New("stop refused")
			}
			if calls.Load() <= 3 {
				return []byte("test\n"), nil
			}
			return nil, nil
		}}
		go m.awaitNeed(ctx)
		synctest.Wait()
		if m.DiagnosticState() == agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED || calls.Load() != 3 {
			t.Fatalf("unconfirmed stop: %v, %d calls", m.DiagnosticState(), calls.Load())
		}
		m.Hold(0)
		synctest.Wait()
		if calls.Load() != 3 {
			t.Fatal("a wake without demand bypassed the retry delay")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if m.DiagnosticState() != agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED || calls.Load() != 4 {
			t.Fatalf("stop after retry: %v, %d calls", m.DiagnosticState(), calls.Load())
		}
		time.Sleep(time.Hour)
		if calls.Load() != 4 {
			t.Fatal("polling while idle")
		}
	})
}

func TestNeedInterruptsStopRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		m := &Manager{Config: Config{Name: "test"}, Virsh: func(context.Context, []byte, ...string) ([]byte, error) { return nil, errors.New("offline") }}
		ready := make(chan bool, 1)
		go func() { ready <- m.awaitNeed(ctx) }()
		synctest.Wait()
		m.Hold(time.Minute)
		synctest.Wait()
		select {
		case ok := <-ready:
			if !ok {
				t.Fatal("demand ignored")
			}
		default:
			t.Fatal("new demand waited for retry")
		}
	})
}

// The kernel release of a hello reaches the journal of osixia-atoll-agent
// only bounded and without control character, from this VM and the
// firewall VM.
func TestValidKernel(t *testing.T) {
	if !ValidKernel("7.0.0-1-amd64") {
		t.Fatal("a kernel release refused")
	}
	for _, k := range []string{strings.Repeat("7", 65), "7.0\x1b[2J", "7.0\nforged line", "7.0\xff"} {
		if ValidKernel(k) {
			t.Fatalf("accepted %q", k)
		}
	}
}
