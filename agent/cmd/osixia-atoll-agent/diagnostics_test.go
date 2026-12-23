package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestDiagnosticsIsReadOnlyAndSeparate(t *testing.T) {
	calls := 0
	call := withDiagnostics(func(context.Context, *agentv1.Request) *agentv1.Response {
		calls++
		return &agentv1.Response{Vpns: []*agentv1.Vpn{{PrivateKey: "never included"}}}
	}, noUSB, noVPN, noFirewall, noNetwork, no, no, no)
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_DIAGNOSTICS})
	if calls != 0 || len(r.Diagnostics) != 6 || len(r.Vpns) != 0 || r.UsbVm != nil {
		t.Fatal("diagnostics invoked actions or exposed unrelated configuration")
	}
	if r.Diagnostics[1].State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED {
		t.Fatal("unconfigured USB VM should be disabled")
	}
	for _, c := range r.Diagnostics[2:4] {
		if c.State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE {
			t.Fatal("requested VM without usable image should be unavailable")
		}
	}
	if n := r.Diagnostics[4]; n.Id != "netvm" || n.State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED {
		t.Fatal("a network VM without cards should be disabled")
	}
	if i := r.Diagnostics[5]; i.Id != "islets" || i.State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY {
		t.Fatal("islets not refused should be ready")
	}
	refused := withDiagnostics(nil, noUSB, noVPN, noFirewall, noNetwork, no, no, func() bool { return true })(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_DIAGNOSTICS})
	if i := refused.Diagnostics[5]; i.Id != "islets" || i.State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED {
		t.Fatal("islets refused by the agent should be failed")
	}
	snapshot := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if calls != 1 {
		t.Fatal("ordinary calls must still be delegated")
	}
	// Every other response carries the state of the system VMs, without
	// the islets nor any version (ARCHITECTURE.md 10.7).
	if len(snapshot.Vpns) != 1 || len(snapshot.Diagnostics) != 4 {
		t.Fatalf("snapshot: %v", snapshot.Diagnostics)
	}
	for i, id := range []string{"usbvm", "vpnvm", "fwvm", "netvm"} {
		if c := snapshot.Diagnostics[i]; c.Id != id || c.Version != "" || len(c.Tools) != 0 {
			t.Fatalf("snapshot component %d: %v", i, c)
		}
	}
}

// The state of a system VM in the responses: one not wanted is disabled,
// one starting is not down, and its image is read once.
func TestHealthOfTheSystemVMs(t *testing.T) {
	dir := t.TempDir()
	manifest := strings.Repeat("a", 64) + "  vmlinuz\n" + strings.Repeat("b", 64) + "  initramfs.cpio\n"
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	usb := &usbvm.Manager{Config: usbvm.Config{Kernel: filepath.Join(dir, "vmlinuz"), Initramfs: filepath.Join(dir, "initramfs.cpio")}}
	fw := &fwvm.Manager{Config: fwvm.Config{Kernel: filepath.Join(dir, "vmlinuz"), Initramfs: filepath.Join(dir, "initramfs.cpio")}}
	wantedUSB := false
	call := withDiagnostics(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} },
		func() *usbvm.Manager { return usb }, noVPN, func() *fwvm.Manager { return fw }, noNetwork, func() bool { return wantedUSB }, no, no)
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if c := r.Diagnostics[0]; c.State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED {
		t.Fatalf("USB VM not wanted: %v", c)
	}
	wantedUSB = true
	r = call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if c := r.Diagnostics[0]; c.State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING {
		t.Fatalf("USB VM not yet connected: %v", c)
	}
	if c := r.Diagnostics[2]; c.Id != "fwvm" || c.State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING || len(c.Fingerprint) != 64 {
		t.Fatalf("firewall VM: %v", c)
	}
	if c := r.Diagnostics[1]; c.Id != "vpnvm" || c.State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE || c.Fingerprint != "" {
		t.Fatalf("VPN VM without image: %v", c)
	}
	// Read once: the manifest gone, the fingerprint stays.
	if err := os.Remove(filepath.Join(dir, "SHA256SUMS")); err != nil {
		t.Fatal(err)
	}
	r = call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if len(r.Diagnostics[2].Fingerprint) != 64 {
		t.Fatal("the image read again")
	}
}

// A system VM reports the versions beside its installed image.
func TestDiagnosticsReportsTheVersionsOfAnImage(t *testing.T) {
	dir := t.TempDir()
	versions := []byte("osixia-atoll 0.1.0-dev+483a70f062f6\nnftables:amd64 1.1.5-1\n")
	sum := sha256.Sum256(versions)
	manifest := strings.Repeat("a", 64) + "  vmlinuz\n" + strings.Repeat("b", 64) + "  initramfs.cpio\n" + hex.EncodeToString(sum[:]) + "  VERSIONS\n"
	for name, content := range map[string][]byte{"VERSIONS": versions, "SHA256SUMS": []byte(manifest)} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	fw := &fwvm.Manager{Config: fwvm.Config{Kernel: filepath.Join(dir, "vmlinuz"), Initramfs: filepath.Join(dir, "initramfs.cpio")}}
	r := withDiagnostics(nil, noUSB, noVPN, func() *fwvm.Manager { return fw }, noNetwork, no, no, no)(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_DIAGNOSTICS})
	c := r.Diagnostics[3]
	if c.Id != "fwvm" || c.Version != "0.1.0-dev+483a70f062f6" || len(c.Fingerprint) != 64 || len(c.Tools) != 1 ||
		c.Tools[0].Name != "nftables" || c.Tools[0].Version != "1.1.5-1" {
		t.Fatal(c)
	}
}

func noVPN() *vpnvm.Manager     { return nil }
func noFirewall() *fwvm.Manager { return nil }
func no() bool                  { return false }
func noNetwork() *netvm.Manager { return nil }
func noUSB() *usbvm.Manager     { return nil }
