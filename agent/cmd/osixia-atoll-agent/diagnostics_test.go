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
	call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if calls != 1 {
		t.Fatal("ordinary calls must still be delegated")
	}
}

// A system VM reports the versions beside its installed image.
func TestDiagnosticsReportsTheVersionsOfAnImage(t *testing.T) {
	dir := t.TempDir()
	versions := []byte("osixia-atoll 0.1.0-dev+483a70f062f6\nnftables 1.1.5-1\n")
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
