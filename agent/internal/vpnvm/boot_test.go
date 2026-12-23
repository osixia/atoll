package vpnvm

import (
	"context"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/sysvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

func TestValidate(t *testing.T) {
	good := func() *vpnvmv1.Tunnel { return tunnel() }
	if err := Validate(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{good()}}); err != nil {
		t.Fatal(err)
	}
	with := good()
	with.Probe, with.ProbeText = "https://intranet.example/", "Intranet de l’Entreprise"
	if err := Validate(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{with}}); err != nil {
		t.Fatalf("probe with its text: %v", err)
	}
	for name, change := range map[string]func(*vpnvmv1.Tunnel){
		"identifier":           func(v *vpnvmv1.Tunnel) { v.Id = "../x" },
		"short key":            func(v *vpnvmv1.Tunnel) { v.PeerKey = v.PeerKey[:31] },
		"endpoint name":        func(v *vpnvmv1.Tunnel) { v.Endpoint = "vpn.example.com:51820" },
		"IPv6 endpoint":        func(v *vpnvmv1.Tunnel) { v.Endpoint = "[2001:db8::1]:51820" },
		"unmasked prefix":      func(v *vpnvmv1.Tunnel) { v.AllowedIps = []string{"10.8.0.1/24"} },
		"IPv6 destination":     func(v *vpnvmv1.Tunnel) { v.AllowedIps = []string{"fd00::/8"} },
		"foreign source":       func(v *vpnvmv1.Tunnel) { v.Sources = []string{"192.168.1.2"} },
		"IPv6 DNS":             func(v *vpnvmv1.Tunnel) { v.Dns = []string{"fd00::1"} },
		"keepalive":            func(v *vpnvmv1.Tunnel) { v.Keepalive = 1 << 20 },
		"option in address":    func(v *vpnvmv1.Tunnel) { v.Addresses = []string{"10.8.0.2/32 dev lo"} },
		"text without probe":   func(v *vpnvmv1.Tunnel) { v.ProbeText = "Intranet" },
		"text on two lines":    func(v *vpnvmv1.Tunnel) { v.Probe, v.ProbeText = "https://intranet.example", "a\nb" },
		"signed without probe": func(v *vpnvmv1.Tunnel) { v.ProbeSigned = true },
		"signed with a text": func(v *vpnvmv1.Tunnel) {
			v.Probe, v.ProbeText, v.ProbeSigned = "http://sonde.example", "Intranet", true
		},
		"text too long": func(v *vpnvmv1.Tunnel) { v.Probe, v.ProbeText = "https://intranet.example", strings.Repeat("a", 257) },
	} {
		v := good()
		change(v)
		if err := Validate(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{v}}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := Validate(&vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{good(), good()}}); err == nil {
		t.Error("the same tunnel twice accepted")
	}
}

func tunnel() *vpnvmv1.Tunnel {
	key := func() []byte { b := make([]byte, 32); _, _ = rand.Read(b); return b }
	return &vpnvmv1.Tunnel{Id: "a1b2c3d4e5f6", PrivateKey: key(), PeerKey: key(), Endpoint: "192.0.2.1:51820",
		Addresses: []string{"10.8.0.2/32"}, AllowedIps: []string{"10.8.0.0/24"}, Keepalive: 25,
		Sources: []string{"10.203.0.2"}, Dns: []string{"10.8.0.1"}, DnsSource: "10.203.254.16"}
}

// TestBootImage starts the image of scripts/build-vpnvm.sh under QEMU, without libvirt
// nor root, gives it a tunnel and waits for its state.
func TestBootImage(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_VPNVM_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_VPNVM_TEST=1 after make dev")
	}
	image, _ := filepath.Abs("../../../bin/vpnvm")
	dir := t.TempDir()
	socket := filepath.Join(dir, "s")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	// Two links of the user network of QEMU, restricted: the VM reaches
	// nothing, but finds its interfaces by their address.
	qemu := exec.CommandContext(ctx, "qemu-system-x86_64", "-machine", "q35,accel=kvm,hpet=off", "-m", strconv.Itoa(sysvm.MemoryMiB), "-nodefaults", "-no-user-config",
		"-display", "none", "-no-reboot", "-kernel", filepath.Join(image, "vmlinuz"), "-initrd", filepath.Join(image, "initramfs.cpio"),
		"-append", sysvm.KernelArgs, "-serial", "file:"+filepath.Join(dir, "console.log"),
		"-netdev", "user,id=clear,restrict=on", "-device", "virtio-net-pci,netdev=clear,mac="+ClearMAC,
		"-netdev", "user,id=encrypted,restrict=on", "-device", "virtio-net-pci,netdev=encrypted,mac="+EncryptedMAC,
		"-device", "virtio-serial-pci",
		"-chardev", "socket,id=port,path="+socket+",server=on,wait=off", "-device", "virtserialport,chardev=port,name="+Port)
	if err := qemu.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = qemu.Process.Kill(); _ = qemu.Wait() }()
	console := func() string { b, _ := os.ReadFile(filepath.Join(dir, "console.log")); return string(b) }
	var conn net.Conn
	var err error
	for conn == nil {
		if conn, err = net.Dial("unix", socket); err != nil && ctx.Err() != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var hello vpnvmv1.VmMessage
	if err := frame.Read(conn, &hello, MaxFrame, nil); err != nil || hello.GetHello() == nil {
		t.Fatalf("no hello: %v; console:\n%s", err, console())
	}
	t.Logf("agent on kernel %s after %v", hello.GetHello().Kernel, time.Since(start).Round(time.Millisecond))
	config := &vpnvmv1.Config{Generation: 1, Tunnels: []*vpnvmv1.Tunnel{tunnel()}}
	if err := frame.Write(conn, &vpnvmv1.HostMessage{Body: &vpnvmv1.HostMessage_Config{Config: config}}, MaxFrame); err != nil {
		t.Fatal(err)
	}
	for {
		var m vpnvmv1.VmMessage
		if err := frame.Read(conn, &m, MaxFrame, nil); err != nil {
			t.Fatalf("no state of the tunnel: %v; console:\n%s", err, console())
		}
		if s := m.GetStatus(); s != nil && len(s.Tunnels) == 1 && s.Tunnels[0].Id == config.Tunnels[0].Id {
			if s.Generation != config.Generation || s.Failed {
				t.Fatalf("configuration not confirmed: %v; console:\n%s", s, console())
			}
			break
		}
	}
	t.Logf("tunnel mounted after %v", time.Since(start).Round(time.Millisecond))
	// Its clock follows that of the computer, its lines and those of its
	// tools dated by it.
	later := time.Now().Add(26 * time.Hour)
	if err := frame.Write(conn, &vpnvmv1.HostMessage{Body: &vpnvmv1.HostMessage_Clock{Clock: later.UnixNano()}}, MaxFrame); err != nil {
		t.Fatal(err)
	}
	for !strings.Contains(console(), "clock: set to that of the computer, moved by 26h") {
		if ctx.Err() != nil {
			t.Fatalf("the clock was not set; console:\n%s", console())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(console(), later.UTC().Format("2006/01/02 15:")) {
		t.Fatalf("lines not dated by the new time; console:\n%s", console())
	}
	if c := console(); strings.Contains(c, "configuration") || strings.Contains(c, "tunnel ") || strings.Contains(c, "links:") {
		t.Fatalf("the VM failed; console:\n%s", c)
	}
}
