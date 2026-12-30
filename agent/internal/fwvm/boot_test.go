package fwvm

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/frame"
)

func testPlan() *fwvmv1.Plan {
	return &fwvmv1.Plan{Generation: 1, TunnelServers: []*fwvmv1.Server{{Endpoint: "198.51.100.7:51820", Source: "10.203.255.2"}}, Resolvers: []string{"192.0.2.53"},
		Environments: []*fwvmv1.Environment{
			{Index: 0},
			{Index: 1, Open: []string{"10.9.0.0/24"}, Dns: []*fwvmv1.DnsRoute{{Domain: "example.org", Server: "10.9.0.1", Source: "10.203.254.16"}}},
		}}
}

func TestValidate(t *testing.T) {
	if err := Validate(testPlan()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*fwvmv1.Plan){
		"index":                func(p *fwvmv1.Plan) { p.Environments[0].Index = MaxEnvironments },
		"twice":                func(p *fwvmv1.Plan) { p.Environments[1].Index = 0 },
		"unmasked":             func(p *fwvmv1.Plan) { p.Environments[1].Open = []string{"10.9.0.1/24"} },
		"option in prefix":     func(p *fwvmv1.Plan) { p.Environments[1].Open = []string{"10.9.0.0/24 accept"} },
		"domain":               func(p *fwvmv1.Plan) { p.Environments[1].Dns[0].Domain = "a;b" },
		"IPv6 DNS":             func(p *fwvmv1.Plan) { p.Environments[1].Dns[0].Server = "fd00::1" },
		"no DNS":               func(p *fwvmv1.Plan) { p.Environments[1].Dns[0].Server, p.Environments[1].Dns[0].Source = "", "" },
		"no DNS, shut, source": func(p *fwvmv1.Plan) { p.Environments[1].Dns[0].Server, p.Environments[1].Dns[0].Shut = "", true },
		"server name":          func(p *fwvmv1.Plan) { p.TunnelServers[0].Endpoint = "vpn.example.org:51820" },
		"server source":        func(p *fwvmv1.Plan) { p.TunnelServers[0].Source = "10.203.0.2" },
		"no source":            func(p *fwvmv1.Plan) { p.TunnelServers[0].Source = "" },
		"source not canonical": func(p *fwvmv1.Plan) { p.TunnelServers[0].Source = "::ffff:10.203.255.16" },
		"one source for two servers": func(p *fwvmv1.Plan) {
			p.TunnelServers = []*fwvmv1.Server{{Endpoint: "198.51.100.7:500", Source: "10.203.255.16"}, {Endpoint: "198.51.100.8:500", Source: "10.203.255.16"}}
		},
		"resolver": func(p *fwvmv1.Plan) { p.Resolvers = []string{"192.0.2.53:53"} },
	} {
		p := testPlan()
		change(p)
		if err := Validate(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestBootImage starts the image of scripts/build-fwvm.sh under QEMU, without libvirt
// nor root, with two environments, gives it a plan and waits for its state.
func TestBootImage(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_FWVM_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_FWVM_TEST=1 after make dev")
	}
	image, _ := filepath.Abs("../../../bin/fwvm")
	dir := t.TempDir()
	socket := filepath.Join(dir, "s")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	args := []string{"-machine", "q35,accel=kvm,hpet=off", "-m", strconv.Itoa(sysvm.MemoryMiB), "-nodefaults", "-no-user-config",
		"-display", "none", "-no-reboot", "-kernel", filepath.Join(image, "vmlinuz"), "-initrd", filepath.Join(image, "initramfs.cpio"),
		"-append", sysvm.KernelArgs, "-serial", "file:" + filepath.Join(dir, "console.log"),
		"-device", "virtio-serial-pci",
		"-chardev", "socket,id=port,path=" + socket + ",server=on,wait=off", "-device", "virtserialport,chardev=port,name=" + Port}
	// Links of the user network of QEMU, restricted: the VM reaches nothing,
	// but finds its interfaces by their address.
	for i, mac := range []string{EnvironmentMAC(0), EnvironmentMAC(1), ClearMAC, EncryptedMAC, UplinkMAC} {
		id := "n" + string(rune('0'+i))
		args = append(args, "-netdev", "user,id="+id+",restrict=on", "-device", "virtio-net-pci,netdev="+id+",mac="+mac)
	}
	qemu := exec.CommandContext(ctx, "qemu-system-x86_64", args...)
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
	var hello fwvmv1.VmMessage
	if err := frame.Read(conn, &hello, MaxFrame, nil); err != nil || hello.GetHello() == nil {
		t.Fatalf("no hello: %v; console:\n%s", err, console())
	}
	t.Logf("agent on kernel %s after %v", hello.GetHello().Kernel, time.Since(start).Round(time.Millisecond))
	if err := frame.Write(conn, &fwvmv1.HostMessage{Body: &fwvmv1.HostMessage_Plan{Plan: testPlan()}}, MaxFrame); err != nil {
		t.Fatal(err)
	}
	for {
		var m fwvmv1.VmMessage
		if err := frame.Read(conn, &m, MaxFrame, nil); err != nil {
			t.Fatalf("no state: %v; console:\n%s", err, console())
		}
		if s := m.GetStatus(); s != nil && s.Generation == 1 {
			if s.Failed {
				t.Fatalf("the plan failed; console:\n%s", console())
			}
			break
		}
	}
	t.Logf("plan applied after %v", time.Since(start).Round(time.Millisecond))
	for _, line := range strings.Split(console(), "\n") {
		if strings.Contains(line, "osixia-atoll-fwvm-agent:") && !strings.Contains(line, "osixia-atoll-fwvm-agent: memory: ") {
			t.Fatalf("the VM complained; console:\n%s", console())
		}
	}
}
