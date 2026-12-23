package netvm

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/frame"
)

// TestBootImage starts the image of scripts/build-netvm.sh under QEMU, without libvirt
// nor root, with an Ethernet card of the user network of QEMU, gives it a
// configuration and waits for the card to be connected; the VM has no
// Wi-Fi card, which its commands report.
func TestBootImage(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_NETVM_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_NETVM_TEST=1 after make dev")
	}
	image, _ := filepath.Abs("../../../bin/netvm")
	dir := t.TempDir()
	socket := filepath.Join(dir, "s")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	start := time.Now()
	// The link to the firewall VM reaches nothing; the card,
	// unrestricted for QEMU to give it a router, gets its address from QEMU
	// as from a box.
	qemu := exec.CommandContext(ctx, "qemu-system-x86_64", "-machine", "q35,accel=kvm,hpet=off", "-m", strconv.Itoa(sysvm.NetworkMemoryMiB), "-nodefaults", "-no-user-config",
		"-display", "none", "-no-reboot", "-kernel", filepath.Join(image, "vmlinuz"), "-initrd", filepath.Join(image, "initramfs.cpio"),
		"-append", sysvm.NetworkKernelArgs, "-serial", "file:"+filepath.Join(dir, "console.log"), "-device", "virtio-rng-pci",
		"-netdev", "user,id=firewall,restrict=on", "-device", "virtio-net-pci,netdev=firewall,mac="+FirewallMAC,
		"-netdev", "user,id=card", "-device", "virtio-net-pci,netdev=card,mac=52:54:00:12:34:56",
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
	var last *netvmv1.Status
	read := func() *netvmv1.VmMessage {
		var m netvmv1.VmMessage
		if err := frame.Read(conn, &m, MaxFrame, nil); err != nil {
			t.Fatalf("%v; last state: %v; console:\n%s", err, last, console())
		}
		if err := ValidateVM(&m); err != nil {
			t.Fatalf("invalid message: %v", err)
		}
		if s := m.GetStatus(); s != nil {
			last = s
		}
		return &m
	}
	if read().GetHello() == nil {
		t.Fatal("no hello")
	}
	t.Logf("agent after %v", time.Since(start).Round(time.Millisecond))
	send := func(m *netvmv1.HostMessage) {
		if err := frame.Write(conn, m, MaxFrame); err != nil {
			t.Fatal(err)
		}
	}
	// Use the same projection as the agent: the VM refuses configurations
	// containing passwords. Fail here instead of waiting for a generation
	// the VM can never apply.
	manager := &Manager{}
	sendConfig := func(c *netvmv1.Config) {
		t.Helper()
		given := manager.sent(c)
		if err := ValidateGiven(given); err != nil {
			t.Fatal(err)
		}
		send(&netvmv1.HostMessage{Body: &netvmv1.HostMessage_Config{Config: given}})
	}
	first := config()
	first.EthernetDisabled = nil
	sendConfig(first)
	for {
		s := read().GetStatus()
		if s == nil || s.Generation != 1 || len(s.Ethernet) != 1 || !s.Ethernet[0].Connected || s.Uplink == nil {
			continue
		}
		if s.Ethernet[0].Mac != "52:54:00:12:34:56" || s.Uplink.Address != "10.0.2.15/24" || s.Uplink.Gateway != "10.0.2.2" ||
			len(s.Uplink.Resolvers) != 1 || s.Uplink.Resolvers[0] != "10.0.2.3" || s.Wifi.Present {
			t.Fatalf("status: %v", s)
		}
		if s.Active == nil || s.Active.Ethernet != "52:54:00:12:34:56" || s.Active.State != netvmv1.ActiveState_ACTIVE_STATE_CONNECTED {
			t.Fatalf("active: %v", s.Active)
		}
		break
	}
	t.Logf("card connected after %v", time.Since(start).Round(time.Millisecond))
	for id, action := range map[uint64]*netvmv1.Command{
		7: {Id: 7, Action: &netvmv1.Command_Scan{Scan: &netvmv1.Scan{}}},
		8: {Id: 8, Action: &netvmv1.Command_Connect{Connect: &netvmv1.Connect{Connection: "a1b2c3d4e5f6"}}},
	} {
		send(&netvmv1.HostMessage{Body: &netvmv1.HostMessage_Command{Command: action}})
		for {
			r := read().GetResult()
			if r == nil {
				continue
			}
			if r.Command != id || r.Failure != netvmv1.Failure_FAILURE_NOT_FOUND {
				t.Fatalf("command %d without Wi-Fi: %v", id, r)
			}
			break
		}
	}
	// The card turned off leaves the network.
	c := config()
	c.Generation, c.EthernetDisabled = 2, []string{"52:54:00:12:34:56"}
	sendConfig(c)
	for {
		s := read().GetStatus()
		if s == nil || s.Generation != 2 || len(s.Ethernet) != 1 || s.Ethernet[0].Connected || s.Ethernet[0].Enabled {
			continue
		}
		break
	}
	t.Logf("card off after %v", time.Since(start).Round(time.Millisecond))
}
