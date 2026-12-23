package usbvm

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/sysvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

func TestManagerWaitsUntilWanted(t *testing.T) {
	root := t.TempDir()
	oldAuth, oldPCI, oldVHCI := authorizedDefault, pciDevices, vhciRoot
	t.Cleanup(func() { authorizedDefault, pciDevices, vhciRoot = oldAuth, oldPCI, oldVHCI })
	authorizedDefault = filepath.Join(root, "authorized_default")
	pciDevices = filepath.Join(root, "bus", "pci", "devices")
	vhciRoot = filepath.Join(root, "vhci")
	if err := os.WriteFile(authorizedDefault, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	config := fakeImage(t, "vm")
	config.Controllers = []Controller{{Domain: "0000", Bus: "00", Slot: "14", Function: "0"}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	var wanted atomic.Bool
	checks := make(chan bool)
	var calls []string
	m := &Manager{
		Config: config,
		Wanted: func() bool {
			value := wanted.Load()
			select {
			case checks <- value:
			case <-ctx.Done():
			}
			return value
		},
		Virsh: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			calls = append(calls, strings.Join(args, " "))
			if args[0] == "create" {
				cancel()
				return nil, errors.New("end the test after the start request")
			}
			return nil, nil
		},
	}
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	check := func(want bool) {
		t.Helper()
		select {
		case got := <-checks:
			if got != want {
				t.Fatalf("wanted = %t, expected %t", got, want)
			}
		case <-done:
			t.Fatal("manager stopped before checking whether it was wanted")
		case <-ctx.Done():
			t.Fatal("manager did not check whether it was wanted")
		}
	}
	check(false)
	m.Want()
	check(false)
	wanted.Store(true)
	m.Want()
	check(true)
	<-done
	wantCalls := []string{"nodedev-detach pci_0000_00_14_0", "destroy vm", "create /dev/stdin", "list --name"}
	if !slices.Equal(calls, wantCalls) {
		t.Fatalf("virsh calls %v, expected %v", calls, wantCalls)
	}
}

func TestParseDevices(t *testing.T) {
	d, err := ParseDevices(" 0781:5567, 1050:0407,")
	if err != nil || len(d) != 2 || d[0] != (Device{0x0781, 0x5567}) || d[1] != (Device{0x1050, 0x0407}) {
		t.Fatalf("%v %v", d, err)
	}
	if d, err := ParseDevices(""); err != nil || d != nil {
		t.Fatalf("empty: %v %v", d, err)
	}
	for _, bad := range []string{"0781", "0781:x", "10000:1"} {
		if _, err := ParseDevices(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestDomainXML(t *testing.T) {
	definition := DomainXML(Config{Name: "osixia-atoll-usb", Kernel: "/img/vmlinuz", Initramfs: "/img/a&b.cpio", Console: "/log/c.log", MemoryMiB: sysvm.USBMemoryMiB, Devices: []Device{{0x0781, 0x5567}}, Controllers: []Controller{{Domain: "0000", Bus: "00", Slot: "14", Function: "0"}}})
	var d struct{}
	if err := xml.Unmarshal([]byte(definition), &d); err != nil {
		t.Fatalf("%v\n%s", err, definition)
	}
	for _, want := range []string{"<kernel>/img/vmlinuz</kernel>", "<initrd>/img/a&amp;b.cpio</initrd>", "<vendor id='0x0781'/>", "name='" + Port + "'", "<on_reboot>destroy</on_reboot>", "<vsock model='virtio'>", "<address domain='0x0000' bus='0x00' slot='0x14' function='0x0'/>", "managed='yes'"} {
		if !strings.Contains(definition, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, unwanted := range []string{"<interface", "<disk", "<graphics"} {
		if strings.Contains(definition, unwanted) {
			t.Errorf("unexpected %s", unwanted)
		}
	}
}

// A fake libvirt whose VM is the test: dumpxml points to a socket it serves.
func TestManagerFollowsTheVM(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var calls []string
	m := &Manager{Config: fakeImage(t, "vm"), Virsh: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		mu.Lock()
		calls = append(calls, args[0])
		mu.Unlock()
		if args[0] == "dumpxml" {
			return []byte("<domain><devices><channel type='unix'><source mode='bind' path='" + socket + "'/><target type='virtio' name='" + Port + "'/></channel><vsock model='virtio'><cid auto='yes' address='3'/></vsock></devices></domain>"), nil
		}
		return nil, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range []*usbvmv1.VmMessage{hello("7.0.0"), list(key())} {
		if err := frame.Write(conn, msg, MaxFrame); err != nil {
			t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if d, ok := m.Devices(); ok && len(d) == 1 && d[0].ProductId == 0x5567 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("inventory not received")
		}
	}
	// An invalid message ends the connection: the VM is started again.
	_ = frame.Write(conn, hello("again"), MaxFrame)
	if _, err := ln.Accept(); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Devices(); ok {
		t.Fatal("still connected after an invalid message")
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(calls[:3], " ") != "destroy create dumpxml" || calls[len(calls)-1] != "list" {
		t.Fatalf("virsh calls %v", calls)
	}
}

// TestBootImage starts the image of scripts/build-usbvm.sh under QEMU, without libvirt
// nor root, and waits for the inventory of its agent.
func TestBootImage(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_USBVM_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_USBVM_TEST=1 after make dev")
	}
	image, _ := filepath.Abs("../../../bin/usbvm")
	dir, err := os.MkdirTemp("", "usbvm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "s")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	qemu := exec.CommandContext(ctx, "qemu-system-x86_64", "-machine", "q35,accel=kvm,hpet=off", "-m", strconv.Itoa(sysvm.USBMemoryMiB), "-nodefaults", "-no-user-config",
		"-display", "none", "-no-reboot", "-kernel", filepath.Join(image, "vmlinuz"), "-initrd", filepath.Join(image, "initramfs.cpio"),
		"-append", sysvm.KernelArgs, "-serial", "file:"+filepath.Join(dir, "console.log"),
		"-device", "qemu-xhci", "-device", "virtio-serial-pci",
		"-chardev", "socket,id=port,path="+socket+",server=on,wait=off", "-device", "virtserialport,chardev=port,name="+Port)
	// OSIXIA_ATOLL_USBVM_DEVICE=vendor:product gives that host device to the VM,
	// which must then list it.
	want, _ := ParseDevices(os.Getenv("OSIXIA_ATOLL_USBVM_DEVICE"))
	for _, d := range want {
		qemu.Args = append(qemu.Args, "-device", fmt.Sprintf("usb-host,vendorid=0x%04x,productid=0x%04x", d.Vendor, d.Product))
	}
	if err := qemu.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = qemu.Process.Kill(); _ = qemu.Wait() }()
	var conn net.Conn
	for conn == nil {
		if conn, err = net.Dial("unix", socket); err != nil && ctx.Err() != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	got := make(chan string, 1)
	go func() {
		var kernel string
		_ = Read(&deadlineReader{conn: conn}, func(h *usbvmv1.Hello) { kernel = h.Kernel }, func(list *usbvmv1.Devices) {
			devices := list.Devices
			for _, w := range want {
				if !slices.ContainsFunc(devices, func(d *usbvmv1.Device) bool {
					return d.VendorId == uint32(w.Vendor) && d.ProductId == uint32(w.Product)
				}) {
					return
				}
			}
			for _, d := range devices {
				t.Logf("device %s %04x:%04x %q %q interfaces %v, %d kbit/s", d.BusId, d.VendorId, d.ProductId, d.Manufacturer, d.Product, d.Interfaces, d.SpeedKbps)
			}
			select {
			case got <- kernel:
			default:
			}
		}, nil)
	}()
	select {
	case kernel := <-got:
		t.Logf("agent on kernel %s, inventory after %v", kernel, time.Since(start).Round(time.Millisecond))
	case <-ctx.Done():
		console, _ := os.ReadFile(filepath.Join(dir, "console.log"))
		t.Fatalf("no inventory; console:\n%s", console)
	}
}

// TestLibvirt runs the manager on the system libvirt, for an account of the
// libvirt group: the VM starts from the image of scripts/build-usbvm.sh, its agent
// connects, and the VM is destroyed at the end.
func TestLibvirt(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_USBVM_LIBVIRT") != "1" {
		t.Skip("set OSIXIA_ATOLL_USBVM_LIBVIRT=1 after make dev")
	}
	// QEMU runs as its own account: the image must be readable by it.
	dir, err := os.MkdirTemp("/var/tmp", "usbvm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o755)
	for _, f := range []string{"vmlinuz", "initramfs.cpio"} {
		b, err := os.ReadFile(filepath.Join("../../../bin/usbvm", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	name := "osixia-atoll-usb-test"
	m := &Manager{Config: Config{Name: name, Kernel: filepath.Join(dir, "vmlinuz"), Initramfs: filepath.Join(dir, "initramfs.cpio"),
		Console: "/var/log/libvirt/qemu/" + name + "-console.log", MemoryMiB: sysvm.USBMemoryMiB}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	// The socket of the port is reserved to root, like osixia-atoll-agent: another
	// account only checks that the VM runs with its port.
	ready := func() bool { return connected(m) }
	if os.Geteuid() != 0 {
		ready = func() bool {
			definition, err := sysvm.Virsh(context.Background(), nil, "dumpxml", name)
			_, perr := sysvm.ChannelPath(definition, Port)
			_, verr := vsockCID(definition)
			return err == nil && perr == nil && verr == nil
		}
	}
	start := time.Now()
	for !ready() {
		if time.Since(start) > 30*time.Second {
			cancel()
			<-done
			t.Fatal("VM not ready")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("VM ready %v after the start (root: %v)", time.Since(start).Round(time.Millisecond), os.Geteuid() == 0)
	cancel()
	<-done
	if state, err := sysvm.Virsh(context.Background(), nil, "domstate", name); err == nil {
		t.Fatalf("VM still there: %s", state)
	}
}

func connected(m *Manager) bool {
	_, ok := m.Devices()
	return ok
}

func TestAgentState(t *testing.T) {
	m := &Manager{}
	if s := m.Agent(); s.Connected || len(s.Devices) != 0 {
		t.Fatalf("before the VM: %v", s)
	}
	m.set(true, []*usbvmv1.Device{key()})
	s := m.Agent()
	if !s.Connected || len(s.Devices) != 1 || s.Devices[0].ProductId != 0x5567 || s.Devices[0].Interfaces[0].Protocol != 0x50 {
		t.Fatalf("state %v", s)
	}
}

func TestParseControllers(t *testing.T) {
	got, err := ParseControllers(" 0000:00:14.0, 0000:3A:00.7 ")
	if err != nil || len(got) != 2 || got[0] != (Controller{Domain: "0000", Bus: "00", Slot: "14", Function: "0"}) || got[1] != (Controller{Domain: "0000", Bus: "3a", Slot: "00", Function: "7"}) {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"00:14.0", "0000:00:14.8", "0000:00:14", "0000:00:20.0", "x"} {
		if _, err := ParseControllers(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
