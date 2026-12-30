// Package convertvm starts, for one send made safe (ARCHITECTURE.md 11.7,
// « Rendre sûr »), a disposable system VM that converts its documents into
// pixels (cmd/osixia-atoll-convertvm-agent), and destroys it after.
//
// The VM has no network card, no display and no state: its kernel and
// initramfs are read-only, checked against their manifest before each
// start, and nothing of a conversion survives its destruction. Its one disk,
// read-only, is the image of LibreOffice, checked block by block in the VM
// by dm-verity against the root hash its initramfs holds. Only
// osixia-atoll-agent starts it, for a send it allowed; the relay of the send
// alone talks to it, through the socket of its virtio-serial port, which
// osixia-atoll-agent opens and hands over.
package convertvm

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/convertrender"
	convertvmv1 "github.com/osixia/atoll/agent/internal/convertvmproto/v1"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	"github.com/osixia/atoll/contracts/frame"
)

// DefaultDir is where the packages install the image of the VM, seen under
// /run as the others (agent/deploy/run-osixia\x2datoll-vm.mount).
const DefaultDir = "/run/osixia-atoll/vm/convertvm"

// NamePrefix starts the name of each conversion VM, followed by a random
// part: several sends may convert at once, and a VM left by an agent that
// stopped is found by it (Cleanup).
const NamePrefix = "osixia-atoll-convert-"

// MemoryMiB is the memory of the VM: the document, at most
// files.MaxDocumentSize, kept in its memory, and the page being drawn, at
// most 75 MB of pixels, twice (pdftoppm, then its file); or LibreOffice,
// the document and the PDF it makes, up to 560 MB for one full of photos.
const MemoryMiB = 1024

// BootTime bounds the start of the VM until its Hello.
const BootTime = 30 * time.Second

// Manager starts the conversion VMs from the image in Dir.
type Manager struct {
	Dir string
	// Virsh drives libvirt; sysvm.Virsh by default.
	Virsh func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)
	// Prepare publishes the account of a VM before its start (sysvm.Create):
	// without it, the VM does not start.
	Prepare func(context.Context, sysvm.Account) error
	// Dial connects to the socket of the port; a Unix dialer by default.
	Dial func(ctx context.Context, path string) (net.Conn, error)

	// cleanup serialises Cleanup; cleaned, protected by it, tells that no VM
	// of a previous agent runs, whose account could be given again.
	cleanup sysvm.Serial
	cleaned bool
	mu      sync.Mutex
	// used are the accounts of the VMs not confirmed stopped.
	used [sysvm.ConvertAccounts]bool
}

// take reserves an account for a VM.
func (m *Manager) take() (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for slot, used := range m.used {
		if !used {
			m.used[slot] = true
			return slot, nil
		}
	}
	return 0, errors.New("no account left for a conversion VM")
}

// free gives the account of a VM confirmed stopped back, once.
func (vm *VM) free() {
	vm.m.mu.Lock()
	defer vm.m.mu.Unlock()
	if !vm.freed {
		vm.freed, vm.m.used[vm.slot] = true, false
	}
}

func (m *Manager) virsh(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	if m.Virsh == nil {
		return sysvm.Virsh(ctx, stdin, args...)
	}
	return m.Virsh(ctx, stdin, args...)
}

func (m *Manager) kernel() string    { return filepath.Join(m.Dir, "vmlinuz") }
func (m *Manager) initramfs() string { return filepath.Join(m.Dir, "initramfs.cpio") }
func (m *Manager) office() string    { return filepath.Join(m.Dir, OfficeImage) }

// OfficeImage is the file of the disk of LibreOffice, beside the kernel:
// an EROFS and its dm-verity hash tree (scripts/build-convertvm.sh).
const OfficeImage = "office.erofs"

// Available tells whether the image is installed: without it, no send can
// be made safe.
func (m *Manager) Available() bool {
	if m == nil || m.Dir == "" {
		return false
	}
	for _, f := range []string{m.kernel(), m.initramfs(), m.office(), filepath.Join(m.Dir, sysvm.Manifest)} {
		if _, err := os.Stat(f); err != nil {
			return false
		}
	}
	return true
}

// DomainXML is the libvirt definition of a conversion VM: the kernel loaded
// directly, the disk of LibreOffice read-only, no network card, no display,
// no memory balloon, the port to the relay, whose socket libvirt places
// itself, the randomness of the host, under an account no other VM has. It is
// destroyed, never rebooted. Without a USB controller, which libvirt adds
// unless told.
func DomainXML(name, kernel, initramfs, office string, account sysvm.Account) string {
	return fmt.Sprintf(`<domain type='kvm'>
  <name>%s</name>
  <memory unit='MiB'>%d</memory>
  <vcpu>1</vcpu>
  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <kernel>%s</kernel>
    <initrd>%s</initrd>
    <cmdline>%s</cmdline>
  </os>
  <features><acpi/></features>
  %s
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>destroy</on_reboot>
  <on_crash>destroy</on_crash>
  %s
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw'/>
      <source file='%s'/>
      <target dev='vda' bus='virtio'/>
      <readonly/>
    </disk>
    <controller type='usb' model='none'/>
    <controller type='virtio-serial'/>
    <channel type='unix'>
      <source mode='bind'/>
      <target type='virtio' name='%s'/>
    </channel>
    <serial type='null'/>
    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
    <memballoon model='none'/>
  </devices>
</domain>
`, sysvm.Escape(name), MemoryMiB, sysvm.Escape(kernel), sysvm.Escape(initramfs), sysvm.KernelArgs, sysvm.ClockXML, account.Seclabel(), sysvm.Escape(office), convertrender.Port)
}

// VM is a running conversion VM: the connection to its port, welcomed.
type VM struct {
	Name string
	Conn *net.UnixConn
	m    *Manager
	// slot is its account, held until it is confirmed stopped.
	slot  int
	freed bool
}

// Start starts a conversion VM and connects to its port, until its Hello or
// ctx ends. Whatever fails, the VM started is destroyed before returning.
func (m *Manager) Start(ctx context.Context) (_ *VM, err error) {
	if err := sysvm.VerifyImage(m.kernel(), m.initramfs()); err != nil {
		return nil, err
	}
	var id [6]byte
	_, _ = rand.Read(id[:])
	name := NamePrefix + hex.EncodeToString(id[:])
	ctx, cancel := context.WithTimeout(ctx, BootTime)
	defer cancel()
	// The accounts of the VMs a previous agent left are known only once
	// those VMs are gone.
	if err := m.Cleanup(ctx); err != nil {
		return nil, err
	}
	slot, err := m.take()
	if err != nil {
		return nil, err
	}
	account := sysvm.ConvertAccount(slot)
	vm := &VM{Name: name, m: m, slot: slot}
	defer func() {
		if err != nil {
			vm.Stop()
		}
	}()
	if err := sysvm.Create(ctx, m.virsh, m.Prepare, account, DomainXML(name, m.kernel(), m.initramfs(), m.office(), account)); err != nil {
		return nil, err
	}
	definition, err := m.virsh(ctx, nil, "dumpxml", name)
	if err != nil {
		return nil, err
	}
	path, err := sysvm.ChannelPath(definition, convertrender.Port)
	if err != nil {
		return nil, err
	}
	dial := m.Dial
	if dial == nil {
		dial = func(ctx context.Context, path string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}
	}
	var conn net.Conn
	for {
		if conn, err = dial(ctx, path); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("conversion VM port: %w", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return nil, errors.New("conversion VM port: not a Unix socket")
	}
	vm.Conn = unix
	if err := hello(ctx, unix); err != nil {
		unix.Close()
		return nil, err
	}
	return vm, nil
}

// hello reads the Hello of the VM, strictly: its first message, a kernel
// release.
func hello(ctx context.Context, conn *net.UnixConn) error {
	deadline, _ := ctx.Deadline()
	_ = conn.SetReadDeadline(deadline)
	defer conn.SetReadDeadline(time.Time{})
	var m convertvmv1.VmMessage
	if err := frame.Read(conn, &m, convertrender.MaxFrame, nil); err != nil {
		return fmt.Errorf("conversion VM hello: %w", err)
	}
	if m.GetHello() == nil || !vpnvm.ValidKernel(m.GetHello().GetKernel()) {
		return errors.New("conversion VM hello: unexpected")
	}
	return nil
}

// Stop destroys the VM and waits for libvirt to confirm it is gone,
// trying again a few times: a VM that a document took over must not stay.
// Not confirmed, its account is never given again by this agent.
func (vm *VM) Stop() {
	if vm.Conn != nil {
		vm.Conn.Close()
	}
	for try := 0; try < 5; try++ {
		ctx, cancel := context.WithTimeout(context.Background(), sysvm.VirshTime)
		err := sysvm.Stop(ctx, vm.m.virsh, vm.Name)
		cancel()
		if err == nil {
			vm.free()
			return
		}
		log.Printf("convertvm: stop %s: %v", vm.Name, err)
		time.Sleep(time.Second << try)
	}
}

// Cleanup destroys the conversion VMs a previous osixia-atoll-agent left
// running, stopped in the middle of a send. Once done, it does nothing: the
// VMs that run are those of this agent.
func (m *Manager) Cleanup(ctx context.Context) error {
	unlock, err := m.cleanup.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if m.cleaned {
		return nil
	}
	out, err := m.virsh(ctx, nil, "list", "--name")
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range strings.Fields(string(out)) {
		if strings.HasPrefix(name, NamePrefix) {
			errs = append(errs, (&VM{Name: name, m: m}).stopOnce(ctx))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	m.cleaned = true
	return nil
}

func (vm *VM) stopOnce(ctx context.Context) error { return sysvm.Stop(ctx, vm.m.virsh, vm.Name) }
