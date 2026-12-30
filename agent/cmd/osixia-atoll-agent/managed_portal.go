package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The captive portal VM, piloted by osixia-atoll-agent in qemu:///system
// (ARCHITECTURE.md 9.4): a browser alone, under an account of its own, on
// its image installed with those of the system VMs (scripts/build-portalvm.sh).
// The kernel and the initramfs are checked against their manifest before
// each start, and the VM checks its disk, read-only, by dm-verity. A disk of
// its own, empty for the VM, only holds the snapshot taken with the browser
// started, restored at each opening. The agent chooses the address, that of
// the test of the policy; the interface only opens and closes the page.
const (
	portalAccount  = "osixia-atoll-portal"
	portalImageDir = "/run/osixia-atoll/vm/portalvm"
	portalStore    = "/var/lib/osixia-atoll/portal"
	portalRuntime  = "/run/osixia-atoll/portal"
	// portalState is the disk of the snapshot, the only one of the VM that
	// QEMU may write.
	portalState = portalStore + "/state.qcow2"
	// The files of the image: portalSystem is an EROFS of the browser and its
	// dm-verity hash tree, found by the VM by the serial of its disk.
	portalKernel    = portalImageDir + "/vmlinuz"
	portalInitramfs = portalImageDir + "/initramfs.cpio"
	portalSystem    = portalImageDir + "/system.erofs"
	// portalBuild bounds the first start, until the browser is idle.
	portalBuild = 5 * time.Minute
	// portalVars is the size of the fw_cfg entry the VM reads, that of its
	// snapshot, never changing.
	portalVars = 4096
)

var portalDomain = agentipc.EnvironmentDomain("portal")

type portalVM struct {
	mu         sync.Mutex
	sessionUID uint32
	display    *isletPilotDisplay
	open       bool
	// Each opening has its own lifetime. Late replies and expiry of the
	// previous one must never close a new page.
	watch    atomic.Pointer[portalWatch]
	probe    atomic.Uint64
	detected func() bool
	network  func() netvm.PortalNetwork
	// pending tells that the network was told a new configuration and
	// has not confirmed the portal for it yet: the page stays open,
	// closing at the answer if the portal is gone. Nil: never.
	pending func() bool
	check   func(context.Context)
	// locked tells that the computer is locked: nothing opens.
	locked   func() bool
	refused  func() bool
	setPages func(context.Context, bool) error
	// setBy is who keeps the page from opening (policy.SetBy of
	// portalPages); nil: the administrator.
	setBy func() string
	// applied is the policy of the person of the session, whose delay
	// bounds the page (portalMinutes); without a person, nothing opens
	// (locked) and it is the default.
	applied func() policy.Policy
	// budget checks the memory before the page opens (ARCHITECTURE.md
	// 11.1.1); none in tests.
	budget *memoryBudget
}

// account is the identity of the QEMU of the portal, never root nor the
// session.
func (p *portalVM) account() (uid, gid int, err error) {
	a, err := user.Lookup(portalAccount)
	if err != nil {
		return 0, 0, err
	}
	uid, err = strconv.Atoi(a.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err = strconv.Atoi(a.Gid)
	if err != nil || uid <= 0 || gid <= 0 || uint32(uid) == p.sessionUID {
		return 0, 0, errors.New("invalid portal account")
	}
	return uid, gid, nil
}

// portalInstalled is the fingerprint of the image installed, its disk
// included, nil when one of its files is missing.
func portalInstalled() []byte {
	for _, f := range []string{portalKernel, portalInitramfs, portalSystem} {
		if _, err := os.Stat(f); err != nil {
			return nil
		}
	}
	sums, err := os.ReadFile(filepath.Join(portalImageDir, sysvm.Manifest))
	if err != nil {
		return nil
	}
	return sums
}

// address checks the address of the test of the policy before it goes to
// the VM, one line of its variables: plain HTTP, bounded, nothing else.
func portalAddress(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" || len(raw) > 512 || strings.ContainsAny(raw, "\n\r\x00") {
		return "", errors.New("invalid portal address")
	}
	return raw, nil
}

// portalOpening is the entry of an opening: a number of its own, then one
// line name=value each, then new lines up to its size
// (vars.go of cmd/osixia-atoll-portalvm-agent).
func portalOpening(number string, vars [][2]string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(number + "\n")
	for _, v := range vars {
		if v[0] == "" || strings.ContainsAny(v[0], "=\n") || strings.ContainsAny(v[1], "\n\r") {
			return nil, errors.New("invalid portal variable")
		}
		b.WriteString(v[0] + "=" + v[1] + "\n")
	}
	if b.Len() > portalVars {
		return nil, errors.New("portal variables too long")
	}
	b.Write(bytes.Repeat([]byte("\n"), portalVars-b.Len()))
	return b.Bytes(), nil
}

// portalMemoryMiB is the memory of the portal.
const portalMemoryMiB = 2048

func portalDefinition(uid, gid int) string {
	return fmt.Sprintf(`<domain type='kvm'>
  <name>%s</name>
  <title>Osixia Atoll · Portail captif</title>
  <memory unit='MiB'>%d</memory>
  <vcpu>2</vcpu>
  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <kernel>%s</kernel>
    <initrd>%s</initrd>
    <cmdline>%s</cmdline>
  </os>
  <features><acpi/><apic/></features>
  <cpu mode='host-passthrough'><feature policy='disable' name='vmx'/><feature policy='disable' name='svm'/></cpu>
  %s
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>destroy</on_reboot>
  <on_crash>destroy</on_crash>
  <seclabel type='static' model='dac' relabel='yes'><label>+%d:+%d</label></seclabel>
  <sysinfo type='fwcfg'>
    <entry name='opt/net.osixia.atoll/vars' file='%s'/>
  </sysinfo>
  <devices>
    <disk type='file' device='disk' snapshot='no'>
      <driver name='qemu' type='raw'/>
      <source file='%s'><seclabel model='dac' relabel='no'/></source>
      <target dev='vda' bus='virtio'/>
      <readonly/>
      <serial>atoll-system</serial>
    </disk>
    <disk type='file' device='disk' snapshot='internal'>
      <driver name='qemu' type='qcow2' cache='none' discard='unmap'/>
      <source file='%s'><seclabel model='dac' relabel='no'/></source>
      <target dev='vdb' bus='virtio'/>
      <serial>atoll-state</serial>
    </disk>
    <controller type='usb' model='none'/>
    <interface type='ethernet'>
      <target dev='%s' managed='no'/>
      <model type='virtio'/>
    </interface>
    <graphics type='spice'>
      <listen type='socket'/>
      <image compression='off'/>
      <streaming mode='off'/>
      <clipboard copypaste='no'/>
      <filetransfer enable='no'/>
    </graphics>
    <video>
      <model type='virtio' heads='1' primary='yes'><resolution x='1280' y='800'/></model>
    </video>
    <input type='keyboard' bus='virtio'/>
    <input type='tablet' bus='virtio'/>
    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
    <memballoon model='none'/>
    <serial type='pty'><log file='%s' append='off'/></serial>
  </devices>
</domain>
`, portalDomain, portalMemoryMiB, portalKernel, portalInitramfs, sysvm.KernelArgs, sysvm.ClockXML, uid, gid, filepath.Join(portalRuntime, "vars"), portalSystem, portalState,
		fwvm.PortalTap, filepath.Join(portalStore, "console.log"))
}

// writeVars gives the VM the variables of an opening.
func portalWriteVars(vars [][2]string) error {
	entry, err := portalOpening(strconv.FormatInt(time.Now().UnixNano(), 10), vars)
	if err != nil {
		return err
	}
	if err := rootDirectory(portalRuntime); err != nil {
		return err
	}
	path := filepath.Join(portalRuntime, "vars")
	temporary := path + ".new"
	if err := os.WriteFile(temporary, entry, 0o644); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

// built makes the VM and its snapshot when there are none, or when the
// image installed changed. The kernel and the initramfs are checked each
// time: they start the VM, and QEMU opens them again to restore it.
func (p *portalVM) built(ctx context.Context) error {
	image := portalInstalled()
	if image == nil {
		return errors.New("no portal image")
	}
	if err := sysvm.VerifyImage(portalKernel, portalInitramfs); err != nil {
		return err
	}
	uid, gid, err := p.account()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(portalStore, 0o711); err != nil {
		return err
	}
	if err := os.Chmod(portalStore, 0o711); err != nil {
		return err
	}
	stamp := filepath.Join(portalStore, "image")
	if kept, err := os.ReadFile(stamp); err == nil && bytes.Equal(kept, image) {
		if out, err := sysvm.Virsh(ctx, nil, "snapshot-list", portalDomain, "--name"); err == nil && hasLine(out, "ready") {
			return nil
		}
	}
	_, _ = sysvm.Virsh(ctx, nil, "destroy", portalDomain)
	_, _ = sysvm.Virsh(ctx, nil, "undefine", portalDomain, "--snapshots-metadata")
	_ = os.Remove(stamp)
	_ = os.Remove(portalState)
	cmd := exec.CommandContext(ctx, "/usr/bin/qemu-img", "create", "-q", "-f", "qcow2", portalState, "1M")
	cmd.Env, cmd.Dir = []string{"LC_ALL=C"}, "/"
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("disk of the snapshot: %w: %.200s", err, out)
	}
	console := filepath.Join(portalStore, "console.log")
	for _, f := range []string{portalState, console} {
		file, err := os.OpenFile(f, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return err
		}
		err = errors.Join(file.Chmod(0o600), file.Chown(uid, gid), file.Close())
		if err != nil {
			return err
		}
	}
	if _, err := sysvm.Virsh(ctx, []byte(portalDefinition(uid, gid)), "define", "/dev/stdin"); err != nil {
		return err
	}
	if err := portalWriteVars([][2]string{{"profile", "portal"}}); err != nil {
		return err
	}
	if err := os.Truncate(console, 0); err != nil {
		return err
	}
	if _, err := sysvm.Virsh(ctx, nil, "start", portalDomain); err != nil {
		return err
	}
	// Once, the first time: the browser tells on the console when it is
	// idle, the moment of the snapshot every opening restores.
	wait, cancel := context.WithTimeout(ctx, portalBuild)
	defer cancel()
	for {
		b, _ := os.ReadFile(console)
		if bytes.Contains(b, []byte("osixia-atoll-browser-ready: idle")) {
			break
		}
		select {
		case <-wait.Done():
			return errors.New("the portal VM did not get ready")
		case <-time.After(time.Second):
		}
	}
	if _, err := sysvm.Virsh(ctx, nil, "snapshot-create-as", portalDomain, "ready", "Browser started"); err != nil {
		return err
	}
	_, _ = sysvm.Virsh(ctx, nil, "destroy", portalDomain)
	return os.WriteFile(stamp, image, 0o600)
}

// errPortalForbidden refuses the page the policy keeps from opening.
var errPortalForbidden = errors.New("La page de connexion est interdite par l’administrateur.")

// refusal is errPortalForbidden, said by who decided it (ARCHITECTURE.md 8.2).
func (p *portalVM) refusal() error {
	by := policy.SetByAdministrator
	if p.setBy != nil {
		by = p.setBy()
		if by == "" {
			return errors.New("Les pages de connexion sont désactivées dans vos réglages réseau.")
		}
	}
	return lockedRefusal(errPortalForbidden, by, "La page de connexion est interdite")
}

// openPage restores the snapshot on address, and gives its display to the
// session. The policy limits the lifetime of the restored page.
func (p *portalVM) openPage(ctx context.Context, address string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.locked != nil && p.locked() {
		return errLockedPortal
	}
	if p.refused() {
		return p.refusal()
	}
	if !p.detected() {
		return errNoPortal
	}
	if p.open {
		return nil
	}
	if p.display == nil {
		return errors.New("L’affichage de la page de connexion a échoué.")
	}
	address, err := portalAddress(address)
	if err != nil {
		return agentipc.Explain("portal", "La page de connexion n’a pas pu s’ouvrir.", err)
	}
	defer func() {
		if !p.open {
			p.closeLocked("failed")
		}
	}()
	// Its memory is counted before it starts, to build its snapshot or
	// from it, until it runs.
	if p.budget != nil {
		release, err := p.budget.admit(ctx, portalDomain, portalMemoryMiB, errMemoryPortal)
		if err != nil {
			return err
		}
		defer release()
	}
	if err := p.built(ctx); err != nil {
		log.Printf("portal: %v", err)
		return errors.New("La page de connexion n’a pas pu s’ouvrir.")
	}
	if p.refused() {
		return p.refusal()
	}
	_, _ = sysvm.Virsh(ctx, nil, "destroy", portalDomain)
	if err := portalWriteVars([][2]string{{"profile", "portal"}, {"start_url", address}}); err != nil {
		log.Printf("portal: %v", err)
		return errors.New("La page de connexion n’a pas pu s’ouvrir.")
	}
	if _, err := sysvm.Virsh(ctx, nil, "snapshot-revert", portalDomain, "ready", "--running"); err != nil {
		log.Printf("portal: snapshot-revert: %v", err)
		return errors.New("La page de connexion n’a pas pu s’ouvrir.")
	}
	uri, err := sysvm.Virsh(ctx, nil, "domdisplay", portalDomain, "--type", "spice")
	path := systemDisplayPath(string(uri), "-osixia-atoll-portal")
	if err != nil || path == "" {
		return errors.New("L’affichage de la page de connexion a échoué.")
	}
	if p.refused() {
		return p.refusal()
	}
	// Snapshot preparation can outlast the connection or a lock.
	if p.locked != nil && p.locked() {
		return errLockedPortal
	}
	if !p.detected() {
		return errNoPortal
	}
	p.display.setPath(path)
	p.display.setEnabled(true)
	p.open = true
	p.startWatch()
	return nil
}

// close stops the VM: what the page left goes with its memory, and the next
// restore puts its one writable disk back as it was.
func (p *portalVM) close(result string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closeLocked(result)
}

func (p *portalVM) closeIfRefused() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.open && p.refused() {
		p.closeLocked("forbidden")
	}
}

func (p *portalVM) closeLocked(result string) {
	w := p.watch.Swap(nil)
	if w != nil {
		w.mu.Lock()
		w.timer.Stop()
		w.cancel()
		w.mu.Unlock()
	}
	if p.display != nil {
		p.display.setEnabled(false)
	}
	p.open = false
	if w != nil {
		// Record the end now, but don't wait for the journal to stop the VM.
		defer log.Print(p.sessionRecord(w, result))
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	// Stopped unless libvirt says it is off: a state it cannot give, as
	// when the VM was never defined, still tries.
	state, err := readPilotIsletState(ctx, func(ctx context.Context, action string) ([]byte, error) {
		return sysvm.Virsh(ctx, nil, action, portalDomain, "--state", "--raw")
	})
	if err != nil || state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
		if _, destroyErr := sysvm.Virsh(ctx, nil, "destroy", portalDomain); destroyErr != nil && err == nil {
			log.Printf("portal: destroy: %v", destroyErr)
		}
	}
}

// hasLine tells whether out, one value a line, holds exactly value.
func hasLine(out []byte, value string) bool {
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.TrimSpace(line) == value {
			return true
		}
	}
	return false
}

func (p *portalVM) isOpen() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.open
}

// listen opens the session-facing display of the portal, its socket the
// session group's.
func (p *portalVM) listen(gid int, admitted func() bool) (func(), error) {
	uid, _, err := p.account()
	if err != nil {
		return func() {}, err
	}
	p.display = &isletPilotDisplay{sessionUID: p.sessionUID, hypervisorUID: uint32(uid), connections: map[net.Conn]net.Conn{}}
	p.display.allow = func() bool { return admitted() && !p.refused() && (p.locked == nil || !p.locked()) }
	if err := rootDirectory(portalRuntime); err != nil {
		return func() {}, err
	}
	path := agentipc.PortalDisplaySocket
	if info, err := os.Lstat(path); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 || info.Mode()&os.ModeSocket == 0 {
			return func() {}, errors.New("unsafe portal display socket")
		}
		_ = os.Remove(path)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return func() {}, err
	}
	if err := errors.Join(os.Chmod(path, 0o660), os.Chown(path, 0, gid)); err != nil {
		_ = listener.Close()
		return func() {}, err
	}
	go p.display.serve(listener)
	return func() { _ = listener.Close() }, nil
}

// withPortal answers the actions of the portal; the address, the refusal
// of the policy and the tap come from the state of the agent, as the
// interface reads it.
func withPortal(call func(context.Context, *agentv1.Request) *agentv1.Response, p *portalVM, admitted func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		switch r.Action {
		case agentv1.Action_ACTION_SNAPSHOT:
			response := call(ctx, r)
			if p.watch.Load() != nil {
				response.PortalProbe = p.probe.Load()
			}
			return response
		case agentv1.Action_ACTION_SET_PORTAL_PAGES, agentv1.Action_ACTION_PORTAL_STATE, agentv1.Action_ACTION_PORTAL_OPEN, agentv1.Action_ACTION_PORTAL_CLOSE, agentv1.Action_ACTION_PORTAL_CHECK:
		default:
			return call(ctx, r)
		}
		if !admitted() {
			return &agentv1.Response{Error: "Ouvrez d’abord votre session."}
		}
		if r.Action == agentv1.Action_ACTION_SET_PORTAL_PAGES {
			if p.setPages == nil {
				return &agentv1.Response{Error: "Réglage indisponible."}
			}
			err := p.setPages(ctx, r.Enabled)
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			}
			return response
		}
		if r.Action == agentv1.Action_ACTION_PORTAL_CLOSE {
			p.close("closed")
			return &agentv1.Response{}
		}
		if r.Action == agentv1.Action_ACTION_PORTAL_CHECK {
			p.checkNow()
			return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
		}
		now := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		_, _, account := p.account()
		ready := now.GetPortalUrl() != "" && !now.GetPortalRefused() && now.GetEnvironmentTaps()[vpn.PortalEnvironment] == fwvm.PortalTap &&
			portalInstalled() != nil && account == nil
		if r.Action == agentv1.Action_ACTION_PORTAL_STATE {
			return &agentv1.Response{PortalReady: ready, PortalOpen: p.isOpen()}
		}
		if !ready {
			return &agentv1.Response{Error: "La page de connexion ne peut pas s’ouvrir sur cet ordinateur."}
		}
		if err := p.openPage(ctx, now.GetPortalUrl()); err != nil {
			return &agentv1.Response{Error: err.Error()}
		}
		return &agentv1.Response{PortalReady: true, PortalOpen: true}
	}
}
