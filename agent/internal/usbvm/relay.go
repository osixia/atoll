package usbvm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/contracts/frame"
)

// relay is the socket of a device given to an environment, and the streams
// open through it.
type relay struct {
	environment string
	uid         int
	listener    net.Listener
	mu          sync.Mutex
	open        []io.Closer
	closed      bool
	// meter counts the images of a camera (ARCHITECTURE.md 10.7); nil for
	// any other device.
	meter *streamMeter
	// kind and serial are those of the device, for the audit line of its
	// taking back, once it may be gone.
	kind, serial string
}

// AttachToUID gives the device ref (agentipc.USBRef) of the VM, that one
// alone, to environment, an islet
// osixia-atoll-agent drives whose QEMU runs as uid, its own identity
// (ARCHITECTURE.md 11.1): osixia-atoll-agent opens its socket, where it only
// accepts the QEMU of that islet, and relays the usbredir protocol between
// them without reading it. A device given to another environment must leave
// it first.
func (m *Manager) AttachToUID(ref, environment string, uid int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	busID, err := m.same(ref)
	if err != nil {
		return err
	}
	// Each refusal is written in the audit journal, with its reason, as the
	// device given (ARCHITECTURE.md 13.2).
	refuse := func(reason string) { m.audit(busID, environment, mdmjournal.DeviceRefused, reason) }
	if m.IsletsLocked != nil && m.IsletsLocked() || !m.passes().Open {
		refuse(mdmjournal.ReasonLocked)
		return errClosed
	}
	// The Bluetooth adapter stays with the host, which holds the radio and the
	// pairings (ARCHITECTURE.md 10.4).
	if slices.ContainsFunc(m.devices, func(d *usbvmv1.Device) bool { return d.BusId == busID && IsBluetoothAdapter(d) }) {
		refuse(mdmjournal.ReasonReserved)
		return errors.New("L’adaptateur Bluetooth reste à l’ordinateur.")
	}
	// A network adapter would go past the firewall VM and the tunnels.
	if slices.ContainsFunc(m.devices, func(d *usbvmv1.Device) bool { return d.BusId == busID && IsNetworkAdapter(d) }) {
		refuse(mdmjournal.ReasonReserved)
		if slices.ContainsFunc(m.devices, func(d *usbvmv1.Device) bool { return d.BusId == busID && IsWiFiAdapter(d) }) {
			return errors.New("Les clés Wi-Fi USB ne sont pas prises en charge sur cet ordinateur.")
		}
		return errors.New("Ce périphérique donne accès à un réseau : il ne peut pas être utilisé dans un îlot.")
	}
	if m.lent(busID) {
		refuse(mdmjournal.ReasonBusy)
		return errors.New("Ce périphérique est utilisé par cet ordinateur. Arrêtez d’abord de l’utiliser.")
	}
	if m.keyHeld == busID {
		refuse(mdmjournal.ReasonReserved)
		return errors.New("Cette clé de sécurité sert à ouvrir votre espace : réessayez dans un instant.")
	}
	if slices.ContainsFunc(m.devices, func(d *usbvmv1.Device) bool { return d.BusId == busID && hostAudio(d) }) {
		refuse(mdmjournal.ReasonReserved)
		return errors.New("Ce périphérique audio reste à l’ordinateur. Utilisez les réglages du son et du microphone de l’îlot.")
	}
	if err := m.qemu(environment, uid); err != nil {
		log.Printf("usbvm: %s to %s: %v", busID, environment, err)
		refuse(mdmjournal.ReasonIsletStopped)
		return errors.New("Démarrez d’abord cet îlot.")
	}
	// The lock may have begun while QEMU was looked for: nothing is given
	// during it (ARCHITECTURE.md 11.1.3). The caller reads it again once
	// the islet has the device.
	if m.IsletsLocked != nil && m.IsletsLocked() || !m.passes().Open {
		refuse(mdmjournal.ReasonLocked)
		return errClosed
	}
	m.prune()
	if r := m.relays[busID]; r != nil {
		if r.environment != environment || r.uid != uid {
			refuse(mdmjournal.ReasonBusy)
			return errors.New("Ce périphérique est utilisé dans un autre îlot. Retirez-le d’abord.")
		}
		return nil
	}
	l, err := m.listenAtUID(m.Config.Sockets, busID+".sock", uid)
	if err != nil {
		log.Printf("usbvm: %s to %s: %v", busID, environment, err)
		refuse(mdmjournal.ReasonFailed)
		return errors.New("Le passage du périphérique a échoué.")
	}
	r := &relay{environment: environment, uid: uid, listener: l}
	for _, d := range m.devices {
		if d.BusId == busID {
			r.kind, r.serial = m.auditDevice(d)
		}
	}
	if slices.ContainsFunc(m.devices, func(d *usbvmv1.Device) bool { return d.BusId == busID && videoDevice(d) }) {
		r.meter = &streamMeter{changed: func() {
			if m.Changed != nil {
				go m.Changed()
			}
		}}
	}
	if m.relays == nil {
		m.relays = map[string]*relay{}
	}
	delete(m.writeAccess, busID)
	m.relays[busID] = r
	go m.accept(busID, r)
	log.Printf("usbvm: %s attached to %s", busID, environment)
	m.audit(busID, environment, mdmjournal.DeviceUsed, mdmjournal.ReasonPerson)
	return nil
}

// hostAudio keeps audio devices on the host's controlled audio path, even
// before ALSA has found their PCM devices. The microphone of a webcam is
// the explicit camera exception (ARCHITECTURE.md 10.4).
func hostAudio(d *usbvmv1.Device) bool {
	if videoDevice(d) {
		return false
	}
	return d.Playback || d.Capture || d.DeviceClass == 0x01 || slices.ContainsFunc(d.Interfaces, func(i *usbvmv1.Interface) bool { return i.Class == 0x01 })
}

// videoDevice tells a device with a video function, a webcam.
func videoDevice(d *usbvmv1.Device) bool {
	return d.DeviceClass == 0x0e || slices.ContainsFunc(d.Interfaces, func(i *usbvmv1.Interface) bool { return i.Class == 0x0e })
}

// Camera tells whether ref is a webcam that goes to the USB 2 controller of
// an islet (ARCHITECTURE.md 11.6.1): high speed or faster, the emulated USB 2
// controller having no companion for the slower ones, which stay on USB 3.
// Its class and speed come from the VM, as for the filtering by type: a lie
// only changes the controller it goes to.
func (m *Manager) Camera(ref string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	busID, err := m.same(ref)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(m.devices, func(d *usbvmv1.Device) bool {
		return d.BusId == busID && videoDevice(d) && d.SpeedKbps > fullSpeedKbps
	})
}

// fullSpeedKbps is the speed of USB 1.1 (12 Mbit/s), as the VM reports it.
const fullSpeedKbps = 12_000

// listenAt opens a socket for the session account.
func (m *Manager) listenAt(dir, name string) (net.Listener, error) {
	return m.listenAtUID(dir, name, m.sessionUID())
}

func (m *Manager) listenAtUID(dir, name string, uid int) (net.Listener, error) {
	path := filepath.Join(dir, name)
	// The umask of the service would close the directory to the session.
	if err := errors.Join(os.MkdirAll(dir, 0755), os.Chmod(dir, 0755)); err != nil {
		return nil, err
	}
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// Root may change the mode of the socket only while it owns it.
	if err := errors.Join(os.Chmod(path, 0600), os.Chown(path, uid, -1)); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Holder is the environment the device ref, or whichever is on a socket, is
// given to, empty for none.
func (m *Manager) Holder(ref string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	busID, ok := m.was(ref)
	if !ok {
		return ""
	}
	m.prune()
	if r := m.relays[busID]; r != nil {
		return r.environment
	}
	return ""
}

// Detach closes the socket of the device ref, or of whichever is on a
// socket, and its streams: the device
// goes back to the VM, taken back by osixia-atoll-agent (its rules, its
// access or its islet changed); DetachBecause for another reason.
func (m *Manager) Detach(ref string) { m.DetachBecause(ref, mdmjournal.ReasonRevoked) }

// DetachBecause is Detach for reason, one of mdmjournal, which the audit
// journal tells.
func (m *Manager) DetachBecause(ref, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if busID, ok := m.was(ref); ok {
		m.detachBecause(busID, reason)
	}
}

// detach is Detach of a device unplugged, or that declares now a function
// the computer keeps; the caller holds m.mu.
func (m *Manager) detach(busID string) { m.detachBecause(busID, mdmjournal.ReasonUnplugged) }

// detachBecause is DetachBecause; the caller holds m.mu.
func (m *Manager) detachBecause(busID, reason string) {
	r := m.relays[busID]
	if r == nil {
		return
	}
	delete(m.relays, busID)
	r.close()
	log.Printf("usbvm: %s detached", busID)
	mdmjournal.LogDevice(mdmjournal.DeviceDecision{Bus: devices.BusUSB, Kind: r.kind, Serial: r.serial, Target: r.environment,
		Decision: mdmjournal.DeviceRemoved, Reason: reason})
}

func (r *relay) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.listener.Close()
	if r.meter != nil {
		r.meter.stop()
	}
	for _, c := range r.open {
		c.Close()
	}
}

// track keeps the ends of a stream to close them with the relay; false once
// the relay is closed.
func (r *relay) track(ends ...io.Closer) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.open = append(r.open, ends...)
	return true
}

// untrack forgets the ends of a stream that ended.
func (r *relay) untrack(ends ...io.Closer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.open = slices.DeleteFunc(r.open, func(c io.Closer) bool { return slices.Contains(ends, c) })
}

// accept relays each connection of QEMU to a new stream to the VM: QEMU
// connects again when the VM starts anew.
func (m *Manager) accept(busID string, r *relay) {
	for {
		qemu, err := r.listener.Accept()
		if err != nil {
			return
		}
		if err := m.fromQEMU(qemu, r.environment, r.uid); err != nil {
			log.Printf("usbvm: %s: refused: %v", busID, err)
			qemu.Close()
			continue
		}
		vm, err := m.dial(busID, &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_Redirect{Redirect: &usbvmv1.Redirect{BusId: busID}}})
		if err != nil {
			log.Printf("usbvm: %s: %v", busID, err)
			qemu.Close()
			continue
		}
		if !r.track(qemu, vm) {
			qemu.Close()
			vm.Close()
			return
		}
		log.Printf("usbvm: %s: stream to %s opened", busID, r.environment)
		go func() {
			splice(qemu, vm, r.meter)
			r.untrack(qemu, vm)
			log.Printf("usbvm: %s: stream to %s closed", busID, r.environment)
		}()
	}
}

// dialVM opens a stream to the agent of the VM for request.
func dialVM(cid uint32, request *usbvmv1.HostRequest) (*os.File, error) {
	return dialVMContext(context.Background(), cid, request)
}

// dialWithin bounds the opening of a stream, its request written: a VM that
// does not read holds nobody.
const dialWithin = 10 * time.Second

func dialVMContext(ctx context.Context, cid uint32, request *usbvmv1.HostRequest) (*os.File, error) {
	return openStream(ctx, dialWithin, func(ctx context.Context) (*os.File, error) { return connectVM(ctx, cid) }, request)
}

// openStream connects, then writes request, within that time in all; the
// stream lasts past it.
func openStream(ctx context.Context, within time.Duration, connect func(context.Context) (*os.File, error), request *usbvmv1.HostRequest) (*os.File, error) {
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	vm, err := connect(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { vm.Close() })
	err = frame.Write(vm, request, MaxFile)
	if !stop() {
		err = ctx.Err()
	}
	if err != nil {
		vm.Close()
		return nil, err
	}
	return vm, nil
}

// connectVM opens a stream to the VM.
func connectVM(ctx context.Context, cid uint32) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cid == 0 {
		return nil, errors.New("USB VM not started")
	}
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	// Interrupt a pending connection without racing reuse of the descriptor.
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = unix.Shutdown(fd, unix.SHUT_RDWR); close(done) })
	err = unix.Connect(fd, &unix.SockaddrVM{CID: cid, Port: StreamPort})
	if !stop() {
		<-done
		err = ctx.Err()
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	// Non-blocking, the stream goes through the poller of Go: closing it
	// ends a read in progress.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "vsock"), nil
}

// splice copies a and b into each other until either ends, then closes both;
// meter, if any, counts what b sends to a.
func splice(a, b io.ReadWriteCloser, meter *streamMeter) {
	done := make(chan struct{}, 2)
	var from io.Reader = b
	if meter != nil {
		from = meteredReader{r: b, meter: meter}
	}
	go func() { _, _ = io.Copy(a, from); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
	a.Close()
	b.Close()
}

// DetachIslets takes back every device given to an islet: the vault the
// person must open first closed (IsletsLocked). The devices stay in the VM.
func (m *Manager) DetachIslets() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for busID := range m.relays {
		m.detachBecause(busID, mdmjournal.ReasonLocked)
	}
}

// detachAll closes the sockets of every device, when osixia-atoll-agent stops.
func (m *Manager) detachAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for busID := range m.relays {
		m.detachBecause(busID, mdmjournal.ReasonStopped)
	}
	for key, r := range m.audio {
		r.close()
		delete(m.audio, key)
	}
	m.releaseAdapters()
	m.syncNetwork(nil)
}

// fromQEMU checks that c comes from the QEMU of the VM of environment: a
// process of uid, the identity of that islet alone (ARCHITECTURE.md 11.1),
// which runs it.
func (m *Manager) fromQEMU(c net.Conn, environment string, uid int) error {
	unixConn, ok := c.(*net.UnixConn)
	if !ok {
		return errors.New("not a Unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) { cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return err
	}
	if credErr != nil {
		return credErr
	}
	if int(cred.Uid) != uid {
		return fmt.Errorf("account %d", cred.Uid)
	}
	if !m.check(int(cred.Pid), agentipc.EnvironmentDomain(environment)) {
		return fmt.Errorf("process %d is not the QEMU of %s", cred.Pid, environment)
	}
	return nil
}

// check tells whether the process pid runs the VM domain, by runs or m.runs.
func (m *Manager) check(pid int, domain string) bool {
	if m.runs != nil {
		return m.runs(pid, domain)
	}
	return runs(pid, domain)
}

// qemu tells whether the VM of environment runs: a process of the session
// runs it. The sandbox of the service hides /run/user, where libvirt writes
// the identifier of that process. The caller holds m.mu.
func (m *Manager) qemu(environment string, uid int) error {
	domain := agentipc.EnvironmentDomain(environment)
	if pid := m.qemuPIDs[environment]; pid > 0 {
		info, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid)))
		if err == nil && m.ownedQEMU(info, pid, domain, uid) {
			return nil
		}
		// A stopped/reused/unreadable process cannot supply an old success.
		delete(m.qemuPIDs, environment)
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		// A process may end between the listing and its reading.
		info, err := e.Info()
		if err != nil {
			continue
		}
		if m.ownedQEMU(info, pid, domain, uid) {
			if m.qemuPIDs == nil {
				m.qemuPIDs = map[string]int{}
			}
			m.qemuPIDs[environment] = pid
			return nil
		}
	}
	return fmt.Errorf("%s not running", domain)
}

// ownedQEMU uses metadata read for this call, then reads the command afresh.
func (m *Manager) ownedQEMU(info os.FileInfo, pid int, domain string, uid int) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid && m.check(pid, domain)
}

// prune takes back the devices whose environment no longer runs: its VM
// stopped, and they return to the USB VM. The caller holds m.mu.
func (m *Manager) prune() {
	// Several devices can belong to the same environment. Share its check
	// inside this pass only; the next pass validates the process again.
	running := map[string]bool{}
	for busID, r := range m.relays {
		alive, checked := running[r.environment]
		if !checked {
			alive = m.qemu(r.environment, r.uid) == nil
			running[r.environment] = alive
		}
		if !alive {
			m.detachBecause(busID, mdmjournal.ReasonIsletStopped)
		}
	}
}

// runs tells whether the process pid is a QEMU running the libvirt domain,
// as its command line names it: -name guest=domain,…
func runs(pid int, domain string) bool {
	cmdline, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return false
	}
	args := bytes.Split(bytes.TrimRight(cmdline, "\x00"), []byte{0})
	for i := 0; i+1 < len(args); i++ {
		if string(args[i]) == "-name" {
			name, _, _ := bytes.Cut(args[i+1], []byte(","))
			return string(name) == "guest="+domain
		}
	}
	return false
}
