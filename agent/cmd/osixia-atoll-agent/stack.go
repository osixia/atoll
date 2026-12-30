package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/agent/internal/btvm"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/holders"
	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// readyTime bounds how long a VM taking a function has to answer before the
// change goes back: a start from its image takes a few seconds.
const readyTime = 60 * time.Second

// running is a system VM that osixia-atoll-agent runs, until stop.
type running[M any] struct {
	vm   M
	stop context.CancelFunc
	done chan struct{}
}

// stack gives the network, the USB and the Bluetooth to their VM or to the
// computer while osixia-atoll-agent runs (ARCHITECTURE.md 11.6.5). The VPN VM
// and the firewall VM are never given back; the firewall VM runs from the
// start to the end, but in an added session, only while the Osixia Atoll
// session is open (wakeFirewall, sleepFirewall).
type stack struct {
	ctx     context.Context
	service *vpn.Service
	driver  *vpn.Linux
	trusted *envlist.List
	// clockSet is told that the clock of the computer was set; nil, nobody.
	clockSet func()
	// fw is the firewall VM, nil without its image; firewall, while it runs.
	fw *fwvm.Manager
	// The network VM (ARCHITECTURE.md 11.6.5): its image and settings, the
	// cards found on this computer (cards), and onNetwork, told each new VM,
	// nil once it goes, as the public name does.
	netImage string
	netStore string
	// rules are the decisions of the policy for the network VM, of the
	// moment (networkRules).
	rules func() netvm.Rules
	// bluetoothAllowed tells whether the policy leaves the Bluetooth on.
	bluetoothAllowed func() bool
	cards            func() (whole, relayed []string)
	onNetwork        func(*netvm.Manager)
	// hostMedium, hostDiagnose and hostAddress say, from the NetworkManager
	// of the computer (hostnm), how it is connected, what keeps a tunnel from
	// coming up and its address on its network, while it keeps its cards;
	// hostMediaChoice, that it has a NetworkManager to tell it.
	hostMedium, hostDiagnose, hostAddress func() string
	hostMediaChoice                       bool
	// The USB VM and the Bluetooth VM: their images and settings, the USB
	// controllers found (controllers), failed, which tells holders a VM that
	// keeps failing and whether the computer takes its function back, and
	// onBluetooth, told each new Bluetooth VM, nil once it goes.
	usbImage   string
	usbDevices string
	uid        int
	btImage    string
	btStore    string
	// btComputer: the computer held the Bluetooth in this session, given
	// back by bluetoothToComputer: the person may have turned it on or off
	// there, which the Bluetooth VM takes on.
	btComputer bool
	// iso: our ISO, whose computer never holds the Bluetooth and loads no
	// module once started (ARCHITECTURE.md 6.0.1, « Noyau durci »): no
	// hci_vhci there.
	iso bool
	// firstKeyboard and ownKeyboard are, on our ISO, those of each USB VM
	// started here (usbvm.Manager); nil, no exception.
	firstKeyboard, ownKeyboard func() bool

	controllers func() []string
	onBluetooth func(*btvm.Manager)
	// Wake the host watchers only after the new holders are visible.
	networkMoved, bluetoothMoved func()

	mu       sync.Mutex
	tunnel   *running[*vpnvm.Manager]
	firewall *running[*fwvm.Manager]
	network  *running[netLoop]
	usb      *running[*usbvm.Manager]
	bt       *running[*btvm.Manager]
	// now are the VMs of the moment, read without mu by every request of the
	// API, which a change of up to a minute must not hold: published at the
	// end of each change (publish).
	now struct {
		tunnel   atomic.Pointer[vpnvm.Manager]
		firewall atomic.Pointer[fwvm.Manager]
		network  atomic.Pointer[netvm.Manager]
		usb      atomic.Pointer[usbvm.Manager]
		bt       atomic.Pointer[btvm.Manager]
	}
}

// publish tells the requests the VMs of the moment. The caller holds mu, or
// is alone, at the start.
func (s *stack) publish() {
	s.now.tunnel.Store(nil)
	if s.tunnel != nil {
		s.now.tunnel.Store(s.tunnel.vm)
	}
	s.now.firewall.Store(nil)
	if s.firewall != nil {
		s.now.firewall.Store(s.firewall.vm)
	}
	var network *netvm.Manager
	if s.network != nil {
		network = s.network.vm.Manager
	}
	if s.now.network.Swap(network) != network && s.networkMoved != nil {
		s.networkMoved()
	}
	s.now.usb.Store(nil)
	if s.usb != nil {
		s.now.usb.Store(s.usb.vm)
	}
	var bluetooth *btvm.Manager
	if s.bt != nil {
		bluetooth = s.bt.vm
	}
	if s.now.bt.Swap(bluetooth) != bluetooth && s.bluetoothMoved != nil {
		s.bluetoothMoved()
	}
}

// Tunnel is the VPN VM running now, nil without one.
func (s *stack) Tunnel() *vpnvm.Manager { return s.now.tunnel.Load() }

// Firewall is the firewall VM running now, nil without one.
func (s *stack) Firewall() *fwvm.Manager { return s.now.firewall.Load() }

func start[M interface{ Run(context.Context) }](parent context.Context, vm M) *running[M] {
	ctx, stop := context.WithCancel(parent)
	r := &running[M]{vm: vm, stop: stop, done: make(chan struct{})}
	go func() { vm.Run(ctx); close(r.done) }()
	return r
}

// end stops the VM and waits for it to be destroyed.
func (r *running[M]) end() {
	r.stop()
	<-r.done
}

// wait waits for the VMs running to be destroyed, once the context of
// osixia-atoll-agent ended.
func (s *stack) wait() {
	s.mu.Lock()
	var done []chan struct{}
	if s.tunnel != nil {
		done = append(done, s.tunnel.done)
	}
	if s.firewall != nil {
		done = append(done, s.firewall.done)
	}
	if s.network != nil {
		done = append(done, s.network.done)
	}
	if s.usb != nil {
		done = append(done, s.usb.done)
	}
	if s.bt != nil {
		done = append(done, s.bt.done)
	}
	s.mu.Unlock()
	for _, d := range done {
		<-d
	}
}

// wait waits for ready, or readyTime.
func wait(ctx context.Context, ready func() bool) error {
	ctx, cancel := context.WithTimeout(ctx, readyTime)
	defer cancel()
	for !ready() {
		select {
		case <-ctx.Done():
			return errors.New("La protection n’a pas démarré à temps.")
		case <-time.After(250 * time.Millisecond):
		}
	}
	return nil
}

// late is what a VM not ready in time (err) makes of the change: on our ISO,
// holders.Failing, the VM keeping its function and starting again without
// end, the computer never taking it (ARCHITECTURE.md 11.6.5, « VM qui
// échoue »); in an added session, nil: the function goes back.
func (s *stack) late(err error) error {
	if !s.iso {
		return nil
	}
	return &holders.Failing{Err: err}
}

// Apply gives f to the holder to.
func (s *stack) Apply(ctx context.Context, f holders.Function, to holders.Holder) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publish()
	switch {
	case f == holders.Network && to == holders.VM:
		return s.networkToVM(ctx)
	case f == holders.Network:
		return s.networkToComputer(ctx)
	case f == holders.USB && to == holders.VM:
		return s.usbToVM(ctx)
	case f == holders.USB:
		err := s.usbToComputer(ctx)
		if err != nil {
			log.Printf("holders: USB back to the computer: %v", err)
		}
		return err
	case f == holders.Bluetooth && to == holders.VM:
		return s.bluetoothToVM(ctx)
	case f == holders.Bluetooth:
		return s.bluetoothToComputer(ctx)
	}
	return errNotYet
}

// wakeFirewall starts the firewall VM, in an added session, as the Osixia
// Atoll session opens, before the functions go to their VM
// (ARCHITECTURE.md 11.6.5). Closed until it applies the plan, as at any
// start of it.
func (s *stack) wakeFirewall(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publish()
	if s.fw == nil || s.firewall != nil {
		return
	}
	s.firewall = start(s.ctx, s.fw)
	if err := s.service.Reconfigure(ctx, func(context.Context) error {
		s.driver.Asleep = false
		return nil
	}); err != nil {
		log.Printf("firewall VM: awake: %v", err)
	}
	log.Print("firewall VM: started with the Osixia Atoll session")
}

// sleepFirewall stops the firewall VM, in an added session, once the
// Osixia Atoll session is closed and the network back with the computer:
// the islets left have no network, every tunnel is down. Kept running when
// the network VM still holds the cards, or the gate does not close.
func (s *stack) sleepFirewall(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.publish()
	if s.firewall == nil || s.network != nil {
		return
	}
	if err := s.service.Reconfigure(ctx, func(context.Context) error {
		s.driver.Asleep = true
		return nil
	}); err != nil {
		log.Printf("firewall VM: kept running: %v", err)
		return
	}
	s.firewall.end()
	s.firewall = nil
	log.Print("firewall VM: stopped with the Osixia Atoll session")
}

// netLoop runs the network VM as the others: until its context ends, then
// destroyed, its cards back to the computer.
type netLoop struct{ *netvm.Manager }

func (n netLoop) Run(ctx context.Context) { n.Loop(ctx) }

// Network is the network VM running now, nil without one.
func (s *stack) Network() *netvm.Manager { return s.now.network.Load() }

// networkToVM gives the cards to the network VM, behind the firewall VM and
// the VPN VM; the computer itself goes behind the firewall VM, as at a start
// with it (ARCHITECTURE.md 11.6.3).
func (s *stack) networkToVM(ctx context.Context) error {
	if s.network != nil {
		select {
		case <-s.network.done:
			if err := s.network.vm.Stop(ctx); err != nil {
				return err
			}
			s.network = nil
		default:
			return nil
		}
	}
	if s.fw != nil && s.firewall == nil {
		return holders.ErrClosed
	}
	if s.firewall == nil || s.tunnel == nil {
		return errors.New("Le réseau ne peut pas être isolé sans les réseaux privés, qui ne sont pas installés sur cet ordinateur.")
	}
	whole, relayed := s.cards()
	m, err := newNetVM(s.netImage, strings.Join(whole, ","), strings.Join(relayed, ","), s.netStore, s.rules())
	if err != nil {
		return err
	}
	if m == nil {
		return errors.New("Aucune carte réseau de cet ordinateur ne peut lui être confiée.")
	}
	// The network adapters of the USB VM need sockets it gets at its start
	// only: given then, they come back to this VM; otherwise, they stay
	// with the computer until osixia-atoll-agent starts again.
	if s.usb != nil && len(s.usb.vm.Config.NetworkSockets) > 0 && !m.Config.Rules.ForbidRelayed {
		m.Config.USB = true
		m.USBReady = s.usb.vm.SetNetworkReady
	}
	m.NetworkChanged = s.service.NetworkChanged
	if s.onNetwork != nil {
		s.onNetwork(m)
	}
	// Its links first, which the firewall VM joins its uplink to; started
	// then, it takes the cards from the computer.
	if err := m.Links(ctx); err != nil {
		netvm.RemoveLinks(context.WithoutCancel(ctx), nil)
		return err
	}
	r := start(s.ctx, netLoop{m})
	fw := s.firewall.vm
	err = s.service.Reconfigure(ctx, func(ctx context.Context) error {
		s.driver.NetworkVM = true
		s.driver.Medium, s.driver.Diagnose = m.Medium, m.Diagnosis
		s.driver.Upstream, s.driver.UplinkAddress = m.Upstream, m.UplinkAddress
		s.service.MediaChoice, s.service.HostBehind = true, true
		s.service.PresenceChoice = s.driver.PresenceChoice()
		fw.Config.UplinkTo = netvm.FirewallTap
		return fw.Links(ctx)
	})
	if err == nil {
		if err = wait(ctx, m.Running); err != nil {
			if failing := s.late(err); failing != nil {
				s.network = r
				log.Print("holders: the network VM does not answer: it keeps the cards and starts again")
				return failing
			}
		}
	}
	if err != nil {
		s.network = r
		if backErr := s.networkToComputer(context.WithoutCancel(ctx)); backErr != nil {
			log.Printf("holders: network back to the computer: %v", backErr)
		}
		return err
	}
	s.network = r
	log.Print("holders: the network VM holds the cards")
	return nil
}

// networkToComputer gives the cards back to the computer: the network VM
// stopped, libvirt gives them to their drivers, the cards relayed go back
// to the NetworkManager of the computer, the uplink of the firewall VM is
// routed by the computer again, and the computer leaves the firewall VM,
// going out by its cards, its uses of the tunnels kept for its next time
// behind.
func (s *stack) networkToComputer(ctx context.Context) error {
	if s.network == nil {
		return nil
	}
	fw := s.firewall.vm
	err := s.service.Reconfigure(ctx, func(ctx context.Context) error {
		s.network.end()
		if err := s.network.vm.Stop(ctx); err != nil {
			return err
		}
		s.driver.NetworkVM = false
		s.driver.Medium, s.driver.Diagnose = s.hostMedium, s.hostDiagnose
		s.driver.Upstream, s.driver.UplinkAddress = nil, s.hostAddress
		s.service.MediaChoice, s.service.HostBehind = s.hostMediaChoice, false
		s.service.PresenceChoice = s.driver.PresenceChoice()
		fw.Config.UplinkTo = ""
		if err := fw.Links(ctx); err != nil {
			return err
		}
		s.network = nil
		return nil
	})
	if s.network == nil && s.onNetwork != nil {
		s.onNetwork(nil)
	}
	if err != nil {
		return err
	}
	log.Print("holders: the computer holds the cards")
	return nil
}

// networkNames gives the public name to the network VM of the moment.
type networkNames struct{ s *stack }

func (n networkNames) SetHostname(hostname string) error {
	if m := n.s.Network(); m != nil {
		return m.SetHostname(hostname)
	}
	return nil
}

// USB is the USB VM running now, nil without one.
func (s *stack) USB() *usbvm.Manager { return s.now.usb.Load() }

// Bluetooth is the Bluetooth VM running now, nil without one.
func (s *stack) Bluetooth() *btvm.Manager { return s.now.bt.Load() }

// vhci loads the module of the virtual Bluetooth adapters of the computer,
// where the USB VM relays an adapter while the computer keeps the
// Bluetooth; absent, the adapter is not relayed, told by the USB VM.
func vhci(ctx context.Context) {
	if err := exec.CommandContext(ctx, "/usr/sbin/modprobe", "hci_vhci").Run(); err != nil {
		log.Printf("holders: hci_vhci: %v", err)
	}
}

// usbToVM gives the USB controllers to the USB VM. The computer loses its
// USB devices, its keyboards and mice too, while the VM starts; the VM then
// admits without a code those present, as at the start of osixia-atoll-agent, and
// gives them back to the computer: unless the person confirms, with them,
// everything comes back (holders). A VM that does not answer in time keeps
// them, starting again without end (holders.Failing): only a trial gives
// them back.
func (s *stack) usbToVM(ctx context.Context) error {
	if s.usb != nil {
		select {
		case <-s.usb.done:
			if err := s.usb.vm.Stop(ctx); err != nil {
				return err
			}
			s.usb = nil
		default:
			return nil
		}
	}
	m, err := newUSBVM(s.usbImage, s.usbDevices, strings.Join(s.controllers(), ","), s.uid)
	if err != nil {
		return err
	}
	if m == nil {
		return errors.New("Cette protection n’est pas installée sur cet ordinateur.")
	}
	if len(m.Config.Controllers) == 0 {
		return errors.New("Aucun contrôleur USB de cet ordinateur ne peut lui être confié.")
	}
	// The Bluetooth of the computer keeps its adapter through the VM.
	if !s.iso {
		vhci(ctx)
	}
	m.InputsMeanwhile = !s.iso
	m.FirstKeyboard, m.OwnKeyboard = s.firstKeyboard, s.ownKeyboard
	s.usb = start(s.ctx, m)
	if err := wait(ctx, func() bool { return m.DiagnosticState() == agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY }); err != nil {
		log.Print("holders: the USB VM does not answer: it starts again, the computer keeps only its keyboards and mice")
		return &holders.Failing{Err: err}
	}
	log.Print("holders: the USB VM holds the USB controllers")
	return nil
}

// usbToComputer gives the controllers back to the computer for all its
// devices after libvirt confirms that the VM has stopped.
func (s *stack) usbToComputer(ctx context.Context) error {
	if s.usb == nil {
		return nil
	}
	if s.bt != nil {
		return errors.New("the Bluetooth VM still needs the USB VM")
	}
	s.usb.end()
	if err := s.usb.vm.Stop(ctx); err != nil {
		return fmt.Errorf("USB controllers not returned: %w", err)
	}
	after, err := s.usb.vm.Release()
	if err != nil {
		return fmt.Errorf("USB admission not restored: %w", err)
	}
	s.usb = nil
	// The devices found again meanwhile are authorized in the background:
	// the confirmation shows at once, with the keyboard back.
	go after(s.ctx)
	log.Print("holders: the computer holds the USB controllers")
	return nil
}

// bluetoothToVM gives the adapter the USB VM holds to the Bluetooth VM,
// BlueZ of the computer no longer driving it. The devices paired by the
// computer are to pair again in the VM, which keeps its own keys.
func (s *stack) bluetoothToVM(ctx context.Context) error {
	if s.bt != nil {
		select {
		case <-s.bt.done:
			if err := sysvm.Stop(ctx, s.bt.vm.Virsh, s.bt.vm.Config.Name); err != nil {
				return err
			}
			s.bt = nil
		default:
			return nil
		}
	}
	if s.usb == nil {
		return errors.New("the Bluetooth VM needs the USB VM")
	}
	bt := btVM(s.btImage, s.btStore, s.uid)
	if bt == nil {
		return errors.New("Cette protection n’est pas installée sur cet ordinateur.")
	}
	bt.SetForbidden(!s.bluetoothAllowed())
	// On or off as the person left it on the computer, when the computer
	// held it in this session, or the first time, nothing kept yet;
	// otherwise as the VM kept it (btvm.Store): taken again at a restart of
	// osixia-atoll-agent, the radio of the computer, unblocked below while the VM
	// held it, would turn the Bluetooth on again. The radio itself
	// unblocked, which on some computers powers the adapter: the VM powers
	// it on or off itself.
	if _, err := os.Stat(s.btStore); s.btComputer || s.btStore == "" || errors.Is(err, os.ErrNotExist) {
		if err := bt.SetEnabled(!bluetoothBlocked()); err != nil {
			log.Printf("holders: Bluetooth state: %v", err)
		}
	}
	s.btComputer = false
	rfkillBluetooth(false)
	if s.onBluetooth != nil {
		s.onBluetooth(bt)
	}
	r := start(s.ctx, bt)
	usb := s.usb.vm
	usb.SetBluetoothVM(bt)
	// Turned off, or without an adapter, it does not run: nothing to wait
	// for.
	if err := wait(ctx, func() bool { st := bt.State(); return !st.Enabled || !st.Adapter || st.Ready }); err != nil {
		if failing := s.late(err); failing != nil {
			s.bt = r
			log.Print("holders: the Bluetooth VM does not answer: it keeps the Bluetooth and starts again")
			return failing
		}
		usb.SetBluetoothVM(nil)
		r.end()
		if s.onBluetooth != nil {
			s.onBluetooth(nil)
		}
		return err
	}
	s.bt = r
	log.Print("holders: the Bluetooth VM holds the Bluetooth")
	return nil
}

// bluetoothToComputer gives the adapter back to BlueZ of the computer,
// through the USB VM while it holds the controllers.
func (s *stack) bluetoothToComputer(ctx context.Context) error {
	if s.bt == nil {
		return nil
	}
	// On or off on the computer as it was in the VM.
	on := s.bt.vm.State().Enabled
	vhci(ctx)
	if s.usb != nil {
		s.usb.vm.SetBluetoothVM(nil)
	}
	s.bt.end()
	if err := sysvm.Stop(ctx, s.bt.vm.Virsh, s.bt.vm.Config.Name); err != nil {
		return err
	}
	s.bt = nil
	s.btComputer = true
	rfkillBluetooth(!on)
	if s.onBluetooth != nil {
		s.onBluetooth(nil)
	}
	log.Print("holders: the computer holds the Bluetooth")
	return nil
}

// bluetoothNames gives the public name to the Bluetooth VM of the moment.
type bluetoothNames struct{ s *stack }

func (b bluetoothNames) Set(name string) {
	if bt := b.s.Bluetooth(); bt != nil {
		bt.Set(name)
	}
}

// rfkill events (linux/rfkill.h): idx, type, op, soft, hard.
const (
	rfkillBluetoothType = 2
	rfkillChangeAll     = 3
)

// rfkillBluetooth blocks or unblocks every Bluetooth radio of the computer,
// so that the Bluetooth stays on or off as the person left it when it
// changes side: some computers cut the power of a blocked adapter, which
// then leaves its USB bus.
func rfkillBluetooth(block bool) {
	f, err := os.OpenFile("/dev/rfkill", os.O_WRONLY, 0)
	if err != nil {
		log.Printf("holders: rfkill: %v", err)
		return
	}
	defer f.Close()
	soft := byte(0)
	if block {
		soft = 1
	}
	if _, err := f.Write([]byte{0, 0, 0, 0, rfkillBluetoothType, rfkillChangeAll, soft, 0}); err != nil {
		log.Printf("holders: rfkill: %v", err)
	}
}

// bluetoothBlocked tells whether a Bluetooth radio of the computer is
// blocked by software, as when the person turned the Bluetooth off.
func bluetoothBlocked() bool {
	entries, _ := filepath.Glob("/sys/class/rfkill/rfkill*")
	for _, e := range entries {
		kind, _ := os.ReadFile(filepath.Join(e, "type"))
		soft, _ := os.ReadFile(filepath.Join(e, "soft"))
		if strings.TrimSpace(string(kind)) == "bluetooth" && strings.TrimSpace(string(soft)) == "1" {
			return true
		}
	}
	return false
}
