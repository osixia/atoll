package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/devhardware"
	"github.com/osixia/atoll/agent/internal/holders"
	"github.com/osixia/atoll/agent/internal/logind"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/uevent"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The images of the system VMs, by function: empty when not installed.
type holderImages map[holders.Function]string

// protectionGroups are the groups of the contract.
var protectionGroups = map[agentv1.ProtectionGroup]holders.Group{
	agentv1.ProtectionGroup_PROTECTION_GROUP_NETWORK: holders.NetworkGroup,
	agentv1.ProtectionGroup_PROTECTION_GROUP_DEVICES: holders.DevicesGroup,
}

// abilities checks who can hold each function on this computer
// (ARCHITECTURE.md 11.6.5), from its own files, and keeps the result: a full
// check reads the module aliases once per card, about half a second. It is
// checked again when a change is asked, the session claimed, or a PCI
// device or a disk of the computer changes (follow).
type abilities struct {
	files  holders.ComputerFiles
	images holderImages
	// fixed tells, for each function that cannot change while osixia-atoll-agent
	// runs, why, in words for the person: it stays as osixia-atoll-agent started.
	fixed map[holders.Function]string
	// knownControllers are the USB controllers given at the start
	// (agent.env), checked again with those found: the controller of the
	// Bluetooth adapter is found only while the adapter shows.
	knownControllers string

	mu   sync.Mutex
	last map[holders.Function]holders.Abilities
	// checked is when the last check ended.
	checked time.Time
	// ready is closed once the first check ended.
	ready chan struct{}
	// stamps are the images checked, by directory (imageValid).
	stamps map[string]imageStamp
	// whole and relayed are the network cards found for the network VM.
	whole, relayed []string
	// controllers are the USB controllers found for the USB VM.
	controllerList []string
}

func newAbilities(images holderImages, fixed map[holders.Function]string, knownControllers string) *abilities {
	release, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	a := &abilities{files: holders.ComputerFiles{Root: "/", Release: strings.TrimSpace(string(release))}, images: images, fixed: fixed, knownControllers: knownControllers, ready: make(chan struct{})}
	// Not on the start of osixia-atoll-agent: until checked, nothing is possible.
	go func() {
		a.refresh()
		close(a.ready)
	}()
	go a.follow()
	return a
}

func (a *abilities) get(f holders.Function) holders.Abilities {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.last[f]
}

// refresh checks again.
func (a *abilities) refresh() {
	if a.files.Root == "" {
		return
	}
	start := time.Now()
	plan, err := devhardware.Discover("/sys", "/proc/self/mountinfo", "/proc/swaps", map[string]string{devhardware.Controllers: a.knownControllers}, nil)
	if err != nil {
		log.Printf("holders: hardware: %v", err)
	}
	list := func(key string) []string {
		if plan.Values == nil || plan.Values[key] == "" {
			return nil
		}
		return strings.Split(plan.Values[key], ",")
	}
	cards := append(list(devhardware.Cards), list(devhardware.Relay)...)
	controllers := list(devhardware.Controllers)
	if len(controllers) == 0 {
		controllers = a.controllers()
	}
	drivers := func(pcis []string) bool {
		for _, pci := range pcis {
			if ok, err := a.files.Driver(pci); err != nil || !ok {
				return false
			}
		}
		return true
	}
	iommu := a.files.IOMMU()
	// What is plugged where the computer keeps its sockets, when the USB
	// VM takes the others: the most telling reason of those with some.
	var kinds []string
	why := 0
	if len(controllers) > 0 {
		for pci, reason := range plan.Kept {
			if !devhardware.USBController("/sys", pci) {
				continue
			}
			plugged := devhardware.PluggedKinds("/sys", pci)
			for _, k := range plugged {
				if !slices.Contains(kinds, k) {
					kinds = append(kinds, k)
				}
			}
			if len(plugged) > 0 && (why == 0 || reason < why) {
				why = reason
			}
		}
		slices.Sort(kinds)
	}
	// Each image checked once per check, and its fingerprints computed again
	// only when its files changed: tens of megabytes each, over a second for
	// all of them at each check otherwise (measured on the development laptop).
	checked := map[holders.Function]bool{}
	image := func(f holders.Function) bool {
		ok, done := checked[f]
		if !done {
			ok = a.imageValid(a.images[f])
			checked[f] = ok
		}
		return ok
	}
	const noIOMMU = "Votre ordinateur ne permet pas de renforcer la protection : la protection de la mémoire de ses cartes est désactivée."
	last := map[holders.Function]holders.Abilities{
		holders.Network: {VM: iommu && image(holders.Network) && len(cards) > 0, Computer: a.files.NetworkManager() && drivers(cards)},
		holders.USB:     {VM: iommu && image(holders.USB) && len(controllers) > 0, Computer: drivers(controllers), Unprotected: kinds, UnprotectedWhy: why},
		// Its adapter reached through the USB VM, or driven directly.
		holders.Bluetooth: {VM: image(holders.Bluetooth), Computer: a.files.BlueZ() && (a.files.Module("hci_vhci") || a.files.Module("btusb"))},
	}
	for f, ab := range last {
		switch {
		case a.fixed[f] != "":
			ab = holders.Abilities{WhyNotVM: a.fixed[f]}
		case ab.VM:
		case !iommu && (f == holders.Network || f == holders.USB):
			ab.WhyNotVM = noIOMMU
		case !image(f):
			ab.WhyNotVM = "Cette protection n’est pas installée sur cet ordinateur."
		case f == holders.USB:
			ab.WhyNotVM = usbKept(plan.USBKept)
		default:
			ab.WhyNotVM = "Aucune carte de cet ordinateur ne peut lui être confiée."
		}
		last[f] = ab
	}
	a.mu.Lock()
	a.whole, a.relayed = list(devhardware.Cards), list(devhardware.Relay)
	a.checked = time.Now()
	// The controller of the Bluetooth adapter is found by its adapter, which
	// leaves its bus when blocked or held by the USB VM: the last one found
	// stays known while osixia-atoll-agent runs.
	if len(controllers) > 0 {
		a.controllerList = controllers
	}
	a.last = last
	a.mu.Unlock()
	log.Printf("holders: checked in %v", time.Since(start).Round(time.Millisecond))
}

// pendingApplier changes no function yet: their change while osixia-atoll-agent
// runs is written function by function (ARCHITECTURE.md 11.6.5).
type pendingApplier struct{}

var errNotYet = errors.New("Ce réglage n’est pas encore disponible.")

func (pendingApplier) Apply(context.Context, holders.Function, holders.Holder) error {
	return errNotYet
}

var functionNames = map[holders.Function]agentv1.HeldFunction{
	holders.Network:   agentv1.HeldFunction_HELD_FUNCTION_NETWORK,
	holders.USB:       agentv1.HeldFunction_HELD_FUNCTION_USB,
	holders.Bluetooth: agentv1.HeldFunction_HELD_FUNCTION_BLUETOOTH,
}

func heldFunction(f agentv1.HeldFunction) (holders.Function, bool) {
	for name, value := range functionNames {
		if value == f {
			return name, true
		}
	}
	return "", false
}

func holderValue(h holders.Holder) agentv1.Holder {
	switch h {
	case holders.Computer:
		return agentv1.Holder_HOLDER_COMPUTER
	case holders.VM:
		return agentv1.Holder_HOLDER_VM
	}
	return agentv1.Holder_HOLDER_UNSPECIFIED
}

func holdings(h *holders.Holders) []*agentv1.Holding {
	var list []*agentv1.Holding
	for _, s := range h.States() {
		item := &agentv1.Holding{Function: functionNames[s.Function], Holder: holderValue(s.Holder), VmPossible: s.Abilities.VM,
			ComputerPossible: s.Abilities.Computer, WhyNotVm: s.Abilities.WhyNotVM, Locked: s.Locked, Failure: s.Failure,
			UnprotectedKinds: s.Abilities.Unprotected, UnprotectedReason: unprotectedReason(s.Abilities.UnprotectedWhy)}
		if t := s.Trial; t != nil && !t.Until.IsZero() {
			item.TrialUntil, item.TrialFrom = t.Until.Unix(), holderValue(t.From)
		} else if t != nil {
			// Applied now, which may take a minute.
			item.Changing = true
		}
		// Waiting for its turn in a chain, it changes too.
		if s.Pending {
			item.Changing = true
		}
		list = append(list, item)
	}
	return list
}

// withHolders adds who holds each function to the local API, call: its
// actions, and its state in every response. osixia-atoll-agent decides; the
// interface proposes and passes on the confirmation of the person.
func withHolders(call func(context.Context, *agentv1.Request) *agentv1.Response, h *holders.Holders, checks *abilities, sessions *logind.Sessions, wake func(), left func(pid int32)) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var err error
		handled := true
		switch r.Action {
		case agentv1.Action_ACTION_HOLDER_CLAIM_SESSION:
			pid, ok := agentipc.PeerPID(ctx)
			if !ok {
				err = errors.New("Session introuvable.")
				break
			}
			checks.refresh()
			if claimErr := sessions.Claim(ctx, pid); claimErr != nil {
				log.Printf("holders: session of process %d not claimed: %v", pid, claimErr)
				err = errors.New("Session introuvable.")
			}
		case agentv1.Action_ACTION_HOLDER_TRY:
			g, ok := protectionGroups[r.ProtectionGroup]
			var to holders.Holder
			switch r.Holder {
			case agentv1.Holder_HOLDER_COMPUTER:
				to = holders.Computer
			case agentv1.Holder_HOLDER_VM:
				to = holders.VM
			default:
				ok = false
			}
			if !ok {
				err = holders.ErrUnknown
				break
			}
			// Checked again only if the last check is old: it takes over a
			// second, which each switch would wait for.
			checks.refreshOlder(time.Minute)
			// Checked at once; applied in the background, a VM taking up to
			// a minute to answer: the interface follows it in the holdings
			// of the next responses.
			var apply func(context.Context) error
			if apply, err = h.StartGroup(g, to); err == nil {
				go func() {
					if err := apply(context.WithoutCancel(ctx)); err != nil {
						log.Printf("holders: %s to %s: %v", g, to, err)
					}
					wake()
				}()
			}
		case agentv1.Action_ACTION_HOLDER_CONFIRM, agentv1.Action_ACTION_HOLDER_REVERT:
			f, ok := heldFunction(r.HeldFunction)
			if !ok {
				err = holders.ErrUnknown
				break
			}
			if r.Action == agentv1.Action_ACTION_HOLDER_CONFIRM {
				err = h.Confirm(f)
			} else {
				err = h.Revert(context.WithoutCancel(ctx), f)
			}
		case agentv1.Action_ACTION_HOLDER_GIVE_BACK:
			err = h.GiveBack(context.WithoutCancel(ctx))
		case agentv1.Action_ACTION_HOLDER_LEAVE_SESSION:
			// As the removal of the session by logind, only sooner: what goes
			// back to the computer is not kept, the next session applies the
			// choices confirmed again. Given back in the background, a VM
			// taking longer than the API waits: the interface follows the
			// holdings.
			pid, ok := agentipc.PeerPID(ctx)
			if !ok {
				err = errors.New("Session introuvable.")
				break
			}
			last, leaveErr := sessions.Leave(ctx, pid)
			if leaveErr != nil {
				log.Printf("holders: session of process %d not left: %v", pid, leaveErr)
				err = errors.New("Session introuvable.")
				break
			}
			if last {
				go func() {
					h.SetSession(context.WithoutCancel(ctx), false)
					wake()
				}()
				// The vault closes once the interface that said so is gone
				// (session_vault.go).
				if left != nil {
					left(pid)
				}
			}
		default:
			handled = false
		}
		if handled {
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		response := call(ctx, r)
		response.Holdings = holdings(h)
		response.SessionKnown = sessions.Known()
		if err != nil {
			response.Error = err.Error()
			if errors.Is(err, holders.ErrIncomplete) || errors.Is(err, holders.ErrBusy) {
				response.ErrorCode = agentv1.ErrorCode_ERROR_CODE_BUSY
			}
		}
		return response
	}
}

// expireTrials gives back a trial left unconfirmed, at its end; wake tells
// it a trial began.
func expireTrials(ctx context.Context, h *holders.Holders, wake <-chan struct{}) {
	for {
		var timer <-chan time.Time
		if until := h.Expire(ctx); !until.IsZero() {
			timer = time.After(time.Until(until))
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-timer:
		}
	}
}

// cards are the network cards the last check found for the network VM:
// given whole, and relayed by the computer.
func (a *abilities) cards() (whole, relayed []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.whole), slices.Clone(a.relayed)
}

// fixedHolders tells which functions cannot change while osixia-atoll-agent runs,
// and why. The USB VM does not, once it gives its network adapters to a
// network VM given at the start (usbAdapters): it got their sockets at its
// start. Without the VPN VM and the firewall VM, missing their image, the
// network VM, which leads to them, never runs.
func fixedHolders(usbAdapters, withoutTunnels bool) map[holders.Function]string {
	fixed := map[holders.Function]string{}
	if usbAdapters {
		fixed[holders.USB] = "Réglé au démarrage d’Osixia Atoll : se change après son redémarrage."
	}
	if withoutTunnels {
		fixed[holders.Network] = "Les réseaux privés ne sont pas installés sur cet ordinateur : le réseau ne peut pas être isolé."
	}
	return fixed
}

// controllers are the USB controllers the last check found for the USB VM.
func (a *abilities) controllers() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.controllerList)
}

// refreshOlder checks again if the last check is older than age.
func (a *abilities) refreshOlder(age time.Duration) {
	a.mu.Lock()
	old := time.Since(a.checked) > age
	a.mu.Unlock()
	if old {
		a.refresh()
	}
}

// sessionGrace is how long osixia-atoll-agent waits, started in an added session,
// for the Osixia Atoll session to be claimed before it gives the computer
// its functions back.
const sessionGrace = time.Minute

// usbFreed tells whether the computer, started with its USB promised to the
// USB VM, drives all of it again: never while the VM holds it, failing or
// not, nor while an Osixia Atoll session is open and the USB is to go there
// (ARCHITECTURE.md 11.6.1, « Défaillance »).
func usbFreed(open bool, holder holders.Holder, kept bool) bool {
	return holder != holders.VM && !(open && kept)
}

// imageStamp is what an image was found to be: its files as they were, and
// whether their fingerprints matched its manifest.
type imageStamp struct {
	files string
	valid bool
}

// imageValid tells whether the image in dir is complete and matches its
// manifest, computing the fingerprints again only when its files changed.
func (a *abilities) imageValid(dir string) bool {
	if dir == "" {
		return false
	}
	kernel, initramfs := filepath.Join(dir, "vmlinuz"), filepath.Join(dir, "initramfs.cpio")
	var stamp strings.Builder
	for _, p := range []string{kernel, initramfs, filepath.Join(dir, sysvm.Manifest)} {
		info, err := os.Stat(p)
		if err != nil {
			return false
		}
		fmt.Fprintf(&stamp, "%s %d %d;", p, info.Size(), info.ModTime().UnixNano())
	}
	a.mu.Lock()
	cached, found := a.stamps[dir]
	a.mu.Unlock()
	if found && cached.files == stamp.String() {
		return cached.valid
	}
	ok := sysvm.VerifyImage(kernel, initramfs) == nil
	a.mu.Lock()
	if a.stamps == nil {
		a.stamps = map[string]imageStamp{}
	}
	a.stamps[dir] = imageStamp{files: stamp.String(), valid: ok}
	a.mu.Unlock()
	return ok
}

// follow checks again when a PCI device or a disk of the computer comes, goes
// or changes driver: a USB or Thunderbolt controller found, a disk plugged
// behind one, a card given back. Otherwise a function the page Protection
// shows impossible stays so until the next session, even once possible.
// The events of a second are taken together: a controller given back brings
// its devices one after the other. Nothing is read between events.
func (a *abilities) follow() {
	if a.files.Root == "" {
		return
	}
	// usb too: what is plugged where the computer keeps its sockets.
	events, err := uevent.Watch("pci", "block", "usb")
	if err != nil {
		log.Printf("holders: hardware changes not followed: %v", err)
		return
	}
	for range events {
		time.Sleep(time.Second)
		select {
		case <-events:
		default:
		}
		// Each plugging has its own address on the computer: one missed in
		// between shows still.
		if changed := hostUSBEvent.Load(); changed != nil {
			(*changed)()
		}
		a.refresh()
	}
}

// unprotectedReason is why the computer keeps some USB sockets, for the
// interface.
func unprotectedReason(kind int) agentv1.UnprotectedReason {
	switch kind {
	case devhardware.USBDisk:
		return agentv1.UnprotectedReason_UNPROTECTED_REASON_DISK
	case devhardware.USBShared:
		return agentv1.UnprotectedReason_UNPROTECTED_REASON_HARDWARE
	case devhardware.USBInventory:
		return agentv1.UnprotectedReason_UNPROTECTED_REASON_CHECK
	}
	return agentv1.UnprotectedReason_UNPROTECTED_REASON_UNSPECIFIED
}

// usbKept tells the person why the USB VM cannot take the USB sockets of the
// computer, from why Discover kept its controllers.
func usbKept(kind int) string {
	switch kind {
	case devhardware.USBDisk:
		return "Cet ordinateur se sert d’un disque ou d’une carte mémoire qui y est branché."
	case devhardware.USBInventory:
		return "Les disques de cet ordinateur n’ont pas pu être vérifiés."
	}
	return "Les prises USB de cet ordinateur ne peuvent pas être séparées du reste de l’ordinateur."
}
