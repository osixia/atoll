package main

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"

	"github.com/osixia/atoll/agent/internal/btvm"
	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/retained"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The keyboards and mice retained (ARCHITECTURE.md 2.1, « Claviers et
// souris retenus, et l’écran de connexion »), told by the USB and Bluetooth
// VMs, and what passes from the USB VM (usbPassing), set in main before
// they run: nothing until then.
var (
	usbUsed      = func(identity, name string, keyboard bool) {}
	usbBootAdmit = func(identity string) bool { return false }
	usbLockAdmit = func(identity string) bool { return false }
	btUsed       = func(address, name string, keyboard bool) {}
	usbPasses    = func() usbvm.Passing { return usbvm.Passing{} }
)

// claimFirstKeyboard reserves the exception for the first agent of this
// boot. The service keeps its root-owned directory under /run across
// restarts. One marker covers all accounts, even before a person is chosen.
func claimFirstKeyboard(dir string) bool {
	f, err := os.OpenFile(filepath.Join(dir, "first-keyboard"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if !errors.Is(err, os.ErrExist) {
			log.Printf("first keyboard: automatic admission disabled: %v", err)
		}
		return false
	}
	if err := f.Close(); err != nil {
		log.Printf("first keyboard: automatic admission disabled: %v", err)
		return false
	}
	return true
}

// retaining sets what the VMs tell: a keyboard or a mouse used once the
// space of the person is open is retained for them, a Bluetooth one only
// where their policy allows the Bluetooth; at the start, a keyboard passes
// at once when retained. The USB manager handles the first keyboard separately.
//
// Before any space opens, the Bluetooth VM runs only for one retained by
// Bluetooth (bluetoothBefore); bluetooth tells whether the configuration of
// the computer lets it in before the opening: forbidden, none is retained,
// and those retained before wake nothing.
func retaining(store *retained.Store, person func() string, open func() bool, bluetooth func() bool) {
	retain := func(kind retained.Kind, id, name string, keyboard bool) {
		p := person()
		if p == "" || !open() || kind == retained.Bluetooth && !bluetooth() {
			return
		}
		if err := store.Retain(kind, id, name, keyboard, p); err != nil {
			log.Printf("retained: %v", err)
		}
	}
	usbUsed = func(identity, name string, keyboard bool) { retain(retained.USB, identity, name, keyboard) }
	btUsed = func(address, name string, keyboard bool) { retain(retained.Bluetooth, address, name, keyboard) }
	usbBootAdmit = func(identity string) bool {
		return store.HasKeyboard(retained.USB, identity)
	}
}

// usbPassing is what passes from the USB VM, which runs from the start of
// the computer (ARCHITECTURE.md 2.1, « Avant l’ouverture d’un coffre »):
// everything once a space is open; before, what serves to type the secret,
// and no storage, sound, network nor anything for an islet, but the files
// of the keys on a new computer (newComputer), for its organization file
// and its enrollment, and the Bluetooth adapter where the Bluetooth VM runs
// (bluetooth).
func usbPassing(open, newComputer, bluetooth func() bool) usbvm.Passing {
	if open() {
		return usbvm.Passing{Open: true}
	}
	return usbvm.Passing{Typing: true, Files: newComputer(), Adapter: bluetooth()}
}

// lockAdmitting sets what passes while the computer is locked
// (ARCHITECTURE.md 11.1.3): a USB keyboard plugged in again passes at once
// when the person locked retained it, as at the start, and stays accepted
// once unlocked; any other waits, for approval on the locked screen.
func lockAdmitting(store *retained.Store, person func() string, locked func() bool) {
	usbLockAdmit = func(identity string) bool {
		p := person()
		return p != "" && locked() && slices.ContainsFunc(store.Of(p), func(d retained.Device) bool {
			return d.Kind == retained.USB && d.Keyboard && d.ID == identity
		})
	}
}

// bluetoothBefore tells whether the Bluetooth VM may run as far as the
// opening goes: once a space is open, or for a keyboard or a mouse retained
// by Bluetooth; the policy decides besides.
func bluetoothBefore(store *retained.Store, open func() bool) bool {
	return open() || store.Any(retained.Bluetooth, false)
}

// withRetained gives the person open the keyboards and mice they retained,
// in every response, and forgets one for them (ACTION_FORGET_INPUT, or
// ACTION_BLUETOOTH_FORGET on the page of the Bluetooth); the computer
// forgets it once nobody retains it, a Bluetooth one unpaired. Nothing of
// the other persons is told: a Bluetooth keyboard or mouse only they
// retain, still paired for them, is neither shown to the person nor
// reached by their actions, and forgetting one for oneself says nothing
// more than done.
func withRetained(call func(context.Context, *agentv1.Request) *agentv1.Response, store *retained.Store, person func() string, open func() bool, bt func() *btvm.Manager) func(context.Context, *agentv1.Request) *agentv1.Response {
	forget := func(ctx context.Context, kind retained.Kind, id string) (bool, error) {
		p := person()
		if p == "" || !open() {
			return false, errors.New("Ouvrez d’abord votre espace avec votre code de déverrouillage.")
		}
		gone, err := store.Forget(kind, id, p)
		if err != nil || !gone || kind != retained.Bluetooth {
			return gone, err
		}
		// Nobody retains it: unpaired, its keys gone.
		if m := bt(); m != nil {
			if result, err := m.Command(ctx, &btvmv1.Command{Action: &btvmv1.Command_Forget{Forget: id}}); err != nil || result != btvmv1.Error_ERROR_UNSPECIFIED {
				log.Printf("retained: %s not unpaired: %v %v", id, result, err)
			}
		}
		return gone, nil
	}
	// others tells a Bluetooth device only other persons retain.
	others := func(address string) bool { return store.Others(retained.Bluetooth, address, person()) }
	hidden := func(r *agentv1.Request) bool {
		switch r.Action {
		case agentv1.Action_ACTION_BLUETOOTH_PAIR, agentv1.Action_ACTION_BLUETOOTH_CONNECT, agentv1.Action_ACTION_BLUETOOTH_FORGET,
			agentv1.Action_ACTION_BLUETOOTH_KEYBOARD, agentv1.Action_ACTION_BLUETOOTH_CONFIRM:
			return others(r.Id)
		}
		return false
	}
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var response *agentv1.Response
		switch {
		case r.Action == agentv1.Action_ACTION_FORGET_INPUT:
			kind := retained.USB
			if btvm.ValidAddress(r.Id) {
				kind = retained.Bluetooth
			}
			response = call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
			if _, err := forget(ctx, kind, r.Id); err != nil {
				response.Error = err.Error()
			}
		case hidden(r):
			// One of the others: as a device the person does not have.
			response = call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
			response.Error = "Périphérique Bluetooth introuvable."
		case r.Action == agentv1.Action_ACTION_BLUETOOTH_FORGET && store.Has(retained.Bluetooth, r.Id):
			// Theirs: forgotten for them, unpaired once nobody keeps it.
			_, err := forget(ctx, retained.Bluetooth, r.Id)
			response = call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			}
		default:
			response = call(ctx, r)
		}
		if bt := response.BluetoothVm; bt != nil {
			bt.Devices = slices.DeleteFunc(bt.Devices, func(d *agentv1.BluetoothDevice) bool { return others(d.Address) })
		}
		if p := person(); p != "" && open() {
			for _, d := range store.Of(p) {
				response.RetainedInputs = append(response.RetainedInputs, &agentv1.RetainedInput{Id: d.ID, Bluetooth: d.Kind == retained.Bluetooth, Name: d.Name, Keyboard: d.Keyboard})
			}
		}
		return response
	}
}
