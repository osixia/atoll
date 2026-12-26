package main

import (
	"context"
	"errors"

	"github.com/osixia/atoll/agent/internal/btvm"
	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// withBluetooth adds the Bluetooth system VM to the local API, call
// (ARCHITECTURE.md 11.6.4): its state to each response, and the intentions
// of the person, the only ones it asks of the VM, so that nothing pairs by
// itself; refusal, when set, tells why the rules of the devices refuse one,
// which then neither pairs nor connects (ARCHITECTURE.md 10.4). The computer
// locked, nothing new pairs, connects or is searched for (ARCHITECTURE.md
// 11.1.3), whatever the interface asks; only stopping stays possible.
func withBluetooth(call func(context.Context, *agentv1.Request) *agentv1.Response, btNow func() *btvm.Manager, refusal func(address, icon string) string, locked func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		// The Bluetooth VM of the moment (ARCHITECTURE.md 11.6.5).
		bt := btNow()
		var err error
		switch r.Action {
		case agentv1.Action_ACTION_BLUETOOTH_SET_ENABLED, agentv1.Action_ACTION_BLUETOOTH_SCAN, agentv1.Action_ACTION_BLUETOOTH_PAIR,
			agentv1.Action_ACTION_BLUETOOTH_CONNECT, agentv1.Action_ACTION_BLUETOOTH_FORGET, agentv1.Action_ACTION_BLUETOOTH_KEYBOARD, agentv1.Action_ACTION_BLUETOOTH_CONFIRM:
			// Each decision on a device goes to the audit journal.
			if locked() && !bluetoothStops(r) {
				err = errBluetoothLocked
				auditBluetooth(bt, r, mdmjournal.DeviceRefused, mdmjournal.ReasonLocked)
			} else if err = refusedBluetooth(bt, r, refusal); err != nil {
				auditBluetooth(bt, r, mdmjournal.DeviceRefused, mdmjournal.ReasonRules)
			} else if err = bluetoothAction(ctx, bt, r); err == nil {
				auditBluetooth(bt, r, "", mdmjournal.ReasonPerson)
			}
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		response := call(ctx, r)
		if bt != nil {
			response.BluetoothVm = bluetoothState(bt.State(), bt.Input)
		}
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
}

var errBluetoothLocked = errors.New("Cet ordinateur est verrouillé : tapez d’abord votre code de déverrouillage.")

// bluetoothStops tells whether r only stops: the radio turned off, or the
// search ended, which the lock never refuses.
func bluetoothStops(r *agentv1.Request) bool {
	return (r.Action == agentv1.Action_ACTION_BLUETOOTH_SET_ENABLED || r.Action == agentv1.Action_ACTION_BLUETOOTH_SCAN) && !r.Enabled
}

func bluetoothAction(ctx context.Context, bt *btvm.Manager, r *agentv1.Request) error {
	if bt == nil {
		return errors.New("Le Bluetooth n’est pas disponible sur cet ordinateur.")
	}
	if r.Action == agentv1.Action_ACTION_BLUETOOTH_SET_ENABLED {
		return bt.SetEnabled(r.Enabled)
	}
	if r.Action == agentv1.Action_ACTION_BLUETOOTH_KEYBOARD {
		if !btvm.ValidAddress(r.Id) {
			return errors.New("Périphérique Bluetooth introuvable.")
		}
		return bt.AnswerKeyboard(r.Id, r.Enabled)
	}
	c := &btvmv1.Command{}
	switch r.Action {
	case agentv1.Action_ACTION_BLUETOOTH_SCAN:
		c.Action = &btvmv1.Command_Discover{Discover: r.Enabled}
	default:
		if !btvm.ValidAddress(r.Id) {
			return errors.New("Périphérique Bluetooth introuvable.")
		}
		switch {
		case r.Action == agentv1.Action_ACTION_BLUETOOTH_CONFIRM:
			// Only to a device that shows a code to compare.
			if !comparing(bt.State(), r.Id) {
				return errors.New("Ce code n’est plus demandé.")
			}
			c.Action = &btvmv1.Command_Confirm{Confirm: &btvmv1.Confirm{Address: r.Id, Same: r.Enabled}}
		case r.Action == agentv1.Action_ACTION_BLUETOOTH_PAIR:
			c.Action = &btvmv1.Command_Pair{Pair: r.Id}
		case r.Action == agentv1.Action_ACTION_BLUETOOTH_CONNECT && r.Enabled:
			c.Action = &btvmv1.Command_Connect{Connect: r.Id}
		case r.Action == agentv1.Action_ACTION_BLUETOOTH_CONNECT:
			c.Action = &btvmv1.Command_Disconnect{Disconnect: r.Id}
		default:
			c.Action = &btvmv1.Command_Forget{Forget: r.Id}
		}
	}
	result, err := bt.Command(ctx, c)
	if err != nil {
		if state := bt.State(); !state.Enabled {
			return errors.New("Le Bluetooth est désactivé.")
		}
		return errors.New("Le Bluetooth démarre. Réessayez dans quelques secondes.")
	}
	return bluetoothError(result)
}

// bluetoothError tells the person why the VM failed, in their words.
func bluetoothError(e btvmv1.Error) error {
	switch e {
	case btvmv1.Error_ERROR_UNSPECIFIED:
		return nil
	case btvmv1.Error_ERROR_REFUSED:
		return errors.New("Le périphérique a refusé. Mettez-le en mode jumelage, puis réessayez.")
	case btvmv1.Error_ERROR_NO_ANSWER:
		return errors.New("Le périphérique ne répond pas. Rapprochez-le et vérifiez qu’il est allumé, en mode jumelage pour un nouveau périphérique.")
	case btvmv1.Error_ERROR_REJECTED:
		return errors.New("Le jumelage a été refusé ou annulé.")
	case btvmv1.Error_ERROR_NEEDS_CODE:
		return errors.New("Ce périphérique demande de saisir un code de jumelage, ce qu’Osixia Atoll ne sait pas encore faire.")
	case btvmv1.Error_ERROR_UNKNOWN_DEVICE:
		return errors.New("Périphérique Bluetooth introuvable. Lancez une nouvelle recherche.")
	}
	return errors.New("Le Bluetooth ne répond pas. Réessayez ; si cela recommence, désactivez puis réactivez le Bluetooth.")
}

// bluetoothState is what the interface sees of the Bluetooth.
func bluetoothState(s btvm.State, input func(address string) (agentv1.InputState, string, string, int)) *agentv1.BluetoothVm {
	vm := &agentv1.BluetoothVm{Enabled: s.Enabled, Ready: s.Ready, Failed: s.Failed, NoAdapter: !s.Adapter,
		KeyboardReturning: s.Returning.Keyboard, MouseReturning: s.Returning.Mouse, ReturningLate: s.Returning.Late}
	if s.Status == nil || !s.Ready {
		return vm
	}
	vm.Discovering = s.Status.Discovering
	for _, d := range s.Status.Devices {
		device := &agentv1.BluetoothDevice{Address: d.Address, Name: d.Name, Icon: d.Icon,
			Paired: d.Paired, Connected: d.Connected, Trusted: d.Trusted, Rssi: d.Rssi, PairingCode: d.PairingCode, PairingEntered: d.PairingEntered, PairingConfirm: d.PairingConfirm}
		// Its keyboards and mice, as those of the USB VM (ARCHITECTURE.md
		// 11.6.4).
		if input != nil {
			state, code, typed, failures := input(d.Address)
			device.Input, device.KeyboardCode, device.KeyboardTyped, device.KeyboardFailures = state, code, typed, uint32(failures)
		}
		vm.Devices = append(vm.Devices, device)
	}
	return vm
}

// comparing tells whether the device address shows a code to compare.
func comparing(s btvm.State, address string) bool {
	if s.Status == nil {
		return false
	}
	for _, d := range s.Status.Devices {
		if d.Address == address && d.PairingConfirm {
			return true
		}
	}
	return false
}

// refusedBluetooth refuses to pair or to connect a device the rules refuse,
// by the kind its class declares, or one the Bluetooth VM does not see.
func refusedBluetooth(bt *btvm.Manager, r *agentv1.Request, refusal func(address, icon string) string) error {
	if bt == nil {
		return nil
	}
	return refusedIn(bt.State(), r, refusal)
}

// refusedIn is refusedBluetooth for the state of the VM.
func refusedIn(state btvm.State, r *agentv1.Request, refusal func(address, icon string) string) error {
	if refusal == nil || !(r.Action == agentv1.Action_ACTION_BLUETOOTH_PAIR || r.Action == agentv1.Action_ACTION_BLUETOOTH_CONNECT && r.Enabled) {
		return nil
	}
	if state.Status == nil {
		return nil
	}
	for _, d := range state.Status.Devices {
		if d.Address == r.Id {
			if reason := refusal(d.Address, d.Icon); reason != "" {
				return errors.New("Ce périphérique n’est pas disponible : " + reason + ".")
			}
			return nil
		}
	}
	return errors.New("Périphérique Bluetooth introuvable. Lancez une nouvelle recherche.")
}
