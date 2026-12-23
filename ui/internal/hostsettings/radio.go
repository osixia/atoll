package hostsettings

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The Bluetooth of the Bluetooth system VM (ARCHITECTURE.md 11.6.4): when
// the agent runs it, the interface reads its state from the agent and asks
// it for each change, instead of BlueZ of the host, which no longer sees the
// adapter. The policy of the devices is still applied here before a
// pairing (ARCHITECTURE.md 10.4).

// Radio carries out the changes of the Bluetooth of the VM
// (agentclient.Client).
type Radio interface {
	SetBluetoothEnabled(ctx context.Context, on bool) error
	ScanBluetooth(ctx context.Context) error
	PairBluetooth(ctx context.Context, address string) error
	ConfirmBluetooth(ctx context.Context, address string, same bool) error
	SetBluetoothConnected(ctx context.Context, address string, connected bool) error
	ForgetBluetooth(ctx context.Context, address string) error
}

// radioTime bounds a change asked of the agent: a pairing waits for the
// device, up to a minute.
const radioTime = 75 * time.Second

// radioFailed tells a Bluetooth whose VM does not answer: it starts again
// by itself (ARCHITECTURE.md 11.6.5, « VM qui échoue »).
const radioFailed = "Le Bluetooth ne répond pas : nouvel essai en cours. Si cela dure, redémarrez l’ordinateur."

// radio returns the Bluetooth of the VM, nil while the host keeps BlueZ.
func (h *Host) radio() *agentv1.BluetoothVm {
	if h.BluetoothVM == nil || h.Radio == nil {
		return nil
	}
	return h.BluetoothVM()
}

// btNow is the Bluetooth the interface shows: that of the VM, or that of
// BlueZ of the host, with its error. The caller holds h.mu.
func (h *Host) btNow() (bluetooth, string) {
	vm := h.radio()
	if vm == nil {
		return h.bt, h.btErr
	}
	b := fromRadio(vm)
	h.steadyBluetooth(&b)
	if vm.Failed {
		return b, radioFailed
	}
	return b, ""
}

// fromRadio is what the interface shows of the Bluetooth of the VM: on as
// the person left it, its devices once its VM answers; none without an
// adapter.
func fromRadio(vm *agentv1.BluetoothVm) bluetooth {
	b := bluetooth{paths: map[string]dbus.ObjectPath{}}
	b.Present = !vm.NoAdapter
	b.Enabled = vm.Enabled
	b.Discovering = vm.Discovering
	for _, d := range vm.Devices {
		name := d.Name
		// Nearby devices without a name are noise in the list.
		if name == "" && !d.Paired {
			continue
		}
		var rssi *int16
		if d.Rssi != 0 {
			measured := int16(d.Rssi)
			rssi = &measured
		}
		kind := bluetoothKind(d.Icon)
		typeName := settings.TypeName(settings.BusBluetooth, kind)
		b.items = append(b.items, item{ID: "bt-" + strings.ReplaceAll(d.Address, ":", ""), Identity: "bluetooth:" + d.Address,
			Name: typeName, Announced: settings.AnnouncedName(name, typeName), Kind: kind, Bus: settings.BusBluetooth,
			Paired: d.Paired, Connected: d.Connected, RSSI: rssi, Bars: -1,
			// Its keyboards and mice, as those of the USB VM: a keyboard waits
			// for its code or a click (ARCHITECTURE.md 11.6.4).
			Input: radioInput[d.Input], Code: d.KeyboardCode, Typed: d.KeyboardTyped, Failures: int(d.KeyboardFailures),
			PairingCode: d.PairingCode, PairingEntered: int(d.PairingEntered), PairingConfirm: d.PairingConfirm})
	}
	return b
}

var radioID = regexp.MustCompile(`^bt-[0-9A-F]{12}$`)

// addressOf gives the address of the device id of the list.
func addressOf(id string) (string, error) {
	if !radioID.MatchString(id) {
		return "", errors.New("Périphérique Bluetooth introuvable.")
	}
	hex := id[3:]
	parts := make([]string, 6)
	for i := range parts {
		parts[i] = hex[2*i : 2*i+2]
	}
	return strings.Join(parts, ":"), nil
}

// onRadio carries out a change through the agent when it runs the
// Bluetooth, and tells whether it did.
func (h *Host) onRadio(change func(ctx context.Context, r Radio) error) (bool, error) {
	if h.radio() == nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), radioTime)
	defer cancel()
	err := change(ctx, h.Radio)
	if h.changed != nil {
		h.changed()
	}
	return true, err
}

// radioConnected names the devices of the Bluetooth VM connected, empty
// while the host keeps BlueZ. The caller holds h.mu.
func (h *Host) radioConnected() string {
	if h.radio() == nil {
		return ""
	}
	b, _ := h.btNow()
	var ids []string
	for _, it := range b.items {
		if it.Connected {
			ids = append(ids, it.ID)
		}
	}
	sort.Strings(ids)
	return strings.Join(ids, ",")
}

// connectWait bounds the wait for a device of the Bluetooth VM to show
// connected, the state of the agent being read every 2 s.
const connectWait = 10 * time.Second

// connectForUse connects a paired device of the Bluetooth VM that is not,
// for the islet environment to use it in one gesture, and waits until it
// shows connected. Nothing for a device the islet may not have: the
// attribution refuses it with its reason.
func (h *Host) connectForUse(id, environment string) error {
	if h.radio() == nil {
		return nil
	}
	h.mu.Lock()
	it, allowed, refusal, err := h.device(id)
	h.mu.Unlock()
	if err != nil || it.Bus != settings.BusBluetooth || it.Connected || !it.Paired || refusal != "" || !slices.Contains(allowed, environment) {
		return nil
	}
	if _, err := h.onRadio(func(ctx context.Context, r Radio) error {
		address, err := addressOf(id)
		if err != nil {
			return err
		}
		return r.SetBluetoothConnected(ctx, address, true)
	}); err != nil {
		return err
	}
	for deadline := time.Now().Add(connectWait); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		h.mu.Lock()
		it, _, _, err := h.device(id)
		h.mu.Unlock()
		if err == nil && it.Connected {
			return nil
		}
	}
	return errors.New("Le périphérique ne répond pas. Rapprochez-le et vérifiez qu’il est allumé.")
}

// radioInput names the state of the input of a Bluetooth device as that of
// a device of the USB VM (item.Input).
var radioInput = map[agentv1.InputState]string{
	agentv1.InputState_INPUT_STATE_ACCEPTED: "accepted",
	agentv1.InputState_INPUT_STATE_WAITING:  "waiting",
	agentv1.InputState_INPUT_STATE_REFUSED:  "refused",
}
