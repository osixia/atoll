package desktop

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/audio"
	"github.com/osixia/atoll/ui/internal/hostsettings"
	"github.com/osixia/atoll/ui/internal/settings"
	"github.com/osixia/atoll/ui/internal/usbaudio"
)

// usbVM is the USB system VM (ARCHITECTURE.md 11.6.1) the agent reports:
// its devices while its agent is connected, and the host devices it
// reserves in development, even while it starts again.
func usbVM(vm *agentv1.UsbVm) hostsettings.USBVM {
	var state hostsettings.USBVM
	if vm == nil {
		return state
	}
	for _, r := range vm.Reserved {
		state.Reserved = append(state.Reserved, fmt.Sprintf("%04x:%04x", r>>16, r&0xffff))
	}
	if !vm.Connected {
		return state
	}
	for _, d := range vm.Devices {
		interfaces := make([]hostsettings.USBInterface, len(d.Interfaces))
		for j, it := range d.Interfaces {
			interfaces[j] = hostsettings.USBInterface{Class: int(it.Class), Subclass: int(it.Subclass), Protocol: int(it.Protocol)}
		}
		state.Devices = append(state.Devices, hostsettings.VMDevice{BusID: d.BusId, Vendor: uint16(d.VendorId), Product: uint16(d.ProductId),
			Name: d.Product, Serial: d.Serial, DeviceClass: int(d.DeviceClass), Interfaces: interfaces, Network: d.NetworkAdapter, WiFi: d.WifiAdapter, Input: inputStates[d.Input], Code: d.KeyboardCode, Typed: d.KeyboardTyped, Failures: int(d.KeyboardFailures), Lend: lendStates[d.Lend], LendReason: d.LendReason,
			LendRemembered: d.LendRemembered, LendIdentity: d.LendIdentity, Streaming: d.Streaming, SecurityKey: d.SecurityKey, UPS: d.Ups})
	}
	return state
}

var lendStates = map[agentv1.LendState]string{
	agentv1.LendState_LEND_STATE_WAITING:   "waiting",
	agentv1.LendState_LEND_STATE_PREPARING: "preparing",
	agentv1.LendState_LEND_STATE_LENT:      "lent",
	agentv1.LendState_LEND_STATE_IGNORED:   "ignored",
	agentv1.LendState_LEND_STATE_REFUSED:   "refused",
	agentv1.LendState_LEND_STATE_FAILED:    "failed",
}

var inputStates = map[agentv1.InputState]string{
	agentv1.InputState_INPUT_STATE_ACCEPTED: "accepted",
	agentv1.InputState_INPUT_STATE_WAITING:  "waiting",
	agentv1.InputState_INPUT_STATE_REFUSED:  "refused",
}

// AcceptKeyboard accepts a keyboard plugged in during the session, which
// types nothing until then; the click comes from a device already accepted
// (ARCHITECTURE.md 11.6.1).
func (p *API) AcceptKeyboard(id string) error {
	return p.answerKeyboard(id, true)
}

// RefuseKeyboard refuses a keyboard plugged in during the session, until it
// is plugged in again.
func (p *API) RefuseKeyboard(id string) error {
	return p.answerKeyboard(id, false)
}

func (p *API) answerKeyboard(id string, accept bool) error {
	// The keyboard of a Bluetooth device, by the VM of the Bluetooth
	// (ARCHITECTURE.md 11.6.4).
	if hex, ok := strings.CutPrefix(id, "bt-"); ok && p.app.Agent != nil && len(hex) == 12 {
		address := strings.Join([]string{hex[0:2], hex[2:4], hex[4:6], hex[6:8], hex[8:10], hex[10:12]}, ":")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		defer p.app.NetworkChanged()
		return p.app.Agent.AnswerBluetoothKeyboard(ctx, address, accept)
	}
	busID, ok := strings.CutPrefix(id, "usbvm-")
	if !ok || p.app.Agent == nil {
		return errors.New("Ce clavier n’attend plus votre accord.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	if accept {
		return p.app.Agent.AcceptKeyboard(ctx, busID)
	}
	return p.app.Agent.RefuseKeyboard(ctx, busID)
}

// LendDevice lends a device only the computer can drive, such as a
// DisplayLink dock, to the computer (ARCHITECTURE.md 11.6.1): osixia-atoll-agent
// decides, by the policy, and asks the administrator mode when it is
// reserved. remember: « Ne plus demander », lent without question from then
// on, kept by osixia-atoll-agent.
func (p *API) LendDevice(id string, remember bool) error { return p.lend(id, true, remember) }

// UnlendDevice gives such a device back to the USB VM, or leaves it unused
// while it waits, until it is plugged in again.
func (p *API) UnlendDevice(id string) error { return p.lend(id, false, false) }

// ForgetDock asks again for a dock lent without question
// (State.RememberedDocks), plugged in or not.
func (p *API) ForgetDock(identity string) error {
	if p.app.Agent == nil || identity == "" || len(identity) > 128 {
		return errors.New("Station d’accueil inconnue.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.ForgetLend(ctx, identity)
}

// Keep the administrator's default distinct from the person's choice.
type DockSetting struct {
	Mode    policy.Lend `json:"mode"`
	Default policy.Lend `json:"default"`
	Imposed bool        `json:"imposed"`
}

func (a *App) dockSettings() ([]RememberedDock, *DockSetting) {
	docks := []RememberedDock{}
	if a.Agent == nil {
		return docks, nil
	}
	vm := a.Agent.USBVM()
	for _, r := range vm.GetRemembered() {
		name := settings.TypeName(settings.BusUSB, settings.KindDock)
		docks = append(docks, RememberedDock{Identity: r.Identity, Name: name, Announced: settings.AnnouncedName(r.Name, name)})
	}
	mode := policy.Lend(vm.GetLendMode())
	if mode.Validate() != nil {
		return docks, nil
	}
	p := a.policy()
	return docks, &DockSetting{Mode: mode, Default: policy.LendOf(p.Lend), Imposed: policy.Imposed(p.Lend, p.Imposed)}
}

func (p *API) SetDockMode(value string, administrator bool) error {
	mode := policy.Lend(value)
	if mode.Validate() != nil {
		return errUnknownSetting
	}
	if administrator {
		return p.app.editPolicy(func(c *policy.Policy) error {
			c.Lend = &policy.Setting[policy.Lend]{Value: mode, Imposed: policy.Imposed(c.Lend, c.Imposed)}
			return nil
		})
	}
	if p.app.Agent == nil {
		return errNoAgent
	}
	return withTimeout(func(ctx context.Context) error {
		if err := p.app.Agent.SetLendPreference(ctx, mode); err != nil {
			return err
		}
		p.app.publishAll()
		return nil
	})
}

// RetainedInput is a keyboard or a mouse the person retained
// (ARCHITECTURE.md 2.1), for the page Clavier et souris.
type RetainedInput struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Announced string `json:"announced,omitempty"`
	Bluetooth bool   `json:"bluetooth"`
	Keyboard  bool   `json:"keyboard"`
}

func (a *App) retainedInputs() []RetainedInput {
	list := []RetainedInput{}
	if a.Agent == nil {
		return list
	}
	for _, r := range a.Agent.RetainedInputs() {
		kind := settings.KindMouse
		if r.Keyboard {
			kind = settings.KindKeyboard
		}
		name := settings.TypeName(settings.BusUSB, kind)
		list = append(list, RetainedInput{ID: r.Id, Name: name, Announced: settings.AnnouncedName(r.Name, name), Bluetooth: r.Bluetooth, Keyboard: r.Keyboard})
	}
	return list
}

// ForgetInput forgets, for the person, a keyboard or a mouse retained.
func (p *API) ForgetInput(id string) error {
	if p.app.Agent == nil || id == "" || len(id) > 128 {
		return errors.New("Périphérique inconnu.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.ForgetInput(ctx, id)
}

// RememberedDock is a dock lent without question, for the page Protection.
type RememberedDock struct {
	Identity  string `json:"identity"`
	Name      string `json:"name"`
	Announced string `json:"announced,omitempty"`
}

func (p *API) lend(id string, lend, remember bool) error {
	busID, ok := strings.CutPrefix(id, "usbvm-")
	if !ok || p.app.Agent == nil {
		return errors.New("Ce périphérique n’est plus branché.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	if lend {
		return p.app.Agent.Lend(ctx, busID, remember)
	}
	return p.app.Agent.Unlend(ctx, busID)
}

// runUSBAudio makes the sound cards of the USB system VM speakers and
// microphones of the computer while the application runs (usbaudio).
func (a *App) runUSBAudio(ctx context.Context) {
	runtime := os.Getenv("XDG_RUNTIME_DIR")
	if runtime == "" {
		runtime = filepath.Join("/run/user", strconv.Itoa(os.Getuid()))
	}
	bridges := &usbaudio.Bridges{Dir: filepath.Join(runtime, "osixia-atoll-audio")}
	defer bridges.Stop()
	for ctx.Err() == nil {
		cards := append(usbAudioCards(a.Agent.USBVM(), a.Settings.Snapshot().Devices), bluetoothAudioCards(a.Agent.BluetoothVM())...)
		if a.Audio.USBPriority.Current().Enabled {
			for i := range cards {
				cards[i].SessionPriority = audio.ReducedUSBPriority
			}
		}
		bridges.Sync(ctx, cards)
		// At each change the agent tells, or of the priority: a bridge that
		// fails tries again by itself (usbaudio).
		select {
		case <-ctx.Done():
		case <-a.usbAudioWake:
		}
	}
}

// usbAudioCards lists the sound cards of the USB VM, named as they announce
// themselves: the list of the sound outputs has only that to tell them apart.
func usbAudioCards(vm *agentv1.UsbVm, devices []settings.Device) []usbaudio.Card {
	if vm == nil || !vm.Connected {
		return nil
	}
	names := map[string]string{}
	for _, d := range devices {
		names[d.ID] = cmp.Or(d.Announced, d.Name)
	}
	var cards []usbaudio.Card
	for _, d := range vm.Devices {
		if d.Playback || d.Capture {
			// Its sockets have the name of its socket alone.
			bus, _ := agentipc.CutUSBRef(d.BusId)
			cards = append(cards, usbaudio.Card{BusID: bus, Name: names["usbvm-"+d.BusId], Playback: d.Playback, Capture: d.Capture})
		}
	}
	return cards
}

// bluetoothAudioCards lists the audio devices of the Bluetooth VM connected
// (ARCHITECTURE.md 11.6.4): each becomes a speaker of the computer, whose
// sound osixia-atoll-agent relays to the VM, as a USB headset. The microphone of
// the headsets comes later.
func bluetoothAudioCards(vm *agentv1.BluetoothVm) []usbaudio.Card {
	if vm == nil || !vm.Ready {
		return nil
	}
	var cards []usbaudio.Card
	for _, d := range vm.Devices {
		if d.Connected && strings.HasPrefix(d.Icon, "audio-") {
			cards = append(cards, usbaudio.Card{BusID: "bt-" + strings.ReplaceAll(d.Address, ":", ""), Name: d.Name, Playback: true, Bluetooth: d.Address})
		}
	}
	return cards
}
