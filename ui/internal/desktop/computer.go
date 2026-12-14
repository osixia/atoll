package desktop

import (
	"log"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/display"
	"github.com/osixia/atoll/ui/internal/preferences"
)

// The settings of the computer the policy gives (contracts/policy
// computer.go): the keyboard, the mouse, the night mode, the profile of
// energy, the voice enhancement. No decision of security: the interface
// applies them. Imposed, the policy's, applied and not changed; proposed,
// applied until the person chooses hers, which these settings, kept by the
// system rather than the preferences, mark chosen (Preferences.MarkChosen).

// PolicyImposed tells, for the interface, which of them the policy
// imposes.
type PolicyImposed struct {
	// Input, by key, the options of the keyboard and the mouse it imposes
	// (input_policy.go).
	Input            map[string]bool `json:"input"`
	PowerProfile     bool            `json:"powerProfile"`
	VoiceEnhancement bool            `json:"voiceEnhancement"`
	ReducedUSBAudio  bool            `json:"reducedUsbAudio"`
	AskDevices       bool            `json:"askDevices"`
	ScreenOff        bool            `json:"screenOff"`
	DefaultIslet bool `json:"defaultIslet"`
	// WiFiOff, CableOff and BluetoothOff: the policy forbids them (radios.go);
	// Airplane, it forbids both radios, the airplane mode imposed.
	WiFiOff      bool `json:"wifiOff"`
	CableOff     bool `json:"cableOff"`
	BluetoothOff bool `json:"bluetoothOff"`
	Airplane     bool `json:"airplane"`
	// OpenWiFiOff, WeakWiFiOff and RelayedCardsOff: the kinds of networks it
	// forbids; VPNManageOff, VPNAssignOff, VPNConnectOff: the rights on the
	// private networks it takes away.
	OpenWiFiOff     bool `json:"openWifiOff"`
	OnlyOrgWiFi     bool `json:"onlyOrgWifi"`
	WeakWiFiOff     bool `json:"weakWifiOff"`
	RelayedCardsOff bool `json:"relayedCardsOff"`
	VPNManageOff    bool `json:"vpnManageOff"`
	VPNAssignOff    bool `json:"vpnAssignOff"`
	VPNConnectOff   bool `json:"vpnConnectOff"`
	// FileSendingOff and ClipboardSendingOff: the sends between islets it
	// imposes closed.
	FileSendingOff      bool `json:"fileSendingOff"`
	ClipboardSendingOff bool `json:"clipboardSendingOff"`
	// PortalPagesOff: it keeps the pages of the captive portals from opening.
	PortalPagesOff bool `json:"portalPagesOff"`
}

func (a *App) policyImposed() PolicyImposed {
	p := a.policy()
	r := p.RadiosNow()
	k, v := p.NetworkKindsNow(), p.VPNRightsNow()
	return PolicyImposed{Input: inputImposed(p),
		PowerProfile:     policy.Imposed(p.PowerProfile, p.Imposed),
		VoiceEnhancement: policy.Imposed(p.VoiceEnhancement, p.Imposed), ReducedUSBAudio: policy.Imposed(p.ReducedUSBAudio, p.Imposed), AskDevices: policy.Imposed(p.AskDevices, p.Imposed), ScreenOff: policy.Imposed(p.ScreenOff, p.Imposed), DefaultIslet: policy.Imposed(p.DefaultIslet, p.Imposed),
		WiFiOff: !r.WiFi, CableOff: !r.Cable, BluetoothOff: !r.Bluetooth, Airplane: r.AirplaneImposed(),
		OpenWiFiOff: !k.OpenWiFi, OnlyOrgWiFi: k.OnlyOrgWiFi, WeakWiFiOff: !k.WeakWiFi, RelayedCardsOff: !k.RelayedCards, PortalPagesOff: !p.PortalPagesAllowed(),
		VPNManageOff: !v.Manage, VPNAssignOff: !v.Assign, VPNConnectOff: !v.Connect,
		FileSendingOff: sendingOff(p.FileSending, p.Imposed), ClipboardSendingOff: sendingOff(p.ClipboardSending, p.Imposed)}
}

// due gives the value of s to apply now: imposed, or proposed while the
// person did not choose hers; nothing otherwise.
func due[T any](a *App, s *policy.Setting[T], key string) (T, bool) {
	var zero T
	if s == nil || !(s.Imposed || a.policy().Imposed || !a.Preferences.Chosen(key)) {
		return zero, false
	}
	return s.Value, true
}

// applyPolicy applies what the policy gives the computer and is not
// so already: at its first reading and at each of its changes.
func (a *App) applyPolicy() {
	p := a.policy()
	a.applyRadiosPolicy()
	// The speakers an islet may no longer use go quiet at once, and an
	// islet goes back to one screen.
	if a.Sound != nil {
		a.Sound.Apply()
	}
	a.fitScreens()
	a.applyAccessibilityPolicy()
	api := &API{app: a}
	if a.Keyboard != nil {
		if want, changed := dueOptions(a, keyboardOptions, a.Keyboard.Current().Settings); changed {
			if err := api.setKeyboard(want); err != nil {
				log.Printf("policy: keyboard: %v", err)
			}
		}
	}
	if a.Pointer != nil {
		if want, changed := dueOptions(a, pointerOptions, a.Pointer.Current().Settings); changed {
			if err := api.setPointer(want); err != nil {
				log.Printf("policy: mouse: %v", err)
			}
		}
	}
	if e, ok := due(a, p.PowerProfile, preferences.ChosenPowerProfile); ok && a.Power != nil && a.Power.Current().ActiveProfile != e {
		// A profile this computer does not have is left: the person's.
		if err := api.setPowerProfile(e); err != nil {
			log.Printf("policy: profile of energy %s: %v", e, err)
		}
	}
	if v, ok := due(a, p.VoiceEnhancement, preferences.ChosenVoiceEnhancement); ok && a.Sound != nil && a.Sound.Capture != nil && a.Sound.Capture.Voice() != v {
		if err := api.setVoiceEnhancement(v); err != nil {
			log.Printf("policy: voice enhancement: %v", err)
		}
	}
	if m, ok := due(a, p.ScreenOff, preferences.ChosenScreenOff); ok && a.Display != nil && a.Display.Current().ScreenOff != m {
		if err := a.Display.SetScreenOff(m); err != nil {
			log.Printf("policy: screen off: %v", err)
		}
	}
	// Changed, WirePlumber starts again, the sound cut a moment: only when
	// it differs.
	if v, ok := due(a, p.ReducedUSBAudio, preferences.ChosenReducedUSBAudio); ok && a.Audio != nil && a.Audio.USBPriority != nil {
		if c := a.Audio.USBPriority.Current(); c.Available && c.Enabled != v {
			if err := api.setUSBPriorityReduced(v); err != nil {
				log.Printf("policy: USB audio priority: %v", err)
			}
		}
	}
}

// choose refuses a setting the policy imposes, else marks it the person's.
func (p *API) choose(imposed bool, key string) error {
	if imposed {
		return errImposed
	}
	return p.app.Preferences.MarkChosen(key)
}

// SetNightLight applies the night mode, the person's alone.
func (p *API) SetNightLight(n display.NightLight) error { return p.setNightLight(n) }

// SetPowerProfile applies a profile of energy.
func (p *API) SetPowerProfile(id string) error {
	if err := p.choose(p.app.policyImposed().PowerProfile, preferences.ChosenPowerProfile); err != nil {
		return err
	}
	return p.setPowerProfile(id)
}

// SetVoiceEnhancement turns the enhancement of the voice of the microphone
// on or off.
func (p *API) SetVoiceEnhancement(on bool) error {
	if err := p.choose(p.app.policyImposed().VoiceEnhancement, preferences.ChosenVoiceEnhancement); err != nil {
		return err
	}
	return p.setVoiceEnhancement(on)
}

// SetUSBPriorityReduced puts the jacks and the built-in devices before the
// USB ones, for the sound and the microphone, or not.
func (p *API) SetUSBPriorityReduced(on bool) error {
	if err := p.choose(p.app.policyImposed().ReducedUSBAudio, preferences.ChosenReducedUSBAudio); err != nil {
		return err
	}
	return p.setUSBPriorityReduced(on)
}

// SetScreenOff changes the minutes before the screens turn off; 0 never.
func (p *API) SetScreenOff(minutes int) error {
	if err := p.choose(p.app.policyImposed().ScreenOff, preferences.ChosenScreenOff); err != nil {
		return err
	}
	return p.app.Display.SetScreenOff(minutes)
}

// sendingOff tells whether the policy imposes the sends of s closed.
func sendingOff(s *policy.Setting[policy.Sending], all bool) bool {
	return policy.Imposed(s, all) && !s.Value.Enabled
}
