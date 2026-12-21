package desktop

import (
	"context"
	"errors"
	"log"
	"os"
	"slices"
	"strings"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/display"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/keyboard"
	"github.com/osixia/atoll/ui/internal/labwc"
	"github.com/osixia/atoll/ui/internal/pointer"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// API lists the only methods bound to JavaScript.
type API struct{ app *App }

func NewAPI(a *App) *API { return &API{app: a} }

func (p *API) Snapshot() State                      { return p.app.snapshot() }
func (p *API) SetVolume(volume int) error           { return p.app.Audio.SetVolume(volume) }
func (p *API) SetMuted(muted bool) error            { return p.app.Audio.SetMuted(muted) }
func (p *API) SelectSpeaker(id string) error        { return p.app.Audio.SelectSpeaker(id) }
func (p *API) SelectMicrophone(id string) error     { return p.app.Audio.SelectMicrophone(id) }
func (p *API) SetMicrophoneVolume(volume int) error { return p.app.Audio.SetMicrophoneVolume(volume) }
func (p *API) SetMicrophoneMuted(muted bool) error  { return p.app.Audio.SetMicrophoneMuted(muted) }

func (p *API) setUSBPriorityReduced(on bool) error {
	a := p.app
	if err := a.Audio.USBPriority.Set(on); err != nil {
		return err
	}
	select {
	case a.usbAudioWake <- struct{}{}:
	default:
	}
	a.publishAll()
	return nil
}

func (p *API) setVoiceEnhancement(on bool) error {
	a := p.app
	if a.Sound != nil && a.Sound.Capture != nil {
		if err := a.Sound.Capture.SetVoice(on); err != nil {
			return err
		}
	} else {
		return errors.New("L’amélioration de la voix n’est pas disponible ici.")
	}
	a.mu.Lock()
	a.voiceEnhancement = on
	a.mu.Unlock()
	a.publishAll()
	return nil
}

// Network and peripheral actions refresh the bars afterwards.
func (p *API) EnableWiFi() error { return p.SetWiFiEnabled(true) }
func (p *API) SetWiFiEnabled(enabled bool) error {
	if enabled && !p.app.policy().RadiosNow().WiFi {
		return errNoWiFi
	}
	return p.radio(enabled, p.app.Settings.SetWiFiEnabled)
}

// radio turns a radio on or off by hand; on, it ends the airplane mode
// (radioOn), the bars then shown without the plane.
func (p *API) radio(enabled bool, set func(bool) error) error {
	ended, err := p.app.radioOn(enabled, set)
	if ended {
		p.app.publishAll()
	}
	return p.network(err)
}
func (p *API) RefreshWiFi() error { return p.network(p.app.Settings.RefreshWiFi()) }
func (p *API) ConnectWiFi(id, password string) error {
	if !p.app.policy().RadiosNow().WiFi {
		return errNoWiFi
	}
	return p.network(p.app.Settings.ConnectWiFi(id, password))
}
func (p *API) ConnectEnterpriseWiFi(id string, login settings.EnterpriseLogin) error {
	if !p.app.policy().RadiosNow().WiFi {
		return errNoWiFi
	}
	return p.network(p.app.Settings.ConnectEnterpriseWiFi(id, login))
}
func (p *API) JoinOtherWiFi(other settings.OtherWiFi) error {
	if !p.app.policy().RadiosNow().WiFi {
		return errNoWiFi
	}
	return p.network(p.app.Settings.JoinOtherWiFi(other))
}
func (p *API) DisconnectWiFi() error      { return p.network(p.app.Settings.DisconnectWiFi()) }
func (p *API) ForgetWiFi(id string) error { return p.network(p.app.Settings.ForgetWiFi(id)) }
func (p *API) SetAllEthernetEnabled(enabled bool) error {
	if enabled && !p.app.policy().RadiosNow().Cable {
		return errNoCable
	}
	return p.network(p.app.Settings.SetAllEthernetEnabled(enabled))
}
func (p *API) SetEthernetEnabled(name string, enabled bool) error {
	if enabled && !p.app.policy().RadiosNow().Cable {
		return errNoCable
	}
	return p.network(p.app.Settings.SetEthernetEnabled(name, enabled))
}

// SetWiFiAddress gives the saved Wi-Fi network id a fixed address, or the
// automatic back (nil).
func (p *API) SetWiFiAddress(id string, address *settings.EthernetAddress) error {
	return p.network(p.app.Settings.SetWiFiAddress(id, address))
}

// SetEthernetAddress gives the port name a fixed address, or the automatic
// back (nil); SetEthernetLogin, the account it signs in with, or none (nil).
func (p *API) SetEthernetAddress(name string, address *settings.EthernetAddress) error {
	return p.network(p.app.Settings.SetEthernetAddress(name, address))
}
func (p *API) SetEthernetLogin(name string, login *settings.EnterpriseLogin) error {
	return p.network(p.app.Settings.SetEthernetLogin(name, login))
}

// SetTunnelEnabled turns the use of the connection id by the islet
// environment, by its identifier, or by the computer (HostEnvironment), on
// or off.
func (p *API) SetTunnelEnabled(id, environment string, enabled bool) error {
	if p.app.Agent != nil {
		defer p.app.NetworkChanged()
		return p.app.Agent.SetEnabled(p.app.ctx, id, environment, enabled)
	}
	if _, ok := environments.Find(environment); !ok {
		return errors.New("Îlot inconnu.")
	}
	return p.network(p.app.Settings.SetTunnelEnabled(id, environment, enabled))
}
func (p *API) RetryTunnels() error {
	if p.app.Agent != nil {
		defer p.app.NetworkChanged()
		return p.app.Agent.Retry(p.app.ctx)
	}
	return p.network(p.app.Settings.RetryTunnels())
}

func (p *API) SetPortalPages(enabled bool) error {
	if p.app.Agent == nil {
		return errors.New("Réglage indisponible.")
	}
	return p.network(p.app.Agent.SetPortalPages(p.app.ctx, enabled))
}

// SetPortalOpen opens or closes the page of a captive portal in its VM.
func (p *API) SetPortalOpen(open bool) error {
	if p.app.Portal != nil {
		return p.network(p.app.setPortalOpen(open))
	}
	return p.network(p.app.Settings.SetPortalOpen(open))
}

// CheckPortal tests the connectivity again, after a sign-in on the page of
// the captive portal.
func (p *API) CheckPortal() error {
	if p.app.Agent != nil {
		return p.app.Agent.CheckPortal(p.app.ctx)
	}
	return p.network(p.app.Settings.CheckPortal())
}

func (p *API) AttachDevice(id, environment string) error {
	return p.network(p.app.Settings.AttachDevice(id, environment))
}
func (p *API) DetachDevice(id string) error { return p.network(p.app.Settings.DetachDevice(id)) }

// UseDeviceHere takes a device from its islet for an operation of the
// computer, a file to read on a key or the code of a security key; the
// screen gives it back when done (ARCHITECTURE.md 11.6.1, « Une clé qu’un
// îlot tient »).
func (p *API) UseDeviceHere(id string) error { return p.network(p.app.Settings.BorrowDevice(id)) }

// GiveDeviceBack gives a device UseDeviceHere took back to its islet.
func (p *API) GiveDeviceBack(id string) {
	p.app.Settings.GiveDeviceBack(id)
	p.app.publishAll()
}
func (p *API) IgnoreDevice(id string) error { return p.network(p.app.Settings.IgnoreDevice(id)) }
func (p *API) SetBluetoothEnabled(enabled bool) error {
	if enabled && !p.app.policy().RadiosNow().Bluetooth {
		return errNoBluetooth
	}
	return p.radio(enabled, p.app.Settings.SetBluetoothEnabled)
}
func (p *API) ScanBluetooth() error          { return p.network(p.app.Settings.ScanBluetooth()) }
func (p *API) PairBluetooth(id string) error { return p.network(p.app.Settings.PairBluetooth(id)) }
func (p *API) ConfirmBluetooth(id string, same bool) error {
	return p.network(p.app.Settings.ConfirmBluetooth(id, same))
}
func (p *API) SetBluetoothConnected(id string, connected bool) error {
	return p.network(p.app.Settings.SetBluetoothConnected(id, connected))
}
func (p *API) ForgetBluetooth(id string) error { return p.network(p.app.Settings.ForgetBluetooth(id)) }

// network refreshes the bars after an action and returns its error.
func (p *API) network(err error) error {
	p.app.publishAll()
	return err
}

// Shutdown closes the environments open, then turns the station off or
// restarts it (ARCHITECTURE.md 11.1.2). An environment that does not close
// holds the shutdown back; force, which the interface asks first, stops
// those at once.
func (p *API) Shutdown(restart, force bool) error {
	return p.shutdown(restart, force, "")
}

func (p *API) ShutdownWithUpdate(restart, force bool, version string) error {
	u := p.app.systemUpdateShown()
	if u == nil || version == "" || version != u.Prepared {
		return errNoSystem
	}
	return p.shutdown(restart, force, version)
}

func (p *API) shutdown(restart, force bool, version string) error {
	how := "off"
	if restart {
		how = "restart"
	}
	p.app.startLeaving(how, version)
	if leaving, err := p.closeToLeave(force); err != nil || !leaving {
		p.app.leavingStopped(err)
		return stuckOnly(err)
	}
	// Do not arm a trial while a person can still cancel a stuck close.
	choose := func(v string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return p.app.Agent.SelectSystemUpdate(ctx, v)
	}
	failed := func(err error, message string) error {
		if version != "" {
			if resetErr := choose(""); resetErr != nil {
				message += " La mise à jour pourrait démarrer au prochain redémarrage."
				err = errors.Join(err, resetErr)
			}
		}
		p.app.shutdownFailed(message)
		return err
	}
	if version != "" {
		if err := choose(version); err != nil {
			return failed(err, "Impossible de sélectionner cette mise à jour. Vérifiez les mises à jour avant de réessayer.")
		}
	}
	if err := p.app.Station.Shutdown(restart); err != nil {
		return failed(err, "Cet ordinateur reste allumé. Vérifiez si une fenêtre attend votre réponse, puis réessayez.")
	}
	return nil
}

// Logout closes the environments open, gives the network, the USB and the
// Bluetooth back to the computer, then ends the interface, and with it the
// session of Osixia Atoll, back to the login screen. It holds back and forces as
// Shutdown does.
func (p *API) Logout(force bool) error {
	// Never on our ISO (ARCHITECTURE.md 11.1.2).
	if p.app.onISO() {
		return errors.New("Cet ordinateur s’éteint ou redémarre, sans fermer la session.")
	}
	p.app.startLeaving("session", "")
	if leaving, err := p.closeToLeave(force); err != nil || !leaving {
		p.app.leavingStopped(err)
		return stuckOnly(err)
	}
	p.giveBack()
	// The development session runs labwc with -s, which outlives the
	// interface: it is ended here, as labwc --exit does. Elsewhere labwc runs
	// the interface with -S and ends with it.
	if devSession() {
		if err := labwc.Exit(); err != nil {
			log.Printf("labwc: %v", err)
		}
	}
	p.app.Quit()
	return nil
}

// closeToLeave closes the environments, and tells whether to go on: not when
// cancelled meanwhile, the environments closed staying closed.
func (p *API) closeToLeave(force bool) (bool, error) {
	p.app.mu.Lock()
	p.app.shutdowns++
	asked := p.app.shutdowns
	ctx, cancel := context.WithCancel(p.app.ctx)
	if p.app.stopLeaving != nil {
		p.app.stopLeaving()
	}
	p.app.stopLeaving = cancel
	p.app.mu.Unlock()
	defer cancel()
	if err := p.app.closeAll(ctx, force); err != nil {
		p.app.mu.Lock()
		cancelled := p.app.shutdowns != asked
		p.app.mu.Unlock()
		if cancelled {
			return false, nil
		}
		return false, err
	}
	p.app.mu.Lock()
	defer p.app.mu.Unlock()
	return p.app.shutdowns == asked, nil
}

// CancelShutdown keeps the station on after the environments being closed
// for a shutdown are.
func (p *API) CancelShutdown() {
	p.app.mu.Lock()
	p.app.shutdowns++
	shown := p.app.leaving != nil
	p.app.leaving = nil
	// The closes still waiting end: the islets not yet closed stay open.
	if p.app.stopLeaving != nil {
		p.app.stopLeaving()
		p.app.stopLeaving = nil
	}
	p.app.mu.Unlock()
	if shown {
		p.app.giveScreensBack()
		p.app.emit("environments:changed", nil)
	}
}

// Lock starts the lid-close sequence from the interface.
func (p *API) Lock() error {
	// Locked, the administrator mode ends (ARCHITECTURE.md 12.10).
	if p.app.Agent != nil {
		_ = p.AdminLock()
	}
	return p.app.Station.Lock()
}

// Resume ends the lock, as user activity on the station would.
func (p *API) Resume() error { return p.app.Station.Resume() }

// SetPointer applies the mouse settings.
func (p *API) setPointer(settings pointer.Settings) error { return p.app.Pointer.Set(settings) }

// SetKeyboard applies the keyboard layout and repeat.
func (p *API) setKeyboard(settings keyboard.Settings) error { return p.app.Keyboard.Set(settings) }

// IdentifyScreens shows the number and the name of every screen for a few
// seconds, and returns those of the screen of the window.
func (p *API) IdentifyScreens() (bar.Mark, error) { return p.app.identifyScreens() }

// SetPrimaryScreen chooses the primary screen of the computer, by the
// connector it is on now, remembered by the screen itself (display.Key).
func (p *API) SetPrimaryScreen(output string) error { return p.app.setPrimaryScreen(output) }

// UseEnvironment shows an environment on its screens, started or resumed if
// needed; the environments shown on one of them follow the background
// behaviour.
func (p *API) UseEnvironment(id string) error {
	defer p.app.rememberShown()
	return p.app.useEnvironment(id)
}

// ControlEnvironment pauses ("pause"), puts in standby ("standby") or stops
// ("stop") an environment; shown, it closes first.
func (p *API) ControlEnvironment(id, action string) error {
	defer p.app.rememberShown()
	err := p.app.controlEnvironment(id, action)
	// Closed by the person: its automatic backup, if due (autobackups.go).
	if err == nil && environments.Release(action) == environments.ReleaseStop {
		p.app.closedByPerson(id)
	}
	return err
}

// ForceCloseEnvironment stops at once an environment that did not follow a
// close; its unsaved work is lost.
func (p *API) ForceCloseEnvironment(id string) error {
	defer p.app.rememberShown()
	return p.app.forceCloseEnvironment(id)
}

// UseEnvironmentHere shows an environment on the screen of the compact view,
// alone there or also there when shown elsewhere.
func (p *API) UseEnvironmentHere(id string) error {
	defer p.app.rememberShown()
	return p.app.useEnvironmentHere(id)
}

// UseEnvironmentEverywhere shows an environment on every screen, as many as
// its VM shows, the screen of the view first.
func (p *API) UseEnvironmentEverywhere(id string) error {
	defer p.app.rememberShown()
	return p.app.useEnvironmentEverywhere(id)
}

// UseEnvironmentOn shows an environment on a screen of the host, by its
// output, as UseEnvironmentHere does on that of the view.
func (p *API) UseEnvironmentOn(id, output string) error {
	defer p.app.rememberShown()
	return p.app.useEnvironmentOn(id, output, false)
}

// UseEnvironmentHereOnly shows an environment on the screen of the view
// alone, moved from its other screens.
func (p *API) UseEnvironmentHereOnly(id string) error {
	defer p.app.rememberShown()
	return p.app.useEnvironmentHereOnly(id)
}

// SetEnvironmentColor chooses the colour of an environment, "#rrggbb", or
// empty for that of the catalog.
func (p *API) SetEnvironmentColor(id, color string) error {
	return p.app.setEnvironmentColor(id, color)
}

// SetEnvironmentIcon chooses an icon key, or empty for that of the catalog.
func (p *API) SetEnvironmentIcon(id, icon string) error {
	return p.app.setEnvironmentIcon(id, icon)
}

// SetEnvironmentAudio chooses whether an environment gets the output and the
// input audio of the host.
func (p *API) SetEnvironmentAudio(id string, output, input bool) error {
	return p.app.setEnvironmentAudio(id, preferences.Audio{Output: output, Input: input})
}

// SetEnvironmentGroup chooses the group of an environment, from 1 to
// preferences.Groups.
func (p *API) SetEnvironmentGroup(id string, group string) error {
	return p.app.setEnvironmentGroup(id, group)
}

// CreateGroup creates a group from the chosen environments in one save.
func (p *API) CreateGroup(name string, ids []string) (string, error) {
	var catalog []string
	for _, e := range environments.List() {
		catalog = append(catalog, e.ID)
	}
	_, placed := p.app.groupPolicies()
	for _, id := range ids {
		if slices.Contains(placed, id) {
			return "", errArchipelagoImposed
		}
	}
	group, err := p.app.Preferences.CreateGroup(name, ids, catalog, p.app.homeOrder().Groups)
	p.app.emit("environments:changed", nil)
	go p.app.tellArchipelagos()
	return group, err
}

// SetGroupName names a group, empty for its name by default.
func (p *API) SetGroupName(group string, name string) error { return p.app.setGroupName(group, name) }

// SetGroupRelease chooses what happens to the environments in memory of a
// group when one of another group starts: stop, standby or none.
func (p *API) SetGroupRelease(group string, release string) error {
	return p.app.setGroupRelease(group, release)
}

// SetEnvironmentMultiScreen chooses whether an environment may show on
// several screens, else on its primary screen only.
func (p *API) SetEnvironmentMultiScreen(id string, on bool) error {
	return p.app.setEnvironmentMultiScreen(id, on)
}

// SetEnvironmentNetwork chooses whether an environment has its network.
func (p *API) SetEnvironmentNetwork(id string, on bool) error {
	return p.app.setEnvironmentNetwork(id, on)
}

// SetEnvironmentPeripherals chooses whether an environment receives USB and
// Bluetooth devices.
func (p *API) SetEnvironmentPeripherals(id string, usb, bluetooth bool) error {
	return p.app.setEnvironmentPeripherals(id, preferences.Peripherals{USB: usb, Bluetooth: bluetooth})
}

// SetStationRules changes the rules that harden the device policy for every
// environment.
func (p *API) SetStationRules(rules settings.Rules) error { return p.app.setRules("", rules) }

// SetEnvironmentRules changes the rules that harden the device policy for an
// environment.
func (p *API) SetEnvironmentRules(id string, rules settings.Rules) error {
	return p.app.setRules(id, rules)
}

// SetEnvironmentScreens chooses the host screens of an environment, its
// primary screen first.
func (p *API) SetEnvironmentScreens(id string, outputs []string) error {
	return p.app.setEnvironmentScreens(id, outputs)
}

// SetDisplayLayout applies a layout of the screens, which comes back to the
// previous one unless kept.
func (p *API) SetDisplayLayout(layout display.Layout) error {
	defer p.app.followScreens()
	return p.app.Display.SetLayout(layout)
}
func (p *API) KeepDisplayLayout() error { return p.app.Display.KeepLayout() }
func (p *API) RevertDisplayLayout() error {
	defer p.app.followScreens()
	return p.app.Display.RevertLayout()
}

// SetBrightness changes the brightness of the built-in screen, in percent.
func (p *API) SetBrightness(level int) error { return p.app.Display.SetBrightness(level) }

// SetNightLight changes the night light of the screens.
func (p *API) setNightLight(n display.NightLight) error {
	err := p.app.Display.SetNightLight(n)
	p.app.emit("display:changed", nil)
	return err
}

// SetKeyboardBacklight changes the keyboard backlight level.
func (p *API) SetKeyboardBacklight(level int) error { return p.app.Keyboard.SetBacklight(level) }

// SetHighContrast shows the windows in high contrast, or not.
func (p *API) SetHighContrast(on bool) error { return p.app.SetHighContrast(on) }

// SetStartupSound plays the sound signature at the start, or not.
func (p *API) SetStartupSound(on bool) error {
	if p.app.accessibilityImposed().StartupSound {
		return errImposed
	}
	return p.setStartupSound(on)
}

func (p *API) setStartupSound(on bool) error {
	err := p.app.Preferences.SetStartupSound(on)
	p.app.appearanceChanged()
	return err
}

// SetScreenReader turns the screen reader of the interface on or off.
func (p *API) SetScreenReader(on bool) error { return p.app.SetScreenReader(on) }

// SetVoiceSpeed changes how fast the screen reader speaks, in percent.
func (p *API) SetVoiceSpeed(speed int) error { return p.app.SetVoiceSpeed(speed) }

// Speak says a text of the page for the screen reader: what has the focus
// (interrupt), or an announcement. Bounded and cleaned by the voice.
func (p *API) Speak(text string, interrupt bool) error { return p.app.Speak(text, interrupt) }

// SetAirplaneMode turns the Wi-Fi and the Bluetooth off, or back as they
// were (setAirplane).
func (p *API) SetAirplaneMode(on bool) error {
	err := p.app.setAirplane(on)
	p.app.publishAll()
	return err
}

func (p *API) SetBatteryPercentage(on bool) error {
	if policy.Imposed(p.app.policy().BatteryPercentage, p.app.policy().Imposed) {
		return errImposed
	}
	return p.setBatteryPercentage(on)
}

func (p *API) setBatteryPercentage(on bool) error {
	err := p.app.Preferences.SetBatteryPercentage(on)
	p.app.publishAll()
	return err
}

// SetAskDevices keeps the devices that appear on the computer, waiting for
// the person's choice, or lets them go by themselves to the islet open or
// to the one they last served (ARCHITECTURE.md 10.4).
func (p *API) SetAskDevices(on bool) error {
	if policy.Imposed(p.app.policy().AskDevices, p.app.policy().Imposed) {
		return errImposed
	}
	return p.setAskDevices(on)
}

func (p *API) setAskDevices(on bool) error {
	err := p.app.Preferences.SetAskDevices(on)
	p.app.publishAll()
	return err
}

// SetHomeCards chooses the look of the cards of the home page: "atoll" or
// "sober".
func (p *API) SetHomeCards(cards string) error {
	if policy.Imposed(p.app.policy().HomeCards, p.app.policy().Imposed) {
		return errImposed
	}
	err := p.app.Preferences.SetHomeCards(preferences.HomeCards(cards))
	p.app.publishAll()
	return err
}

// SetWaves sets how the waves behind the interface show, everywhere: the
// pages, the bars and veils, the background of the screens, the banner of
// the captive portal and the creation tool, at its next opening.
func (p *API) SetWaves(still, hidden bool) error {
	now, pol := p.app.Waves(), p.app.policy()
	if now.Still != still && policy.Imposed(pol.WavesStill, pol.Imposed) || now.Hidden != hidden && policy.Imposed(pol.WavesHidden, pol.Imposed) {
		return errImposed
	}
	// Chosen against what shows, the proposal of the policy included.
	if now.Still != still {
		_ = p.app.Preferences.MarkChosen(preferences.ChosenWavesStill)
	}
	if now.Hidden != hidden {
		_ = p.app.Preferences.MarkChosen(preferences.ChosenWavesHidden)
	}
	err := p.app.Preferences.SetWaves(preferences.Waves{Still: still, Hidden: hidden})
	p.app.publishAll()
	return err
}

// PlayTestSound plays a short chime on the default output, left then right.
func (p *API) PlayTestSound() error { return p.app.Audio.PlayTest() }

// StartInputTest shows the default input level in the interface for a
// bounded time. The audio is never recorded.
func (p *API) StartInputTest() error {
	p.app.mu.Lock()
	ctx := p.app.ctx
	p.app.mu.Unlock()
	return p.app.Audio.StartMeter(ctx, func(level int, active bool) {
		p.app.emit("audio:input-level", map[string]any{"level": level, "active": active})
	})
}

// StopInputTest stops the input level display.
func (p *API) StopInputTest() error { p.app.Audio.StopMeter(); return nil }

// Blanked tells that the page shows nothing, before the window hides.
func (p *API) Blanked() { p.app.pageBlanked() }

// Close hides the window, as the bar icon of the view shown does.
func (p *API) Close() error { p.app.hide(); return nil }

// Dismiss closes a compact view that lost the focus to a click elsewhere.
func (p *API) Dismiss() { p.app.dismiss() }

// ShowPanel tells the page the full interface shows, which the veils follow.
func (p *API) ShowPanel(panel string) error {
	if !knownPanel(panel) {
		return errors.New("rubrique inconnue")
	}
	p.app.showPanel(panel)
	return nil
}

// FitMini fits a compact view to the height of its content, within its
// limits, and gives the height it takes.
func (p *API) FitMini(device string, height int) (int, error) {
	d, ok := devices[device]
	if !ok {
		return 0, errors.New("vue inconnue")
	}
	return p.app.fitMini(d.device, height), nil
}

// OpenMini opens, from a compact view, the compact view of another target
// on the same screen, as its icon of the bar does: the tiles of the Control
// centre, and shutdown, what the computer does. Only known targets.
func (p *API) OpenMini(target string) error {
	if _, ok := devices[target]; !ok {
		return errors.New("vue inconnue")
	}
	p.app.openTarget(target, "", "")
	return nil
}

// OpenView goes, from the keyboard, to a view of Osixia Atoll on the same
// screen (Alt and 1, 2 or 3, read by the page): « Afficher » (environment), the Control
// centre (control) or the full window (full), whatever is shown. Already
// there, the key closes it, as Windows and Escape do.
func (p *API) OpenView(view string) error {
	a := p.app
	a.mu.Lock()
	log.Printf("view: key %s (visible %t, view %s, device %s)", view, a.visible, a.view, a.device)
	a.mu.Unlock()
	if view == "full" {
		a.mu.Lock()
		full := a.visible && a.view == ViewFull
		if !full {
			a.panel, a.keys = "home", true
		}
		a.mu.Unlock()
		if full {
			a.hide()
		} else {
			a.show(ViewFull)
		}
		return nil
	}
	if view != "environment" && view != "control" {
		return errors.New("vue inconnue")
	}
	d := devices[view]
	a.mu.Lock()
	if a.visible && a.view == ViewMini && a.device == d.device {
		a.mu.Unlock()
		a.hide()
		return nil
	}
	stays := a.visible && a.view == ViewMini && a.staysFor(d.device, a.viewOutput())
	a.device, a.panel, a.keys = d.device, d.panel, true
	a.mu.Unlock()
	if stays {
		a.switchMini()
		return nil
	}
	a.show(ViewMini)
	return nil
}

// Expand switches the window to the full interface on the given panel.
func (p *API) Expand(panel string) error {
	if !knownPanel(panel) {
		return errors.New("rubrique inconnue")
	}
	p.app.mu.Lock()
	p.app.panel = panel
	p.app.mu.Unlock()
	p.app.show(ViewFull)
	return nil
}

var validPanel = map[string]bool{

	"sharing":  true,
	"settings": true, "home": true, "sound": true, "network": true, "energy": true, "screen": true, "devices": true, "input": true,
	"windows": true, "about": true, "protection": true, "appearance": true, "updates": true, "organization": true, "computer": true, "persons": true, "transfer": true, "administration": true,
}

// Loaded tells that the page of the interface is drawn: the views asked
// before can show. WebKit does not always say its load finished
// (DomReady) for a window never shown, as Wails maps it at the start:
// every click then waited forever (29 octobre 2026).
func (p *API) Loaded() { p.app.DomReady(context.Background()) }

// isletPanel tells that a panel is the page of an imported islet.
func isletPanel(panel string) bool {
	e, ok := environments.Find(panel)
	return ok && e.Imported
}

// settingsSuffix names the page of the settings of an islet, after its own:
// « debian/settings ».
const settingsSuffix = "/settings"

// knownPanel tells whether the full interface has a page of that name: a
// page of its own, that of an islet, or the settings of an islet.
func knownPanel(panel string) bool {
	if islet := panelIsletID(panel); islet != panel {
		_, known := environments.Find(islet)
		return known
	}
	return validPanel[panel] || isletPanel(panel)
}

// panelIsletID is shared by page validation and the veil's colour lookup.
func panelIsletID(panel string) string {
	for _, suffix := range []string{settingsSuffix, "/resources"} {
		if islet, ok := strings.CutSuffix(panel, suffix); ok {
			return islet
		}
	}
	return panel
}

// giveBackWithin bounds the wait for the computer to get everything back: a
// VM slow to stop does not keep the session open, osixia-atoll-agent going on when
// logind removes it.
const giveBackWithin = 90 * time.Second

// giveBack asks osixia-atoll-agent, in an added session, to give everything back to
// the computer as the end of the session does, only before it, so that the
// ordinary session of the Linux finds its network and its devices; the
// interface waits for it, its dialog saying so (ARCHITECTURE.md 11.6.5).
func (p *API) giveBack() {
	agent := p.app.Agent
	if agent == nil || agent.Installation() != agentv1.Installation_INSTALLATION_SESSION {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), giveBackWithin)
	defer cancel()
	if err := agent.LeaveSession(ctx); err != nil {
		log.Printf("agent: session not left: %v", err)
		return
	}
	// The agent tells each function given back as it goes.
	for !agent.GivenBack() {
		if ctx.Err() != nil {
			log.Print("agent: not everything given back before the end of the session")
			return
		}
		if err := agent.Wait(ctx); err != nil {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}
}

// devSession tells that the interface runs in the development session
// (scripts/dev-session.sh), whose labwc outlives it.
func devSession() bool { return os.Getenv("OSIXIA_ATOLL_DEV_SESSION") != "" }
