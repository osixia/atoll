package desktop

import (
	"context"
	"errors"
	"fmt"
	"log"
	"reflect"
	"slices"
	"strings"

	"github.com/osixia/atoll/contracts/agentipc"
	devicekinds "github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The rules and the settings of one islet in the policy,
// set by the administrator from the page of the islet (ARCHITECTURE.md 8,
// « Îlots ») : a lock beside what it may use forbids it to this islet, one
// beside a setting imposes it as it is now. osixia-atoll-agent alone accepts the
// change, in the administrator mode, and bounds the islet by what it
// imposes; the interface only shows it.

// IsletPolicy is what the policy that applies imposes on an islet, for its
// page. Nameable, the policy can name it, so its rules can be set; an islet
// without a publisher it knows cannot be found by another computer.
type IsletPolicy struct {
	// Graphics3D is the setting for the next cold start, absent when unsupported.
	Graphics3D *bool `json:"graphics3d,omitempty"`
	Emulated   bool  `json:"emulated,omitempty"`
	// Windows: its system is Windows, always under Secure Boot.
	Windows  bool `json:"windows,omitempty"`
	Nameable bool `json:"nameable"`
	// NameImposed: the policy gives its name, which the person may not change.
	NameImposed bool     `json:"nameImposed"`
	Forbidden   []string `json:"forbidden"`
	// ByFile are the rights (resets, removals) its own file forbids and
	// nothing lifts (ARCHITECTURE.md 11.2): allowed again, the policy says it.
	ByFile  []string `json:"byFile,omitempty"`
	Imposed []string `json:"imposed"`
	// Devices are the parts of its rules of devices the policy imposes, as
	// it gives them, absent those it does not.
	Devices IsletDevicePolicy `json:"devices"`
	// Renewal is what the policy says of its new versions once worked in
	// (ARCHITECTURE.md 12.9, « Îlot utilisé »).
	Renewal IsletRenewal `json:"renewal"`
	// Close is the time it is given to close (ARCHITECTURE.md 11.1.2).
	Close IsletClose `json:"close"`
}

// IsletClose is the time an islet is given to close: Seconds that of its
// entry, 0 without; Default that without, by the system of its image.
type IsletClose struct {
	Seconds int `json:"seconds"`
	Default int `json:"default"`
}

// IsletRenewal is the renewal of an islet worked in, as the policy gives it:
// imposed at its closing; the backup before, "yes" or "no" imposed, "" the
// person's; the days its former version is kept, 0 without limit.
type IsletRenewal struct {
	Imposed bool   `json:"imposed"`
	Backup  string `json:"backup"`
	Days    int    `json:"days"`
}

// IsletDevicePolicy is, as for the whole computer (DevicePolicy), each part
// of the rules of the devices of an islet the policy imposes.
type IsletDevicePolicy struct {
	USBKindsOff       []string             `json:"usbKindsOff,omitempty"`
	BluetoothKindsOff []string             `json:"bluetoothKindsOff,omitempty"`
	Allowed           []settings.DeviceRef `json:"allowed,omitempty"`
	Denied            []settings.DeviceRef `json:"denied,omitempty"`
}

var cameraKind = devicekinds.KindKey(devicekinds.BusUSB, devicekinds.KindCamera)

var errNotNameable = errors.New("ne peut pas encore recevoir de règles : cet ordinateur ne lui a pas encore donné de nom, réessayez dans un instant")

// neutral values: a setting imposed so forbids nothing, and leaves the
// policy.
var (
	neutralNetwork = policy.IsletNetwork{Local: true}
	neutralFiles   = policy.IsletSending{Send: true, Receive: true}
	neutralText    = policy.IsletSending{Send: true, Receive: true, OpenURLs: true}
)

// isletForbidden tells what the islet i may not use, imposed off.
func isletForbidden(i policy.Islet) []string {
	out := []string{}
	add := func(rule string, on bool) {
		if on {
			out = append(out, rule)
		}
	}
	if m := i.Microphone; m != nil && m.Imposed {
		add("microphone", !bool(m.Value))
	}
	if s := i.Speakers; s != nil && s.Imposed {
		add("speakers", !bool(s.Value))
	}
	if n := i.Network; n != nil && n.Imposed {
		add("network", n.Value.Off)
		add("localNetwork", !n.Value.Local)
		add("internet", n.Value.TunnelsOnly)
		add("wired", n.Value.NoWired)
		add("wifi", n.Value.NoWiFi)
	}
	// In a fixed order: the state is compared from one publication to the
	// next.
	for _, p := range []struct {
		rule string
		s    *policy.Setting[policy.Permission]
	}{{"usb", i.USB}, {"bluetooth", i.Bluetooth}, {"camera", i.Camera}, {"multiScreen", i.MultiScreen}, {"copies", i.Copies}, {"resets", i.Resets}, {"removals", i.Removals}} {
		add(p.rule, p.s != nil && p.s.Imposed && !bool(p.s.Value))
	}
	if f := i.FileSending; f != nil && f.Imposed {
		add("sendFiles", !f.Value.Send)
		add("receiveFiles", !f.Value.Receive)
		// Receiving files as they are forbidden: every file it receives is
		// made safe (ARCHITECTURE.md 11.7, « Rendre sûr »).
		add("receiveAsIs", f.Value.MakeSafe)
	}
	if t := i.ClipboardSending; t != nil && t.Imposed {
		add("sendText", !t.Value.Send)
		add("receiveText", !t.Value.Receive)
		add("openUrls", !t.Value.OpenURLs)
	}
	return out
}

// byFile tells which rights the file of the islet n forbids, unless p lifts it.
func byFile(p policy.Policy, n policy.Named, l isletfile.Limits) (out []string) {
	if p.ResetForbiddenByFile(n, l) {
		out = append(out, "resets")
	}
	if p.RemovalForbiddenByFile(n, l) {
		out = append(out, "removals")
	}
	return out
}

// isletLimits is what the file of the islet id forbids.
func (a *App) isletLimits(id string) isletfile.Limits {
	if a.Islets != nil {
		for _, r := range a.Islets.List() {
			if r.ID == id {
				return r.Limits
			}
		}
	}
	return isletfile.Limits{}
}

// isletDevicePolicy gives the parts of the rules of devices i imposes; an
// imposed list empty stays a list, never absent.
func isletDevicePolicy(i policy.Islet) IsletDevicePolicy {
	var d IsletDevicePolicy
	if s := i.USBKindsOff; policy.Imposed(s, false) {
		d.USBKindsOff = append([]string{}, s.Value...)
	}
	if s := i.BluetoothKindsOff; policy.Imposed(s, false) {
		d.BluetoothKindsOff = append([]string{}, s.Value...)
	}
	if s := i.AllowedDevices; policy.Imposed(s, false) {
		d.Allowed = append([]settings.DeviceRef{}, s.Value...)
	}
	if s := i.DeniedDevices; policy.Imposed(s, false) {
		d.Denied = append([]settings.DeviceRef{}, s.Value...)
	}
	return d
}

// isletImposed tells which settings of the islet i are imposed.
func isletImposed(i policy.Islet) []string {
	out := []string{}
	for _, s := range []struct {
		name    string
		imposed bool
	}{
		{"memory", policy.Imposed(i.MemoryMiB, false)}, {"cpus", policy.Imposed(i.CPUs, false)},
		{"usbKinds", policy.Imposed(i.USBKindsOff, false)}, {"bluetoothKinds", policy.Imposed(i.BluetoothKindsOff, false)},
		{"allowedDevices", policy.Imposed(i.AllowedDevices, false)}, {"deniedDevices", policy.Imposed(i.DeniedDevices, false)},
		{"backups", policy.Imposed(i.AutomaticBackups, false)}, {"backupsKept", policy.Imposed(i.AutomaticBackupsKept, false)}, {"color", policy.Imposed(i.Color, false)}, {"icon", policy.Imposed(i.Icon, false)}, {"background", policy.Imposed(i.Background, false)},
		{"virtualization", policy.Imposed(i.Virtualization, false)},
		{"secureBoot", policy.Imposed(i.SecureBoot, false)},
		{"graphics3d", policy.Imposed(i.Graphics3D, false)},
	} {
		if s.imposed {
			out = append(out, s.name)
		}
	}
	return out
}

// isletPolicies gives, by identifier, what the policy imposes on each islet.
func (a *App) isletPolicies() map[string]IsletPolicy {
	p := a.policy()
	out := map[string]IsletPolicy{}
	for _, e := range environments.List() {
		n := a.isletKey(e.ID)
		i := p.IsletOf(n)
		imposed := isletImposed(i)
		if _, all := p.SecureBootOf(policy.Named{}, false, false); all && !slices.Contains(imposed, "secureBoot") {
			imposed = append(imposed, "secureBoot")
		}
		system, arch := a.isletSystem(e.ID)
		var graphics *bool
		if system == "linux" && arch == "amd64" {
			on, chosen := a.Preferences.EnvironmentGraphics3D(e.ID)
			next, _ := p.Graphics3DOf(n, on, chosen)
			graphics = &next
		}
		out[e.ID] = IsletPolicy{Graphics3D: graphics, Emulated: arch == "arm64", Windows: system == "windows", Nameable: n.Key != "", NameImposed: i.Name != nil && i.Name.Imposed, Forbidden: isletForbidden(i), ByFile: byFile(p, n, a.isletLimits(e.ID)), Imposed: imposed, Devices: isletDevicePolicy(i), Renewal: isletRenewal(i), Close: a.isletClose(e.ID, i)}
	}
	return out
}

// changeIsletPolicy changes the entry of the islet id in the policy of the
// computer by edit, made for it if absent, and leaves it once it gives
// nothing more.
func (a *App) changeIsletPolicy(id string, edit func(*policy.Islet) error) error {
	e, ok := environments.Find(id)
	if !ok {
		return errNoIslet
	}
	n := a.isletKey(id)
	if n.Key == "" {
		return fmt.Errorf("« %s » %s.", e.Name, errNotNameable)
	}
	return a.editPolicy(func(c *policy.Policy) error {
		i, given := c.Islets[n.Key]
		if given && i.Image != n.Image {
			return fmt.Errorf("La politique donne déjà des règles à un autre îlot nommé « %s ».", n.Key)
		}
		i.Image = n.Image
		if err := edit(&i); err != nil {
			return err
		}
		if reflect.DeepEqual(i, policy.Islet{Image: n.Image}) {
			delete(c.Islets, n.Key)
			return nil
		}
		if c.Islets == nil {
			c.Islets = map[string]policy.Islet{}
		}
		c.Islets[n.Key] = i
		return nil
	})
}

// floor changes a setting the policy may only impose as a floor: from what
// it imposes, else neutral; imposed after the change, or out of the policy
// once it forbids nothing more. A proposed value gives way.
func floor[T any](s **policy.Setting[T], neutral T, change func(*T)) {
	v := neutral
	if *s != nil && (*s).Imposed {
		v = (*s).Value
	}
	change(&v)
	if reflect.DeepEqual(v, neutral) {
		*s = nil
		return
	}
	*s = &policy.Setting[T]{Value: v, Imposed: true}
}

// withIsletRule forbids rule to the islet i, whose file forbids l, or allows
// it again.
func withIsletRule(i *policy.Islet, l isletfile.Limits, rule string, allowed bool) error {
	permission := func(s **policy.Setting[policy.Permission]) {
		floor(s, policy.Permission(true), func(v *policy.Permission) { *v = policy.Permission(allowed) })
	}
	// What the file forbids, a yes given to this islet lifts: written, never
	// left out of the policy as allowing the rest is.
	right := func(s **policy.Setting[policy.Permission], byFile bool) {
		if permission(s); allowed && byFile {
			*s = fixed(policy.Permission(true), true)
		}
	}
	switch rule {
	case "microphone":
		permission(&i.Microphone)
	case "speakers":
		permission(&i.Speakers)
	case "copies":
		permission(&i.Copies)
	case "resets":
		right(&i.Resets, l.NoReset)
	case "removals":
		right(&i.Removals, l.NoRemoval)
	case "network", "localNetwork", "internet", "wired", "wifi":
		floor(&i.Network, neutralNetwork, func(v *policy.IsletNetwork) {
			switch rule {
			case "network":
				v.Off = !allowed
			case "localNetwork":
				v.Local = allowed
			case "wired":
				v.NoWired = !allowed
			case "wifi":
				v.NoWiFi = !allowed
			default:
				v.TunnelsOnly = !allowed
			}
		})
	case "usb":
		permission(&i.USB)
	case "bluetooth":
		permission(&i.Bluetooth)
	case "camera":
		permission(&i.Camera)
	case "multiScreen":
		permission(&i.MultiScreen)
	case "sendFiles", "receiveFiles", "receiveAsIs":
		floor(&i.FileSending, neutralFiles, func(v *policy.IsletSending) {
			switch rule {
			case "sendFiles":
				v.Send = allowed
			case "receiveFiles":
				v.Receive = allowed
			default:
				v.MakeSafe = !allowed
			}
		})
	case "sendText", "receiveText", "openUrls":
		floor(&i.ClipboardSending, neutralText, func(v *policy.IsletSending) {
			switch rule {
			case "sendText":
				v.Send = allowed
			case "receiveText":
				v.Receive = allowed
			default:
				v.OpenURLs = allowed
			}
		})
	default:
		return errUnknownRule
	}
	return nil
}

// SetIsletRule, in the administrator mode, forbids rule to the islet id on
// this computer and in its policy, or allows it again.
func (p *API) SetIsletRule(id, rule string, allowed bool) error {
	return p.SetIsletRules(id, []string{rule}, allowed)
}

// ForgetGuestService stops waiting for the system of the islet id before
// giving it its network and its devices, in the administrator mode, which
// osixia-atoll-agent checks (ARCHITECTURE.md 11.1).
func (p *API) ForgetGuestService(id string) error {
	if _, ok := environments.Find(id); !ok || p.app.Agent == nil {
		return errors.New("Îlot inconnu.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	return p.app.Agent.ForgetGuestService(ctx, id)
}

// SetIsletRules forbids or allows several rules at once, those of a
// section, in one change of the policy: never half done.
func (p *API) SetIsletRules(id string, rules []string, allowed bool) error {
	if len(rules) == 0 || len(rules) > 16 {
		return errUnknownRule
	}
	limits := p.app.isletLimits(id)
	return p.app.changeIsletPolicy(id, func(i *policy.Islet) error {
		for _, rule := range rules {
			if err := withIsletRule(i, limits, rule, allowed); err != nil {
				return err
			}
		}
		return nil
	})
}

// multiScreen tells whether the islet id may show on several screens: its
// choice, unless the policy forbids it (the VM may still have one only).
func (a *App) multiScreen(id string) bool {
	m := a.policy().IsletOf(a.isletKey(id)).MultiScreen
	return a.Preferences.EnvironmentMultiScreen(id) && !(m != nil && m.Imposed && !bool(m.Value))
}

// fitScreens shows again on one screen an islet the policy no longer lets
// show on several, at once, without asking the screens otherwise.
func (a *App) fitScreens() {
	limits := a.screenLimits()
	for _, e := range environments.List() {
		if limits[e.ID] == 1 && len(a.Environments.Screens(e.ID)) > 1 {
			if err := a.setScreens(nil); err != nil {
				log.Printf("policy: screens: %v", err)
			}
			return
		}
	}
}

// keepRunning tells whether the islet id keeps running once no screen
// shows it (ARCHITECTURE.md 10.2): what its policy imposes, else the choice
// of the person, else what it proposes, else no.
func (a *App) keepRunning(id string) bool {
	on, chosen := a.Preferences.EnvironmentBackground(id)
	run, _ := a.policy().BackgroundOf(a.isletKey(id), on, chosen)
	return run
}

// SetEnvironmentBackground chooses whether the islet id keeps running once
// no screen shows it, from its next replacement; off, one kept running for
// that alone pauses at once. Refused when its policy imposes it.
func (p *API) SetEnvironmentBackground(id string, on bool) error {
	a := p.app
	if _, ok := environments.Find(id); !ok {
		return errNoIslet
	}
	choice, chosen := a.Preferences.EnvironmentBackground(id)
	if _, imposed := a.policy().BackgroundOf(a.isletKey(id), choice, chosen); imposed {
		return errImposed
	}
	err := a.Preferences.SetEnvironmentBackground(id, on)
	if !on {
		if rerr := a.Environments.Rest(context.Background(), id); rerr != nil {
			log.Printf("environments: %s: %v", id, rerr)
		}
	}
	a.publishAll()
	return err
}

// virtualization tells whether the islet id may start its own VMs from its
// next start (ARCHITECTURE.md 8.5): what its policy imposes, else the choice
// of the person, else what it proposes, else no. osixia-atoll-agent decides
// the same at the start.
func (a *App) virtualization(id string) bool {
	on, chosen := a.Preferences.EnvironmentVirtualization(id)
	allowed, _ := a.policy().VirtualizationOf(a.isletKey(id), on, chosen)
	return allowed
}

// secureBoot tells whether the Linux islet id starts under Secure Boot from
// its next start (ARCHITECTURE.md 8.5, 11.1): what its policy imposes, for
// it or for every islet, else the choice of the person, else what it
// proposes, else no. osixia-atoll-agent decides the same at the start.
func (a *App) secureBoot(id string) bool {
	on, chosen := a.Preferences.EnvironmentSecureBoot(id)
	sb, _ := a.policy().SecureBootOf(a.isletKey(id), on, chosen)
	return sb
}

// isletSecureBootRequired tells that the policy starts every Linux islet
// under Secure Boot.
func (a *App) isletSecureBootRequired() bool {
	sb, imposed := a.policy().SecureBootOf(policy.Named{}, false, false)
	return sb && imposed
}

// SetEnvironmentSecureBoot chooses whether the Linux islet id starts under
// Secure Boot, from its next start, in fallback mode too. Refused when its
// policy imposes it, and for Windows, always under it.
func (p *API) SetEnvironmentSecureBoot(id string, on bool) error {
	a := p.app
	if _, ok := environments.Find(id); !ok {
		return errNoIslet
	}
	if a.windowsIslet(id) {
		return errors.New("Windows démarre toujours ainsi.")
	}
	choice, chosen := a.Preferences.EnvironmentSecureBoot(id)
	if _, imposed := a.policy().SecureBootOf(a.isletKey(id), choice, chosen); imposed {
		return errImposed
	}
	err := a.Preferences.SetEnvironmentSecureBoot(id, on)
	a.publishAll()
	return err
}

// A policy proposal leaves the setting to the person.
func (a *App) isletGraphics3D() string {
	on, imposed := a.policy().Graphics3DOf(policy.Named{}, false, false)
	if !imposed {
		return ""
	}
	if on {
		return "on"
	}
	return "off"
}

// SetIsletGraphics3D fixes or releases the global setting in administrator mode.
func (p *API) SetIsletGraphics3D(choice string) error {
	return p.app.editPolicy(func(c *policy.Policy) error {
		switch choice {
		case "choice":
			c.IsletGraphics3D = nil
		case "on", "off":
			c.IsletGraphics3D = fixed(choice == "on", true)
		default:
			return errUnknownRule
		}
		return nil
	})
}

// SetEnvironmentGraphics3D remembers the personal choice for the next cold start.
func (p *API) SetEnvironmentGraphics3D(id string, on bool) error {
	a := p.app
	if _, ok := environments.Find(id); !ok {
		return errNoIslet
	}
	if system, arch := a.isletSystem(id); system != "linux" || arch != "amd64" {
		return errUnknownRule
	}
	if _, imposed := a.policy().Graphics3DOf(a.isletKey(id), on, true); imposed {
		return errImposed
	}
	err := a.Preferences.SetEnvironmentGraphics3D(id, on)
	a.publishAll()
	return err
}

// SetEnvironmentVirtualization chooses whether the islet id may start its
// own VMs, from its next start. Refused when its policy imposes it.
func (p *API) SetEnvironmentVirtualization(id string, on bool) error {
	a := p.app
	if _, ok := environments.Find(id); !ok {
		return errNoIslet
	}
	if on && a.emulatedIslet(id) {
		return errors.New("Cette fonction n’est pas disponible en mode de dépannage.")
	}
	choice, chosen := a.Preferences.EnvironmentVirtualization(id)
	if _, imposed := a.policy().VirtualizationOf(a.isletKey(id), choice, chosen); imposed {
		return errImposed
	}
	err := a.Preferences.SetEnvironmentVirtualization(id, on)
	a.publishAll()
	return err
}

// speakersForbidden tells whether the policy forbids the islet id its
// speakers. The agent enforces the decision on the stream.
func (a *App) speakersForbidden(id string) bool {
	s := a.policy().IsletOf(a.isletKey(id)).Speakers
	return s != nil && s.Imposed && !bool(s.Value)
}

// FixIsletSetting, in the administrator mode, imposes a setting of the
// islet id as it is now, on this computer and in its policy; open again,
// the setting is the person's again.
func (p *API) FixIsletSetting(id, setting string, imposed bool) error {
	a := p.app
	e, ok := environments.Find(id)
	if !ok {
		return errNoIslet
	}
	// The value of the moment, read before the change.
	var set func(*policy.Islet) error
	switch setting {
	case "memory", "cpus":
		r := a.allot(id)
		if imposed && (r.MemoryMiB <= 0 || r.CPUs <= 0) {
			return errors.New("La mémoire et les processeurs de cet îlot ne sont pas encore connus.")
		}
		set = func(i *policy.Islet) error {
			if setting == "memory" {
				i.MemoryMiB = fixed(r.MemoryMiB, imposed)
			} else {
				i.CPUs = fixed(r.CPUs, imposed)
			}
			return nil
		}
	case "backups", "backupsKept":
		if !e.Backupable {
			return errNoIslet
		}
		b, _ := a.automaticBackups(id)
		set = func(i *policy.Islet) error {
			if setting == "backups" {
				i.AutomaticBackups = fixed(b.Enabled, imposed)
			} else {
				i.AutomaticBackupsKept = fixed(b.Keep, imposed)
			}
			return nil
		}
	case "usbKinds", "bluetoothKinds", "allowedDevices", "deniedDevices":
		// The rules of the islet as they apply now; the camera has its own
		// lock.
		now := a.environmentRules(id)
		kinds := func(bus string) []string {
			return slices.DeleteFunc(slices.Clone(now.Off), func(k string) bool { return !strings.HasPrefix(k, bus+"/") || k == cameraKind })
		}
		refs := func(list []settings.DeviceRef) []settings.DeviceRef { return append([]settings.DeviceRef{}, list...) }
		set = func(i *policy.Islet) error {
			switch setting {
			case "usbKinds":
				i.USBKindsOff = fixed(append([]string{}, kinds(settings.BusUSB)...), imposed)
			case "bluetoothKinds":
				i.BluetoothKindsOff = fixed(append([]string{}, kinds(settings.BusBluetooth)...), imposed)
			case "allowedDevices":
				i.AllowedDevices = fixed(refs(now.Allow), imposed)
			default:
				i.DeniedDevices = fixed(refs(now.Deny), imposed)
			}
			return nil
		}
	case "background":
		run := a.keepRunning(id)
		set = func(i *policy.Islet) error { i.Background = fixed(run, imposed); return nil }
	case "virtualization":
		allowed := a.virtualization(id)
		set = func(i *policy.Islet) error { i.Virtualization = fixed(allowed, imposed); return nil }
	case "graphics3d":
		if system, arch := a.isletSystem(id); system != "linux" || arch != "amd64" {
			return errUnknownRule
		}
		on, chosen := a.Preferences.EnvironmentGraphics3D(id)
		next, _ := a.policy().Graphics3DOf(a.isletKey(id), on, chosen)
		set = func(i *policy.Islet) error { i.Graphics3D = fixed(next, imposed); return nil }
	case "secureBoot":
		if a.windowsIslet(id) {
			return errUnknownRule
		}
		on := a.secureBoot(id)
		set = func(i *policy.Islet) error { i.SecureBoot = fixed(on, imposed); return nil }
	case "color":
		if imposed && e.Color == "" {
			return errors.New("Choisissez d’abord une couleur.")
		}
		set = func(i *policy.Islet) error { i.Color = fixed(e.Color, imposed); return nil }
	case "icon":
		if imposed && e.Icon == "" {
			return errors.New("Choisissez d’abord une icône.")
		}
		set = func(i *policy.Islet) error { i.Icon = fixed(e.Icon, imposed); return nil }
	default:
		return errUnknownRule
	}
	if err := a.changeIsletPolicy(id, set); err != nil {
		return err
	}
	a.applyIsletAppearance()
	a.emit("environments:changed", nil)
	a.publishAll()
	return nil
}

func isletRenewal(i policy.Islet) IsletRenewal {
	r := IsletRenewal{Imposed: i.Renew != nil && i.Renew.Imposed && i.Renew.Value}
	if i.RenewBackup != nil && i.RenewBackup.Imposed {
		r.Backup = map[bool]string{true: "yes", false: "no"}[i.RenewBackup.Value]
	}
	if i.PreviousDays != nil {
		r.Days = i.PreviousDays.Value
	}
	return r
}

// SetIsletRenewal, in the administrator mode, writes in the policy of the
// islet id what it says of its renewal (ARCHITECTURE.md 12.9): imposed at
// its closing or not; the backup before, "yes" or "no" imposed, "" left to
// the person; the days its former version is kept, 0 without limit.
func (p *API) SetIsletRenewal(id string, imposed bool, backup string, days int) error {
	if days < 0 || days > policy.MaxPreviousDays || (backup != "" && backup != "yes" && backup != "no") {
		return errors.New("Ce réglage n’est pas valide.")
	}
	return p.app.changeIsletPolicy(id, func(i *policy.Islet) error {
		i.Renew = nil
		if imposed {
			i.Renew = &policy.Setting[bool]{Value: true, Imposed: true}
		}
		i.RenewBackup = nil
		if backup != "" {
			i.RenewBackup = &policy.Setting[bool]{Value: backup == "yes", Imposed: true}
		}
		i.PreviousDays = nil
		if days > 0 {
			i.PreviousDays = &policy.Setting[int]{Value: days, Imposed: true}
		}
		return nil
	})
}

// isletClose is the time the islet id, of entry i, is given to close; the
// default by the system its islet file gives, as osixia-atoll-agent keeps it from
// the manifest it verified, Linux when unknown.
func (a *App) isletClose(id string, i policy.Islet) IsletClose {
	c := IsletClose{Default: int(policy.Policy{}.CloseTime(policy.Named{}, a.windowsIslet(id)).Seconds())}
	if i.CloseSeconds != nil {
		c.Seconds = i.CloseSeconds.Value
	}
	return c
}

// SetIsletCloseTime, in the administrator mode, writes in the policy of the
// islet id the time it is given to close (ARCHITECTURE.md 11.1.2), from
// policy.MinCloseSeconds to policy.MaxCloseSeconds; 0 gives it back the
// default of its system.
func (p *API) SetIsletCloseTime(id string, seconds int) error {
	if seconds != 0 && (seconds < policy.MinCloseSeconds || seconds > policy.MaxCloseSeconds) {
		return errors.New("Ce réglage n’est pas valide.")
	}
	return p.app.changeIsletPolicy(id, func(i *policy.Islet) error {
		i.CloseSeconds = nil
		if seconds > 0 {
			i.CloseSeconds = &policy.Setting[int]{Value: seconds, Imposed: true}
		}
		return nil
	})
}

func (a *App) isletSystem(id string) (system, arch string) {
	if a.Islets != nil {
		for _, r := range a.Islets.List() {
			if r.ID == id {
				return r.System, r.Arch()
			}
		}
	}
	return "", ""
}

func (a *App) windowsIslet(id string) bool {
	system, _ := a.isletSystem(id)
	return system == "windows"
}

func (a *App) emulatedIslet(id string) bool {
	_, arch := a.isletSystem(id)
	return arch == "arm64"
}
