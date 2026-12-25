package policy

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/contracts/isletfile"
)

// The islets the policy gives settings to (ARCHITECTURE.md 12.11), each
// named as every computer knows it: an instance by its name, unique on the
// computer, travail, with the publisher and the name of the signed image it
// starts from, osixia/debian, both kept by osixia-atoll-agent when it added the
// instance for this entry, never later; an environment of base by its
// identifier, internet, which Atoll gives, without image. An islet the
// person made herself, from a signed image or a frozen one, is named by no
// entry: the settings of the whole computer apply to it.

// Islet is what the policy gives an islet, each setting absent, proposed or
// imposed: imposed, a floor the person may only harden; proposed, the
// setting until she chooses hers.
type Islet struct {
	// InitialImage chooses the signed image for initial creation after an
	// offline import; updates still follow Tag.
	InitialImage string `json:"initialImage,omitempty"`
	// InitialName sets the local display name at first creation from an export.
	InitialName string `json:"initialName,omitempty"`
	// InitialTag is the tag of its catalog the person chose for the islet
	// exported (ARCHITECTURE.md 12.9, « Étiquettes »), given to the islet
	// made from InitialImage, never latest: a choice of the person, which
	// Tag goes before.
	InitialTag string `json:"initialTag,omitempty"`
	// Image is the publisher and the name of the signed image of an
	// instance, osixia/debian; empty for an environment of base.
	Image string `json:"image,omitempty"`
	// Tag is the tag of its image the instance is made from and follows in
	// its updates, as stable, its latest when empty: the version its
	// publisher names so in his signed catalog.
	Tag string `json:"tag,omitempty"`
	// Name is the name the instance is shown by, that of its image when
	// absent; imposed, the person may not change it.
	Name *Setting[string] `json:"name,omitempty"`
	// Installed, imposed, has the system make the instance, which the person
	// may not remove, or keeps it from being made under this name; proposed,
	// puts it forward among those to add. For an instance only: an
	// environment of base is always there.
	Installed *Setting[bool] `json:"installed,omitempty"`
	// MemoryMiB and CPUs are its memory, in MiB, and its processors.
	MemoryMiB *Setting[int] `json:"memoryMiB,omitempty"`
	CPUs      *Setting[int] `json:"cpus,omitempty"`
	// Microphone lets it use the microphone of the computer, Speakers its
	// speakers or headphones.
	Microphone *Setting[Permission] `json:"microphone,omitempty"`
	Speakers   *Setting[Permission] `json:"speakers,omitempty"`
	// USB, Bluetooth and Camera let it receive devices of these, each
	// forbidden on its own; the four parts of its own rules, each imposed
	// as it is, as those of the whole computer (devices.go): the USB kinds
	// and the Bluetooth kinds turned off, the only devices accepted, the
	// devices never accepted. DevicesNow puts them together.
	USB               *Setting[Permission]    `json:"usb,omitempty"`
	Bluetooth         *Setting[Permission]    `json:"bluetooth,omitempty"`
	Camera            *Setting[Permission]    `json:"camera,omitempty"`
	USBKindsOff       *Setting[[]string]      `json:"usbKindsOff,omitempty"`
	BluetoothKindsOff *Setting[[]string]      `json:"bluetoothKindsOff,omitempty"`
	AllowedDevices    *Setting[[]devices.Ref] `json:"allowedDevices,omitempty"`
	DeniedDevices     *Setting[[]devices.Ref] `json:"deniedDevices,omitempty"`
	// FileSending and ClipboardSending are its share of the sends between
	// islets, within the rules of the whole computer.
	FileSending      *Setting[IsletSending] `json:"fileSending,omitempty"`
	ClipboardSending *Setting[IsletSending] `json:"clipboardSending,omitempty"`
	// Network is its access to the local network and through private
	// networks only.
	Network *Setting[IsletNetwork] `json:"network,omitempty"`
	// AutomaticBackups are its automatic backups, over those of the whole
	// computer (backups.go).
	AutomaticBackups     *Setting[bool] `json:"automaticBackups,omitempty"`
	AutomaticBackupsKept *Setting[int]  `json:"automaticBackupsKept,omitempty"`
	// Color and Icon are those it is shown with, in its bars and on the
	// home page (appearance.go).
	Color *Setting[string] `json:"color,omitempty"`
	Icon  *Setting[string] `json:"icon,omitempty"`
	// MultiScreen lets it show on several screens, within what its VM shows.
	MultiScreen *Setting[Permission] `json:"multiScreen,omitempty"`
	// Copies lets the person copy the instance as it is now, within the
	// setting of the whole computer (IsletCopies).
	Copies *Setting[Permission] `json:"copies,omitempty"`
	// Resets and Removals let the person reset the instance, and remove it,
	// within the settings of the whole computer (IsletResets, IsletRemovals).
	// Imposed on, it lifts what the file of the islet forbids (isletfile.Limits).
	Resets   *Setting[Permission] `json:"resets,omitempty"`
	Removals *Setting[Permission] `json:"removals,omitempty"`
	// Renew, imposed true, makes the instance, worked in, again over each
	// new version at its closing, after a warning (ARCHITECTURE.md 12.9,
	// « Îlot utilisé »); RenewBackup keeps its former version aside first,
	// imposed or proposed, yes without; PreviousDays, 1 to 90, drops that
	// former version after so many days, kept without limit without.
	Renew        *Setting[bool] `json:"renew,omitempty"`
	RenewBackup  *Setting[bool] `json:"renewBackup,omitempty"`
	PreviousDays *Setting[int]  `json:"previousDays,omitempty"`
	// CloseSeconds is the time its clean stop is given before the question
	// to force it, or its cut when nobody is there (ARCHITECTURE.md 11.1.2),
	// MinCloseSeconds to MaxCloseSeconds; CloseTime without.
	CloseSeconds *Setting[int] `json:"closeSeconds,omitempty"`
	// Background, true, keeps the instance running once no screen shows
	// it, for a long computation, instead of pausing it (ARCHITECTURE.md
	// 10.2): the choice of the person unless imposed.
	Background *Setting[bool] `json:"background,omitempty"`
	// Virtualization, true, lets the islet start its own VMs (WSL 2,
	// Hyper-V and the virtualization based security of Windows, KVM under
	// Linux), at the risk of ARCHITECTURE.md 11.1: the choice of the person
	// unless imposed, off without.
	Virtualization *Setting[bool] `json:"nestedVirtualization,omitempty"`
	Graphics3D     *Setting[bool] `json:"graphics3d,omitempty"`
	// SecureBoot, true, starts a Linux islet under Secure Boot with the
	// Microsoft keys of the distribution's variables model, as Windows
	// (ARCHITECTURE.md 11.1, « Démarrage vérifié des îlots Linux »): the
	// choice of the person unless imposed, off without; never from its
	// image. IsletSecureBoot gives it to every islet.
	SecureBoot *Setting[bool] `json:"secureBoot,omitempty"`
}

// Bounds of the time an islet is given to stop cleanly, and those without
// policy: Windows installs its updates while it stops.
const (
	MinCloseSeconds     = 10
	MaxCloseSeconds     = 900
	linuxCloseSeconds   = 30
	windowsCloseSeconds = 300
)

// CloseTime is the time the islet n is given to stop cleanly, the same
// wherever it closes (ARCHITECTURE.md 11.1.2): that of its entry, imposed
// or proposed, the person having no choice of hers; without, by the system
// of its image, windows or not.
func (p Policy) CloseTime(n Named, windows bool) time.Duration {
	seconds := linuxCloseSeconds
	if windows {
		seconds = windowsCloseSeconds
	}
	if r := p.IsletOf(n).CloseSeconds; r != nil && r.Value >= MinCloseSeconds && r.Value <= MaxCloseSeconds {
		seconds = r.Value
	}
	return time.Duration(seconds) * time.Second
}

// VirtualizationOf tells whether the islet n may start its own VMs, applied
// by osixia-atoll-agent at its next start: what the policy imposes, else the
// choice of the person (chosen, when she made one), else what it proposes,
// else no; and whether the policy imposes it.
func (p Policy) VirtualizationOf(n Named, on, chosen bool) (allowed, imposed bool) {
	return settingOf(p.IsletOf(n).Virtualization, on, chosen)
}

// Graphics3DOf resolves the Linux AMD64 choice before the hardware check.
// A mandatory denial at either level always wins (section 8.5).
func (p Policy) Graphics3DOf(n Named, on, chosen bool) (bool, bool) {
	all := fold(p.IsletGraphics3D, p.Imposed)
	if all != nil && all.Imposed && !all.Value {
		return false, true
	}
	r := p.IsletOf(n).Graphics3D
	if r == nil || !r.Imposed && all != nil && all.Imposed {
		r = all
	}
	if r == nil && !chosen {
		return true, false
	}
	return settingOf(r, on, chosen)
}

// SecureBootOf tells whether the Linux islet n starts under Secure Boot,
// applied by osixia-atoll-agent at its next start: on for every islet when
// the policy imposes it for all (IsletSecureBoot), else what it imposes on
// the islet, else what it imposes for all, else the choice of the person
// (chosen, when she made one), else what it proposes for the islet, then
// for all, else no; and whether the policy imposes it.
func (p Policy) SecureBootOf(n Named, on, chosen bool) (bool, bool) {
	all := fold(p.IsletSecureBoot, p.Imposed)
	if all != nil && all.Imposed && all.Value {
		return true, true
	}
	r := p.IsletOf(n).SecureBoot
	if r == nil || !r.Imposed && all != nil && all.Imposed {
		r = all
	}
	return settingOf(r, on, chosen)
}

// settingOf is a choice of the person over a setting of the policy: what it
// imposes, else her choice, else what it proposes, else no.
func settingOf(r *Setting[bool], on, chosen bool) (bool, bool) {
	switch {
	case r != nil && r.Imposed:
		return r.Value, true
	case chosen:
		return on, false
	case r != nil:
		return r.Value, false
	}
	return false, false
}

// BackgroundOf tells whether the islet n keeps running once no screen shows
// it: what the policy imposes, else the choice of the person (chosen, when
// she made one), else what it proposes, else no, it pauses; and whether
// the policy imposes it.
func (p Policy) BackgroundOf(n Named, on, chosen bool) (run, imposed bool) {
	return settingOf(p.IsletOf(n).Background, on, chosen)
}

// MaxPreviousDays bounds the days a former version is kept by the policy.
const MaxPreviousDays = 90

// RenewOf is what the policy says of the renewal of the islet n: imposed at
// its closing; the backup before, and whether imposed; the days its former
// version is kept, 0 without limit.
func (p Policy) RenewOf(n Named) (imposed, backup, backupImposed bool, days int) {
	r := p.IsletOf(n)
	imposed = r.Renew != nil && r.Renew.Imposed && r.Renew.Value
	backup = true
	if r.RenewBackup != nil {
		backup, backupImposed = r.RenewBackup.Value, r.RenewBackup.Imposed
	}
	if r.PreviousDays != nil {
		days = r.PreviousDays.Value
	}
	return imposed, backup, backupImposed, days
}

// Permission lets an islet use something of the computer.
type Permission bool

func (a Permission) Harden(b Permission) Permission { return a && b }
func (a Permission) Within(floor Permission) bool   { return !bool(a) || bool(floor) }

// IsletDevices are the buses an islet may receive devices from, and its
// own rules beside those of the whole computer.
type IsletDevices struct {
	USB       bool          `json:"usb"`
	Bluetooth bool          `json:"bluetooth"`
	Rules     devices.Rules `json:"rules"`
}

func (a IsletDevices) Harden(b IsletDevices) IsletDevices {
	return IsletDevices{USB: a.USB && b.USB, Bluetooth: a.Bluetooth && b.Bluetooth, Rules: a.Rules.Harden(b.Rules)}
}

func (a IsletDevices) Within(floor IsletDevices) bool {
	return (!a.USB || floor.USB) && (!a.Bluetooth || floor.Bluetooth) && a.Rules.Within(floor.Rules)
}

// DevicesNow puts together what the islet i (IsletOf) imposes on its
// devices, nil for nothing: the buses and the camera it may not use, and
// its own rules, a floor the person's only harden.
func (i Islet) DevicesNow() *Setting[IsletDevices] {
	off := func(s *Setting[Permission]) bool { return s != nil && s.Imposed && !bool(s.Value) }
	r, given := deviceParts(i.USBKindsOff, i.BluetoothKindsOff, i.AllowedDevices, i.DeniedDevices, false)
	d := IsletDevices{USB: !off(i.USB), Bluetooth: !off(i.Bluetooth), Rules: r}
	if camera := devices.KindKey(devices.BusUSB, devices.KindCamera); off(i.Camera) && !slices.Contains(d.Rules.Off, camera) {
		d.Rules.Off = append(d.Rules.Off, camera)
	}
	if !given && d.USB && d.Bluetooth && !off(i.Camera) {
		return nil
	}
	return &Setting[IsletDevices]{Value: d, Imposed: true}
}

// IsletSending is whether an islet sends, receives, and, for copied text
// only, opens the web links it receives; for files only, whether every
// file it receives is made safe, whatever islet sends it, imposed only
// (ARCHITECTURE.md 11.7, « Rendre sûr »).
type IsletSending struct {
	Send     bool `json:"send"`
	Receive  bool `json:"receive"`
	OpenURLs bool `json:"openUrls,omitempty"`
	MakeSafe bool `json:"makeSafe,omitempty"`
}

func (a IsletSending) Harden(b IsletSending) IsletSending {
	return IsletSending{Send: a.Send && b.Send, Receive: a.Receive && b.Receive, OpenURLs: a.OpenURLs && b.OpenURLs, MakeSafe: a.MakeSafe || b.MakeSafe}
}

func (a IsletSending) Within(floor IsletSending) bool { return a.Harden(floor) == a }

// IsletNetwork is whether an islet has no network at all, whether it
// reaches the devices of the local network of the computer, whether it
// reaches anything else through its private networks only, and whether it
// has no network while the computer is connected by cable, or by Wi-Fi.
type IsletNetwork struct {
	Off         bool `json:"off,omitempty"`
	Local       bool `json:"local"`
	TunnelsOnly bool `json:"tunnelsOnly,omitempty"`
	NoWired     bool `json:"noWired,omitempty"`
	NoWiFi      bool `json:"noWifi,omitempty"`
}

func (a IsletNetwork) Harden(b IsletNetwork) IsletNetwork {
	return IsletNetwork{Off: a.Off || b.Off, Local: a.Local && b.Local, TunnelsOnly: a.TunnelsOnly || b.TunnelsOnly, NoWired: a.NoWired || b.NoWired, NoWiFi: a.NoWiFi || b.NoWiFi}
}

func (a IsletNetwork) Within(floor IsletNetwork) bool { return a.Harden(floor) == a }

// Bounds of what a policy may give, whatever the computer: what does not
// fit is cut to the computer when it applies.
const (
	minMemoryMiB, maxMemoryMiB = 256, 1 << 20
	maxCPUs                    = 1024
	maxIslets                  = 256
)

var (
	// InstanceKey is the name of an instance, or the identifier of an
	// environment of base.
	InstanceKey = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	imageKey    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}/[a-z0-9][a-z0-9-]{0,63}$`)
	// imageTag is a tag of a catalog (catalog.TagPattern).
	imageTag = regexp.MustCompile(`^[0-9a-z][0-9a-z.+-]{0,31}$`)
)

const maxNameRunes = 64

// Named is an islet as the policy names it: Key, its instance name or the
// identifier of an environment of base; Image, the signed image of the
// instance, publisher/islet, empty for an environment of base. The zero
// value names none.
type Named struct{ Key, Image string }

// NamedIslet names an islet in a policy: an instance by the name osixia-atoll-agent
// kept for it and its verified image, an environment of base by its
// identifier; none for an islet added under no instance name.
func NamedIslet(id, instance, publisher, islet string, added bool) Named {
	switch {
	case !added:
		return Named{Key: id}
	case instance != "" && publisher != "" && islet != "":
		return Named{Key: instance, Image: publisher + "/" + islet}
	case instance != "" && publisher == "" && islet == "":
		return Named{Key: instance}
	}
	return Named{}
}

func (p Policy) validateIslets() error {
	if len(p.Islets) > maxIslets {
		return fmt.Errorf("trop d’îlots dans la politique")
	}
	for _, key := range slices.Sorted(maps.Keys(p.Islets)) {
		r := p.Islets[key]
		if !InstanceKey.MatchString(key) {
			return fmt.Errorf("îlot %q inconnu : un nom d’instance en minuscules, chiffres et tirets", key)
		}
		if r.InitialImage != "" && !ValidFilePrint(r.InitialImage) {
			return fmt.Errorf("image de départ de %s invalide", key)
		}
		if r.InitialName != "" && (r.InitialImage == "" || !ValidInitialName(r.InitialName)) {
			return fmt.Errorf("nom de départ de %s invalide", key)
		}
		if r.InitialTag != "" && (r.InitialImage == "" || r.Image == "" || r.InitialTag == "latest" || !imageTag.MatchString(r.InitialTag)) {
			return fmt.Errorf("tag de départ de %s invalide", key)
		}
		if r.Image != "" && !imageKey.MatchString(r.Image) {
			return fmt.Errorf("image de %s invalide : l’éditeur et le nom de l’îlot, osixia/debian", key)
		}
		if r.Tag != "" && (r.Image == "" || !imageTag.MatchString(r.Tag)) {
			return fmt.Errorf("tag de %s invalide : avec une image, des minuscules, des chiffres, des points et des tirets", key)
		}
		if r.Name != nil && !validName(r.Name.Value) {
			return fmt.Errorf("nom de %s invalide", key)
		}
		if r.Image == "" && (r.Name != nil || r.Installed != nil) {
			return fmt.Errorf("%s n’a pas d’image : seule une instance a un nom ou une présence", key)
		}
		if r.MemoryMiB != nil && (r.MemoryMiB.Value < minMemoryMiB || r.MemoryMiB.Value > maxMemoryMiB) {
			return fmt.Errorf("mémoire de %s invalide", key)
		}
		if r.CPUs != nil && (r.CPUs.Value < 1 || r.CPUs.Value > maxCPUs) {
			return fmt.Errorf("processeurs de %s invalides", key)
		}
		if err := validateDeviceParts(r.USBKindsOff, r.BluetoothKindsOff, r.AllowedDevices, r.DeniedDevices, p.Imposed); err != nil {
			return fmt.Errorf("périphériques de %s : %w", key, err)
		}
		if r.AutomaticBackupsKept != nil {
			if err := ValidateBackupsKept(r.AutomaticBackupsKept.Value); err != nil {
				return fmt.Errorf("sauvegardes de %s : %w", key, err)
			}
		}
		if r.PreviousDays != nil && (r.PreviousDays.Value < 1 || r.PreviousDays.Value > MaxPreviousDays) {
			return fmt.Errorf("durée de l’ancienne version de %s invalide : de 1 à %d jours", key, MaxPreviousDays)
		}
		if r.CloseSeconds != nil && (r.CloseSeconds.Value < MinCloseSeconds || r.CloseSeconds.Value > MaxCloseSeconds) {
			return fmt.Errorf("délai de fermeture de %s invalide : de %d à %d secondes", key, MinCloseSeconds, MaxCloseSeconds)
		}
		if r.FileSending != nil && r.FileSending.Value.OpenURLs {
			return fmt.Errorf("envoi de fichiers de %s invalide : pas de liens", key)
		}
		// Chosen at each send, « Rendre sûr » leaves nothing to propose:
		// refused rather than ignored, or the organisation would believe the
		// files made safe.
		if r.FileSending != nil && r.FileSending.Value.MakeSafe && !Imposed(r.FileSending, p.Imposed) {
			return fmt.Errorf("envoi de fichiers de %s invalide : rendre sûr (makeSafe) s’impose, ne se propose pas", key)
		}
		if r.ClipboardSending != nil && r.ClipboardSending.Value.MakeSafe {
			return fmt.Errorf("envoi de texte de %s invalide : rien à rendre sûr", key)
		}
	}
	return nil
}

// ValidInitialName bounds a local name supplied by a portable import.
func ValidInitialName(name string) bool {
	return validName(name) && utf8.RuneCountInString(name) <= 32 && name == strings.TrimSpace(name) && !strings.ContainsFunc(name, func(c rune) bool {
		return unicode.In(c, unicode.Cf, unicode.Co, unicode.Cs, unicode.Zl, unicode.Zp) || c == unicode.ReplacementChar
	})
}

// validName: a name to show, of some letters, without control characters.
func validName(name string) bool {
	if !utf8.ValidString(name) || strings.TrimSpace(name) == "" || utf8.RuneCountInString(name) > maxNameRunes {
		return false
	}
	return !strings.ContainsFunc(name, unicode.IsControl)
}

// normalized gives each setting of the islet its own imposed mark.
func (r Islet) normalized(all bool) Islet {
	return Islet{Image: r.Image, Tag: r.Tag, InitialImage: r.InitialImage, InitialName: r.InitialName, InitialTag: r.InitialTag, Name: fold(r.Name, all), Installed: fold(r.Installed, all), MemoryMiB: fold(r.MemoryMiB, all), CPUs: fold(r.CPUs, all), Microphone: fold(r.Microphone, all), Speakers: fold(r.Speakers, all), USB: fold(r.USB, all), Bluetooth: fold(r.Bluetooth, all), Camera: fold(r.Camera, all),
		USBKindsOff: fold(r.USBKindsOff, all), BluetoothKindsOff: fold(r.BluetoothKindsOff, all), AllowedDevices: fold(r.AllowedDevices, all), DeniedDevices: fold(r.DeniedDevices, all),
		FileSending: fold(r.FileSending, all), ClipboardSending: fold(r.ClipboardSending, all), Network: fold(r.Network, all), Copies: fold(r.Copies, all), Resets: fold(r.Resets, all), Removals: fold(r.Removals, all), MultiScreen: fold(r.MultiScreen, all), Color: fold(r.Color, all), Icon: fold(r.Icon, all), AutomaticBackups: fold(r.AutomaticBackups, all), AutomaticBackupsKept: fold(r.AutomaticBackupsKept, all),
		Renew: fold(r.Renew, all), RenewBackup: fold(r.RenewBackup, all), PreviousDays: fold(r.PreviousDays, all), CloseSeconds: fold(r.CloseSeconds, all), Background: fold(r.Background, all), Virtualization: fold(r.Virtualization, all), SecureBoot: fold(r.SecureBoot, all), Graphics3D: fold(r.Graphics3D, all)}
}

// FirstName is the display name to use when creating an imported instance.
func (r Islet) FirstName() string {
	if r.Name != nil && (r.Name.Imposed || r.InitialName == "") {
		return r.Name.Value
	}
	return r.InitialName
}

// IsletOf gives what the policy gives the islet n, each setting with its
// own imposed mark: its entry, when it names the same image; nothing for
// none, nor for an instance whose image is not that of its entry.
func (p Policy) IsletOf(n Named) Islet {
	r, ok := p.Islets[n.Key]
	if n.Key == "" || !ok || r.Image != n.Image {
		return Islet{}
	}
	return r.normalized(p.Imposed)
}

// MemoryImposed and CPUsImposed tell whether the person may not change
// them for the islet n.
func (p Policy) MemoryImposed(n Named) bool {
	r := p.IsletOf(n).MemoryMiB
	return r != nil && r.Imposed
}

func (p Policy) CPUsImposed(n Named) bool {
	r := p.IsletOf(n).CPUs
	return r != nil && r.Imposed
}

// NameImposed tells whether the person may not rename the islet n.
func (p Policy) NameImposed(n Named) bool {
	r := p.IsletOf(n).Name
	return r != nil && r.Imposed
}

// Required tells whether the policy has the system make the instance n,
// which may not be removed; Refused, whether it keeps it from being made.
func (p Policy) Required(n Named) bool {
	i := p.IsletOf(n).Installed
	return i != nil && i.Imposed && i.Value
}

func (p Policy) Refused(n Named) bool {
	i := p.IsletOf(n).Installed
	return i != nil && i.Imposed && !i.Value
}

// RequiresKey tells whether the policy has the system make the instance
// key, whatever its image: an entry whose image or version changes still
// imposes it.
func (p Policy) RequiresKey(key string) bool {
	r, ok := p.Islets[key]
	return ok && p.Required(Named{Key: key, Image: r.Image})
}

// LiftedIslets are the instances former imposes and next no longer does, in
// the order of their names, those it now refuses included.
func LiftedIslets(former, next Policy) []string {
	var keys []string
	for _, n := range former.RequiredIslets() {
		if !next.RequiresKey(n.Key) {
			keys = append(keys, n.Key)
		}
	}
	return keys
}

// ForbiddenIslets are the instances next refuses, each by its name and its
// image, and former did not, in the order of their names: their presence
// imposed off, and nothing else (ARCHITECTURE.md 8.5, « Présence levée »).
func ForbiddenIslets(former, next Policy) []Named {
	var named []Named
	for _, key := range slices.Sorted(maps.Keys(next.Islets)) {
		if n := (Named{Key: key, Image: next.Islets[key].Image}); n.Image != "" && next.Refused(n) && !former.Refused(n) {
			named = append(named, n)
		}
	}
	return named
}

// TagOf is the tag the islet n follows, catalog.Latest when the policy
// names none.
func (p Policy) TagOf(n Named) string {
	if tag := p.IsletOf(n).Tag; tag != "" {
		return tag
	}
	return "latest"
}

// RequiredIslets are the instances the policy has the system make, in the
// order of their names.
func (p Policy) RequiredIslets() []Named {
	var named []Named
	for _, key := range slices.Sorted(maps.Keys(p.Islets)) {
		if n := (Named{Key: key, Image: p.Islets[key].Image}); n.Image != "" && p.Required(n) {
			named = append(named, n)
		}
	}
	return named
}

// CopyRefused tells whether the policy keeps the islet n from being copied:
// all islets, or this instance, imposed off. Proposed, the person decides.
func (p Policy) CopyRefused(n Named) bool {
	if p.IsletCopiesRefused() {
		return true
	}
	c := p.IsletOf(n).Copies
	return c != nil && c.Imposed && !bool(c.Value)
}

// IsletCopiesRefused tells whether the policy keeps every islet from being
// copied: imposed off.
func (p Policy) IsletCopiesRefused() bool {
	c := fold(p.IsletCopies, p.Imposed)
	return c != nil && c.Imposed && !bool(c.Value)
}

// ResetRefused tells whether the policy keeps the islet n from being reset
// by its person: all islets, or this instance, imposed off. What its file
// forbids comes on top (ResetForbiddenByFile).
func (p Policy) ResetRefused(n Named) bool {
	return p.IsletResetsRefused() || forbidden(p.IsletOf(n).Resets)
}

// ResetForbiddenByFile tells whether what its file forbids (l) keeps the
// islet n from being reset: always, unless the policy lifts it, by a yes
// imposed for this very islet (ARCHITECTURE.md 11.2). Neither a yes given to
// every islet nor one only proposed does.
func (p Policy) ResetForbiddenByFile(n Named, l isletfile.Limits) bool {
	return l.NoReset && !lifted(p.IsletOf(n).Resets)
}

// IsletResetsRefused tells whether the policy keeps every islet from being
// reset: imposed off.
func (p Policy) IsletResetsRefused() bool { return forbidden(fold(p.IsletResets, p.Imposed)) }

// RemovalRefused tells whether the policy keeps the islet n from being
// removed by its person, apart from its reset. What the organisation or
// osixia-atoll-agent removes by itself does not depend on it.
func (p Policy) RemovalRefused(n Named) bool {
	return p.IsletRemovalsRefused() || forbidden(p.IsletOf(n).Removals)
}

// RemovalForbiddenByFile is ResetForbiddenByFile for the removal.
func (p Policy) RemovalForbiddenByFile(n Named, l isletfile.Limits) bool {
	return l.NoRemoval && !lifted(p.IsletOf(n).Removals)
}

// WithoutLifts is p without the yes given to an islet for its reset or its
// removal, which lifts what its file forbids: the administrator gives it on
// the computer, an import never (ARCHITECTURE.md 8.6).
func (p Policy) WithoutLifts() Policy {
	if p.Islets == nil {
		return p
	}
	islets := make(map[string]Islet, len(p.Islets))
	for key, i := range p.Islets {
		if i.Resets != nil && bool(i.Resets.Value) {
			i.Resets = nil
		}
		if i.Removals != nil && bool(i.Removals.Value) {
			i.Removals = nil
		}
		islets[key] = i
	}
	p.Islets = islets
	return p
}

// IsletRemovalsRefused tells whether the policy keeps every islet from being
// removed: imposed off.
func (p Policy) IsletRemovalsRefused() bool { return forbidden(fold(p.IsletRemovals, p.Imposed)) }

// forbidden tells whether s is imposed off; proposed, the person decides.
func forbidden(s *Setting[Permission]) bool { return s != nil && s.Imposed && !bool(s.Value) }

// lifted tells whether s is imposed on.
func lifted(s *Setting[Permission]) bool { return s != nil && s.Imposed && bool(s.Value) }

// IsletChangesRefused tells whether the policy keeps islets and catalogs
// from being added or removed: imposed off.
func (p Policy) IsletChangesRefused() bool {
	c := fold(p.IsletChanges, p.Imposed)
	return c != nil && c.Imposed && !bool(c.Value)
}

// Initial permits the one-time preparation authorized by a portable import.
func (p Policy) Initial(n Named, hash string) bool {
	r := p.IsletOf(n)
	return hash != "" && r.InitialImage == hash && !p.Refused(n)
}
func (p Policy) InitialIslets() []Named {
	var out []Named
	for _, key := range slices.Sorted(maps.Keys(p.Islets)) {
		r := p.Islets[key]
		n := Named{Key: key, Image: r.Image}
		if p.Initial(n, r.InitialImage) {
			out = append(out, n)
		}
	}
	return out
}
