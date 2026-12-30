package bar

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"maps"
	"math"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/ui/internal/display"
	"github.com/osixia/atoll/ui/internal/labwc"
)

// Height of a bar, in pixels of the page: on its screen, it takes Px(Height)
// pixels (BarHeight). The labwc rules of the interface reserve it at the top
// of every screen (<margin> in rules), so that maximized windows, the
// environments among them, stay below the bars.
const Height = 28

// CompactWidth is shared by the window size and its compositor placement.
const CompactWidth = 450

const CompactEnvironmentTitle = "Osixia Atoll · Îlots"

// Exact titles keep the islet chooser on the left without applying a
// conflicting generic right-side rule to it.
var compactTitles = []string{
	"Osixia Atoll · Son", "Osixia Atoll · Wi-Fi", "Osixia Atoll · Câble", "Osixia Atoll · Périphériques",
	"Osixia Atoll · Bluetooth", "Osixia Atoll · Caméra", "Osixia Atoll · Énergie",
	"Osixia Atoll · Écran", "Osixia Atoll · Connexion", "Osixia Atoll · Envoi de fichiers",
	"Osixia Atoll · Copier-coller", "Osixia Atoll · Centre de contrôle", "Osixia Atoll · En attente",
	"Osixia Atoll · Éteindre ou verrouiller",
	CompactEnvironmentTitle,
}

// CompactTitle identifies the screen explicitly instead of relying on the
// focused output or its possibly stale usable-area margin after hotplug.
func CompactTitle(title, output string) string { return title + " — " + output }

// BarID and PlaceholderID are the Wayland application identifiers of the
// windows of a screen, which the labwc rules match. The title cannot serve:
// Wails maps the window before giving it its title, and labwc applies the
// rules on the first map.
func BarID(output string) string         { return AppID("bar", output) }
func PlaceholderID(output string) string { return AppID("environment", output) }
func VeilID(output string) string        { return AppID("veil", output) }
func BackdropID(output string) string    { return AppID("backdrop", output) }

// InterfaceID is the Wayland application identifier of the window of the
// views of the interface, which the labwc rules match with its title.
var InterfaceID = AppID("interface")

// VaultID is the application of the window of the start, before the
// interface: placed on the primary screen, the veils over the others.
var VaultID = InterfaceID + ".vault"

// AppID gives a process of the interface its GTK application identifier,
// which GTK 4 gives its windows as Wayland application identifier: each
// process its own, or GTK would hand a second process with the same
// identifier over to the first. A screen name becomes letters, digits and
// underscores, as an identifier element must.
func AppID(parts ...string) string {
	id := "net.osixia.atoll"
	for _, part := range parts {
		var b strings.Builder
		for _, r := range part {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' {
				b.WriteRune(r)
			} else {
				b.WriteByte('_')
			}
		}
		element := b.String()
		if element == "" || element[0] >= '0' && element[0] <= '9' {
			element = "o" + element
		}
		id += "." + element
	}
	return id
}

// FullTitle is the title of the full interface shown on a screen, which the
// labwc rules match to place it there: the whole screen under its bar,
// without window, over the veils of the other screens, as the screens of
// the start.
func FullTitle(output string) string { return "Osixia Atoll — " + output }

// DialogTitle is the title of the question of turning off or locking the
// computer asked alone, over the veils, which the labwc rules centre on
// its screen.
func DialogTitle(output string) string {
	return "Osixia Atoll · Éteindre ou verrouiller · " + output
}

// The size of the transparent window of that question alone, around the
// dialog, in pixels of the page: from 640 wide, the dialog keeps its wide
// layout, as in the full interface.
const DialogWidth, DialogHeight = 640, 520

// FullSize is the size of the full interface on a screen: the screen under
// its bar, in its pixels.
func FullSize(s Screen) (width, height int) { return s.Width, s.Height - BarHeight(s) }

// DialogSize is the size of the window of the question asked alone on a
// screen, in its pixels.
func DialogSize(s Screen) (width, height int) {
	return s.Whole(s.Px(DialogWidth), true), s.Whole(s.Px(DialogHeight), true)
}

// BarHeight is the height of the bar of a screen, in its pixels.
func BarHeight(s Screen) int { return s.Px(Height) }

// CompactGap is the space, in pixels of the page, between a compact view and
// the edge of its screen, and between it and the bar above: the same on both
// sides, and the padding of the bar (px-1), whose buttons it lines up with.
const CompactGap = 4

// PortalTitle is the title of the captive portal window opened from a
// screen, which the labwc rules match to centre it there, above the
// environments (cmd/osixia-atoll-viewer, ARCHITECTURE.md 9.4).
func PortalTitle(output string) string { return "Osixia Atoll · Portail captif · " + output }

// The screen of the portal VM (managed_portal.go), in its pixels, and the
// banner above it, of the height of the bars.
const PortalWidth, PortalHeight, PortalBanner = 1280, 800, Height

// PortalSize is the size of the portal window on a screen, in its pixels:
// the screen of the VM under its banner, pixel for pixel, sharp, scaled down
// only to nine tenths of a smaller screen.
func PortalSize(s Screen) (width, height int) {
	banner := s.Px(PortalBanner)
	scale := min(1, float64(s.Width)*0.9/PortalWidth, (float64(s.Height)*0.9-float64(banner))/PortalHeight)
	return int(PortalWidth * scale), int(PortalHeight*scale) + banner
}

// ViewerID is the Wayland application identifier of the windows that show
// the screens of an environment, titled "Osixia Atoll · <environment> · <n>"
// (cmd/osixia-atoll-viewer).
func ViewerID(environment string) string { return "osixia-atoll-vm-" + environment }

// Layout gives the host screens of each environment, by identifier, in the
// order of its screens: screen 1 of the environment on the first one.
type Layout = map[string][]string

// Order lists the screens for an environment that occupies all of them: the
// primary screen first, then the others from left to right.
func Order(screens []Screen) []string {
	order := slices.Clone(screens)
	slices.SortStableFunc(order, func(a, b Screen) int {
		switch {
		case a.Primary == b.Primary:
			return 0
		case a.Primary:
			return -1
		}
		return 1
	})
	names := make([]string, len(order))
	for i, s := range order {
		names[i] = s.Name
	}
	return names
}

// BarTitle and PlaceholderTitle name the windows of a screen.
func BarTitle(output string) string         { return "Osixia Atoll · Barre · " + output }
func PlaceholderTitle(output string) string { return "Osixia Atoll · Îlot · " + output }
func VeilTitle(output string) string        { return "Osixia Atoll · Voile · " + output }
func BackdropTitle(output string) string    { return "Osixia Atoll · Fond · " + output }

// Screen is a screen that carries a bar. X and Y place its top left corner
// in the layout, Width and Height give its size, all in pixels of the
// screens: the compositor keeps them at scale 1. Scale is the size chosen
// for the screen, which the interface applies to its pages and windows
// there (Px), so that they stay sharp.
type Screen struct {
	Name    string
	Label   string
	X, Y    int
	Width   int
	Height  int
	Scale   float64
	Primary bool
	// Key names the screen itself, whatever its connector (display.Key).
	Key string
}

// Px gives a length of the pages of the interface in pixels of the screen.
func (s Screen) Px(n int) int { return int(math.Round(float64(n) * s.Zoom())) }

// Whole gives a length of px pixels of the screen, or the nearest one above
// (up) or below, that is a whole number of pixels of the page. At 125 %, a
// window of 1728 pixels was 1382.4 wide in its page: its border, on a
// fraction of a pixel, showed late, at the end of the fade of its opening,
// and the line at the bottom of a card flickered. Beyond a few pixels, a
// zoom without such lengths keeps px.
func (s Screen) Whole(px int, up bool) int {
	z := s.Zoom()
	step := 1
	if !up {
		step = -1
	}
	for n := px; n > 0 && n != px+8*step; n += step {
		page := float64(n) / z
		if math.Abs(page-math.Round(page)) < 1e-6 {
			return n
		}
	}
	return px
}

// Zoom is the zoom of the pages of the interface on the screen: its size,
// 1 when unknown, within the sizes offered.
func (s Screen) Zoom() float64 {
	if s.Scale < 1 || s.Scale > 2 {
		return 1
	}
	return s.Scale
}

// Screens lists the enabled screens from left to right. The primary screen of
// the host is the one the person chose (preferred, its key), when it is on,
// else the built-in screen, else the leftmost: an environment without a
// choice of screens has all of them, this one first, and its bar shows the
// indicators when no environment is shown. lidClosed leaves the built-in
// screen out when another is on.
func Screens(preferred string, lidClosed bool) ([]Screen, error) {
	outputs, err := display.LabwcOutputs()
	if err != nil {
		return nil, err
	}
	outputs = slices.DeleteFunc(outputs, func(o display.Output) bool { return !o.Enabled || o.Mode.Width == 0 })
	if lidClosed {
		outputs = display.Uncovered(outputs)
	}
	slices.SortStableFunc(outputs, func(a, b display.Output) int { return a.X - b.X })
	primary := slices.IndexFunc(outputs, func(o display.Output) bool { return preferred != "" && o.Key() == preferred })
	if primary < 0 {
		primary = max(slices.IndexFunc(outputs, func(o display.Output) bool { return o.Builtin }), 0)
	}
	var screens []Screen
	for i, o := range outputs {
		width, height := o.Mode.Width, o.Mode.Height
		if o.Rotation == 90 || o.Rotation == 270 {
			width, height = height, width
		}
		screens = append(screens, Screen{Name: o.Name, Label: o.Label, X: o.X, Y: o.Y, Width: width, Height: height, Scale: o.Scale, Primary: i == primary, Key: o.Key()})
	}
	if len(screens) == 0 {
		return nil, errors.New("aucun écran allumé")
	}
	return screens, nil
}

var markers = labwc.Markers{Begin: "<!-- Osixia Atoll bars: begin -->", End: "<!-- Osixia Atoll bars: end -->"}

// Primary returns the name of the primary screen.
func Primary(screens []Screen) string {
	for _, s := range screens {
		if s.Primary {
			return s.Name
		}
	}
	return ""
}

// rules places the bars and the veils, and the placeholder environments when
// there are some. The full interface goes to the screen of its title, that of
// the bar clicked, centred; the compact views open where the cursor is, on
// the screen of the bar clicked: labwc centres a new window on the output of
// the cursor (deploy/labwc). A veil covers its whole screen, the bar included, while the
// full interface is shown: shown after the environment and the bar, it comes
// above them, and no click reaches them; the full interface stays above the
// veil of its screen, always on top (deploy/labwc). The compact views
// are always on top as well, so that the development tools, which are too,
// never cover them; each map is a new window, the toggle turns it on. A bar goes to the
// top left corner of its screen, in layout coordinates, as does a veil, over
// the margin labwc keeps for the bar: MoveToEdge would send a window already
// at an edge to the next screen. fixedPosition keeps them there when labwc
// reloads. The environments, placeholders included, go to the
// always-on-bottom layer of labwc: their screens, shown again on a change of
// their host screens, never come above the windows of the host, the full
// interface among them, and maximized below the bars they never cover them.
func rules(screens []Screen, placeholders bool, layout Layout) string {
	var b strings.Builder
	b.WriteString(markers.Begin + "\n")
	openKey(&b, screens)
	// The room of the bar of each screen, at its size.
	for _, s := range screens {
		fmt.Fprintf(&b, "  <margin top=\"%d\" output=\"%s\" />\n", BarHeight(s), escape(s.Name))
	}
	b.WriteString("  <windowRules>\n")
	for _, s := range screens {
		if s.Primary {
			fmt.Fprintf(&b, `    <windowRule identifier="%s">
      <action name="MoveToOutput" output="%s" />
    </windowRule>
`, escape(VaultID), escape(s.Name))
		}
	}
	for _, s := range screens {
		compactWidth := s.Whole(s.Px(CompactWidth), true)
		for _, title := range compactTitles {
			// CompactGap from the edge, as the buttons of the bar above, and
			// under the bar.
			x := s.X + s.Width - compactWidth - s.Px(CompactGap)
			if title == CompactEnvironmentTitle {
				x = s.X + s.Px(CompactGap)
			}
			fmt.Fprintf(&b, `    <windowRule identifier="%s" title="%s" serverDecoration="no">
      <action name="MoveToOutput" output="%s" />
      <action name="MoveTo" x="%d" y="%d" />
      <action name="ToggleAlwaysOnTop" />
    </windowRule>
`, escape(InterfaceID), escape(CompactTitle(title, s.Name)), escape(s.Name), x, s.Y+BarHeight(s)+s.Px(CompactGap))
		}
		secondaryWindowRules(&b, s, false)
		secondaryWindowRules(&b, s, true)
		if placeholders {
			fmt.Fprintf(&b, `    <windowRule identifier="%s" serverDecoration="no">
      <action name="MoveToOutput" output="%s" />
%s      <action name="ToggleAlwaysOnBottom" />
    </windowRule>
`, escape(PlaceholderID(s.Name)), escape(s.Name), below(s))
		}
		dialogWidth, dialogHeight := DialogSize(s)
		// The full interface comes in front of every other window of the
		// host, and takes the keyboard, at each opening; the environments
		// stay in the layer below whatever happens.
		fmt.Fprintf(&b, `    <windowRule identifier="%s" title="%s">
      <action name="MoveToOutput" output="%s" />
      <action name="MoveTo" x="%d" y="%d" />
      <action name="Raise" />
      <action name="Focus" />
    </windowRule>
`, escape(InterfaceID), escape(FullTitle(s.Name)), escape(s.Name), s.X, s.Y+BarHeight(s))
		fmt.Fprintf(&b, `    <windowRule identifier="%s" title="%s">
      <action name="MoveToOutput" output="%s" />
      <action name="MoveTo" x="%d" y="%d" />
    </windowRule>
`, escape(InterfaceID), escape(DialogTitle(s.Name)), escape(s.Name), s.X+(s.Width-dialogWidth)/2, s.Y+(s.Height-dialogHeight)/2)
		width, height := PortalSize(s)
		fmt.Fprintf(&b, `    <windowRule identifier="%s" title="%s" serverDecoration="no" skipWindowSwitcher="yes" fixedPosition="yes">
      <action name="MoveToOutput" output="%s" />
      <action name="MoveTo" x="%d" y="%d" />
      <action name="ResizeTo" width="%d" height="%d" />
    </windowRule>
`, escape(ViewerID("portal")), escape(PortalTitle(s.Name)), escape(s.Name), s.X+(s.Width-width)/2, s.Y+(s.Height-height)/2, width, height)
	}
	// The screens of each environment, on the host screens of the layout,
	// in a stable order.
	ids := slices.Sorted(maps.Keys(layout))
	for _, id := range ids {
		for i, output := range layout[id] {
			place := "      <action name=\"Maximize\" />\n"
			if j := slices.IndexFunc(screens, func(s Screen) bool { return s.Name == output }); j >= 0 {
				place = below(screens[j])
			}
			fmt.Fprintf(&b, `    <windowRule identifier="%s" title="* · %d" serverDecoration="no" skipWindowSwitcher="yes" fixedPosition="yes">
      <action name="MoveToOutput" output="%s" />
%s      <action name="ToggleAlwaysOnBottom" />
    </windowRule>
`, escape(ViewerID(id)), i+1, escape(output), place)
		}
	}
	b.WriteString("  </windowRules>\n  " + markers.End)
	return b.String()
}

// A veil, mapped, takes the keyboard (labwc focuses each window it maps,
// before its rules): its rule gives it back to the window of the start or
// of the installation (VaultID) when it is there, for the code to be typed
// without a click first.
//
// Grouped windows share GTK's application ID. Match their distinct titles
// as well, so each role keeps exactly the placement and layering of a
// separate process. Both forms remain installed for the fallback.
func secondaryWindowRules(b *strings.Builder, s Screen, grouped bool) {
	match := func(role, title string) string {
		if grouped {
			return fmt.Sprintf(`identifier="%s" title="%s"`, escape(AppID("screen", s.Name)), escape(title))
		}
		return fmt.Sprintf(`identifier="%s"`, escape(AppID(role, s.Name)))
	}
	fmt.Fprintf(b, `    <windowRule %s serverDecoration="no" skipTaskbar="yes" skipWindowSwitcher="yes" fixedPosition="yes">
      <action name="MoveToOutput" output="%s" />
      <action name="MoveTo" x="%d" y="%d" />
      <action name="ResizeTo" width="%d" height="%d" />
    </windowRule>
    <windowRule %s serverDecoration="no" skipTaskbar="yes" skipWindowSwitcher="yes" fixedPosition="yes">
      <action name="MoveToOutput" output="%s" />
      <action name="MoveTo" x="%d" y="%d" />
      <action name="ResizeTo" width="%d" height="%d" />
      <action name="Raise" />
      <action name="ForEach"><query identifier="%s" /><then><action name="Focus" /></then></action>
    </windowRule>
`, match("bar", BarTitle(s.Name)), escape(s.Name), s.X, s.Y, s.Width, BarHeight(s), match("veil", VeilTitle(s.Name)), escape(s.Name), s.X, s.Y, s.Width, s.Height, escape(VaultID))
	// The backdrop covers its screen in the always-on-bottom layer, under
	// the bar and the environments, placeholders included, and never
	// takes the focus.
	fmt.Fprintf(b, `    <windowRule %s serverDecoration="no" skipTaskbar="yes" skipWindowSwitcher="yes" fixedPosition="yes" ignoreFocusRequest="yes">
      <action name="MoveToOutput" output="%s" />
      <action name="MoveTo" x="%d" y="%d" />
      <action name="ResizeTo" width="%d" height="%d" />
      <action name="ToggleAlwaysOnBottom" />
    </windowRule>
`, match("backdrop", BackdropTitle(s.Name)), escape(s.Name), s.X, s.Y, s.Width, s.Height)
}

// below places a window on the whole of its screen under its bar, in its
// pixels. labwc keeps the margins of its start and adds those it reads again
// (6 novembre 2026): a maximized window could start below an empty band of
// the height of a bar. A screen that changes shows its environments again
// (Manager.Reshow), which applies the rule anew.
func below(s Screen) string {
	h := BarHeight(s)
	return fmt.Sprintf("      <action name=\"MoveTo\" x=\"%d\" y=\"%d\" />\n      <action name=\"ResizeTo\" width=\"%d\" height=\"%d\" />\n", s.X, s.Y+h, s.Width, max(s.Height-h, 1))
}

func escape(s string) string {

	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// outputName is a name of a screen written into a command of labwc: what
// the compositors give (eDP-1, HDMI-A-1, WL-1), nothing a shell would read.
var outputName = regexp.MustCompile(`^[A-Za-z0-9-]{1,32}$`)

// openKey binds the keys Windows and Escape (osixia-atoll-ui --open): « Afficher »
// opens on the screen of the window that has the keyboard, an islet's or
// Osixia Atoll's, which labwc alone knows at the moment of the keys; without
// one, or on a screen of an unexpected name, on the screen the interface
// chooses. The only binding of these keys (not in rc.xml): written with
// the bars, before which the interface could not answer them anyway.
func openKey(b *strings.Builder, screens []Screen) {
	var named []string
	for _, s := range screens {
		if outputName.MatchString(s.Name) {
			named = append(named, s.Name)
		}
	}
	b.WriteString("  <keyboard>\n    <keybind key=\"W-Escape\">\n")
	indent := "      "
	for _, name := range named {
		fmt.Fprintf(b, "%s<action name=\"If\">\n%s  <query monitor=\"%s\" />\n%s  <then><action name=\"Execute\" command=\"osixia-atoll-ui --open --output=%s\" /></then>\n%s  <else>\n",
			indent, indent, name, indent, name, indent)
		indent += "    "
	}
	fmt.Fprintf(b, "%s<action name=\"Execute\" command=\"osixia-atoll-ui --open\" />\n", indent)
	for range named {
		indent = indent[:len(indent)-4]
		fmt.Fprintf(b, "%s  </else>\n%s</action>\n", indent, indent)
	}
	b.WriteString("    </keybind>\n  </keyboard>\n")
}

// Install writes the rules in the labwc configuration and reloads it, for
// example after a change of the screens of an environment.
func Install(rc string, screens []Screen, placeholders bool, layout Layout) error {
	data, err := os.ReadFile(rc)
	if err != nil {
		return err
	}
	config, ok := markers.Set(string(data), rules(screens, placeholders, layout), "</labwc_config>")
	if !ok {
		return errors.New("configuration labwc sans </labwc_config>")
	}
	if err := labwc.Replace(rc, []byte(config)); err != nil {
		return err
	}
	return labwc.Reload()
}

// Launcher draws a bar and prepares a veil on every screen of labwc,
// configured by RC, and in development a placeholder environment under each
// bar. The bars connect to Socket. They end with the context of Start, and a
// bar that stops is started again: the bar must always be shown.
type Launcher struct {
	RC, Socket   string
	Placeholders bool
	// Grouped keeps the bar, veil and backdrop of each screen in one process.
	Grouped bool

	mu      sync.Mutex
	ctx     context.Context
	running map[string]*windows
	// processes are the windows running, waited by Wait.
	processes sync.WaitGroup
}

// Wait returns once every window has ended, the context of Start done.
func (l *Launcher) Wait() { l.processes.Wait() }

// keep runs a window of the launcher, counted for Wait.
func (l *Launcher) keep(ctx context.Context, args []string) {
	l.processes.Add(1)
	go func() {
		defer l.processes.Done()
		keep(ctx, args)
	}()
}

// windows are the processes of a screen: its bar and its veil, which follow
// the place and the size of the screen, and its placeholder.
type windows struct {
	screen      Screen
	bar, others context.CancelFunc
}

// Start draws the windows of the screens.
func (l *Launcher) Start(ctx context.Context, screens []Screen, layout Layout) error {
	l.mu.Lock()
	l.ctx, l.running = ctx, map[string]*windows{}
	l.mu.Unlock()
	return l.Set(screens, layout)
}

// Set follows a change of the screens: the rules move to the new screens;
// a screen unplugged loses its windows, a screen plugged in gets them, and
// the bar of a screen moved or resized starts again in its new place.
func (l *Launcher) Set(screens []Screen, layout Layout) error {
	if err := Install(l.RC, screens, l.Placeholders, layout); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ctx == nil {
		return errors.New("barres non démarrées")
	}
	for name, w := range l.running {
		if !slices.ContainsFunc(screens, func(s Screen) bool { return s.Name == name }) {
			w.bar()
			w.others()
			delete(l.running, name)
		}
	}
	for _, s := range screens {
		w := l.running[s.Name]
		if w == nil {
			ctx, cancel := context.WithCancel(l.ctx)
			w = &windows{others: cancel}
			if l.Placeholders {
				l.keep(ctx, []string{"--placeholder", s.Name, "--bar-socket", l.Socket})
			}
			l.running[s.Name] = w
		} else if w.screen == s {
			continue
		} else {
			w.bar()
		}
		ctx, cancel := context.WithCancel(l.ctx)
		w.screen, w.bar = s, cancel
		zoom := strconv.FormatFloat(s.Zoom(), 'f', -1, 64)
		if l.Grouped {
			l.keep(ctx, []string{"--screen-windows", s.Name, "--bar-socket", l.Socket, "--veil-width", strconv.Itoa(s.Width), "--veil-height", strconv.Itoa(s.Height), "--bar-height", strconv.Itoa(BarHeight(s)), "--zoom", zoom})
		} else {
			l.keep(ctx, []string{"--bar", s.Name, "--bar-socket", l.Socket, "--bar-width", strconv.Itoa(s.Width), "--bar-height", strconv.Itoa(BarHeight(s)), "--zoom", zoom})
			// The veil is drawn at the size of its screen: the labwc rule places
			// it, and Wails would keep its own size.
			l.keep(ctx, []string{"--veil", s.Name, "--bar-socket", l.Socket, "--veil-width", strconv.Itoa(s.Width), "--veil-height", strconv.Itoa(s.Height), "--zoom", zoom})
			// The backdrop of a screen without environment, at its size.
			l.keep(ctx, []string{"--backdrop", s.Name, "--bar-socket", l.Socket, "--veil-width", strconv.Itoa(s.Width), "--veil-height", strconv.Itoa(s.Height), "--zoom", zoom})
		}

	}
	return nil
}

// keep runs the interface executable with args until ctx ends.
func keep(ctx context.Context, args []string) {
	exe, err := os.Executable()
	if err != nil {
		log.Printf("bar: %v", err)
		return
	}
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, exe, args...)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		// The child ends with the interface, even when the interface dies.
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
		if err := cmd.Run(); err != nil && ctx.Err() == nil {
			log.Printf("bar %v: %v", args, err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}
