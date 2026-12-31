// Package bar connects the host interface to its Osixia Atoll bars, one per screen
// (ARCHITECTURE.md 10.7). Each bar is a process of its own: the interface
// sends it what it shows and receives the requests of its clicks, as JSON
// lines on a Unix socket reserved to the session account.
//
// The bars are host processes: nothing here reaches the guests.
package bar

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"github.com/osixia/atoll/ui/internal/display"
	"github.com/osixia/atoll/ui/internal/power"
	"github.com/osixia/atoll/ui/internal/seqpacket"
	"github.com/osixia/atoll/ui/internal/settings"
)

// Environment is the environment shown on a screen: its ID, name, icon and
// colour, a CSS hex colour.
type Environment struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Color string `json:"color"`
	Icon  string `json:"icon"`
	// Operation is the operation under way on it, as in the interface: on
	// the screens it opens on, while it opens; empty without.
	Operation string `json:"operation,omitempty"`
}

// Indicators are the states of an environment that a bar shows: what its
// policy allows of the network, the USB and the Bluetooth.
type Indicators struct {
	Network   settings.NetworkLevel    `json:"network"`
	USB       settings.PeripheralLevel `json:"usb"`
	Bluetooth settings.PeripheralLevel `json:"bluetooth"`
	Camera    settings.CameraLevel     `json:"camera"`
	// NoSpeakers and NoMicrophone: the sound, or the microphone, is turned
	// off for the environment in its page; the bar hides them.
	NoSpeakers   bool `json:"noSpeakers,omitempty"`
	NoMicrophone bool `json:"noMicrophone,omitempty"`
	// SpeakersUsedBy and MicrophoneUsedBy: the names of the islets that play
	// sound, or take the microphone, now, as their relays see it;
	// CameraUsedBy, those a camera sends images to now. Every bar marks them,
	// whichever islet it shows (ARCHITECTURE.md 10.7).
	CameraUsedBy     []string `json:"cameraUsedBy,omitempty"`
	SpeakersUsedBy   []string `json:"speakersUsedBy,omitempty"`
	MicrophoneUsedBy []string `json:"microphoneUsedBy,omitempty"`
	// NoNetwork: the environment has no network, by its switch or kept from
	// the way the computer is connected; its bar shows no link. NoBluetooth:
	// it may receive no Bluetooth device; its bar shows no Bluetooth. What
	// the computer itself lacks still shows, as a failure.
	NoNetwork   bool `json:"noNetwork,omitempty"`
	NoBluetooth bool `json:"noBluetooth,omitempty"`
	// Private is the state of the private networks the environment uses now,
	// that of the one that goes worst, as its shield shows it: "verified",
	// "on", "connecting", "warning", "failed" or "off"; empty without any.
	Private string `json:"private,omitempty"`
	// Files are the sends between islets the environment takes part in, the
	// one it offered or those it receives, each with its own icon and view
	// (ARCHITECTURE.md 11.7); empty without any.
	Files     []FileSend `json:"files,omitempty"`
	Clipboard bool       `json:"clipboard,omitempty"`
	// ClipboardActivity is copy at the sender, paste at the receiver, empty
	// outside a transfer. No contents or transfer ticket enter the bar.
	ClipboardActivity string `json:"clipboardActivity,omitempty"`
	// Waiting is the bus and the kind of the first device that waits for a
	// choice in the environment, as KindKey gives them ("usb/storage"), for
	// its label; never its name, which the device gives itself and which the
	// bar, the reference of the screen, does not show. Empty without any.
	Waiting string `json:"waiting,omitempty"`
}

// FileSend is a send between islets as a bar shows it: the islet that sends,
// one send at a time each, which names its view, and its phase: "pending"
// while it waits for a destination, "sending", "ended" until its outcome is
// closed.
type FileSend struct {
	Source string `json:"source"`
	State  string `json:"state"`
}

// MaxSource bounds the islet a click of a bar names: an ID of islet, which
// the interface still checks against its sends.
const MaxSource = 64

// Link is the access of the host to the network, as the bar shows it: the
// wired network first, else the Wi-Fi with its signal, from 0 to 3, as the levels of the Wi-Fi list.
type Link struct {
	// Kind is ethernet, wifi or none.
	Kind string `json:"kind"`
	Bars int    `json:"bars"`
	Name string `json:"name"`
	// Portal is a captive portal on this network: the network view opens
	// its page.
	Portal bool `json:"portal"`
}

// Audio is a host default audio device as the bar shows it.
type Audio struct {
	Available bool `json:"available"`
	Volume    int  `json:"volume"`
	Muted     bool `json:"muted"`
}

// Returning tells which of the Bluetooth keyboard and mouse the bars say on
// their way back, and whether it is long: the person has to wake them.
type Returning struct {
	Keyboard bool `json:"keyboard"`
	Mouse    bool `json:"mouse"`
	Late     bool `json:"late"`
}

// State is what the bars show: the host states and those of the environment
// shown on the screen.
type State struct {
	// Wake is set only on a wake of the backgrounds (Server.Wake), which
	// carries nothing else.
	Wake bool `json:"wake,omitempty"`
	// OpenTarget and OpenOutput identify the visible compact view only.
	OpenTarget string `json:"openTarget,omitempty"`
	OpenOutput string `json:"openOutput,omitempty"`
	// OpenSource is the islet whose send the visible view of the files
	// shows, empty otherwise.
	OpenSource        string `json:"openSource,omitempty"`
	BatteryPercentage bool   `json:"batteryPercentage"`
	// Airplane tells the airplane mode on: its plane in the status capsule.
	Airplane bool `json:"airplane,omitempty"`
	// Bluetooth tells the Bluetooth of the computer on: its icon in the status
	// capsule, on every bar, a setting of the computer.
	Bluetooth bool `json:"bluetooth,omitempty"`
	// Returning is the Bluetooth keyboard or mouse cut for another person,
	// until it is back (ARCHITECTURE.md 11.6.4); nil without any.
	Returning *Returning `json:"returning,omitempty"`
	// AdminUntil is when the administrator mode ends, in milliseconds since
	// 1970, while it is open under a code; 0 otherwise, the badge hidden.
	AdminUntil int64 `json:"adminUntil,omitempty"`
	// AdminShown tells the administrator mode open without code: its badge,
	// without minutes, quits it.
	AdminShown bool `json:"adminShown,omitempty"`
	// ReducedProtection tells that something runs less protected than
	// chosen: its badge opens the page Protection.
	ReducedProtection bool   `json:"reducedProtection,omitempty"`
	UpdateNotice      string `json:"updateNotice,omitempty"`
	// Anomaly tells a grave problem, the first one the page À propos says
	// (about.FirstProblem): its badge opens that page, which says what it is
	// (ARCHITECTURE.md 10.7).
	Anomaly bool `json:"anomaly,omitempty"`
	// WavesStill and WavesHidden tell how the waves of the bars and the veils
	// show: still, or not at all; LightsHidden, that the lights behind them
	// are not drawn.
	WavesStill   bool `json:"wavesStill"`
	WavesHidden  bool `json:"wavesHidden"`
	LightsHidden bool `json:"lightsHidden"`
	// BackgroundPicture is the version of the picture behind the waves of the
	// veils, 0 for none; never in the bars.
	BackgroundPicture int64 `json:"backgroundPicture"`
	// SpaceAside tells the space of the person set aside while the computer
	// is locked: the windows read nothing of it (personal.SetAside).
	SpaceAside bool `json:"spaceAside,omitempty"`
	// Shown gives the environment shown on each screen, by output name; a
	// screen without environment is absent.
	Shown map[string]Environment `json:"shown"`
	// Indicators gives, by output name, the screens whose bar shows every
	// indicator, with the states of their environment: the primary screen
	// of each environment shown, or the primary screen of the host when none
	// is shown.
	Indicators map[string]Indicators `json:"indicators"`
	// HighContrast shows the bar, the veil and the background in high
	// contrast, as the full interface.
	HighContrast bool `json:"highContrast"`
	// Organization names who manages the station, after Osixia Atoll in the
	// middle of each bar; empty when standalone.
	Organization string `json:"organization"`
	// OrganizationLogo is its logo, a data URL, empty without logo. Up to
	// policy.MaxLogo, it only goes to a bar when it changes: absent, the bar
	// keeps the one it has (Server.send, Client.Run).
	OrganizationLogo *string `json:"organizationLogo,omitempty"`
	// Link is the access of the host to the network.
	Link       Link        `json:"link"`
	Audio      Audio       `json:"audio"`
	Microphone Audio       `json:"microphone"`
	Power      power.State `json:"power"`
	// NightLight is the night light of the screens, whose icon tells it.
	NightLight display.NightLight `json:"nightLight"`
	// OsixiaAtoll is the screen that shows the full interface, empty when none
	// does: the veils then cover every screen.
	OsixiaAtoll string `json:"osixiaAtoll"`
	// Page is the environment whose page the full interface shows, whose
	// colour the waves of the veils take; empty on the other pages.
	Page Environment `json:"page"`
	// Asking tells that a question of the full interface darkens it: the veil
	// darkens with it the strip above the window, in place of the bar.
	Asking bool `json:"asking,omitempty"`
	// Identify lists the screens while they are identified: each veil shows
	// the number and the name of its screen.
	Identify []Mark `json:"identify"`
	// Places gives, by output name, where each screen is among the others,
	// in pixels of the screens: the lights of the veils and the backgrounds
	// span them all, as one (PageLights).
	Places map[string]Place `json:"places"`
	// IdleWarning darkens every screen by its veil in the last seconds
	// before the lock by inactivity (ARCHITECTURE.md 11.1.3, « Inactivité »):
	// a key or a click takes it away.
	IdleWarning bool `json:"idleWarning"`
	// Locked: the full interface shows the locked screen, and the veils say
	// so on the other screens. Start: the window of the start shows on the
	// screen OsixiaAtoll names, before the interface (cmd/osixia-atoll-ui
	// vault.go); only the veils of the other screens show.
	Locked bool `json:"locked,omitempty"`
	Start  bool `json:"start,omitempty"`
	// Leaving: the full interface shows the screen of the shutdown. Person,
	// while the computer is locked or turning off, on a computer of several
	// persons: the one open, whose colours the veils and the backgrounds
	// take then, as the screen of the full interface.
	Leaving bool   `json:"leaving,omitempty"`
	Person  string `json:"person,omitempty"`
}

// Mark identifies a screen: its place from left to right, from 1, and its
// name.
type Mark struct {
	Output  string `json:"output"`
	Number  int    `json:"number"`
	Label   string `json:"label"`
	Primary bool   `json:"primary,omitempty"`
}

// Place is where a screen is among the others, in pixels of the screens.
type Place struct {
	X      int `json:"x"`
	Y      int `json:"y"`
	Width  int `json:"width"`
	Height int `json:"height"`
}

// Places gives the place of each screen.
func Places(screens []Screen) map[string]Place {
	places := make(map[string]Place, len(screens))
	for _, s := range screens {
		places[s.Name] = Place{X: s.X, Y: s.Y, Width: s.Width, Height: s.Height}
	}
	return places
}

// Targets are the views a bar click opens: the compact view of an indicator,
// or the full interface on its home page or on the page of the environment
// of the screen; power, sent by the power key (Ask), asks what the computer
// does; atoll, sent by the keys Windows and Escape (Ask), opens or closes the
// full interface, for whoever does without a mouse.
var Targets = map[string]bool{
	"atoll": true, "wifi": true, "cable": true, "usb": true, "bluetooth": true, "camera": true,
	"energy": true, "display": true, "home": true, "environment": true, "connection": true, "power": true, "files": true, "clipboard": true, "control": true, "admin": true, "attention": true, "protection": true, "updates": true,
}

// request is a click of a bar, on the screen of that bar; for the files,
// the islet whose send it opens.
type request struct {
	Open   string `json:"open"`
	Output string `json:"output"`
	Source string `json:"source,omitempty"`
	// Wake, alone, tells that the mouse moved over the background of a
	// screen without islet: the backgrounds of the others wake too.
	Wake bool `json:"wake,omitempty"`
}

// wakeEvery bounds how often the backgrounds wake each other, whatever the
// bars send.
const wakeEvery = 500 * time.Millisecond

const writeTimeout = time.Second

// Server serves the bars of the session from the host interface.
type Server struct {
	Path string
	// OnOpen receives the validated requests with the screen of the bar and,
	// for the files, the islet whose send to show; it must not block.
	OnOpen func(target, output, source string)
	// OnWake, when set, is told each wake sent to the bars, for a window
	// of this process whose waves drift with theirs; it must not block.
	OnWake func()

	mu    sync.Mutex
	conns map[*net.UnixConn]*json.Encoder
	// logos holds the logo each bar has.
	logos map[*net.UnixConn]string
	state *State
	// wokeAt is when the backgrounds were last woken.
	wokeAt time.Time
}

// Run accepts bars until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	_ = os.Remove(s.Path)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.Path, Net: "unix"})
	if err != nil {
		return err
	}
	if err := os.Chmod(s.Path, 0o600); err != nil {
		ln.Close()
		return err
	}
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.serve(ctx, c)
	}
}

func (s *Server) serve(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	// Only the session account, which runs the interface, draws the bars.
	if uid, err := seqpacket.PeerUID(c); err != nil || uid != uint32(os.Getuid()) {
		log.Printf("bar: refused connection from uid %d: %v", uid, err)
		return
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	enc := json.NewEncoder(c)
	s.mu.Lock()
	if s.conns == nil {
		s.conns = map[*net.UnixConn]*json.Encoder{}
		s.logos = map[*net.UnixConn]string{}
	}
	s.conns[c] = enc
	if s.state != nil {
		_ = s.send(c, enc, *s.state)
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		delete(s.logos, c)
		s.mu.Unlock()
	}()
	dec := json.NewDecoder(c)
	dec.DisallowUnknownFields()
	for {
		var r request
		if err := dec.Decode(&r); err != nil {
			return
		}
		if r.Wake {
			if r.Open != "" || r.Source != "" {
				log.Printf("bar: invalid wake")
				return
			}
			s.Wake()
			continue
		}
		if !Targets[r.Open] {
			log.Printf("bar: unknown target %q", r.Open)
			return
		}
		if len(r.Source) > MaxSource || r.Source != "" && r.Open != "files" {
			log.Printf("bar: invalid source for %q", r.Open)
			return
		}
		s.OnOpen(r.Open, r.Output, r.Source)
	}
}

// Publish sends each change once. A bar that reconnects receives the latest
// state directly from serve. Wake events travel independently of this state.
func (s *Server) Publish(state State) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != nil && reflect.DeepEqual(*s.state, state) {
		return
	}
	s.state = &state
	for c, enc := range s.conns {
		if s.send(c, enc, state) != nil {
			c.Close()
		}
	}
}

// Wake tells every bar that the backgrounds wake, at most every wakeEvery;
// only the backgrounds without islet on their screen do, and the veils of
// the start (BarApp.woken). Without a bar, no one to drift with.
func (s *Server) Wake() {
	if s.wakeBars() && s.OnWake != nil {
		s.OnWake()
	}
}

func (s *Server) wakeBars() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if len(s.conns) == 0 || now.Sub(s.wokeAt) < wakeEvery {
		return false
	}
	s.wokeAt = now
	for c, enc := range s.conns {
		_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
		if enc.Encode(struct {
			Wake bool `json:"wake"`
		}{true}) != nil {
			c.Close()
		}
	}
	return true
}

// send writes the state to a bar, without the logo it already has; s.mu is
// held.
func (s *Server) send(c *net.UnixConn, enc *json.Encoder, state State) error {
	if logo := state.OrganizationLogo; logo != nil {
		if sent, ok := s.logos[c]; ok && sent == *logo {
			state.OrganizationLogo = nil
		} else {
			s.logos[c] = *logo
		}
	}
	_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
	return enc.Encode(state)
}

// Client is the end of a bar: it follows the state and sends clicks.
type Client struct {
	Path string
	// Output is the screen of the bar.
	Output string
	// OnState receives each state; nil means the interface is unavailable.
	OnState func(*State)
	// OnWake, when set, is told that the backgrounds wake (Server.Wake).
	OnWake func()

	mu   sync.Mutex
	conn *net.UnixConn
}

// Run connects and reconnects until ctx ends.
func (c *Client) Run(ctx context.Context) {
	for ctx.Err() == nil {
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: c.Path, Net: "unix"})
		if err == nil {
			c.mu.Lock()
			c.conn = conn
			c.mu.Unlock()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			dec := json.NewDecoder(conn)
			// The interface sends the logo once per connection, then when it
			// changes: each state carries the latest.
			logo := ""
			for {
				var state State
				if dec.Decode(&state) != nil {
					break
				}
				// A wake carries nothing else: not a state.
				if state.Wake {
					if c.OnWake != nil {
						c.OnWake()
					}
					continue
				}
				if state.OrganizationLogo != nil {
					logo = *state.OrganizationLogo
				}
				latest := logo
				state.OrganizationLogo = &latest
				c.OnState(&state)
			}
			stop()
			conn.Close()
			c.mu.Lock()
			c.conn = nil
			c.mu.Unlock()
			c.OnState(nil)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// Open asks the interface to show a target.
func (c *Client) Open(target string) error {
	if !Targets[target] {
		return errors.New("vue inconnue")
	}
	return c.send(request{Open: target, Output: c.Output})
}

// OpenFiles asks the interface to show the send of the islet source.
func (c *Client) OpenFiles(source string) error {
	if source == "" || len(source) > MaxSource {
		return errors.New("envoi inconnu")
	}
	return c.send(request{Open: "files", Output: c.Output, Source: source})
}

// Wake tells the interface that the mouse moved over this background.
func (c *Client) Wake() error { return c.send(request{Output: c.Output, Wake: true}) }

func (c *Client) send(r request) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return errors.New("L’interface Osixia Atoll est indisponible.")
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	return json.NewEncoder(c.conn).Encode(r)
}

// Ask asks the interface listening on path to show a target, once, from no
// bar, on output: the screen of the window that has the keyboard, as labwc
// tells it (rules), or empty for the interface to choose. The keys of labwc
// use it.
func Ask(path, target, output string) error {
	if !Targets[target] {
		return errors.New("vue inconnue")
	}
	if output != "" && !outputName.MatchString(output) {
		return errors.New("écran inconnu")
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return errors.New("L’interface Osixia Atoll est indisponible.")
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	return json.NewEncoder(conn).Encode(request{Open: target, Output: output})
}
