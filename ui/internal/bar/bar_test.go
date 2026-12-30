package bar

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/ui/internal/settings"
)

func serve(t *testing.T, onOpen func(string, string, string)) *Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Server{Path: filepath.Join(t.TempDir(), "bar.sock"), OnOpen: onOpen}
	go func() { _ = s.Run(ctx) }()
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("unix", s.Path); err == nil {
			c.Close()
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("server not listening")
	return nil
}

func TestStateAndClicks(t *testing.T) {
	opened := make(chan string, 1)
	s := serve(t, func(target, output, source string) { opened <- target + "@" + output + source })
	s.Publish(State{Shown: map[string]Environment{"eDP-1": {ID: "debian", Name: "Debian", Icon: "briefcase"}}, Indicators: map[string]Indicators{"eDP-1": {Network: settings.NetworkConnecting}}})
	states := make(chan *State, 4)
	c := &Client{Path: s.Path, Output: "WL-2", OnState: func(st *State) { states <- st }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	select {
	case st := <-states:
		if st == nil || st.Shown["eDP-1"].ID != "debian" || st.Shown["eDP-1"].Name != "Debian" || st.Shown["eDP-1"].Icon != "briefcase" || st.Indicators["eDP-1"].Network != settings.NetworkConnecting {
			t.Fatalf("state %+v", st)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no state")
	}
	s.Publish(State{Indicators: map[string]Indicators{"eDP-1": {Network: settings.NetworkError}}})
	if st := <-states; st.Indicators["eDP-1"].Network != settings.NetworkError {
		t.Fatalf("update %+v", st)
	}
	if err := c.Open("wifi"); err != nil {
		t.Fatal(err)
	}
	select {
	case target := <-opened:
		if target != "wifi@WL-2" {
			t.Fatalf("opened %q", target)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no click")
	}
	if err := c.Open("camera"); err != nil {
		t.Fatal(err)
	}
	select {
	case target := <-opened:
		if target != "camera@WL-2" {
			t.Fatalf("opened %q", target)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no camera click")
	}
	if err := c.Open("settings"); err == nil {
		t.Fatal("unknown target sent")
	}
	// Each send of files has its icon: the click names its islet.
	if err := c.OpenFiles("debian"); err != nil {
		t.Fatal(err)
	}
	select {
	case target := <-opened:
		if target != "files@WL-2debian" {
			t.Fatalf("opened %q", target)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no files click")
	}
	if c.OpenFiles("") == nil || c.OpenFiles(strings.Repeat("a", MaxSource+1)) == nil {
		t.Fatal("invalid source sent")
	}
}

func TestUnknownTargetClosesTheBar(t *testing.T) {
	for _, line := range []string{
		`{"open":"shell"}`,
		// A source only for the files, and bounded.
		`{"open":"wifi","source":"debian"}`,
		`{"open":"files","source":"` + strings.Repeat("a", MaxSource+1) + `"}`,
		// A wake carries nothing else.
		`{"open":"wifi","wake":true}`,
	} {
		s := serve(t, func(string, string, string) { t.Errorf("%s relayed", line) })
		c, err := net.Dial("unix", s.Path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(c, line+"\n"); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadAll(c); err != nil {
			t.Fatalf("connection not closed: %v", err)
		}
		c.Close()
	}
}

func TestRules(t *testing.T) {
	screens := []Screen{{Name: "HDMI-A-1", X: 1920, Y: -40, Width: 2560, Height: 1440}, {Name: "eDP-1", Width: 1920, Height: 1200, Primary: true}}
	if got := Order(screens); !slices.Equal(got, []string{"eDP-1", "HDMI-A-1"}) {
		t.Errorf("order %v, want the primary screen first", got)
	}
	r := rules(screens, true, Layout{"debian": Order(screens), "ubuntu": {"HDMI-A-1"}})
	for _, want := range []string{
		markers.Begin, markers.End,
		`identifier="net.osixia.atoll.bar.eDP_1"`, `identifier="net.osixia.atoll.bar.HDMI_A_1"`, `<action name="MoveToOutput" output="HDMI-A-1" />`,
		`<action name="MoveTo" x="1920" y="-40" />`, `<action name="ResizeTo" width="2560" height="28" />`, `fixedPosition="yes"`,
		`identifier="net.osixia.atoll.environment.HDMI_A_1"`, `identifier="net.osixia.atoll.veil.eDP_1"`,
		`<windowRule identifier="net.osixia.atoll.veil.HDMI_A_1" serverDecoration="no" skipTaskbar="yes" skipWindowSwitcher="yes" fixedPosition="yes">
      <action name="MoveToOutput" output="HDMI-A-1" />
      <action name="MoveTo" x="1920" y="-40" />
      <action name="ResizeTo" width="2560" height="1440" />`,
		`<windowRule identifier="osixia-atoll-vm-debian" title="* · 2" serverDecoration="no" skipWindowSwitcher="yes" fixedPosition="yes">
      <action name="MoveToOutput" output="HDMI-A-1" />`,
		`<windowRule identifier="osixia-atoll-vm-ubuntu" title="* · 1" serverDecoration="no" skipWindowSwitcher="yes" fixedPosition="yes">
      <action name="MoveToOutput" output="HDMI-A-1" />
      <action name="MoveTo" x="1920" y="-12" />
      <action name="ResizeTo" width="2560" height="1412" />
      <action name="ToggleAlwaysOnBottom" />`,

		`<windowRule identifier="net.osixia.atoll.interface" title="Osixia Atoll — HDMI-A-1">
      <action name="MoveToOutput" output="HDMI-A-1" />`,
		// The window of the start on the primary screen, the veils over the others.
		`<windowRule identifier="net.osixia.atoll.interface.vault">
      <action name="MoveToOutput" output="eDP-1" />`,
		// Text transfers use the same per-screen anchor as the other compact
		// views, even on a screen offset above and beside the primary screen.
		`<windowRule identifier="net.osixia.atoll.interface" title="Osixia Atoll · Copier-coller — HDMI-A-1" serverDecoration="no">
      <action name="MoveToOutput" output="HDMI-A-1" />
      <action name="MoveTo" x="4026" y="-8" />`,
		// The Control centre of the status capsule, at the same anchor.
		`<windowRule identifier="net.osixia.atoll.interface" title="Osixia Atoll · Centre de contrôle — HDMI-A-1" serverDecoration="no">
      <action name="MoveToOutput" output="HDMI-A-1" />
      <action name="MoveTo" x="4026" y="-8" />`,
		`<windowRule identifier="net.osixia.atoll.interface" title="Osixia Atoll · En attente — HDMI-A-1" serverDecoration="no">
      <action name="MoveToOutput" output="HDMI-A-1" />
      <action name="MoveTo" x="4026" y="-8" />`,
		// The question of turning off or locking, centred on its screen.
		`<windowRule identifier="net.osixia.atoll.interface" title="Osixia Atoll · Éteindre ou verrouiller · eDP-1">
      <action name="MoveToOutput" output="eDP-1" />
      <action name="MoveTo" x="640" y="340" />`,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("rules lack %s", want)
		}
	}
	if strings.Contains(rules([]Screen{{Name: "eDP-1"}}, false, nil), PlaceholderID("eDP-1")) {
		t.Error("placeholder rules without placeholders")
	}
}

func TestPortalSize(t *testing.T) {
	for _, c := range []struct {
		screen        Screen
		width, height int
	}{
		// Its own size on a large screen, under its banner.
		{Screen{Width: 2560, Height: 1440}, PortalWidth, PortalHeight + PortalBanner},
		// Nine tenths of the height of a smaller screen, keeping the shape of the
		// VM screen.
		{Screen{Width: 1280, Height: 800}, 1107, 692 + PortalBanner},
	} {
		if w, h := PortalSize(c.screen); w != c.width || h != c.height {
			t.Errorf("PortalSize(%dx%d) = %dx%d, want %dx%d", c.screen.Width, c.screen.Height, w, h, c.width, c.height)
		}
	}
}

func TestLogoSentWhenItChanges(t *testing.T) {
	s := serve(t, func(string, string, string) {})
	logo := "data:image/svg+xml;base64,PHN2Zy8+"
	s.Publish(State{Organization: "Atelier", OrganizationLogo: &logo})
	conn, err := net.Dial("unix", s.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	dec := json.NewDecoder(conn)
	next := func() map[string]any {
		t.Helper()
		var m map[string]any
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := next(); m["organizationLogo"] != logo {
		t.Fatalf("first state %v", m["organizationLogo"])
	}
	s.Publish(State{Organization: "Atelier", OrganizationLogo: &logo})
	s.Publish(State{Organization: "Atelier", OrganizationLogo: &logo, Locked: true})
	if m := next(); m["locked"] != true || m["organizationLogo"] != nil {
		t.Fatalf("logo sent again: %v", m["organizationLogo"])
	}
	none := ""
	s.Publish(State{Organization: "Atelier", OrganizationLogo: &none})
	if m := next(); m["organizationLogo"] != "" {
		t.Fatalf("removed logo %v", m["organizationLogo"])
	}

	// The client gives every state the latest logo.
	states := make(chan *State, 4)
	s.Publish(State{OrganizationLogo: &logo})
	c := &Client{Path: s.Path, Output: "eDP-1", OnState: func(st *State) { states <- st }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	if st := <-states; st.OrganizationLogo == nil || *st.OrganizationLogo != logo {
		t.Fatalf("client first state %v", st.OrganizationLogo)
	}
	s.Publish(State{OrganizationLogo: &logo, Locked: true})
	if st := <-states; !st.Locked || st.OrganizationLogo == nil || *st.OrganizationLogo != logo {
		t.Fatalf("client kept %v", st.OrganizationLogo)
	}
}

func TestAskFromNoBar(t *testing.T) {
	opened := make(chan string, 1)
	s := serve(t, func(target, output, _ string) { opened <- target + "@" + output })
	for _, c := range []struct{ target, output, want string }{{"power", "", "power@"}, {"atoll", "HDMI-A-1", "atoll@HDMI-A-1"}} {
		if err := Ask(s.Path, c.target, c.output); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-opened:
			if got != c.want {
				t.Fatalf("asked %q, want %q", got, c.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s not received", c.want)
		}
	}
	if Ask(s.Path, "shutdown", "") == nil {
		t.Fatal("unknown target sent")
	}
	if Ask(s.Path, "atoll", "eDP-1; rm") == nil {
		t.Fatal("a screen of an unexpected name sent")
	}
	if Ask(filepath.Join(t.TempDir(), "none.sock"), "power", "") == nil {
		t.Fatal("no error without the interface")
	}
}

// The keys Windows and Escape open « Afficher » on the screen of the window
// that has the keyboard; a screen of an unexpected name, and no window, on
// the one the interface chooses.
func TestOpenKeyOnTheScreenOfTheFocus(t *testing.T) {
	r := rules([]Screen{{Name: "eDP-1", Width: 1920, Height: 1200, Primary: true}, {Name: "bad\"name", Width: 800, Height: 600}, {Name: "HDMI-A-1", X: 1920, Width: 2560, Height: 1440}}, false, nil)
	want := `  <keyboard>
    <keybind key="W-Escape">
      <action name="If">
        <query monitor="eDP-1" />
        <then><action name="Execute" command="osixia-atoll-ui --open --output=eDP-1" /></then>
        <else>
          <action name="If">
            <query monitor="HDMI-A-1" />
            <then><action name="Execute" command="osixia-atoll-ui --open --output=HDMI-A-1" /></then>
            <else>
              <action name="Execute" command="osixia-atoll-ui --open" />
            </else>
          </action>
        </else>
      </action>
    </keybind>
  </keyboard>
`
	if !strings.Contains(r, want) {
		t.Fatalf("rules lack the key:\n%s", r[:min(len(r), 1500)])
	}
	if strings.Contains(r, "bad") && strings.Contains(r, `monitor="bad`) {
		t.Fatal("a screen of an unexpected name in a command")
	}
	if err := xml.Unmarshal([]byte("<labwc_config>"+strings.TrimPrefix(strings.TrimSuffix(r, markers.End), markers.Begin)+"</labwc_config>"), new(struct{})); err != nil {
		t.Fatalf("rules are not XML: %v", err)
	}
}

// At a size of 125 %, the bar, its room and the question asked alone take
// their size in pixels of the screen, which the compositor keeps at 1.
func TestRulesAtASize(t *testing.T) {
	s := Screen{Name: "eDP-1", Width: 1920, Height: 1200, Scale: 1.25, Primary: true}
	r := rules([]Screen{s}, false, nil)
	for _, want := range []string{
		`<margin top="35" output="eDP-1" />`,
		`<action name="ResizeTo" width="1920" height="35" />`,
		// 800 × 650 centred.
		`<action name="MoveTo" x="560" y="275" />`,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("rules lack %s", want)
		}
	}
	// The screen under its bar.
	if w, h := FullSize(s); w != 1920 || h != 1165 {
		t.Errorf("FullSize %dx%d", w, h)
	}
	if s.Whole(450, true) != 450 || s.Whole(476, true) != 480 || s.Whole(476, false) != 475 {
		t.Error("lengths of whole pixels of the page")
	}
	if (Screen{Scale: 3}).Zoom() != 1 || (Screen{}).Px(28) != 28 {
		t.Error("an unknown size is not 1")
	}
}

func TestCompactViewsBelowTheirOwnBar(t *testing.T) {
	screens := []Screen{
		{Name: "eDP-1", Width: 1920, Height: 1200, Scale: 1.25},
		{Name: "HDMI-A-1", X: 1920, Y: -40, Width: 1920, Height: 1080, Scale: 1},
	}
	r := rules(screens, false, nil)
	for _, want := range []string{
		`title="Osixia Atoll · Son — eDP-1" serverDecoration="no">
      <action name="MoveToOutput" output="eDP-1" />
      <action name="MoveTo" x="1350" y="40" />
      <action name="ToggleAlwaysOnTop" />`,
		`title="Osixia Atoll · Son — HDMI-A-1" serverDecoration="no">
      <action name="MoveToOutput" output="HDMI-A-1" />
      <action name="MoveTo" x="3386" y="-8" />`,
		`title="Osixia Atoll · Îlots — eDP-1" serverDecoration="no">
      <action name="MoveToOutput" output="eDP-1" />
      <action name="MoveTo" x="5" y="40" />`,
		`title="Osixia Atoll · Îlots — HDMI-A-1" serverDecoration="no">
      <action name="MoveToOutput" output="HDMI-A-1" />
      <action name="MoveTo" x="1924" y="-8" />`,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("compact placement lacks %s", want)
		}
	}
}

// A shared GTK application ID must not give the veil the bar's geometry,
// or the bottom layer intended only for the backdrop.
func TestGroupedWindowRulesKeepRolesDistinct(t *testing.T) {
	var b strings.Builder
	s := Screen{Name: "DP-2", X: 1920, Y: 0, Width: 1920, Height: 1200, Scale: 1.25}
	secondaryWindowRules(&b, s, true)
	definition := b.String()
	for _, title := range []string{BarTitle(s.Name), VeilTitle(s.Name), BackdropTitle(s.Name)} {
		if !strings.Contains(definition, `identifier="`+AppID("screen", s.Name)+`" title="`+title+`"`) {
			t.Fatalf("missing role matcher %s", title)
		}
	}
	// Only the backdrop belongs to the bottom layer and ignores focus.
	if strings.Count(definition, `ToggleAlwaysOnBottom`) != 1 || strings.Count(definition, `ignoreFocusRequest="yes"`) != 1 {
		t.Fatal("layers or focus differ from separate windows")
	}
	if strings.Count(definition, `height="1200"`) != 2 || !strings.Contains(definition, `height="35"`) {
		t.Fatal("veil/backdrop or scaled bar geometry lost")
	}
}

// The mouse over the background of one screen wakes those of every screen,
// at most every wakeEvery, and the wake is not taken for a state.
func TestBackgroundsWakeTogether(t *testing.T) {
	s := serve(t, func(string, string, string) { t.Error("a wake taken for a click") })
	s.Publish(State{Shown: map[string]Environment{"eDP-1": {ID: "debian"}}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var clients []*Client
	wakes := make(chan string, 8)
	for _, output := range []string{"DVI-I-1", "DVI-I-2"} {
		states := make(chan *State, 4)
		c := &Client{Path: s.Path, Output: output, OnState: func(st *State) { states <- st }, OnWake: func() { wakes <- output }}
		go c.Run(ctx)
		if st := <-states; st == nil || st.Shown["eDP-1"].ID != "debian" {
			t.Fatalf("state %+v", st)
		}
		go func() {
			for st := range states {
				if st != nil {
					t.Errorf("a wake taken for a state: %+v", st)
				}
			}
		}()
		clients = append(clients, c)
	}
	if err := clients[0].Wake(); err != nil {
		t.Fatal(err)
	}
	var got []string
	for range clients {
		select {
		case o := <-wakes:
			got = append(got, o)
		case <-time.After(5 * time.Second):
			t.Fatalf("woken %v", got)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"DVI-I-1", "DVI-I-2"}) {
		t.Fatalf("woken %v", got)
	}
	// Again at once: nothing more.
	if err := clients[1].Wake(); err != nil {
		t.Fatal(err)
	}
	select {
	case o := <-wakes:
		t.Fatalf("woken again at once: %s", o)
	case <-time.After(200 * time.Millisecond):
	}
	time.Sleep(wakeEvery)
	if err := clients[1].Wake(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-wakes:
	case <-time.After(5 * time.Second):
		t.Fatal("not woken after wakeEvery")
	}
}

// A window of the interface process that drifts with the bars: it wakes
// them, is told each wake, and is told nothing without a bar.
func TestWindowWakesWithTheBars(t *testing.T) {
	told := make(chan struct{}, 8)
	alone := &Server{OnWake: func() { told <- struct{}{} }}
	alone.Wake()
	if len(told) != 0 {
		t.Fatal("told without a bar")
	}
	s := serve(t, func(string, string, string) {})
	s.OnWake = alone.OnWake
	s.Publish(State{Start: true})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	states, wakes := make(chan *State, 4), make(chan struct{}, 8)
	c := &Client{Path: s.Path, Output: "DP-1", OnState: func(st *State) { states <- st }, OnWake: func() { wakes <- struct{}{} }}
	go c.Run(ctx)
	<-states
	both := func() {
		t.Helper()
		for _, ch := range []chan struct{}{told, wakes} {
			select {
			case <-ch:
			case <-time.After(5 * time.Second):
				t.Fatal("not woken")
			}
		}
	}
	s.Wake()
	both()
	time.Sleep(wakeEvery)
	if err := c.Wake(); err != nil {
		t.Fatal(err)
	}
	both()
}
