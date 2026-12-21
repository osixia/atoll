// Command osixia-atoll-ui is the Osixia Atoll host interface: the Wails backend and its
// embedded frontend. It runs under the session account, never as root.
//
// Under labwc, the interface also starts one Osixia Atoll bar per screen, the same
// executable with --bar (ARCHITECTURE.md 10.7).
package main

import (
	"context"
	"flag"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/ui/frontend"
	"github.com/osixia/atoll/ui/internal/audio"
	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/desktop"
	"github.com/osixia/atoll/ui/internal/display"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/keyboard"
	"github.com/osixia/atoll/ui/internal/personal"
	"github.com/osixia/atoll/ui/internal/portals"
	"github.com/osixia/atoll/ui/internal/settings"
	"github.com/osixia/atoll/ui/internal/station"
	"github.com/osixia/atoll/ui/internal/uiscale"
)

func main() {
	portals.Disable()
	// Wails writes the background of its windows into a GTK style sheet in
	// en_US.UTF-8, which a French computer may not have: in fr_FR, the
	// decimal comma made GTK reject it, and the windows showed white until
	// their page painted. Numbers in C, the language of the texts unchanged.
	if all := os.Getenv("LC_ALL"); all != "" {
		os.Unsetenv("LC_ALL")
		os.Setenv("LANG", all)
	}
	os.Setenv("LC_NUMERIC", "C")
	// The guest gateway, a system service (ARCHITECTURE.md 7.1), reached by
	// the socket osixia-atoll-agent gives to the account it serves.
	gateway := flag.String("gateway", agentipc.GuestGatewaySocket, "guest gateway socket")
	prepareKeyboard := flag.Bool("prepare-keyboard", false, "set the keyboard layout before labwc starts and exit")
	labwcConfig := flag.String("labwc-config", "", "rc.xml of the labwc compositor the interface runs in, for the mouse, keyboard and screen settings")
	brightness := flag.Int("brightness", 0, "change the built-in screen brightness by this many percent, then exit: the brightness keys under labwc")
	restoreAudio := flag.Bool("restore-audio-policy", false, "remove only Atoll's optional USB priority rule and restore WirePlumber, then exit")
	// The keys of labwc find the interface by OSIXIA_ATOLL_BAR_SOCKET when it
	// listens elsewhere, as in development (scripts/dev.sh).
	defaultBarSocket := os.Getenv("OSIXIA_ATOLL_BAR_SOCKET")
	if defaultBarSocket == "" {
		defaultBarSocket = filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "osixia-atoll", "bar.sock")
	}
	barSocket := flag.String("bar-socket", defaultBarSocket, "socket between the interface and its bars")
	powerKey := flag.Bool("power-key", false, "ask the interface what the computer does, then exit: the power key under labwc")
	openKey := flag.Bool("open", false, "open « Afficher » or close Osixia Atoll, then exit: the keys Windows and Escape under labwc")
	openOutput := flag.String("output", "", "with -open, the screen of the window that has the keyboard, as labwc tells it")
	placeholders := flag.Bool("placeholders", false, "development only: show a placeholder environment under each bar")
	start := flag.Bool("start", false, "on our ISO, the start window, under its own account: osixia-atoll-agent then opens the session of the person")
	install := flag.Bool("install", false, "on the system of the installation of our ISO, the window of the installation, under the account of the start window: it talks to osixia-atoll-install alone")
	vms := flag.Bool("vms", false, "drive the real islets through osixia-atoll-agent, which pilots their VMs in the libvirt of the system, and show them with osixia-atoll-viewer; without it, the islets are simulated in memory for development")
	portalURL := flag.String("portal-url", "http://detectportal.firefox.com/success.txt", "without the agent, which otherwise decides: plain HTTP address that tests for a captive portal, and that the page of a portal opens; empty, no test")
	portalAnswer := flag.String("portal-answer", "success", "without the agent, which otherwise decides: exact answer of --portal-url when no captive portal intercepts the traffic")
	separateWindows := flag.Bool("separate-windows", false, "keep each secondary window in its own process (fallback)")
	screenWindows := flag.String("screen-windows", "", "experimental: draw the bar, veil and backdrop of a screen in one process")
	barOutput := flag.String("bar", "", "draw the Osixia Atoll bar of this screen; started by the interface")
	barWidth := flag.Int("bar-width", 0, "width of the bar in pixels of its screen")
	barHeight := flag.Int("bar-height", bar.Height, "height of the bar in pixels of its screen, at its size")
	pageZoom := flag.Float64("zoom", 1, "zoom of the page of a bar, a veil or a background: the size chosen for its screen, from 1 to 2")
	placeholder := flag.String("placeholder", "", "draw the placeholder environment of this screen; started by the interface")
	veil := flag.String("veil", "", "draw the veil of this screen, shown while the full interface is open; started by the interface")
	backdrop := flag.String("backdrop", "", "draw the background of this screen, shown while no environment is; started by the interface")
	veilWidth := flag.Int("veil-width", 0, "width of the veil or of the background in pixels, that of its screen")
	veilHeight := flag.Int("veil-height", 0, "height of the veil or of the background in pixels, that of its screen")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected arguments")
	}
	if os.Geteuid() == 0 {
		log.Fatal("the host interface must never run as root")
	}
	if *prepareKeyboard {
		if *labwcConfig == "" {
			log.Fatal("--prepare-keyboard requires --labwc-config")
		}
		if err := keyboard.Prepare(*labwcConfig); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *brightness != 0 {
		if err := display.StepBrightness(*brightness); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *restoreAudio {
		if err := audio.NewUSBPriorityPolicy().Set(false); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *powerKey {
		if err := bar.Ask(*barSocket, "power", ""); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *openKey {
		if err := bar.Ask(*barSocket, "atoll", *openOutput); err != nil {
			log.Fatal(err)
		}
		return
	}
	pages, err := fs.Sub(frontend.Assets, "dist")
	if err != nil {
		log.Fatal(err)
	}
	// A window the interface starts reads the choices of the person open,
	// as the interface handed them (personal.Settle).
	if *screenWindows != "" || *barOutput != "" || *placeholder != "" || *veil != "" || *backdrop != "" {
		personal.Inherit()
	}
	switch {
	case *screenWindows != "":
		runScreenWindows(pages, *screenWindows, *barSocket, *veilWidth, *veilHeight, *barHeight, *pageZoom)
		return
	case *barOutput != "":
		runBar(pages, desktop.BarInfo{Mode: desktop.ModeBar, Output: *barOutput}, *barSocket, *barWidth, *barHeight, *pageZoom)
		return
	case *placeholder != "":
		runBar(pages, desktop.BarInfo{Mode: desktop.ModePlaceholder, Output: *placeholder}, *barSocket, 800, 600, 1)
		return
	case *veil != "":
		runBar(pages, desktop.BarInfo{Mode: desktop.ModeVeil, Output: *veil}, *barSocket, *veilWidth, *veilHeight, *pageZoom)
		return
	case *backdrop != "":
		runBar(pages, desktop.BarInfo{Mode: desktop.ModeBackdrop, Output: *backdrop}, *barSocket, *veilWidth, *veilHeight, *pageZoom)
		return
	}
	// The space of the person first (ARCHITECTURE.md 6.0.1): their vault
	// opened, or offered, before anything of theirs is read.
	// On our ISO, the start window under its own account: its socket, the
	// actions of the start alone; it never goes on to the interface, nor
	// reaches the guest gateway (ARCHITECTURE.md 6.0.1, 7.1).
	if *install {
		runInstall(pages, *labwcConfig, *barSocket)
		return
	}
	if *start {
		agentipc.UseStartSocket()
		prepareSpace(pages, *labwcConfig, *barSocket, true)
		return
	}
	prepareSpace(pages, *labwcConfig, *barSocket, false)
	var engine environments.Engine = &environments.Simulated{Delay: 3 * time.Second}
	if *vms {
		engine = &environments.Libvirt{}
	}
	portal := settings.PortalCheck{URL: *portalURL, Answer: *portalAnswer}
	if err := portal.Validate(); err != nil {
		log.Fatal(err)
	}
	// Under labwc, the power key asks what the computer does instead of
	// turning it off at once, open environments and all.
	if *labwcConfig != "" {
		if key, err := station.HoldPowerKey(); err != nil {
			log.Printf("power key: %v", err)
		} else {
			defer key.Close()
		}
	}
	app := desktop.New(*gateway, *labwcConfig, *barSocket, *placeholders, engine, portal)
	app.GroupSecondaryWindows = !*separateWindows && !*placeholders
	// The waves of the captive portal banner: its stylesheet and its layers.
	if app.Portal != nil {
		names, _ := fs.Glob(pages, "banner*")
		app.Portal.Waves = map[string][]byte{}
		for _, name := range names {
			if app.Portal.Waves[name], err = fs.ReadFile(pages, name); err != nil {
				log.Printf("portal: %v", err)
			}
		}
		app.Portal.WaveStyle = func() (bool, bool) { w := app.Waves(); return w.Still, w.Hidden }
	}
	r, g, b := desktop.Background()
	// A signal quits for real; closing the window only hides it.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		<-signals
		app.Quit()
		time.Sleep(3 * time.Second)
		os.Exit(1)
	}()
	uiscale.Initialize()
	wapp := application.New(application.Options{
		Name:     "Osixia Atoll",
		Services: []application.Service{application.NewService(desktop.NewAPI(app))},
		Assets:   assets(pages),
		// The value of a form osixia-atoll-agent refuses goes with its error.
		MarshalError: desktop.MarshalError,
		// The backend keeps serving the bars while the window is hidden;
		// closing the window only hides it (see App.BeforeClose).
		Linux: application.LinuxOptions{ProgramName: bar.InterfaceID, ApplicationID: bar.InterfaceID, DisableQuitOnLastWindowClosed: true},
		// One interface per session: a second instance exits immediately.
		SingleInstance: &application.SingleInstanceOptions{UniqueID: "net.osixia.atoll.ui", OnSecondInstanceLaunch: func(application.SecondInstanceData) {}},
		OnShutdown:     func() { app.Shutdown(context.Background()) },
	})
	transparentWindows()
	view := wapp.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:      "main",
		Title:     desktop.MiniTitle,
		Width:     desktop.MiniWidth,
		Height:    desktop.MiniHeight,
		MinWidth:  desktop.MiniWidth,
		MinHeight: desktop.MiniHeight,
		MaxWidth:  desktop.MiniWidth,
		MaxHeight: desktop.MiniHeight,
		Hidden:    true,
		URL:       "/",
		// The views are translucent, without background: the page paints it.
		// The compact views let the environment show through slightly.
		BackgroundType:   application.BackgroundTypeTransparent,
		BackgroundColour: application.NewRGBA(r, g, b, 0),
		Linux:            application.LinuxWindow{WebviewGpuPolicy: gpu, WindowIsTranslucent: true},
	})
	app.Window = window{wapp, view}
	wapp.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) { app.Startup(wapp.Context()) })
	view.OnWindowEvent(events.Common.WindowRuntimeReady, func(*application.WindowEvent) { app.DomReady(wapp.Context()) })
	view.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		if app.BeforeClose(wapp.Context()) {
			e.Cancel()
		}
	})
	if err := wapp.Run(); err != nil {
		log.Fatal(err)
	}
	// Started again in place of itself, on the window of the vault.
	if app.Restarting() {
		self, err := os.Executable()
		if err != nil {
			log.Fatal(err)
		}
		log.Fatal(syscall.Exec(self, os.Args, os.Environ()))
	}
}

// runBar draws a bar, a placeholder environment or a veil on one screen, at
// the given size, in pixels of the screen, its page at the zoom of the size
// of the screen. The labwc rules written by the interface place the window
// by its application identifier. Explicit maximum dimensions prevent Wails
// from limiting a larger output to the monitor used while the window maps.
// Pin the bar's minimum width too: GTK/labwc can otherwise shrink it to
// the initial output's work area before it reaches its assigned screen.
func runBar(pages fs.FS, info desktop.BarInfo, socket string, width, height int, level float64) {
	uiscale.Initialize()
	app := desktop.NewBar(info, socket)
	kind, id, opts := barWindowOptions(info, width, height, level)
	wapp := application.New(application.Options{
		Name:     opts.Title,
		Services: []application.Service{application.NewService(desktop.NewBarAPI(app))},
		Assets:   assets(pages),
		Linux:    application.LinuxOptions{ProgramName: id, ApplicationID: id, DisableQuitOnLastWindowClosed: true},
		// Separate-process fallback: one role on one screen.
		SingleInstance: &application.SingleInstanceOptions{UniqueID: "net.osixia.atoll." + kind + "." + info.Output, OnSecondInstanceLaunch: func(application.SecondInstanceData) {}},
	})
	if opts.BackgroundType == application.BackgroundTypeTransparent {
		transparentWindows()
	}
	w := wapp.Window.NewWithOptions(opts)
	app.Window = window{wapp, w}
	wapp.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) { app.Startup(wapp.Context()) })
	w.OnWindowEvent(events.Common.WindowRuntimeReady, func(*application.WindowEvent) {
		w.SetZoom(level)
		app.DomReady(wapp.Context())
	})
	if err := wapp.Run(); err != nil {
		log.Fatal(err)
	}
}

func barWindowOptions(info desktop.BarInfo, width, height int, level float64) (string, string, application.WebviewWindowOptions) {
	r, g, b := desktop.Background()
	kind, title, id := "bar", bar.BarTitle(info.Output), bar.BarID(info.Output)
	opts := application.WebviewWindowOptions{
		Name:      "bar",
		Title:     title,
		Width:     width,
		Height:    height,
		MaxWidth:  width,
		MaxHeight: height,
		Frameless: true,
		// Its page binds only BarAPI (frontend/src/wails.ts).
		URL:              "/bar.html?bar",
		Zoom:             level,
		BackgroundColour: application.NewRGB(r, g, b),
		Linux:            application.LinuxWindow{WebviewGpuPolicy: gpu},
	}
	switch info.Mode {
	case desktop.ModeBar:
		// A bar must span its assigned output, including when it is wider
		// than the output GTK initially uses to map the window.
		opts.MinWidth = width
		// The bar paints its own background: until its page does, the window
		// shows what is below it, black where nothing is, never a white frame.
		opts.BackgroundType, opts.BackgroundColour = application.BackgroundTypeTransparent, application.NewRGBA(r, g, b, 0)
		opts.Linux.WindowIsTranslucent = true
	case desktop.ModePlaceholder:
		// The labwc rule places the placeholder below the bar. Hidden until
		// an environment shows on its screen.
		kind, opts.Title, id, opts.Hidden = "environment", bar.PlaceholderTitle(info.Output), bar.PlaceholderID(info.Output), true
	case desktop.ModeBackdrop:
		// The background covers its whole screen under every window, at its
		// size; the labwc rule places it. Hidden until the interface tells
		// that no environment shows there, black until its page draws.
		kind, opts.Title, id, opts.Hidden = "backdrop", bar.BackdropTitle(info.Output), bar.BackdropID(info.Output), true
		opts.BackgroundColour = application.NewRGB(0, 0, 0)
		// At least its screen: labwc fitted it to the room below the bars.
		opts.MinWidth, opts.MinHeight = width, height
	case desktop.ModeVeil:
		// The veil covers its whole screen, bar included, at its size; the
		// labwc rule places it. It is hidden until the full interface is
		// shown or the screens are identified.
		kind, opts.Title, id, opts.Hidden = "veil", bar.VeilTitle(info.Output), bar.VeilID(info.Output), true
		// At least its screen: labwc fitted it to the room below the bars,
		// and the bottom of the screen, the height of the bar, stayed bare.
		opts.MinWidth, opts.MinHeight = width, height
		opts.BackgroundType, opts.BackgroundColour = application.BackgroundTypeTransparent, application.NewRGBA(r, g, b, 0)
		opts.Linux.WindowIsTranslucent = true
	}
	return kind, id, opts
}
