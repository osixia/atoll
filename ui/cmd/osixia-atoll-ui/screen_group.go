package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"sync"

	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/desktop"
	"github.com/osixia/atoll/ui/internal/uiscale"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

// ScreenAPI routes the restricted secondary-window API using the calling
// window supplied by Wails, never a mode or output supplied by the page.
// The primary desktop API is not registered in this process.
type ScreenAPI struct{ pages map[string]*desktop.BarAPI }

func (s *ScreenAPI) page(ctx context.Context) (*desktop.BarAPI, error) {
	w, ok := ctx.Value(application.WindowKey).(application.Window)
	if !ok {
		return nil, errors.New("fenêtre absente")
	}
	p := s.pages[w.Name()]
	if p == nil {
		return nil, errors.New("fenêtre inconnue")
	}
	return p, nil
}
func (s *ScreenAPI) Info(ctx context.Context) (desktop.BarInfo, error) {
	p, e := s.page(ctx)
	if e != nil {
		return desktop.BarInfo{}, e
	}
	return p.Info(), nil
}
func (s *ScreenAPI) Snapshot(ctx context.Context) (desktop.BarSnapshot, error) {
	p, e := s.page(ctx)
	if e != nil {
		return desktop.BarSnapshot{}, e
	}
	return p.Snapshot(), nil
}
func (s *ScreenAPI) Open(ctx context.Context, target string) error {
	p, e := s.page(ctx)
	if e != nil {
		return e
	}
	return p.Open(target)
}

// OpenFiles relays the click on the icon of one send of files.
func (s *ScreenAPI) OpenFiles(ctx context.Context, source string) error {
	p, e := s.page(ctx)
	if e != nil {
		return e
	}
	return p.OpenFiles(source)
}
// Wake relays the mouse moving over a background.
func (s *ScreenAPI) Wake(ctx context.Context) error {
	p, e := s.page(ctx)
	if e != nil {
		return e
	}
	return p.Wake()
}
func (s *ScreenAPI) PageError(ctx context.Context, message string) error {
	p, e := s.page(ctx)
	if e != nil {
		return e
	}
	p.PageError(message)
	return nil
}

type screenWindow struct {
	window
	prefix string
}

func (w screenWindow) Emit(name string, data any) { w.app.Event.Emit(w.prefix+name, data) }

// runScreenWindows shares one GTK/Wails process between the
// three windows of one output. Their roles, pages and compositor rules stay
// distinct; the primary interface remains in another process.
func runScreenWindows(pages fs.FS, output, socket string, width, height, barHeight int, zoom float64) {
	uiscale.Initialize()
	api := &ScreenAPI{pages: map[string]*desktop.BarAPI{}}
	app := application.New(application.Options{
		Name:     "Osixia Atoll — écran",
		Services: []application.Service{application.NewService(api)}, Assets: assets(pages),
		Linux:          application.LinuxOptions{ProgramName: bar.AppID("screen", output), ApplicationID: bar.AppID("screen", output), DisableQuitOnLastWindowClosed: true},
		SingleInstance: &application.SingleInstanceOptions{UniqueID: "net.osixia.atoll.screen." + output, OnSecondInstanceLaunch: func(application.SecondInstanceData) {}},
	})
	transparentWindows()
	barShown := make(chan struct{})
	for _, mode := range []desktop.BarMode{desktop.ModeBar, desktop.ModeVeil, desktop.ModeBackdrop} {
		info := desktop.BarInfo{Mode: mode, Output: output}
		h := height
		if mode == desktop.ModeBar {
			h = barHeight
		}
		_, _, opts := barWindowOptions(info, width, h, zoom)
		opts.Name = string(mode)
		opts.Hidden = true // Start only after the page runtime is ready.
		opts.URL = "/bar.html?bar&group&bar-window=" + string(mode)
		backend := desktop.NewBar(info, socket)
		api.pages[string(mode)] = desktop.NewBarAPI(backend)
		w := app.Window.NewWithOptions(opts)
		backend.Window = screenWindow{window{app, w}, string(mode) + ":"}
		w.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) { e.Cancel() })
		var startup sync.Once
		w.OnWindowEvent(events.Common.WindowRuntimeReady, func(*application.WindowEvent) {
			if !setNativeWindowTitle(w, opts.Title) {
				log.Printf("screen window: title unavailable for %s", mode)
				app.Quit()
				return
			}
			w.SetZoom(zoom)
			backend.DomReady(app.Context())
			startup.Do(func() {
				if mode != desktop.ModeBar {
					select {
					case <-barShown:
					case <-app.Context().Done():
						return
					}
				}
				backend.Startup(app.Context())
				if mode == desktop.ModeBar {
					w.Show()
					close(barShown)
				}
			})
		})
	}
	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
