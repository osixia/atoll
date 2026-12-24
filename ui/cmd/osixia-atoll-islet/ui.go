//go:build !headless

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/ui/frontend/builder"
	core "github.com/osixia/atoll/ui/internal/builder"
	"github.com/osixia/atoll/ui/internal/creation"
	creationv1 "github.com/osixia/atoll/ui/internal/creationproto/v1"
	"github.com/osixia/atoll/ui/internal/display"
	"github.com/osixia/atoll/ui/internal/labwc"
	"github.com/osixia/atoll/ui/internal/uiscale"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

// shutdownWithin bounds the wait for the guests when this tool ends.
const shutdownWithin = 30 * time.Second

// API is what the window can ask.
type API struct {
	app      *application.App
	ctx      context.Context
	store    *core.Store
	mu       sync.Mutex
	sessions map[string]*core.Session
	cancel   context.CancelFunc
	// download stops the installation file being downloaded.
	download context.CancelFunc
	// quitting tells that a Ctrl+C asked the open islets to stop, and that this
	// tool ends with the last one; closing lets the window close.
	quitting bool
	closing  bool
}

// Setup says what this computer lacks, including an unavailable protected
// creation network on an Atoll station.
type Setup struct {
	Refused string       `json:"refused"`
	Missing core.Missing `json:"missing"`
}

type Destinations struct {
	Atoll     bool   `json:"atoll"`
	CanImport bool   `json:"canImport"`
	Reason    string `json:"reason"`
}

// windowCommand is how this tool starts its own window (supervise).
const windowCommand = "__window"

// supervise runs the window in a process group of its own and passes signals on.
// A Ctrl+C goes to the whole group of the terminal: it would kill the processes of
// WebKit at once, which leaves a blank window and no way to stop an open islet.
func supervise() {
	exe, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	// The death signal follows the thread that started the process.
	goruntime.LockOSThread()
	window := exec.Command(exe, windowCommand)
	window.Stdout, window.Stderr = os.Stdout, os.Stderr
	window.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	if err := window.Start(); err != nil {
		log.Fatal(err)
	}
	go func() {
		for received := range signals {
			next := received
			if received == syscall.SIGHUP {
				next = syscall.SIGTERM
			}
			_ = window.Process.Signal(next)
		}
	}()
	if err := window.Wait(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 {
			os.Exit(exit.ExitCode())
		}
		os.Exit(1)
	}
}

func ui() {
	uiscale.Initialize()
	api := &API{store: store(), sessions: map[string]*core.Session{}}
	// The compositor keeps the screens at scale 1: the window and its page
	// take the size of the display of the primary screen (internal/zoom).
	size := 1.0
	if labwc.Running() {
		size = display.PrimarySize(false)
	}
	px := func(n int) int { return int(float64(n)*size + 0.5) }
	var window *application.WebviewWindow
	app := application.New(application.Options{
		Name:     "Osixia Atoll · Créer un îlot",
		Services: []application.Service{application.NewService(api)},
		Assets:   application.AssetOptions{Handler: application.AssetFileServerFS(builder.Assets), DisableLogging: true},
		Linux:    application.LinuxOptions{ApplicationID: "net.osixia.atoll.islet_creator"},
		SingleInstance: &application.SingleInstanceOptions{UniqueID: "net.osixia.atoll.islet-creator", OnSecondInstanceLaunch: func(application.SecondInstanceData) {
			if window != nil {
				window.UnMinimise()
				window.Show()
			}
		}},
		// Quitting, by the close button of the page or a signal, keeps the
		// guard of the window: an open creation remains protected.
		ShouldQuit: func() bool { return !api.keepOpen() },
		OnShutdown: api.shutdown,
	})
	api.app = app
	window = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title: "Osixia Atoll · Créer un îlot", Width: px(960), Height: px(680), MinWidth: px(720), MinHeight: px(520),
		URL: "/", Zoom: size,
	})
	window.OnWindowEvent(events.Common.WindowRuntimeReady, func(*application.WindowEvent) { window.SetZoom(size) })
	window.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		if api.keepOpen() {
			e.Cancel()
		}
	})
	app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) {
		api.ctx = app.Context()
		// In place of the handler of Wails, which only hears the first signal.
		signal.Reset(os.Interrupt, syscall.SIGTERM)
		signals := make(chan os.Signal, 4)
		signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
		go api.listen(signals)
	})
	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}

// keepOpen tells, before the window closes, whether an islet is open: its
// VM would stop with the window, its work comes first, which a warning says.
func (a *API) keepOpen() bool {
	a.mu.Lock()
	open, closing := len(a.sessions), a.closing
	a.mu.Unlock()
	if open == 0 || closing {
		return false
	}
	d := a.app.Dialog.Warning().SetTitle("Un îlot est ouvert").SetMessage("Éteignez-le d’abord depuis son système : fermer cette fenêtre le couperait sans enregistrer.")
	d.AddButton("Compris")
	d.Show()
	return true
}

// Close uses the same guard as a native window close. An open creation
// remains protected; the custom close button cannot cut its guest.
func (a *API) Close() { a.app.Quit() }

// listen answers the signals. A first Ctrl+C asks the open islets to stop, under a
// window that still works and can force them, since a guest may wait for someone;
// the next one cuts them. Without one open, or when the system asks with SIGTERM,
// the tool ends (shutdown).
func (a *API) listen(signals <-chan os.Signal) {
	for received := range signals {
		a.mu.Lock()
		open := make([]*core.Session, 0, len(a.sessions))
		for _, s := range a.sessions {
			open = append(open, s)
		}
		again := a.quitting
		a.quitting = true
		a.closing = len(open) == 0 || received == syscall.SIGTERM
		closing := a.closing
		a.mu.Unlock()
		switch {
		case closing:
			a.app.Quit()
		case again:
			fmt.Fprintln(os.Stderr, "Îlot coupé.")
			for _, s := range open {
				s.Kill()
			}
		default:
			fmt.Fprintln(os.Stderr, "Extinction de l’îlot ouvert : l’outil se fermera ensuite. Forcez depuis sa fenêtre, ou Ctrl+C de nouveau pour le couper.")
			a.app.Event.Emit("builder:quitting")
			for _, s := range open {
				go func() {
					ctx, cancel := context.WithTimeout(a.ctx, 30*time.Second)
					defer cancel()
					if err := s.Stop(ctx); err != nil {
						log.Printf("%s: %v", s.Project().Slug, err)
					}
				}()
			}
		}
	}
}

// shutdown asks the guests still open to stop before this tool ends with them,
// as when the system stops it; the window does not close with one open otherwise.
func (a *API) shutdown() {

	a.mu.Lock()
	open := make([]*core.Session, 0, len(a.sessions))
	for _, s := range a.sessions {
		open = append(open, s)
	}
	a.mu.Unlock()
	if len(open) == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "Extinction de l’îlot ouvert, %d s au plus. Ctrl+C pour le couper tout de suite.\n", int(shutdownWithin.Seconds()))
	again := make(chan os.Signal, 1)
	signal.Notify(again, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(again)
	go func() {
		<-again
		for _, s := range open {
			s.Kill()
		}
	}()
	var wait sync.WaitGroup
	for _, s := range open {
		wait.Add(1)
		go func() {
			defer wait.Done()
			stopping, cancel := context.WithTimeout(context.Background(), shutdownWithin)
			defer cancel()
			if err := s.StopWithin(stopping, shutdownWithin); err != nil {
				log.Printf("%s: %v", s.Project().Slug, err)
				s.Kill()
				<-s.Done()
			}
		}()
	}
	wait.Wait()
}

// Setup checks this computer.
func (a *API) Setup() Setup {
	missing, err := core.Check()
	if err != nil {
		return Setup{Refused: err.Error(), Missing: missing}
	}
	return Setup{Missing: missing}
}

// Projects lists the islets being prepared.
func (a *API) Projects() ([]core.Project, error) { return a.store.List() }

// ChooseFile asks for an installation medium.
func (a *API) ChooseFile(title string) (string, error) {
	return a.app.Dialog.OpenFile().SetTitle(title).AddFilter("Images de disque (*.iso)", "*.iso;*.ISO").PromptForSingleSelection()
}

// ChooseFolder asks for a folder to show to a VM.
func (a *API) ChooseFolder() (string, error) {
	return a.app.Dialog.OpenFile().SetTitle("Dossier à montrer à l’îlot").CanChooseFiles(false).CanChooseDirectories(true).PromptForSingleSelection()
}

// ChooseOutput asks where to write an islet file.
func (a *API) ChooseOutput(name string) (string, error) {
	return a.app.Dialog.SaveFile().SetMessage("Enregistrer le fichier de l’îlot").SetFilename(name+isletfile.Extension).
		AddFilter("Îlots (*"+isletfile.Extension+")", "*"+isletfile.Extension).PromptForSingleSelection()
}

// OpenLink opens the official page of a system in the browser of this computer.
func (a *API) OpenLink(url string) error {
	if !strings.HasPrefix(url, "https://") {
		return errors.New("Adresse refusée.")
	}
	return a.app.Browser.OpenURL(url)

}

// CheckNew says why a new islet cannot take this name or install this system, at
// the first step: before the person downloads anything.
func (a *API) CheckNew(name, system string) error {
	if err := a.store.CheckName(name); err != nil {
		return err
	}
	return a.store.CheckSpace(system)
}

// Create creates an islet, without opening it: an opening that fails can then be
// tried again on the same islet.
func (a *API) Create(o core.Options) (string, error) {
	p, err := a.store.New(a.ctx, o)
	if err != nil {
		return "", err
	}
	a.app.Event.Emit("builder:changed")
	return p.Slug, nil
}

// Open opens the VM of an islet in its window.
func (a *API) Open(slug string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.quitting {
		return errors.New("Cet outil est en train de se fermer.")
	}
	if a.sessions[slug] != nil {
		return core.ErrBusy
	}
	session, err := a.store.Open(context.Background(), slug, core.OpenOptions{})
	if err != nil {
		return err
	}
	a.sessions[slug] = session
	go func() {
		select {
		case <-session.GuestAgent():
			a.app.Event.Emit("builder:changed")
		case <-session.Done():
		}
	}()
	go func() {
		<-session.Done()
		if err := session.Err(); err != nil {
			log.Printf("%s: %v", slug, err)
			// A stop asked by the person is not a failure.
			if !session.Killed() {
				d := a.app.Dialog.Error().SetTitle("La fenêtre de l’îlot s’est arrêtée").
					SetMessage("Elle s’est fermée sur une erreur. Rouvrez l’îlot ; si cela recommence, regardez le terminal qui a lancé cet outil.")
				d.AddButton("Compris")
				d.Show()
			}
		}
		a.mu.Lock()
		delete(a.sessions, slug)
		last := a.quitting && !a.closing && len(a.sessions) == 0
		if last {
			a.closing = true
		}
		a.mu.Unlock()
		a.app.Event.Emit("builder:changed")
		if last {
			a.app.Quit()
		}
	}()
	a.app.Event.Emit("builder:changed")
	return nil
}

func (a *API) session(slug string) (*core.Session, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s := a.sessions[slug]; s != nil {
		return s, nil
	}
	return nil, errors.New("Cet îlot n’est pas ouvert.")
}

// AddFiles shows a folder to an open islet.
func (a *API) AddFiles(slug, folder string) error {
	s, err := a.session(slug)
	if err != nil {
		return err
	}
	return s.AddFiles(a.ctx, folder)
}

// Stop asks the system of an open islet to shut down.
func (a *API) Stop(slug string) error {
	s, err := a.session(slug)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(a.ctx, 30*time.Second)
	defer cancel()
	return s.Stop(ctx)
}

// Force stops an open islet at once: what it did not save is lost.
func (a *API) Force(slug string) error {
	s, err := a.session(slug)
	if err != nil {
		return err
	}
	s.Kill()
	return nil
}

// Pack makes the file of the islet slug, a layer when it starts from another
// (ARCHITECTURE.md 12.9); its progress goes out as "builder:progress".
func (a *API) Pack(slug, out, description string, withoutGuestAgent bool) error {
	return a.packing(func(ctx context.Context) error {
		return a.pack(ctx, slug, out, description, withoutGuestAgent)
	})
}

func (a *API) pack(ctx context.Context, slug, out, description string, withoutGuestAgent bool) error {
	return a.store.Pack(ctx, slug, core.PackOptions{Out: out, Description: description, WithoutGuestAgent: withoutGuestAgent}, func(p core.Progress) {
		a.app.Event.Emit("builder:progress", p)
	})
}

// Destinations is detected afresh when opening Export, including when this
// utility was launched independently. A failed root-agent check stays Atoll.
func (a *API) Destinations() Destinations {
	ctx, cancel := context.WithTimeout(a.ctx, 3*time.Second)
	defer cancel()
	atoll, _, err := core.Network(ctx)
	if !atoll {
		return Destinations{}
	}
	if err != nil {
		return Destinations{Atoll: true, Reason: err.Error()}
	}
	r, err := creation.Call(ctx, &creationv1.Request{Action: creationv1.Action_ACTION_STATUS}, nil)
	if err != nil {
		return Destinations{Atoll: true, Reason: err.Error()}
	}
	return Destinations{Atoll: true, CanImport: r.CanImport, Reason: r.Reason}
}

// AddToAtoll uses Pack unchanged, then sends only its random basename to the
// ordinary importer. The unsigned result gains no trust by being made here.
func (a *API) AddToAtoll(slug, description string, withoutGuestAgent bool) error {
	return a.packing(func(ctx context.Context) error {
		d := a.Destinations()
		if !d.Atoll || !d.CanImport {
			if d.Reason != "" {
				return errors.New(d.Reason)
			}
			return creation.ErrUnavailable
		}
		dir := creation.Incoming()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		send := func(out string, parentOnly bool) error {
			_, err := creation.Call(ctx, &creationv1.Request{Action: creationv1.Action_ACTION_IMPORT, File: filepath.Base(out), ParentOnly: parentOnly}, func(p *creationv1.Response) {
				a.app.Event.Emit("builder:import-progress", p)
			})
			return err
		}
		temporary := func() (string, error) {
			file, err := os.CreateTemp(dir, ".created-*.atoll")
			if err != nil {
				return "", err
			}
			_ = file.Close()
			return file.Name(), nil
		}
		// A layer needs in Atoll the islets it is over first, the lowest
		// first: their files sent as they came, which Atoll keeps once
		// without adding them, or already has.
		if p, err := a.store.Get(slug); err == nil && p.Parent != nil {
			prints, err := a.store.ParentPrints(p)
			if err != nil {
				return err
			}
			for _, print := range prints {
				out, err := temporary()
				if err != nil {
					return err
				}
				err = a.store.WriteParent(print, out)
				if err == nil {
					err = send(out, true)
				}
				os.Remove(out)
				if err != nil {
					return err
				}
			}
		}
		out, err := temporary()
		if err != nil {
			return err
		}
		defer os.Remove(out)
		if err := a.pack(ctx, slug, out, description, withoutGuestAgent); err != nil {
			return err
		}
		return send(out, false)
	})
}

// packing owns both preparation and import, with one cancellation operation.
func (a *API) packing(action func(context.Context) error) error {
	ctx, cancel := context.WithCancel(a.ctx)
	defer cancel()
	a.mu.Lock()
	if a.cancel != nil {
		a.mu.Unlock()
		return errors.New("Un fichier est déjà en préparation.")
	}
	a.cancel = cancel
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.cancel = nil
		a.mu.Unlock()
	}()
	err := action(ctx)
	if errors.Is(err, context.Canceled) {
		return errors.New("Préparation annulée.")
	}
	return err
}

// CancelPack stops the file being made, which leaves nothing.
func (a *API) CancelPack() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
}

// OnAtoll tells whether installation files come through the browser of
// Atoll, rather than the browser of this computer.
func (a *API) OnAtoll() bool {
	ctx, cancel := context.WithTimeout(a.ctx, 3*time.Second)
	defer cancel()
	return core.OnAtoll(ctx)
}

// fetching runs one download or browser at a time, which CancelDownload
// stops.
func (a *API) fetching(action func(context.Context) (string, error)) (string, error) {
	ctx, cancel := context.WithCancel(a.ctx)
	defer cancel()
	a.mu.Lock()
	if a.download != nil {
		a.mu.Unlock()
		return "", errors.New("Un fichier est déjà en téléchargement.")
	}
	a.download = cancel
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.download = nil
		a.mu.Unlock()
	}()
	return action(ctx)
}

// Download fetches an installation file from its https address, away from
// Atoll, and returns its path; its progress goes out as
// "builder:download-progress".
func (a *API) Download(url string) (string, error) {
	return a.fetching(func(ctx context.Context) (string, error) {
		return a.store.Download(ctx, url, func(p core.DownloadProgress) {
			a.app.Event.Emit("builder:download-progress", p)
		})
	})
}

// Browse opens a page in the browser of Atoll and returns the file the
// person downloaded there, empty when they closed it before;
// "builder:browser-open" tells that its window shows.
func (a *API) Browse(url string) (string, error) {
	return a.fetching(func(ctx context.Context) (string, error) {
		return a.store.Browse(ctx, url, func() { a.app.Event.Emit("builder:browser-open") })
	})
}

// CancelDownload stops the download or closes the browser, which leaves
// nothing.
func (a *API) CancelDownload() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.download != nil {
		a.download()
	}
}

// Messages gives the words of the backend that the window recognises.
func (a *API) Messages() map[string]string {
	return map[string]string{"noGuestAgent": core.ErrNoGuestAgent.Error(), "encrypted": core.ErrEncrypted.Error()}
}

// Waves tells how the waves of the page show, as Osixia Atoll, which opens
// the tool, says (OSIXIA_ATOLL_WAVES): "still", "hidden", or empty for
// drifting, alone or from an older Osixia Atoll.
func (a *API) Waves() string {
	switch w := os.Getenv("OSIXIA_ATOLL_WAVES"); w {
	case "still", "hidden":
		return w
	}
	return ""
}

// Delete removes an islet being prepared.
func (a *API) Delete(slug string) error {
	err := a.store.Delete(slug)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		a.app.Event.Emit("builder:changed")
	}
	return err
}
