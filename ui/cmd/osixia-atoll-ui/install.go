package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"sync"
	"time"

	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
	"github.com/osixia/atoll/contracts/installipc"
	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/display"
	"github.com/osixia/atoll/ui/internal/keyboard"
	"github.com/osixia/atoll/ui/internal/labwc"
	"github.com/osixia/atoll/ui/internal/uiscale"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

// The window of the installation of our ISO (ARCHITECTURE.md 6.0, « Ce que
// démarre l’ISO »), under the account of the start window, without
// privilege: it shows what osixia-atoll-install tells and passes the
// choices on, through the socket of the installer alone; the installer
// checks them. Neither osixia-atoll-agent nor a space of a person here.

// InstallView is what the page shows (install-page.tsx InstallView).
type InstallView struct {
	// checking, questions, repair, installing, done, stopped; unavailable
	// while the installer does not answer.
	Phase        string             `json:"phase"`
	Disks        []InstallDisk      `json:"disks"`
	Strong       bool               `json:"strong"`
	Organization *StartOrganization `json:"organization"`
	FileKey      bool               `json:"fileKey"`
	Percent      int                `json:"percent"`
	// ExportPercent: while the export folder of the organization file is
	// copied, how far, in percent; nil otherwise.
	ExportPercent *int `json:"exportPercent,omitempty"`
	// ProtectPercent: while the authenticated disk is prepared, how far,
	// in percent; nil otherwise. ProtectMinutes: the minutes left, 0
	// unknown.
	ProtectPercent *int         `json:"protectPercent,omitempty"`
	ProtectMinutes int          `json:"protectMinutes,omitempty"`
	Stopped        *InstallStop `json:"stopped,omitempty"`
	// repair: Secure Boot only turned off, to turn on again; done: a
	// repair, not an installation; done: the computer restarts rather
	// than turns off.
	SecureBootOff bool `json:"secureBootOff,omitempty"`
	Repaired      bool `json:"repaired,omitempty"`
	Restart       bool `json:"restart,omitempty"`
	// AuthenticatedDiskMissing: asked by the organization file, and not
	// possible on this computer.
	AuthenticatedDiskMissing bool `json:"authenticatedDiskMissing,omitempty"`
}

type InstallDisk struct {
	ID    string `json:"id"`
	Size  uint64 `json:"size"`
	Model string `json:"model"`
	Empty bool   `json:"empty"`
}

// InstallStop is why it stopped; kind names the icon.
type InstallStop struct {
	Title   string `json:"title"`
	Text    string `json:"text"`
	Kind    string `json:"kind"`
	Written bool   `json:"written"`
}

var installPhases = map[installv1.Phase]string{
	installv1.Phase_PHASE_CHECKING: "checking", installv1.Phase_PHASE_QUESTIONS: "questions",
	installv1.Phase_PHASE_INSTALLING: "installing", installv1.Phase_PHASE_DONE: "done", installv1.Phase_PHASE_STOPPED: "stopped",
	installv1.Phase_PHASE_REPAIR: "repair",
}

var stopKinds = map[installv1.StopKind]string{
	installv1.StopKind_STOP_KIND_DISK: "disk", installv1.StopKind_STOP_KIND_KEY: "key",
	installv1.StopKind_STOP_KIND_ORGANIZATION_FILE: "organizationFile", installv1.StopKind_STOP_KIND_PROTECTION: "protection",
	installv1.StopKind_STOP_KIND_HARDWARE: "hardware",
}

func installView(s *installv1.State) InstallView {
	v := InstallView{Phase: installPhases[s.GetPhase()], Strong: s.GetStrong(), FileKey: s.GetFileKey(), Percent: int(min(s.GetPercent(), 100)),
		SecureBootOff: s.GetSecureBootOff(), Repaired: s.GetRepaired(), Restart: s.GetRestart(),
		AuthenticatedDiskMissing: s.GetAuthenticatedDiskMissing()}
	if v.Phase == "" {
		v.Phase = "unavailable"
	}
	if s.ExportPercent != nil {
		p := int(min(s.GetExportPercent(), 100))
		v.ExportPercent = &p
	}
	if s.ProtectPercent != nil {
		p := int(min(s.GetProtectPercent(), 100))
		v.ProtectPercent, v.ProtectMinutes = &p, int(min(s.GetProtectMinutes(), 24*60))
	}
	for _, d := range s.GetDisks() {
		v.Disks = append(v.Disks, InstallDisk{ID: d.Id, Size: d.Size, Model: d.Model, Empty: d.Empty})
	}
	if o := s.GetOrganization(); o != nil {
		v.Organization = &StartOrganization{Name: o.Name, Logo: o.Logo}
		if v.Organization.Name == "" {
			v.Organization.Name = "votre organisation"
		}
	}
	if v.Phase == "stopped" {
		v.Stopped = &InstallStop{Title: s.GetStopTitle(), Text: s.GetStopText(), Kind: stopKinds[s.GetStopKind()], Written: s.GetWritten()}
	}
	return v
}

// InstallAPI is what the page of the installation calls.
type InstallAPI struct {
	mu         sync.Mutex
	view       InstallView
	generation uint64
	emit       func(InstallView)
	keyboard   *keyboard.Service
}

func (a *InstallAPI) State() InstallView {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.view
}

func (a *InstallAPI) set(s *installv1.State) {
	a.mu.Lock()
	a.generation = s.GetGeneration()
	a.view = installView(s)
	view, emit := a.view, a.emit
	a.mu.Unlock()
	if emit != nil {
		emit(view)
	}
}

func installCall(r *installv1.Request) (*installv1.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), installipc.RequestTime)
	defer cancel()
	return installipc.Client{}.Call(ctx, r)
}

// Install passes the choices on; the installer checks them, and answers
// why it refuses.
func (a *InstallAPI) Install(language, zone, layout, disk string, erase bool) (InstallView, error) {
	response, err := installCall(&installv1.Request{Action: installv1.Action_ACTION_INSTALL,
		Choices: &installv1.Choices{Language: language, TimeZone: zone, Keyboard: layout, Disk: disk, Erase: erase}})
	if response.GetState() != nil {
		a.set(response.State)
	}
	return a.State(), err
}

// Repair asks the installer to repair the Osixia Atoll it found, or, again
// false, to install anew; it checks that it offered it.
func (a *InstallAPI) Repair(again bool) (InstallView, error) {
	action := installv1.Action_ACTION_REINSTALL
	if again {
		action = installv1.Action_ACTION_REPAIR
	}
	response, err := installCall(&installv1.Request{Action: action})
	if response.GetState() != nil {
		a.set(response.State)
	}
	return a.State(), err
}

// PowerOff asks the installer to turn the computer off, once done.
func (a *InstallAPI) PowerOff() error {
	_, err := installCall(&installv1.Request{Action: installv1.Action_ACTION_POWER_OFF})
	return err
}

// SetKeyboard applies the layout chosen to the window at once, to try it:
// the installer gives it to the installed system.
func (a *InstallAPI) SetKeyboard(layout string) error {
	if a.keyboard == nil {
		return errors.New("Le clavier ne peut pas être changé ici.")
	}
	return a.keyboard.SetLayout(layout)
}

// follow keeps the view as the installer tells it, waiting for each
// change (ACTION_STATE with the generation known), not polled; the
// installer away, asked again after a pause.
func (a *InstallAPI) follow(ctx context.Context) {
	for ctx.Err() == nil {
		a.mu.Lock()
		generation := a.generation
		a.mu.Unlock()
		call, cancel := context.WithTimeout(ctx, installipc.WaitTime+installipc.RequestTime)
		response, err := installipc.Client{}.Call(call, &installv1.Request{Action: installv1.Action_ACTION_STATE, Generation: generation})
		cancel()
		if err != nil {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			continue
		}
		if response.State.GetGeneration() != generation {
			a.set(response.State)
		}
	}
}

// runInstall shows the window of the installation over the whole screen,
// until the computer turns off. The accessibility of the start (screen
// reader, contrast) is that of VaultAPI, without osixia-atoll-agent: kept
// for this start only. The other screens have the veils of the start
// (startScreensOf).
func runInstall(pages fs.FS, labwcConfig, barSocket string) {
	// The power key asks the window (power_key.go).
	holdPowerKey(labwcConfig)
	uiscale.Initialize()
	api := &InstallAPI{view: InstallView{Phase: "unavailable"}}
	start := &VaultAPI{view: VaultView{Accessibility: startAccessibility(nil)}, start: true,
		screens: startScreensOf{rc: labwcConfig, socket: barSocket}}
	if labwcConfig != "" {
		api.keyboard = keyboard.New(labwcConfig)
	}
	wapp := application.New(application.Options{
		Name:           "Osixia Atoll",
		Services:       []application.Service{application.NewService(api), application.NewService(start)},
		Assets:         application.AssetOptions{Handler: application.AssetFileServerFS(pages), DisableLogging: true},
		Linux:          application.LinuxOptions{ProgramName: bar.InterfaceID, ApplicationID: bar.VaultID},
		SingleInstance: &application.SingleInstanceOptions{UniqueID: "net.osixia.atoll.ui.install", OnSecondInstanceLaunch: func(application.SecondInstanceData) {}},
	})
	api.emit = func(v InstallView) { wapp.Event.Emit("install", v) }
	start.emit = func(v VaultView) { wapp.Event.Emit("vault", v) }
	start.power = newPowerQuestion(api.turnOffByKey, func(s PowerKeyState) { wapp.Event.Emit("power-key", s) })
	following, stop := context.WithCancel(context.Background())
	defer stop()
	go api.follow(following)
	others, output, places := start.screens.start(following, start.view.Accessibility.HighContrast, start.power.Ask, func() { wapp.Event.Emit(wavesWake, nil) })
	defer others()
	start.view.Output, start.view.Places = output, places
	zoom := 1.0
	if labwc.Running() {
		zoom = display.PrimarySize(false)
	}
	window := wapp.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:             "vault",
		Zoom:             zoom,
		Title:            "Osixia Atoll",
		URL:              "/vault.html?install",
		Frameless:        true,
		StartState:       application.WindowStateFullscreen,
		BackgroundColour: application.NewRGBA(10, 10, 10, 255),
		Linux:            application.LinuxWindow{WebviewGpuPolicy: gpu},
	})
	window.OnWindowEvent(events.Common.WindowRuntimeReady, func(*application.WindowEvent) { window.Fullscreen() })
	if err := wapp.Run(); err != nil {
		log.Fatal(err)
	}
	start.closeVoice()
}
