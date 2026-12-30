package desktop

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/osixia/atoll/ui/internal/background"
	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/personal"
)

// BarMode is what a bar process draws on its screen.
type BarMode string

const (
	// ModeBar is the Osixia Atoll bar.
	ModeBar BarMode = "bar"
	// ModePlaceholder stands for an environment under the bar, in
	// development without VMs.
	ModePlaceholder BarMode = "placeholder"
	// ModeVeil covers the environment of the screen while the full
	// interface is shown on another one: its environment cannot be clicked.
	ModeVeil BarMode = "veil"
	// ModeBackdrop is the background of a screen without environment, under
	// every window: the waves of the veils, drifting, over the picture of the
	// personalization. Without it, labwc leaves the screen black.
	ModeBackdrop BarMode = "backdrop"
)

// VeilBlank leaves the page its 150 ms closing fade plus a frame margin
// before hiding the native window. It still intercepts clicks meanwhile.
const VeilBlank = 200 * time.Millisecond

// BarInfo describes a bar process to its page.
type BarInfo struct {
	Mode   BarMode `json:"mode"`
	Output string  `json:"output"`
}

// BarSnapshot is the state of a bar page; Connected is false while the
// interface is unavailable.
type BarSnapshot struct {
	Connected bool      `json:"connected"`
	State     bar.State `json:"state"`
}

// BarApp is the Wails backend of a bar process: it follows the interface
// through bar.Client and relays the clicks.
type BarApp struct {
	Info   BarInfo
	Client *bar.Client
	// Window is its window, given by main before Wails runs.
	Window Window

	mu       sync.Mutex
	ctx      context.Context
	ready    bool
	snapshot BarSnapshot
	// Only reopening can cancel a pending hide. Updates while hidden
	// must neither restart the fade nor wake the page.
	veilHide *time.Timer
	// Re-presenting an already visible GTK window can take keyboard focus.
	visibilityKnown bool
	visible         bool
	// pageLogo is the logo the page has, once logoSent.
	logoSent bool
	pageLogo string
}

// NewBar wires a bar process of one screen, connected to socket.
func NewBar(info BarInfo, socket string) *BarApp {
	b := &BarApp{Info: info}
	b.Client = &bar.Client{Path: socket, Output: info.Output, OnState: b.changed}
	if info.Mode == ModeBackdrop || info.Mode == ModeVeil {
		b.Client.OnWake = b.woken
	}
	return b
}

// Startup follows the interface.
func (b *BarApp) Startup(ctx context.Context) {
	b.mu.Lock()
	b.ctx = ctx
	b.mu.Unlock()
	go b.Client.Run(ctx)
}

// DomReady marks the page as able to receive events.
func (b *BarApp) DomReady(ctx context.Context) {
	b.mu.Lock()
	b.ready = true
	b.logoSent = false
	b.mu.Unlock()
}

// emit sends the snapshot to the page, without the logo it already has: the
// page keeps it (osixia-atoll-bar.tsx). While the space of the person is set
// aside, the picture behind the waves only if this window kept it before:
// none on a screen plugged meanwhile, until the unlock.
func (b *BarApp) emit(ctx context.Context, snapshot BarSnapshot) {
	if snapshot.State.BackgroundPicture != 0 && personal.DoorClosed() && !background.Served(background.URL, BackgroundFile()) {
		snapshot.State.BackgroundPicture = 0
	}
	b.mu.Lock()
	if logo := snapshot.State.OrganizationLogo; logo != nil {
		if b.logoSent && b.pageLogo == *logo {
			snapshot.State.OrganizationLogo = nil
		} else {
			b.logoSent, b.pageLogo = true, *logo
		}
	}
	b.mu.Unlock()
	b.window().Emit("bar:changed", snapshot)
}

func (b *BarApp) changed(state *bar.State) {
	// The space of the person as the interface holds it: set aside while
	// the computer is locked, nothing more read of it here.
	if state != nil {
		personal.SetAside(state.SpaceAside)
	}
	b.mu.Lock()
	if state == nil {
		b.snapshot.Connected = false
	} else {
		b.snapshot = BarSnapshot{Connected: true, State: *state}
		if b.Info.Mode == ModeVeil || b.Info.Mode == ModeBackdrop {
			b.snapshot.State.OrganizationLogo = nil
		}
	}
	snapshot, ctx, ready := b.snapshot, b.ctx, b.ready
	hidden := b.visibilityKnown && !b.visible || b.veilHide != nil
	b.mu.Unlock()
	if ctx == nil {
		return
	}
	if b.Info.Mode == ModeVeil {
		// While the full interface is shown, the veils cover every screen,
		// that of the interface below it.
		// At the start, the window of the start covers its own screen.
		open := state != nil && state.OsixiaAtoll != "" && !(state.Start && state.OsixiaAtoll == b.Info.Output)
		identified := state != nil && (state.IdleWarning || slices.ContainsFunc(state.Identify, func(m bar.Mark) bool { return m.Output == b.Info.Output }))
		if !open && !identified && hidden {
			return
		}
		if ready {
			b.emit(ctx, snapshot)
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		if open || identified {
			if b.veilHide != nil {
				b.veilHide.Stop()
				b.veilHide = nil
			}
			b.setVisibleLocked(true)
			return
		}
		var timer *time.Timer
		timer = time.AfterFunc(VeilBlank, func() {
			b.mu.Lock()
			if b.veilHide == timer {
				b.veilHide = nil
				b.setVisibleLocked(false)
			}
			b.mu.Unlock()
		})
		b.veilHide = timer
		return
	}
	if b.Info.Mode == ModeBackdrop {
		// Shown on a screen without environment, hidden as soon as one shows
		// there: hidden, it draws nothing. While the full interface is open,
		// it stays, in the colours of its page, under the veil, which covers
		// only the bar there (Veil): swapped for a veil drawing the same, its
		// waves jumped. Without the interface it keeps its state.
		_, shown := snapshot.State.Shown[b.Info.Output]
		visible := !shown && !snapshot.State.Start
		if ready && (visible || !hidden) {
			b.emit(ctx, snapshot)
		}
		if state != nil {
			b.setVisible(visible)
		}
		return
	}
	// A late bar can map above the veil. Keep it hidden on every output
	// while the full interface or a standalone dialog owns the screens.
	if state != nil && b.Info.Mode == ModeBar {
		b.setVisible(!state.Start && state.OsixiaAtoll == "")
	}
	if state != nil && b.Info.Mode == ModePlaceholder {
		// It only shows on a screen with an environment, above the backdrop,
		// as a VM would.
		if _, shown := state.Shown[b.Info.Output]; shown {
			b.setVisible(true)
		} else {
			b.setVisible(false)
		}
	}
	if ready {
		b.emit(ctx, snapshot)
	}
}

func (b *BarApp) setVisible(visible bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.setVisibleLocked(visible)
}

// Called with mu held, including the delayed hide, so a stale hide cannot
// run after a new show.
func (b *BarApp) setVisibleLocked(visible bool) {
	if b.visibilityKnown && b.visible == visible {
		return
	}
	b.visibilityKnown, b.visible = true, visible
	if visible {
		b.window().Show()
	} else {
		b.window().Hide()
	}
}

// BarAPI lists the only methods bound to the page of a bar process.
type BarAPI struct{ app *BarApp }

func NewBarAPI(b *BarApp) *BarAPI { return &BarAPI{app: b} }

func (p *BarAPI) Info() BarInfo { return p.app.Info }
func (p *BarAPI) Snapshot() BarSnapshot {
	p.app.mu.Lock()
	defer p.app.mu.Unlock()
	return p.app.snapshot
}

// Open asks the interface to show a view; only bars do.
func (p *BarAPI) Open(target string) error {
	if p.app.Info.Mode != ModeBar {
		return nil
	}
	return p.app.Client.Open(target)
}

// Wake tells the other backgrounds that the mouse moved over this one, for
// their waves to drift together; only a background without islet on its
// screen does, or a veil at the start.
func (p *BarAPI) Wake() error {
	if !p.app.drifts() {
		return nil
	}
	return p.app.Client.Wake()
}

// OpenFiles asks the interface to show the send of the islet source, whose
// icon was clicked; only bars do.
func (p *BarAPI) OpenFiles(source string) error {
	if p.app.Info.Mode != ModeBar {
		return nil
	}
	return p.app.Client.OpenFiles(source)
}

// covered tells whether an islet is shown on the screen of this window: its
// background is under it, unseen.
func (b *BarApp) covered() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, shown := b.snapshot.State.Shown[b.Info.Output]
	return shown || b.snapshot.State.Start
}

// drifts tells whether the waves of this window drift with those of the
// other screens: a background seen, or at the start, a veil.
func (b *BarApp) drifts() bool {
	switch b.Info.Mode {
	case ModeBackdrop:
		return !b.covered()
	case ModeVeil:
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.snapshot.State.Start
	}
	return false
}

// woken wakes the waves of this window, another screen being used, unless
// they would drift unseen (drifts).
func (b *BarApp) woken() {
	b.mu.Lock()
	ready := b.ready && b.snapshot.Connected
	b.mu.Unlock()
	if ready && b.drifts() {
		b.window().Emit("bar:wake", nil)
	}
}

// window is the window of the bar process, noWindow until main gives it.
func (b *BarApp) window() Window {
	if b.Window == nil {
		return noWindow{}
	}
	return b.Window
}
