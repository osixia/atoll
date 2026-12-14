package desktop

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/environments"
)

type clipboardTransfer struct {
	source, destination string
	phase               string
	wake                chan struct{}
}

type ClipboardProgress struct {
	Destination string `json:"destination"`
	Phase       string `json:"phase"`
}

func (a *App) clipboardProgress() *ClipboardProgress {
	a.mu.Lock()
	defer a.mu.Unlock()
	if t := a.clipboardTransfer; t != nil {
		return &ClipboardProgress{Destination: t.destination, Phase: t.phase}
	}
	return nil
}

func (a *App) wakeClipboard() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if t := a.clipboardTransfer; t != nil && t.wake != nil {
		select {
		case t.wake <- struct{}{}:
		default:
		}
	}
}

func (a *App) clipboardActivity(id string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.clipboardTransfer != nil {
		if a.clipboardTransfer.source == id {
			return "copy"
		}
		if a.clipboardTransfer.destination == id {
			return "paste"
		}
	}
	return ""
}

func (a *App) beginClipboardTransfer(source, destination string) (func(), error) {
	transfer := &clipboardTransfer{source: source, destination: destination, phase: "opening", wake: make(chan struct{}, 1)}
	a.mu.Lock()
	if a.clipboardTransfer != nil {
		a.mu.Unlock()
		return nil, errors.New("Un envoi de texte est déjà en cours.")
	}
	a.clipboardTransfer = transfer
	a.clipboardDestination = destination
	a.mu.Unlock()
	a.emit("clipboard:changed", nil)
	if a.Bars != nil {
		a.publishAll()
	}
	return func() {
		a.mu.Lock()
		current := a.clipboardTransfer == transfer
		if current {
			a.clipboardTransfer = nil
		}
		a.mu.Unlock()
		if current {
			a.emit("clipboard:changed", nil)
		}
		if current && a.Bars != nil {
			a.publishAll()
		}
		if current && a.Files != nil {
			go a.settle()
		}
	}, nil
}

func (a *App) clipboardSending() FileSending {
	out := FileSending{NoSend: []string{}, NoReceive: []string{}, OpenURLs: []string{}}
	if a.Agent == nil {
		return out
	}
	r := a.Agent.ClipboardSending()
	if r == nil {
		return out
	}
	out.Available = true
	out.Enabled = r.Enabled
	out.NoSend = append(out.NoSend, r.NoSend...)
	out.NoReceive = append(out.NoReceive, r.NoReceive...)
	out.OpenURLs = append(out.OpenURLs, r.OpenUrls...)
	return out
}

func (p *API) SetIsletOpenURLs(id string, enabled bool) error {
	if p.app.Agent == nil {
		return errors.New("Le service Atoll n’est pas disponible.")
	}
	r := p.app.Agent.ClipboardSending()
	if r == nil {
		return errors.New("Indisponible pour le moment. Si cela dure, redémarrez cet ordinateur.")
	}
	r.OpenUrls = slices.DeleteFunc(r.OpenUrls, func(s string) bool { return s == id })
	if enabled {
		r.OpenUrls = append(r.OpenUrls, id)
	}
	return withTimeout(func(ctx context.Context) error { return p.app.Agent.SetClipboardSending(ctx, r) })
}

func (p *API) InspectClipboardURL(source string) (bool, error) {
	if p.app.Agent == nil || !slices.Contains(p.app.shownIDs(), source) {
		return false, errors.New("Ouvrez d’abord la fenêtre où vous avez copié le lien.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	return p.app.Agent.InspectClipboardURL(ctx, source)
}

func (p *API) OpenClipboardURL(source, destination string) error {
	return p.sendClipboard(source, destination, true)
}
func (p *API) SetClipboardSending(enabled bool) error {
	if p.app.Agent == nil {
		return errors.New("Le service Atoll n’est pas disponible.")
	}
	r := p.app.Agent.ClipboardSending()
	if r == nil {
		return errors.New("Indisponible pour le moment. Si cela dure, redémarrez cet ordinateur.")
	}
	r.Enabled = enabled
	return withTimeout(func(ctx context.Context) error { return p.app.Agent.SetClipboardSending(ctx, r) })
}
func (p *API) SetIsletClipboard(id string, send, receive bool) error {
	if p.app.Agent == nil {
		return errors.New("Le service Atoll n’est pas disponible.")
	}
	r := p.app.Agent.ClipboardSending()
	if r == nil {
		return errors.New("Indisponible pour le moment. Si cela dure, redémarrez cet ordinateur.")
	}
	r.NoSend = slices.DeleteFunc(r.NoSend, func(s string) bool { return s == id })
	if !send {
		r.NoSend = append(r.NoSend, id)
	}
	r.NoReceive = slices.DeleteFunc(r.NoReceive, func(s string) bool { return s == id })
	if !receive {
		r.NoReceive = append(r.NoReceive, id)
	}
	return withTimeout(func(ctx context.Context) error { return p.app.Agent.SetClipboardSending(ctx, r) })
}

// SendClipboard receives only identifiers. Capturing and delivering are
// decisions of osixia-atoll-agent; contents and tickets never enter the webview.
func (p *API) SendClipboard(source, destination string) error {
	return p.sendClipboard(source, destination, false)
}
func (p *API) sendClipboard(source, destination string, openURL bool) (resultErr error) {
	a := p.app
	defer func() {
		if errors.Is(resultErr, context.DeadlineExceeded) {
			resultErr = errors.New("La destination n’a pas été prête à temps. Faites une nouvelle copie, puis réessayez l’envoi.")
		}
		a.mu.Lock()
		a.clipboardFailed = resultErr != nil
		a.mu.Unlock()
	}()
	if a.Agent == nil || !slices.Contains(a.shownIDs(), source) {
		return errors.New("Ouvrez d’abord la fenêtre où vous avez copié le texte.")
	}
	// Match file sends: never carry contents across the closing or standby
	// boundary of two archipelagos, even via a temporary captured clipboard.
	if !a.Environments.Cohabit(source, destination) {
		return fmt.Errorf("%s ne peut pas être ouvert en même temps que %s.", a.environmentName(destination), a.environmentName(source))
	}
	if openURL && a.Gateway == nil {
		return errors.New("Le service de réception n’est pas disponible.")
	}
	finishTransfer, err := a.beginClipboardTransfer(source, destination)
	if err != nil {
		return err
	}
	defer finishTransfer()
	a.mu.Lock()
	origin := a.viewOutput()
	parent := a.ctx
	a.mu.Unlock()
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 55*time.Second)
	defer cancel()
	prepare := a.Agent.PrepareClipboard
	if openURL {
		prepare = a.Agent.PrepareClipboardURL
	}
	send, err := prepare(ctx, source, destination)
	if err != nil {
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = a.Agent.DropClipboard(ctx, send)
		clear(send.Ticket)
	}()
	delivered := false
	defer func() {
		if !delivered {
			a.showClipboardOn(origin)
		}
	}()
	if a.environmentState(destination) != environments.StateRunning {
		if err := a.prepare(ctx, destination); err != nil {
			return err
		}
		defer func() {
			a.Environments.Aside(destination)
			if a.Files != nil {
				go a.settle()
			}
		}()
	}
	if err := a.waitClipboardDestination(ctx, destination); err != nil {
		return err
	}
	if openURL {
		if err := a.Agent.ConnectClipboardURL(ctx, send); err != nil {
			return err
		}
		a.Gateway.OpenFiles(destination)
	}
	if err := a.Agent.SendClipboard(ctx, send); err != nil {
		return err
	}
	delivered = true
	finishTransfer()
	// Keep the confirmation where the send started, with screen-unplug fallback.
	a.showClipboardOn(origin)
	return nil
}

// The captured text expires normally: waiting never renews its ticket.
func (a *App) waitClipboardDestination(ctx context.Context, id string) error {
	a.mu.Lock()
	t := a.clipboardTransfer
	if t == nil {
		a.mu.Unlock()
		return errors.New("Cet envoi n’est plus en cours.")
	}
	t.phase = "waiting"
	a.mu.Unlock()
	a.emit("clipboard:changed", nil)
	for {
		if ctx.Err() != nil {
			return errors.New("La destination n’a pas été prête à temps. Faites une nouvelle copie, puis réessayez l’envoi.")
		}
		if a.environmentState(id) != environments.StateRunning {
			return errors.New("La destination s’est fermée. Faites une nouvelle copie, puis réessayez l’envoi.")
		}
		// Text uses the SPICE relay, not the guest agent's file-transfer channel.
		// osixia-atoll-agent waits for the viewer socket and validates its receipt.
		if slices.Contains(a.shownIDs(), id) {
			a.mu.Lock()
			t.phase = "sending"
			a.mu.Unlock()
			a.emit("clipboard:changed", nil)
			return nil
		}
		select {
		case <-t.wake:
		case <-ctx.Done():
			return errors.New("La destination n’a pas été prête à temps. Faites une nouvelle copie, puis réessayez l’envoi.")
		}
	}
}

func (p *API) ShowClipboardDestination(id string) error {
	a := p.app
	a.mu.Lock()
	valid := a.clipboardDestination == id && id != ""
	screens := slices.Clone(a.screens)
	a.mu.Unlock()
	if !valid {
		return errors.New("Cette destination n’est plus disponible.")
	}
	defer a.wakeClipboard()
	defer a.rememberShown()
	if fileDestinationHasScreen(a.Environments.Screens(id), screens) {
		return a.useEnvironment(id)
	}
	return a.useEnvironmentHereOnly(id)
}

func (a *App) showClipboardOn(output string) {
	a.mu.Lock()
	if !slices.ContainsFunc(a.screens, func(s bar.Screen) bool { return s.Name == output }) {
		output = a.viewOutput()
	}
	already := a.visible && a.view == ViewMini && a.device == DeviceClipboard && a.output == output
	a.output, a.device, a.panel = output, DeviceClipboard, "devices"
	a.mu.Unlock()
	if !already {
		a.show(ViewMini)
	}
}
