package desktop

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/filesend"
	"github.com/osixia/atoll/ui/internal/labwc"
)

// FileSending is the rule of the computer for the sends between islets
// (ARCHITECTURE.md 11.7), for the page of the devices and those of the
// islets: closed unless Enabled; the islets listed send, or receive,
// nothing. Available is false without osixia-atoll-agent, or with one too old.
type FileSending struct {
	Available bool     `json:"available"`
	Enabled   bool     `json:"enabled"`
	NoSend    []string `json:"noSend"`
	NoReceive []string `json:"noReceive"`
	OpenURLs  []string `json:"openURLs"`
	// MakeSafe are the islets whose received files are always made safe
	// (ARCHITECTURE.md 11.7, « Rendre sûr »); MakeSafeAvailable, whether
	// this computer can make a send safe.
	MakeSafe          []string `json:"makeSafe"`
	MakeSafeAvailable bool     `json:"makeSafeAvailable"`
}

// wireFiles connects the offers of the islets to send files to another one:
// from the guest gateway to the bar, then to osixia-atoll-agent, which decides.
// Without osixia-atoll-agent, no offer is ever taken.
func (a *App) wireFiles() {
	if a.Agent == nil {
		return
	}
	a.Files = &filesend.Coordinator{
		Gateway: a.Gateway,
		Agent:   a.Agent,
		// Check only on receipt. The person will focus the bar to choose
		// the destination, which must not invalidate an accepted offer.
		Shown: func(id string) bool {
			return slices.Contains(a.shownIDs(), id) && labwc.Active(bar.ViewerID(id))
		},
		Name: a.environmentName,
		Changed: func() {
			a.followFilePresentation()
			a.emit("files:changed", nil)
			a.publishAll()
			// A send that ended frees its islets for the background.
			go a.settle()
		},
		Ended: a.endedFiles,
	}
	a.Gateway.OnOffer = a.Files.Offer
	// The source and the destination of a send keep running until it ends.
	a.Environments.Busy = func() []string {
		ids := a.Files.Busy()
		a.mu.Lock()
		if t := a.clipboardTransfer; t != nil {
			ids = append(ids, t.source, t.destination)
		}
		a.mu.Unlock()
		return ids
	}
}

// settle gives the background behaviour to the islets a send kept running.
func (a *App) settle() {
	if err := a.Environments.Settle(context.Background()); err != nil {
		log.Printf("environments: after a send: %v", err)
	}
}

// Results stay on the source screen, even when its islet has been put aside.
func (a *App) endedFiles(source, destination string, sent bool) {
	if sent && a.deferFileArrival(source, destination) {
		return
	}
	a.placeFileResult(source)
}

// A result shows in the view of its send, unless the view of another send
// shows: its icon in the bar tells it ended meanwhile.
func (a *App) placeFileResult(source string) {
	for _, o := range a.Files.Offers() {
		if o.Source == source && o.Outcome != "" {
			a.showFileResult(a.filesOutput(a.Environments.Screens(source)), source, o.Revision)
			return
		}
	}
}

// Never send a result to an unplugged screen. Showing the message does not
// reopen an islet or change the source/destination of the transfer.
func (a *App) filesOutput(outputs []string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, output := range outputs {
		if slices.ContainsFunc(a.screens, func(s bar.Screen) bool { return s.Name == output }) {
			return output
		}
	}
	return a.viewOutput()
}

// A result must not replace another send or open a new chooser.
func (a *App) showFileResult(output, source string, revision uint64) {
	a.mu.Lock()
	if a.visible && (a.view == ViewFull || a.view == ViewMini && a.device == DeviceFiles) {
		a.mu.Unlock()
		return
	}
	a.output, a.device, a.panel, a.filesSource, a.filesRevision = output, DeviceFiles, "devices", source, revision
	a.mu.Unlock()
	a.show(ViewMini)
}

// Mapping a destination must not hide the progress window or mistake the
// viewer taking focus for the person clicking elsewhere. Explicit Close and
// navigation remain effective; only this bounded mapping suppresses blur.
func (a *App) showFilesDestination(ctx context.Context, id string) error {
	a.mu.Lock()
	a.filesTransition++
	output := a.output
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.filesTransition--
		keep := a.visible && a.view == ViewMini && a.device == DeviceFiles && a.output == output
		if keep {
			a.shownAt = time.Now()
		}
		a.mu.Unlock()
		if keep {
			a.window().Show()
		}
	}()
	return a.Environments.Show(ctx, id)
}

// environmentName is the name of an environment as the interface shows it.
func (a *App) environmentName(id string) string {
	for _, s := range a.Environments.Statuses() {
		if s.ID == id {
			return s.Name
		}
	}
	return id
}

// filesFollow gives the sends osixia-atoll-agent reports to the coordinator, at each
// reading of the agent.
func (a *App) filesFollow() {
	if a.Files != nil {
		a.Files.Update(a.Agent.FileSends())
	}
}

func (a *App) fileOffers() []filesend.Offer {
	if a.Files == nil {
		return []filesend.Offer{}
	}
	offers := a.Files.Offers()
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range offers {
		p := a.filePresentations[offers[i].Source]
		offers[i].ArrivalPending = p != nil && p.offer == offers[i].OfferID && offers[i].Outcome == filesend.Sent && time.Now().Before(p.until)
	}
	return offers
}

func (a *App) fileSending() FileSending {
	r := FileSending{NoSend: []string{}, NoReceive: []string{}, MakeSafe: []string{}}
	if a.Agent == nil {
		return r
	}
	rules := a.Agent.FileSending()
	if rules == nil {
		return r
	}
	r.Available, r.Enabled = true, rules.Enabled
	r.NoSend, r.NoReceive = append(r.NoSend, rules.NoSend...), append(r.NoReceive, rules.NoReceive...)
	r.MakeSafe, r.MakeSafeAvailable = append(r.MakeSafe, rules.MakeSafe...), rules.MakeSafeAvailable
	return r
}

// filesIndicator is what the bar of an islet shows of its send: "pending"
// while the offer waits for a destination, "sending" while it runs, "ended"
// until the person closed its outcome, empty without any.
func (a *App) filesIndicator(id string) []bar.FileSend {
	return fileOffersIndicator(a.fileOffers(), id)
}

// fileOffersIndicator gives the sends the islet id takes part in, the one
// it offered or those it receives, each its icon in the bar.
func fileOffersIndicator(offers []filesend.Offer, id string) []bar.FileSend {
	if id == "" {
		return nil
	}
	var sends []bar.FileSend
	for _, o := range offers {
		state := ""
		switch {
		case o.Source != id && o.Opening != id && o.Destination != id:
			continue
		case o.Opening != "":
			state = "sending"
		case o.Destination == "":
			state = "pending"
		case o.Outcome == "":
			state = "sending"
		default:
			state = "ended"
		}
		sends = append(sends, bar.FileSend{Source: o.Source, State: state})
	}
	return sends
}

// filesSourceFor is the send a click on the files shows: the one its icon
// names, which must still be there; else the one shown last, if still
// there, or the first; none without any send.
func filesSourceFor(offers []filesend.Offer, requested, current string) (string, bool) {
	has := func(source string) bool {
		return slices.ContainsFunc(offers, func(o filesend.Offer) bool { return o.Source == source })
	}
	switch {
	case requested != "":
		return requested, has(requested)
	case current != "" && has(current):
		return current, true
	case len(offers) > 0:
		return offers[0].Source, true
	}
	return "", true
}

var errNoFiles = errors.New("L’envoi de fichiers n’est pas disponible sur cet ordinateur.")

func withTimeout(f func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return f(ctx)
}

// Bounds of the wait for a destination. Its service of the session starts
// once someone is logged in there, which no islet does by itself: past
// loginHint, the bar asks to log in; the wait ends at readyTimeout, or as
// soon as the destination is no longer running. stateCheck is how often its
// state is read meanwhile, only during such a wait.
const (
	openTimeout  = 2 * time.Minute
	loginHint    = 15 * time.Second
	runningHint  = 2 * time.Second
	readyTimeout = 30 * time.Minute
	stateCheck   = 5 * time.Second
)

// SendFiles sends the offer of source to destination, as the person chose,
// made safe if she asked (makeSafe, ARCHITECTURE.md 11.7, « Rendre sûr »):
// osixia-atoll-agent decides, and makes safe anyway what the rules of the
// destination want.
// A destination closed or paused opens first, without showing, when it may
// stay open beside the source (Cohabit): of its archipelago, or of one that
// stays open with it. Another one is refused: opening it would close or set
// the source aside, and its send with it. Opened so, it goes back to the
// background once the send ends. The send starts once the guest agent of the
// destination is connected, to receive it; the bar says it opens meanwhile,
// then asks to log in there.
func (p *API) SendFiles(source, destination string, revision uint64, makeSafe bool) error {
	a := p.app
	if a.Files == nil {
		return errNoFiles
	}
	running := a.environmentState(destination) == environments.StateRunning
	// Opening a destination that may not stay open beside the source would
	// close or set aside the source, and its send with it: never.
	if !a.Environments.Cohabit(source, destination) {
		return fmt.Errorf("%s ne peut pas être ouvert en même temps que %s.", a.environmentName(destination), a.environmentName(source))
	}
	ready := func(ctx context.Context) error {
		if !running {
			open, cancel := context.WithTimeout(ctx, openTimeout)
			err := a.prepare(open, destination)
			cancel()
			if err != nil {
				return err
			}
		}
		ctx, cancel := context.WithTimeout(ctx, readyTimeout)
		defer cancel()
		// Already running, it only waits for someone to log in: the
		// question comes almost at once.
		hint := loginHint
		if running {
			hint = runningHint
		}
		return a.waitGuestAgent(ctx, source, destination, hint)
	}
	err := a.Files.AcceptSafe(context.Background(), source, destination, revision, makeSafe, ready)
	if !running {
		// Opened only for the send, it goes back to the background once
		// the send ends, or at once if it did not start; unless the person
		// showed it meanwhile, to log in.
		a.Environments.Aside(destination)
		go a.settle()
	}
	if err != nil && a.Files.Problem(source) != "" {
		// The view of the sends says it, and opens again to say it.
		return nil
	}
	return err
}

// environmentState is the state of the VM of an environment, as last read.
func (a *App) environmentState(id string) environments.State {
	for _, s := range a.Environments.Statuses() {
		if s.ID == id {
			return s.State
		}
	}
	return ""
}

// waitGuestAgent waits for the guest agent of the destination of the send of source to be
// there, until ctx ends or the destination no longer runs. Past loginHint,
// the offer asks to log in there. The gateway tells when a guest agent connects
// (instance); the destination is read again at stateCheck, during this wait
// only, as the gateway does not see a guest agent that left (guestAgentReady).
func (a *App) waitGuestAgent(ctx context.Context, source, id string, after time.Duration) error {
	hint := time.NewTimer(after)
	defer hint.Stop()
	check := time.NewTicker(stateCheck)
	defer check.Stop()
	for {
		connected := a.guestAgentConnected(id)
		if a.guestAgentReady(ctx, id) {
			return nil
		}
		select {
		case <-connected:
		case <-hint.C:
			a.Files.Waiting(source)
		case <-check.C:
			if a.environmentState(id) != environments.StateRunning {
				return fmt.Errorf("%s s’est fermé : les fichiers ne sont pas partis.", a.environmentName(id))
			}
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.Canceled) {
				return ctx.Err()
			}
			return fmt.Errorf("%s n’a pas été prêt à temps : les fichiers ne sont pas partis.", a.environmentName(id))
		}
	}
}

// guestAgentConnected returns a channel closed at the next connection of the guest agent
// of an instance (instance).
func (a *App) guestAgentConnected(id string) <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.guestAgentWaits == nil {
		a.guestAgentWaits = map[string]chan struct{}{}
	}
	ch := a.guestAgentWaits[id]
	if ch == nil {
		ch = make(chan struct{})
		a.guestAgentWaits[id] = ch
	}
	return ch
}

// guestAgentReady reports a guest agent that can take a send: connected to the gateway,
// and holding its end of the channel in the guest. When someone logs out,
// the guest agent of the session leaves but the end of the computer stays open, and
// the gateway goes on seeing it until a new guest agent says hello.
func (a *App) guestAgentReady(ctx context.Context, id string) bool {
	a.mu.Lock()
	connected := a.instances[id]
	a.mu.Unlock()
	if !connected {
		return false
	}
	engine, ok := a.Environments.Engine.(*environments.Libvirt)
	if !ok {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	open, err := engine.GuestAgentOpen(ctx, id)
	return err == nil && open
}

// RetryFiles sends again, to the same destination, a send that ended
// without arriving and may leave again (filesend.Offer.Retry). It goes as
// a first one: the destination opens if needed, osixia-atoll-agent checks it.
func (p *API) RetryFiles(source string, revision uint64) error {
	if p.app.Files == nil {
		return errNoFiles
	}
	destination, safe, err := p.app.Files.Retry(source, revision)
	if err != nil {
		return err
	}
	return p.SendFiles(source, destination, revision, safe)
}

// DeclineFiles is the « Annuler » of an offer, or « Arrêter l’envoi » while
// its destination opens: it hides its view, if shown, then refuses it.
func (p *API) DeclineFiles(source string, revision uint64) {
	p.app.hideFiles(source)
	if p.app.Files != nil {
		p.app.Files.Decline(source, revision)
	}
}

// hideFiles hides the view of the send of source, if it shows: before its
// buttons remove it, so that the page never shows it empty.
func (a *App) hideFiles(source string) {
	a.mu.Lock()
	shown := a.visible && a.view == ViewMini && a.device == DeviceFiles && a.filesSource == source
	a.mu.Unlock()
	if shown {
		a.hide()
	}
}

// CancelFiles stops the send of source.
func (p *API) CancelFiles(source string) error {
	if p.app.Files == nil {
		return errNoFiles
	}
	return withTimeout(func(ctx context.Context) error { return p.app.Files.Cancel(ctx, source) })
}

// DismissFiles is the « Fermer » of an ended send: it hides its view, if
// shown, then forgets it and its icon. A click elsewhere only hides the view:
// the icon reopens it.
func (p *API) DismissFiles(source string) {
	p.app.hideFiles(source)
	if p.app.Files != nil {
		p.app.Files.Dismiss(source)
	}
}

// OpenFileDestination, « Ouvrir » once the files arrived, shows the
// destination on the screen of the view, where the person looks, rather than
// on its own screens: as « Afficher ici », it takes that screen alone, or
// extends there when shown elsewhere. The receipt stays visible until it
// shows (openEnvironment).
func (p *API) OpenFileDestination(id string) error {
	a := p.app
	if a.Files == nil {
		return errNoFiles
	}
	for _, o := range a.Files.Offers() {
		if o.Destination != id || o.Outcome != filesend.Sent {
			continue
		}
		defer a.rememberShown()
		return a.useEnvironmentHere(id)
	}
	return errors.New("Cet envoi n’est plus disponible.")
}

// filesReturn is where the source of a send showed before « Afficher » put
// its destination over it: output, the screen of the view, among screens,
// all of its screens then, its primary first.
type filesReturn struct {
	output  string
	screens []string
}

// ShowFilesDestination, « Afficher » while a send waits for someone to log in
// to its destination, shows the destination on the screen of the view, as
// « Afficher ici »: it takes that screen, the source keeps its other ones,
// or stays as it is under it on its last one. The view of the send stays
// over it (openEnvironment), and offers to go back to the source
// (ReturnToFilesSource) while it is covered there.
func (p *API) ShowFilesDestination(source string) error {
	a := p.app
	if a.Files == nil {
		return errNoFiles
	}
	id := ""
	for _, o := range a.Files.Offers() {
		if o.Source == source && o.Opening != "" {
			id = o.Opening
		}
	}
	if id == "" {
		return errors.New("Cet envoi n’est plus disponible.")
	}
	a.mu.Lock()
	output := a.viewOutput()
	a.mu.Unlock()
	// Kept once the destination shows: before, the source still shows there,
	// and filesBackList would forget it.
	var back *filesReturn
	if e, ok := a.Environments.ShownOn(output); ok && output != "" && e.ID == source {
		back = &filesReturn{output: output, screens: a.Environments.Screens(source)}
	}
	defer a.rememberShown()
	if err := a.useEnvironmentHere(id); err != nil {
		return err
	}
	if back != nil {
		a.mu.Lock()
		if a.filesBack == nil {
			a.filesBack = map[string]filesReturn{}
		}
		a.filesBack[source] = *back
		a.mu.Unlock()
		a.publishAll()
	}
	return nil
}

// ReturnToFilesSource, « Revenir à », shows the source of a send again on the
// screens it had before « Afficher », those still connected; the destination
// stays as it is under it, or keeps its other screens. The view of the send
// stays over it (openEnvironment).
func (p *API) ReturnToFilesSource(source string) error {
	a := p.app
	a.mu.Lock()
	back, ok := a.filesBack[source]
	delete(a.filesBack, source)
	var outputs []string
	for _, output := range back.screens {
		if slices.ContainsFunc(a.screens, func(s bar.Screen) bool { return s.Name == output }) {
			outputs = append(outputs, output)
		}
	}
	ctx := a.ctx
	a.mu.Unlock()
	if !ok {
		return errors.New("Cet îlot est déjà affiché.")
	}
	defer a.rememberShown()
	if len(outputs) == 0 {
		return a.useEnvironmentHere(source)
	}
	return a.useEnvironmentOnScreens(ctx, source, outputs)
}

// filesBackList lists the sources the view of their send offers to go back
// to: covered on the screen of the view by « Afficher », while their send
// is there. Shown there again in any way, or their send gone, they are
// forgotten.
func (a *App) filesBackList() []string {
	offers := a.fileOffers()
	a.mu.Lock()
	backs := maps.Clone(a.filesBack)
	a.mu.Unlock()
	list := []string{}
	for source, back := range backs {
		e, shown := a.Environments.ShownOn(back.output)
		if !slices.ContainsFunc(offers, func(o filesend.Offer) bool { return o.Source == source }) || shown && e.ID == source {
			a.mu.Lock()
			if current, ok := a.filesBack[source]; ok && current.output == back.output {
				delete(a.filesBack, source)
			}
			a.mu.Unlock()
			continue
		}
		list = append(list, source)
	}
	slices.Sort(list)
	return list
}

func fileDestinationHasScreen(outputs []string, screens []bar.Screen) bool {
	return slices.ContainsFunc(outputs, func(output string) bool {
		return slices.ContainsFunc(screens, func(s bar.Screen) bool { return s.Name == output })
	})
}

// SetFileSending opens or closes the sends between islets on this computer.
func (p *API) SetFileSending(enabled bool) error {
	return p.setFileRules(func(r *agentv1.FileSending) { r.Enabled = enabled })
}

// SetIsletFiles says whether the islet id may send files, and receive them.
func (p *API) SetIsletFiles(id string, send, receive bool) error {
	return p.setFileRules(func(r *agentv1.FileSending) {
		set := func(list []string, allowed bool) []string {
			list = slices.DeleteFunc(list, func(e string) bool { return e == id })
			if !allowed {
				list = append(list, id)
			}
			return list
		}
		r.NoSend, r.NoReceive = set(r.NoSend, send), set(r.NoReceive, receive)
	})
}

func (p *API) setFileRules(change func(*agentv1.FileSending)) error {
	a := p.app
	if a.Agent == nil {
		return errNoFiles
	}
	rules := a.Agent.FileSending()
	if rules == nil {
		return errNoFiles
	}
	change(rules)
	err := withTimeout(func(ctx context.Context) error { return a.Agent.SetFileSending(ctx, rules) })
	a.emit("files:changed", nil)
	a.publishAll()
	return err
}
