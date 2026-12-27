package desktop

import (
	"context"
	"errors"
	"log"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/islets"
	"github.com/osixia/atoll/ui/internal/personal"
)

// The instances the policy has the system make (ARCHITECTURE.md 12.11):
// the system makes those missing by itself, under their instance name,
// from their image when this computer has it, else from its catalogs, one
// waiting on a key and those kept with its organization file included,
// without asking; the home shows them until
// they are here. osixia-atoll-agent refuses to
// remove them; that they come at all rests on the interface.

// RequiredIslet is an islet the policy requires that is not here yet:
// arriving, its download or its check under way; waiting, for the network
// or for another addition; blocked, by an islet here under its instance
// name (By), which leaves only once removed; missing, in no catalog of this
// computer.
type RequiredIslet struct {
	Key   string `json:"key"`
	Name  string `json:"name"`
	State string `json:"state"`
	By    string `json:"by,omitempty"`
	Done  int64  `json:"done"`
	Total int64  `json:"total"`
	// image is the signed image of the instance, publisher/islet, tag the
	// tag of it the policy names (catalog.Latest without); as, the
	// instance asked for.
	image, tag   string
	initialImage string
	as           islets.As
}

const (
	requiredArriving = "arriving"
	requiredWaiting  = "waiting"
	requiredMissing  = "missing"
	requiredBlocked  = "blocked"
)

type requiredIslets struct {
	mu      sync.Mutex
	list    []RequiredIslet
	running bool
	again   bool
	shown   int
}

// requiredIslets gives the islets required and missing, for the state.
func (a *App) requiredIslets() []RequiredIslet {
	a.required.mu.Lock()
	defer a.required.mu.Unlock()
	return append([]RequiredIslet{}, a.required.list...)
}

// installRequired adds the islets the policy requires and this computer
// lacks, one after the other, in the background: once at a time, a call
// during a run makes it go once more after.
func (a *App) installRequired() {
	if a.Islets == nil || a.Catalogs == nil {
		return
	}
	r := &a.required
	r.mu.Lock()
	if r.running {
		r.again = true
		r.mu.Unlock()
		return
	}
	r.running = true
	r.mu.Unlock()
	go func() {
		for {
			a.installRequiredOnce(context.Background())
			r.mu.Lock()
			if !r.again {
				r.running = false
				r.mu.Unlock()
				return
			}
			r.again = false
			r.mu.Unlock()
		}
	}()
}

// retryRequired follows the agent's request only if an islet still waits.
func (a *App) retryRequired() {
	r := &a.required
	r.mu.Lock()
	waiting := slices.ContainsFunc(r.list, func(i RequiredIslet) bool { return i.State == requiredWaiting })
	// The network may come back before an old download reports its
	// failure. Recompute what is missing once the attempt is over.
	if r.running && len(r.list) != 0 {
		r.again = true
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	if waiting {
		a.installRequired()
	}
}

// redeclareRequired tells a new agent that islets the policy requires
// still wait, or are arriving: the attempt the former one kept went with
// it, and only the agent retries at the next network change
// (ARCHITECTURE.md 8.5).
func (a *App) redeclareRequired() {
	r := &a.required
	r.mu.Lock()
	waiting := slices.ContainsFunc(r.list, func(i RequiredIslet) bool { return i.State == requiredWaiting || i.State == requiredArriving })
	r.mu.Unlock()
	if !waiting || a.Agent == nil {
		return
	}
	// Outside the watch of the agent, which calls this.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := a.Agent.RequiredIsletsStarted(ctx); err != nil {
			log.Printf("islets: required installations not reported again: %v", err)
		}
	}()
}

// presentKeys are the instances here, as the policy names them.
func (a *App) presentKeys() map[policy.Named]bool {
	present := map[policy.Named]bool{}
	for _, rec := range a.Islets.List() {
		if key := policy.NamedIslet(rec.ID, rec.Instance, rec.Publisher, rec.PublisherIslet, true); key.Key != "" {
			present[key] = true
		}
	}
	return present
}

// instanceHolders are the islets here by their instance name, which
// osixia-atoll-agent gives to one islet only: of another image than the
// required one, or no longer verified, such an islet keeps it from being
// made (ARCHITECTURE.md 12.11). leaving are those the policy withdraws.
func (a *App) instanceHolders() (holders map[string]string, leaving map[string]bool) {
	holders, leaving = map[string]string{}, map[string]bool{}
	for _, rec := range a.Islets.List() {
		if rec.Instance != "" {
			holders[rec.Instance] = rec.ID
		}
	}
	for _, w := range a.withdrawnIslets() {
		leaving[w.ID] = true
	}
	return holders, leaving
}

func (a *App) installRequiredOnce(parent context.Context) {
	// Through the door on the space of the person: refused or stopped by
	// the lock, all again at the unlock.
	ctx, leave, err := personal.Enter(parent)
	if err != nil {
		personal.Later(&a.required, a.installRequired)
		return
	}
	defer func() {
		stopped := parent.Err() == nil && ctx.Err() != nil
		leave()
		if stopped {
			personal.Later(&a.required, a.installRequired)
		}
	}()
	present := a.presentKeys()
	holders, leaving := a.instanceHolders()
	var missing []RequiredIslet
	p := a.policy()
	for _, n := range slices.Concat(p.RequiredIslets(), p.InitialIslets()) {
		if present[n] || slices.ContainsFunc(missing, func(r RequiredIslet) bool { return r.Key == n.Key && r.image == n.Image }) {
			continue
		}
		_, name, _ := strings.Cut(n.Image, "/")
		as := islets.As{Instance: n.Key}
		rule := p.IsletOf(n)
		if given := rule.FirstName(); given != "" {
			name, as.Name = given, given
		}
		// One that leaves by itself is only waited for.
		by, state := holders[n.Key], requiredWaiting
		if by != "" && !leaving[by] {
			state = requiredBlocked
		}
		missing = append(missing, RequiredIslet{Key: n.Key, Name: name, State: state, By: by, image: n.Image, tag: p.TagOf(n), initialImage: rule.InitialImage, as: as})
	}
	a.setRequired(missing)
	free := func(i RequiredIslet) bool { return i.By == "" }
	if slices.ContainsFunc(missing, free) && a.Agent != nil {
		call, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := a.Agent.RequiredIsletsStarted(call)
		cancel()
		if err != nil {
			log.Printf("islets: start of required installations not reported: %v", err)
		}
	}
	for i := range missing {
		// Its place taken, nothing is downloaded for it.
		if !free(missing[i]) {
			continue
		}
		missing[i] = a.installOne(agentclient.ForUpdate(ctx), missing[i])
		a.setRequired(missing)
	}
	// Those added leave the list.
	present = a.presentKeys()
	missing = slices.DeleteFunc(missing, func(i RequiredIslet) bool { return present[policy.Named{Key: i.Key, Image: i.image}] })
	a.setRequired(missing)
}

// installOne makes the instance from its image when this computer has it,
// else looks for it in the catalogs of this computer and adds the version
// its tag names, its base first; it gives what became of it.
func (a *App) installOne(ctx context.Context, want RequiredIslet) RequiredIslet {
	publisher, name, _ := strings.Cut(want.image, "/")
	makeInstance := func() (islets.Record, error) {
		if want.initialImage != "" {
			return a.Islets.InstanceOfHash(ctx, want.initialImage, publisher, name, want.as)
		}
		return a.Islets.InstanceOfImage(ctx, publisher, name, want.as)
	}
	switch _, err := makeInstance(); {
	case err == nil:
		log.Printf("islets: %s required, made from its image here", want.Key)
		a.isletAdded()
		return want
	case want.initialImage != "" || !errors.Is(err, islets.ErrNoImage):
		log.Printf("islets: %s required, not made: %v", want.Key, err)
		want.State = requiredWaiting
		return want
	}
	if want.tag == "" {
		want.tag = catalog.Latest
	}
	found, unread := a.requiredIn(ctx, a.catalogSources(), publisher, name, want.tag)
	for _, f := range found {
		if want.as.Name == "" {
			want.Name = f.item.Name
		}
		want.State = requiredArriving
		a.setRequiredOne(want)
		if err := a.addRequired(ctx, f.src.Source, f.c, f.item, &want); err != nil {
			log.Printf("islets: %s required (%s), not added: %v", want.Key, want.image, err)
			want.State, want.Done, want.Total = requiredWaiting, 0, 0
			// Not whole on the computer: from the next catalog.
			if f.src.Key.Computer() && ctx.Err() == nil {
				continue
			}
			return want
		}
		log.Printf("islets: %s required, added", want.Key)
		return want
	}
	if unread {
		want.State = requiredWaiting
	} else if len(found) == 0 {
		want.State = requiredMissing
	}
	return want
}

// requiredFound is where a required islet is: the version of it its tag
// names in the catalog c of src.
type requiredFound struct {
	src  namedSource
	c    catalog.Catalog
	item catalog.Item
}

// requiredIn finds, in sources, in order, the version tag names of the
// islet name of publisher: those of the computer, then the first other,
// where it is taken when not whole on the computer. unread tells that a
// catalog other than the computer's could not be read: one of the computer
// that no key trusted signed is ignored.
func (a *App) requiredIn(ctx context.Context, sources []namedSource, publisher, name, tag string) (found []requiredFound, unread bool) {
	for _, src := range sources {
		signed, err := a.Catalogs.ReadSigned(ctx, src.Source)
		if signed.Fallback {
			unread = true
		}
		c := signed.Catalog
		if err != nil {
			if !src.Key.Computer() {
				unread = true
			}
			continue
		}
		if c.Publisher != publisher {
			continue
		}
		architecture := catalogs.PreferredArchitecture(c, runtime.GOARCH, func(it catalog.Item) bool { return it.Islet == name })
		i := c.Tagged(architecture, func(it catalog.Item) bool { return it.Islet == name }, tag)
		if i < 0 {
			continue
		}
		found = append(found, requiredFound{src: src, c: c, item: c.Items[i]})
		if !src.Key.Computer() {
			return found, unread
		}
	}
	return found, unread
}

// addRequired adds it, what it is over first, as an addition chosen in a
// catalog,
// the progress in want.
func (a *App) addRequired(ctx context.Context, src catalogs.Source, c catalog.Catalog, it catalog.Item, want *RequiredIslet) error {
	ctx, release, err := a.holdImportFrom(ctx, onKey(src))
	if err != nil {
		return err
	}
	defer release()
	report := func(p islets.Progress) {
		want.Done, want.Total = p.Done, p.Total
		a.setRequiredOne(*want)
	}
	if err := a.keepParents(ctx, src, c, it, automaticDownload, report); err != nil {
		return cancelled(err)
	}
	if _, err := a.importFromCatalog(ctx, src, c, it, want.as, automaticDownload, report); err != nil {
		return cancelled(err)
	}
	a.isletAdded()
	return nil
}

// setRequired and setRequiredOne change the list the home shows: a new
// state at once, a progress only by whole percents.
func (a *App) setRequired(list []RequiredIslet) {
	a.required.mu.Lock()
	changed := !slices.Equal(a.required.list, list)
	a.required.list = slices.Clone(list)
	a.required.mu.Unlock()
	if changed {
		a.publishAll()
	}
}

func (a *App) setRequiredOne(one RequiredIslet) {
	r := &a.required
	r.mu.Lock()
	i := slices.IndexFunc(r.list, func(e RequiredIslet) bool { return e.Key == one.Key })
	if i < 0 {
		r.mu.Unlock()
		return
	}
	percent := 0
	if one.Total > 0 {
		percent = int(one.Done * 100 / one.Total)
	}
	before := r.list[i]
	r.list[i] = one
	show := before.State != one.State || before.Name != one.Name || percent != r.shown
	r.shown = percent
	r.mu.Unlock()
	if show {
		a.publishAll()
	}
}

// requiredHere are the instances here the policy requires, by identifier:
// they may not be removed.
func (a *App) requiredHere() []string {
	ids := []string{}
	if a.Islets == nil {
		return ids
	}
	p := a.policy()
	for _, rec := range a.Islets.List() {
		if p.Required(policy.NamedIslet(rec.ID, rec.Instance, rec.Publisher, rec.PublisherIslet, true)) {
			ids = append(ids, rec.ID)
		}
	}
	return ids
}

// copyRefused are the islets here the policy keeps from being copied
// (ARCHITECTURE.md 12.11), by identifier.
func (a *App) copyRefused() []string {
	return a.isletsRefused(func(p policy.Policy, n policy.Named, _ isletfile.Limits) bool { return p.CopyRefused(n) })
}

// resetRefused and removalRefused are the islets here the policy, or their
// own file unless the policy lifts it, keeps from being reset, and from being removed
// (ARCHITECTURE.md 11.2), by identifier: osixia-atoll-agent refuses them.
func (a *App) resetRefused() []string {
	return a.isletsRefused(func(p policy.Policy, n policy.Named, l isletfile.Limits) bool {
		return p.ResetRefused(n) || p.ResetForbiddenByFile(n, l)
	})
}

func (a *App) removalRefused() []string {
	return a.isletsRefused(func(p policy.Policy, n policy.Named, l isletfile.Limits) bool {
		return p.RemovalRefused(n) || p.RemovalForbiddenByFile(n, l)
	})
}

func (a *App) isletsRefused(refused func(policy.Policy, policy.Named, isletfile.Limits) bool) []string {
	ids := []string{}
	if a.Islets == nil {
		return ids
	}
	p := a.policy()
	for _, rec := range a.Islets.List() {
		if refused(p, a.isletKey(rec.ID), rec.Limits) {
			ids = append(ids, rec.ID)
		}
	}
	return ids
}
