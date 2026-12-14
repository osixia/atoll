package desktop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/islets"
	"github.com/osixia/atoll/ui/internal/personal"
)

// The new versions of the islets of a publisher in their state of base
// (ARCHITECTURE.md 12.9 and 13.3). osixia-atoll-agent says which islets, and decides
// when to download; the interface reads their catalogs, downloads in the
// background, at a bounded rate, resumed after a cut, then gives each islet,
// stopped, its new version once osixia-atoll-agent verified it.

const (
	// isletUpdatesEvery tells a search that ended well; the next one comes
	// after the frequency of the rules (searchEvery).
	isletUpdatesEvery = 24 * time.Hour
	// isletUpdatesFirst waits after the start, when the last search is older
	// than the frequency: the computer first.
	isletUpdatesFirst = 2 * time.Minute
	// isletUpdatesRetry looks again while a new version waits for its islet
	// to close.
	isletUpdatesRetry = 15 * time.Minute
	// isletUpdateRate bounds a download in the background, in bytes per
	// second: the islets keep the rest of the connection.
	isletUpdateRate = 2 << 20
)

// IsletUpdate is a new version for the page Mises à jour.
type IsletUpdate struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	// Size is what is to download, in bytes.
	Size int64 `json:"size"`
	// For an islet worked in, what the policy says of its renewal
	// (ARCHITECTURE.md 12.9): imposed at its closing; the backup before
	// fixed by it, "yes" or "no", or "" when the person chooses.
	RenewImposed bool   `json:"renewImposed,omitempty"`
	BackupFixed  string `json:"backupFixed,omitempty"`
}

// IsletUpdates is what the page shows: the choice, the decision of
// osixia-atoll-agent, the new versions found, the one downloading.
type IsletUpdates struct {
	Plan    agentclient.IsletUpdatePlan `json:"plan"`
	Updates []IsletUpdate               `json:"updates"`
	// Used are the new versions of islets worked in: shown, never
	// downloaded by the plan, taken only by a renewal (ARCHITECTURE.md 12.9).
	Used []IsletUpdate `json:"used"`
	// Previous are the former versions kept by renewals, and their room.
	Previous    []IsletPreviousShown `json:"previous"`
	Downloading string               `json:"downloading,omitempty"`
	Error       string               `json:"error,omitempty"`
	Checked     bool                 `json:"checked"`
	// Checking is the search under way, asked or automatic: "islets" (the
	// catalogs), "" without.
	Checking string `json:"checking,omitempty"`
	Reminder bool   `json:"reminder,omitempty"`
}

// found is a new version, where it is.
type found struct {
	offer  agentclient.IsletUpdateOffer
	src    catalogs.Source
	c      catalog.Catalog
	signed agentclient.SignedCatalog
	item   catalog.Item
}

type isletUpdater struct {
	mu    sync.Mutex
	shown IsletUpdates
	found []found
	// usedFound are the new versions of islets worked in, for a renewal.
	usedFound   []found
	checking    bool
	wake        chan struct{}
	planChanged chan struct{}
	downloading string
}

// followIsletUpdates looks for new versions after the start, then each day,
// or when woken: by the person, or while one waits for its islet to close.
func (a *App) followIsletUpdates(ctx context.Context) {
	if a.Agent == nil || a.Islets == nil || a.Catalogs == nil {
		return
	}
	u := &a.isletUpdates
	u.mu.Lock()
	if u.wake != nil {
		u.mu.Unlock()
		return
	}
	u.wake = make(chan struct{}, 1)
	u.planChanged = make(chan struct{}, 1)
	wake, changed := u.wake, u.planChanged
	u.mu.Unlock()
	// The choice in force, for the page, at once; the catalogs later.
	a.readIsletPlan(ctx)
	a.lookForIsletUpdates(ctx, true)
	// One search for the islets, at the frequency of the rules (ARCHITECTURE.md 13.3, « Quand chercher »): at the start only
	// when the last one that ended well is older.
	timer := time.NewTimer(a.firstSearchIn())
	defer timer.Stop()
	var expiry *time.Timer
	var expires <-chan time.Time
	var downloadAt time.Time
	defer func() {
		if expiry != nil {
			expiry.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
			if expiry != nil {
				expiry.Stop()
			}
			expires = nil
			u.mu.Lock()
			plan := u.shown.Plan
			u.mu.Unlock()
			if (plan.Decision == "ask" || plan.Decision == "deferred") && plan.DeferredUntil > 0 {
				downloadAt = time.UnixMilli(plan.DeferredUntil)
				now := time.Now()
				next := downloadAt
				if reminder := downloadAt.Add(-24 * time.Hour); plan.Decision == "deferred" && reminder.After(now) {
					next = reminder
				}
				delay := next.Sub(now)
				if expiry == nil {
					expiry = time.NewTimer(delay)
				} else {
					expiry.Reset(delay)
				}
				expires = expiry.C
			}
			continue
		case <-expires:
			expires = nil
			if time.Now().Before(downloadAt) {
				a.publishAll()
				u.mu.Lock()
				u.notifyPlanChanged()
				u.mu.Unlock()
				continue
			}
			// A scheduled download is revalidated against the sources.
		case <-timer.C:
		case <-wake:
		}
		a.setIsletUpdatesChecking("islets")
		failed := a.checkIsletUpdates(ctx) == isletUpdatesRetry
		a.setIsletUpdatesChecking("")
		if failed {
			timer.Reset(isletUpdatesRetry)
		} else {
			a.searched(time.Now())
			timer.Reset(a.searchEvery())
		}
	}
}

func (a *App) setIsletUpdatesChecking(checking string) {
	u := &a.isletUpdates
	u.mu.Lock()
	changed := u.shown.Checking != checking
	u.shown.Checking = checking
	u.mu.Unlock()
	if changed {
		a.publishAll()
	}
}

// readIsletPlan refreshes the current decision without fetching catalogues.
func (a *App) readIsletPlan(ctx context.Context) {
	call, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, plan, err := a.Agent.IsletUpdates(call, nil)
	if err != nil {
		a.setIsletUpdateError()
		return
	}
	a.setIsletPlan(plan)
}

// wakeIsletUpdates asks the follow for a look now.
func (a *App) wakeIsletUpdates() {
	u := &a.isletUpdates
	u.mu.Lock()
	wake := u.wake
	u.mu.Unlock()
	if wake == nil {
		return
	}
	select {
	case wake <- struct{}{}:
	default:
	}
}

// checkIsletUpdates reads the catalogs for the islets osixia-atoll-agent offers,
// tells it what it found, and downloads when it decides so, or when the
// common schedule allows it. It gives when to look again.
func (a *App) checkIsletUpdates(ctx context.Context) time.Duration {
	return a.lookForIsletUpdates(ctx, false)
}

// lookForIsletUpdates is checkIsletUpdates; offline, it reads the catalogs
// as last read, without the network, and downloads nothing: what the page
// shows at the start, before the next search (ARCHITECTURE.md 13.3).
//
// It reads and writes the space of the person (catalogs kept, tokens,
// downloads, islets), by its door: refused while the computer is locked, it
// looks again at the unlock; under way at the lock, its readings and
// downloads stop there, the lock waiting for its end, and it looks again at
// the unlock too.
func (a *App) lookForIsletUpdates(parent context.Context, offline bool) time.Duration {
	ctx, leave, err := personal.Enter(parent)
	if err != nil {
		personal.Later(&a.isletUpdates, a.wakeIsletUpdates)
		return isletUpdatesRetry
	}
	defer func() {
		stopped := parent.Err() == nil && ctx.Err() != nil
		leave()
		if stopped {
			personal.Later(&a.isletUpdates, a.wakeIsletUpdates)
		}
	}()
	u := &a.isletUpdates
	u.mu.Lock()
	if u.checking {
		u.mu.Unlock()
		return isletUpdatesRetry
	}
	u.checking = true
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		u.checking = false
		u.mu.Unlock()
	}()
	if err := a.Islets.ReconcileUpdates(ctx); err != nil {
		a.setIsletUpdateError()
		return isletUpdatesRetry
	}
	call, cancel := context.WithTimeout(ctx, 20*time.Second)
	candidates, plan, err := a.Agent.IsletUpdates(call, nil)
	cancel()
	if err != nil {
		log.Printf("islet updates: %v", err)
		a.setIsletUpdateError()
		return isletUpdatesRetry
	}
	var all, used []found
	var incomplete bool
	if len(candidates) > 0 {
		var every []found
		every, incomplete = a.findIsletUpdates(ctx, candidates, offline)
		worked := map[string]bool{}
		for _, k := range candidates {
			worked[k.Environment] = k.Used
		}
		for _, f := range every {
			if worked[f.offer.Environment] {
				used = append(used, f)
			} else {
				all = append(all, f)
			}
		}
		planned := slices.Clone(all)
		for _, f := range used {
			if imposed, _, _ := a.renewPolicy(f.offer.Environment); imposed {
				planned = append(planned, f)
			}
		}
		var offers []agentclient.IsletUpdateOffer
		var signed []agentclient.SignedCatalog
		for _, f := range planned {
			offers = append(offers, f.offer)
			if !slices.ContainsFunc(signed, func(s agentclient.SignedCatalog) bool { return bytes.Equal(s.Catalog, f.signed.Catalog) }) {
				signed = append(signed, f.signed)
			}
		}
		call, cancel := context.WithTimeout(ctx, 20*time.Second)
		_, plan, err = a.Agent.OfferIsletUpdates(call, offers, signed)
		cancel()
		if err != nil {
			log.Printf("islet updates: %v", err)
			a.setIsletUpdateError()
			return isletUpdatesRetry
		}
	}
	a.showIsletUpdates(plan, all, used, incomplete && !offline)
	if offline {
		return isletUpdatesEvery
	}
	next := isletUpdatesEvery
	if incomplete {
		next = isletUpdatesRetry
	}
	// The plan of the downloads holds the base updates and the renewals the
	// policy imposes alike: none while a deferral or the notice runs.
	if plan.Decision != "download" {
		return next
	}
	for _, f := range all {
		if !a.isletStopped(f.offer.Environment) {
			// At its close: looked at again meanwhile.
			next = isletUpdatesRetry
			continue
		}
		if err := a.updateIslet(ctx, f); err != nil {
			log.Printf("islet updates: %s: %v", f.offer.Environment, err)
			a.setIsletUpdateError()
			next = isletUpdatesRetry
		}
	}
	// The renewals the policy imposes, at the closing of their islet, by
	// the common plan (ARCHITECTURE.md 12.9, « Îlot utilisé »).
	for _, f := range used {
		imposed, backup, _ := a.renewPolicy(f.offer.Environment)
		if !imposed {
			continue
		}
		if !a.isletStopped(f.offer.Environment) {
			next = isletUpdatesRetry
			continue
		}
		if err := a.renewIslet(ctx, f, backup); err != nil {
			log.Printf("islet updates: renewal of %s: %v", f.offer.Environment, err)
			a.setIsletUpdateError()
			next = isletUpdatesRetry
		}
	}
	return next
}

// renewPolicy is what the policy says of the renewal of the islet id:
// imposed, the backup before, and whether that backup is imposed.
func (a *App) renewPolicy(id string) (imposed, backup, backupImposed bool) {
	for _, r := range a.Islets.List() {
		if r.ID == id {
			imposed, backup, backupImposed, _ = a.policy().RenewOf(policy.NamedIslet(r.ID, r.Instance, r.Publisher, r.PublisherIslet, true))
			return imposed, backup, backupImposed
		}
	}
	return false, true, false
}

// findIsletUpdates looks, for each candidate, for the version the tag it
// follows (by the policy, otherwise the person, as osixia-atoll-agent gives
// it, its latest without) names in the catalogs of its
// publisher, as a pull of Docker: another version than its own, older too
// when the publisher tagged it so; in the catalog its publisher signed
// last, when several are read, which osixia-atoll-agent verifies again, and what
// is to download for it.
func (a *App) findIsletUpdates(ctx context.Context, candidates []agentclient.IsletUpdateCandidate, offline bool) ([]found, bool) {
	best := map[string]found{}
	verified := map[string]bool{}
	architectures := map[string]string{}
	if a.Islets != nil {
		for _, record := range a.Islets.List() {
			architectures[record.ID] = record.Arch()
		}
	}
	for _, src := range a.catalogSources() {
		read, cancel := context.WithTimeout(ctx, readCatalogWithin)
		var s catalogs.Signed
		var err error
		if offline {
			s, err = a.Catalogs.ReadKept(read, src.Source)
		} else {
			s, err = a.Catalogs.ReadSigned(read, src.Source)
		}
		cancel()
		if err != nil {
			continue
		}
		c := s.Catalog
		for _, k := range candidates {
			if c.Publisher != k.Publisher {
				continue
			}
			verified[k.Environment] = true
			tag := k.Tag
			if tag == "" {
				tag = catalog.Latest
			}
			architecture := "amd64"
			if arch := architectures[k.Environment]; arch != "" {
				architecture = arch
			}
			i := c.Tagged(architecture, func(it catalog.Item) bool { return it.Islet == k.PublisherIslet }, tag)
			if i < 0 || c.Items[i].Version == k.Version {
				continue
			}
			if f, ok := best[k.Environment]; ok && !c.Generated.After(f.c.Generated) {
				continue
			}
			it := c.Items[i]
			size := a.sizeWithParents(c, it)
			best[k.Environment] = found{offer: agentclient.IsletUpdateOffer{Environment: k.Environment, Version: it.Version, Size: size}, src: src.Source, c: c,
				signed: agentclient.SignedCatalog{Catalog: s.Raw, Signature: s.Signature}, item: it}
		}
	}
	var out []found
	for _, k := range candidates {
		if f, ok := best[k.Environment]; ok {
			out = append(out, f)
		}
	}
	return out, len(verified) != len(candidates)
}

func (a *App) isletStopped(id string) bool {
	for _, s := range a.Environments.Statuses() {
		if s.ID == id {
			return s.State == environments.StateOff
		}
	}
	return false
}

// updateIslet downloads the new version of f, its base first when new,
// and gives it to its islet, as osixia-atoll-agent authorizes.
func (a *App) updateIslet(ctx context.Context, f found) error {
	ctx, release, err := a.holdImport(ctx)
	if err != nil {
		return err
	}
	defer release()
	a.setIsletDownloading(f.offer.Environment)
	defer a.setIsletDownloading("")
	report := func(p islets.Progress) { a.emit("islets:progress", p) }
	if err := a.ensureUpdateParents(ctx, f, report); err != nil {
		return err
	}
	file, done, err := a.Catalogs.OpenPaced(ctx, f.src, f.item, isletUpdateRate, func(have, total int64) {
		report(islets.Progress{Phase: islets.PhaseDownloading, Done: have, Total: total})
	})
	if err != nil {
		return err
	}
	defer file.Close()
	end, err := a.Environments.Begin(f.offer.Environment, environments.OperationUpdating, nil)
	if err != nil {
		return err
	}
	defer end()
	// Stopped since it was looked at: no opening can race the substitution.
	if !a.isletStopped(f.offer.Environment) {
		return errors.New("islet opened meanwhile")
	}
	authorize := func(ctx context.Context, id string, manifest, signature []byte, disk string) error {
		call, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		return a.Agent.UpdateIslet(call, id, manifest, signature, disk, f.signed)
	}
	if _, err := a.Islets.Update(ctx, f.offer.Environment, file, catalogs.Expect(f.c, f.item), authorize, report, &agentv1.SignedCatalog{Catalog: f.signed.Catalog, Signature: f.signed.Signature}); err != nil {
		return err
	}
	done()
	log.Printf("islet updates: %s takes %s", f.offer.Environment, f.offer.Version)
	a.isletAdded()
	return nil
}

func (a *App) setIsletDownloading(id string) {
	u := &a.isletUpdates
	u.mu.Lock()
	u.downloading = id
	u.shown.Downloading = id
	u.mu.Unlock()
	a.publishAll()
}

// showIsletUpdates keeps what the page shows.
func (a *App) showIsletUpdates(plan agentclient.IsletUpdatePlan, all, used []found, incomplete bool) {
	names := map[string]string{}
	for _, r := range a.Islets.List() {
		names[r.ID] = r.Name
	}
	list := func(founds []found) []IsletUpdate {
		var shown []IsletUpdate
		for _, f := range founds {
			u := IsletUpdate{ID: f.offer.Environment, Name: names[f.offer.Environment], Version: f.offer.Version, Size: f.offer.Size}
			imposed, backup, backupImposed := a.renewPolicy(f.offer.Environment)
			u.RenewImposed = imposed
			if backupImposed {
				u.BackupFixed = map[bool]string{true: "yes", false: "no"}[backup]
			}
			shown = append(shown, u)
		}
		return shown
	}
	u := &a.isletUpdates
	u.mu.Lock()
	var previous []IsletPreviousShown
	for _, p := range a.Agent.IsletPrevious() {
		previous = append(previous, IsletPreviousShown{ID: p.Environment, Name: names[p.Environment], Version: p.Version, KeptAt: p.KeptUnix * 1000, Size: p.Size})
	}
	u.shown = IsletUpdates{Plan: plan, Updates: list(all), Used: list(used), Previous: previous, Downloading: u.downloading, Checked: true, Checking: u.shown.Checking}
	if incomplete {
		u.shown.Error = isletUpdateError
	}
	u.found = all
	u.usedFound = used
	u.notifyPlanChanged()
	u.mu.Unlock()
	a.publishAll()
}

func (a *App) isletUpdatesShown() IsletUpdates {
	u := &a.isletUpdates
	u.mu.Lock()
	defer u.mu.Unlock()
	out := u.shown
	out.Updates = slices.Clone(out.Updates)
	out.Used = slices.Clone(out.Used)
	out.Previous = slices.Clone(out.Previous)
	if out.Previous == nil {
		out.Previous = []IsletPreviousShown{}
	}
	if out.Used == nil {
		out.Used = []IsletUpdate{}
	}
	out.Reminder = out.Plan.Decision == "deferred" && out.Plan.DeferredUntil > 0 &&
		time.Until(time.UnixMilli(out.Plan.DeferredUntil)) <= 24*time.Hour
	if out.Updates == nil {
		out.Updates = []IsletUpdate{}
	}
	return out
}

func (a *App) updateNotice() string {
	updates := a.isletUpdatesShown()
	if len(updates.Updates) == 0 {
		return ""
	}
	if updates.Reminder {
		return "reminder"
	}
	if updates.Plan.Decision == "ask" {
		return "available"
	}
	return ""
}

var errNoIsletUpdates = errors.New("Les mises à jour des îlots ne sont pas disponibles ici.")

// CheckIsletUpdates retries the verification under the current download rules.
func (p *API) CheckIsletUpdates() error {
	a := p.app
	if a.Agent == nil || a.Islets == nil {
		return errNoIsletUpdates
	}
	a.wakeIsletUpdates()
	return nil
}

// DownloadUpdatesNow is « Télécharger maintenant »: osixia-atoll-agent ends the
// notice and the report, the downloads start at once.
func (p *API) DownloadUpdatesNow() error {
	a := p.app
	if a.Agent == nil {
		return errNoIsletUpdates
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	plan, err := a.Agent.DownloadUpdatesNow(ctx)
	if err == nil {
		a.setIsletPlan(plan)
		a.wakeIsletUpdates()
	}
	return err
}

// DeferIsletUpdates is « Plus tard ».
func (p *API) DeferIsletUpdates() error {
	a := p.app
	if a.Agent == nil {
		return errNoIsletUpdates
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	plan, err := a.Agent.DeferIsletUpdates(ctx)
	if err == nil {
		a.setIsletPlan(plan)
	}
	return err
}

func (a *App) setIsletPlan(plan agentclient.IsletUpdatePlan) {
	u := &a.isletUpdates
	u.mu.Lock()
	previous := u.shown.Plan.Decision
	u.shown.Plan = plan
	u.notifyPlanChanged()
	u.mu.Unlock()
	if (previous == "ask" || previous == "deferred") && plan.Decision == "download" {
		a.wakeIsletUpdates()
	}
	a.publishAll()
}

// notifyPlanChanged coalesces changes while the caller holds u.mu.
func (u *isletUpdater) notifyPlanChanged() {
	select {
	case u.planChanged <- struct{}{}:
	default:
	}
}

const isletUpdateError = "La vérification des mises à jour n’a pas pu aboutir."

func (a *App) setIsletUpdateError() {
	u := &a.isletUpdates
	u.mu.Lock()
	u.shown.Error = isletUpdateError
	u.mu.Unlock()
	a.publishAll()
}

// IsletPreviousShown is a former version a renewal kept, for the page:
// when it was kept (Unix milliseconds) and the room it takes.
type IsletPreviousShown struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	KeptAt  int64  `json:"keptAt"`
	Size    int64  `json:"size"`
}

// RenewIslet is « Mettre à jour… » on an islet worked in (ARCHITECTURE.md
// 12.9, « Îlot utilisé »): it closes, its new version downloads, it is made
// again over it, emptied; keep keeps its former version aside. osixia-atoll-agent
// verifies the version and carries the disk.
func (p *API) RenewIslet(id string, keep bool) error {
	a := p.app
	if a.Agent == nil || a.Islets == nil {
		return errNoIsletUpdates
	}
	u := &a.isletUpdates
	u.mu.Lock()
	i := slices.IndexFunc(u.usedFound, func(f found) bool { return f.offer.Environment == id })
	var f found
	if i >= 0 {
		f = u.usedFound[i]
	}
	u.mu.Unlock()
	if i < 0 {
		return errors.New("Aucune nouvelle version de cet îlot n’est connue. Cherchez de nouveau les mises à jour.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Hour)
	defer cancel()
	err := a.renewIslet(ctx, f, keep)
	a.wakeIsletUpdates()
	a.publishAll()
	return err
}

// renewIslet closes the islet of f, downloads its new version and makes it
// again over it, keep keeping its former version aside.
func (a *App) renewIslet(ctx context.Context, f found, keep bool) error {
	id := f.offer.Environment
	ctx, release, err := a.holdImport(ctx)
	if err != nil {
		return err
	}
	defer release()
	a.setIsletDownloading(id)
	defer a.setIsletDownloading("")
	report := func(p islets.Progress) { a.emit("islets:progress", p) }
	if err := a.ensureUpdateParents(ctx, f, report); err != nil {
		return err
	}
	err = a.Environments.StopThenChange(ctx, id, environments.OperationUpdating, func() error {
		file, done, err := a.Catalogs.Open(ctx, f.src, f.item, func(have, total int64) {
			report(islets.Progress{Phase: islets.PhaseDownloading, Done: have, Total: total})
		})
		if err != nil {
			return err
		}
		defer file.Close()
		authorize := func(ctx context.Context, id string, manifest, signature []byte, disk string) error {
			call, cancel := context.WithTimeout(ctx, 10*time.Minute)
			defer cancel()
			return a.Agent.RenewIslet(call, id, manifest, signature, disk, f.signed, keep)
		}
		if _, err := a.Islets.Renew(ctx, id, file, catalogs.Expect(f.c, f.item), authorize, report, keep, &agentv1.SignedCatalog{Catalog: f.signed.Catalog, Signature: f.signed.Signature}); err != nil {
			return err
		}
		done()
		return nil
	})
	a.Environments.Refresh(context.Background())
	a.emit("environments:changed", nil)
	if err == nil {
		log.Printf("islet updates: %s renewed on %s", id, f.offer.Version)
		a.isletAdded()
	}
	return err
}

// RevertIslet is « Revenir à l'ancienne version »: the islet closes, then
// takes again the former version its renewal kept.
func (p *API) RevertIslet(id string) error {
	a := p.app
	if a.Agent == nil || a.Islets == nil {
		return errNoIsletUpdates
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	err := a.Environments.StopThenChange(ctx, id, environments.OperationUpdating, func() error {
		_, err := a.Islets.Revert(ctx, id, a.Agent.RevertIslet)
		return err
	})
	a.Environments.Refresh(context.Background())
	a.emit("environments:changed", nil)
	a.wakeIsletUpdates()
	a.publishAll()
	return err
}

// DropPreviousIslet is « Supprimer » on a former version kept: its room freed.
func (p *API) DropPreviousIslet(id string) error {
	a := p.app
	if a.Agent == nil || a.Islets == nil {
		return errNoIsletUpdates
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	err := a.Islets.DropPrevious(ctx, id, a.Agent.DropPreviousIslet)
	a.wakeIsletUpdates()
	a.publishAll()
	return err
}

// ensureUpdateParents downloads and keeps the islets the new version of f
// stands on, when this computer has them not, the lowest first, adding
// none of them as an islet (ARCHITECTURE.md 12.9).
func (a *App) ensureUpdateParents(ctx context.Context, f found, report func(islets.Progress)) error {
	missing, ok := a.missingParents(f.c, f.item)
	if !ok {
		return islets.ErrNoParent{Parent: *f.item.From}
	}
	for _, parent := range missing {
		file, done, err := a.Catalogs.OpenPaced(ctx, f.src, parent, isletUpdateRate, func(have, total int64) {
			report(islets.Progress{Phase: islets.PhaseDownloading, Done: have, Total: total})
		})
		if err != nil {
			return err
		}
		_, err = a.Islets.ImportAs(ctx, file, catalogs.Expect(f.c, parent), islets.As{ParentOnly: true}, report)
		file.Close()
		if !errors.Is(err, islets.ErrParentKept) {
			if err == nil {
				err = errors.New("parent not kept")
			}
			return err
		}
		done()
	}
	return nil
}

// searchedFile keeps when the last search that ended well was, in the
// directory of the session account: a restart does not search again.
const searchedFile = "updates-searched.json"

// searchEvery is the frequency of the rules, a little drawn at random so
// that the computers of an organisation do not ask all at once.
func (a *App) searchEvery() time.Duration {
	hours := a.isletUpdatesShown().Plan.Rules.CheckHours
	if hours <= 0 {
		hours = policy.DefaultUpdateCheckHours
	}
	every := time.Duration(hours) * time.Hour
	return every - every/20 + rand.N(every/10)
}

// firstSearchIn is when to search after the start: at once, the computer
// first, when the last search that ended well is older than the frequency;
// at its time otherwise.
func (a *App) firstSearchIn() time.Duration {
	b, err := os.ReadFile(filepath.Join(personal.Dir(), searchedFile))
	var last struct {
		Unix int64 `json:"unix"`
	}
	if err != nil || json.Unmarshal(b, &last) != nil || last.Unix <= 0 {
		return isletUpdatesFirst
	}
	hours := a.isletUpdatesShown().Plan.Rules.CheckHours
	if hours <= 0 {
		hours = policy.DefaultUpdateCheckHours
	}
	left := time.Until(time.Unix(last.Unix, 0).Add(time.Duration(hours) * time.Hour))
	return max(left, isletUpdatesFirst)
}

// searched keeps when a search ended well.
func (a *App) searched(at time.Time) {
	b, _ := json.Marshal(struct {
		Unix int64 `json:"unix"`
	}{at.Unix()})
	if err := os.WriteFile(filepath.Join(personal.Dir(), searchedFile), b, 0o600); err != nil {
		log.Printf("updates: the time of the search not kept: %v", err)
	}
}
