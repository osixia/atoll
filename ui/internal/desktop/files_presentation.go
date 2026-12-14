package desktop

import (
	"time"

	"github.com/osixia/atoll/ui/internal/filesend"
)

const fileDepartureMinimum = 1500 * time.Millisecond

// Presentation only: the coordinator finishes, releases the islets and closes
// its offers immediately. No transfer permission survives this visual delay.
type filePresentation struct {
	offer uint32
	until time.Time
	timer *time.Timer
}

func (a *App) followFilePresentation() {
	offers := a.Files.Offers()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.filePresentations == nil {
		a.filePresentations = make(map[string]*filePresentation)
	}
	live := make(map[string]bool, len(offers))
	for _, o := range offers {
		live[o.Source] = true
		p := a.filePresentations[o.Source]
		if p != nil && (p.offer != o.OfferID || o.Outcome != "" && o.Outcome != filesend.Sent) {
			if p.timer != nil {
				p.timer.Stop()
			}
			delete(a.filePresentations, o.Source)
			p = nil
		}
		if p == nil && o.Destination != "" && o.Outcome == "" {
			a.filePresentations[o.Source] = &filePresentation{offer: o.OfferID, until: time.Now().Add(fileDepartureMinimum)}
		}
	}
	for source, p := range a.filePresentations {
		if !live[source] {
			if p.timer != nil {
				p.timer.Stop()
			}
			delete(a.filePresentations, source)
		}
	}
}

func (a *App) deferFileArrival(source, destination string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.filePresentations[source]
	if p == nil || !time.Now().Before(p.until) {
		return false
	}
	if p.timer == nil {
		p.timer = time.AfterFunc(time.Until(p.until), func() {
			a.mu.Lock()
			current := a.filePresentations[source] == p
			visible := a.visible && a.view == ViewMini && a.device == DeviceFiles && a.filesSource == source
			active := a.ctx == nil || a.ctx.Err() == nil
			a.mu.Unlock()
			if !current || !active {
				return
			}
			// A dismissed or replaced result must never reappear.
			for _, o := range a.Files.Offers() {
				if o.Source == source && o.OfferID == p.offer && o.Outcome == filesend.Sent {
					a.emit("files:changed", nil)
					if visible {
						a.placeFileResult(source)
					}
					return
				}
			}
		})
	}
	return true
}
