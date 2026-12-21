package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/netvm"
)

var (
	errNoPortal     = errors.New("Aucune connexion au réseau n’est demandée.")
	errLockedPortal = errors.New("Cet ordinateur est verrouillé.")
)

// awaited tells that the page is still wanted: the portal detected, or
// pending the answer of the network to a new configuration.
func (p *portalVM) awaited() bool {
	return p.detected() || p.pending != nil && p.pending()
}

type portalWatch struct {
	mu       sync.Mutex
	opened   time.Time
	initial  netvm.PortalNetwork
	deadline time.Time
	timer    *time.Timer
	cancel   context.CancelFunc
	now      chan struct{}
	network  chan struct{}
}

// Both the viewer and the agent can close a page after a network change.
// Only report Internet access when the same network confirms it. Never
// log the test URL, browser data or raw, network-controlled SSID bytes.
func (p *portalVM) sessionRecord(w *portalWatch, result string) string {
	elapsed := time.Since(w.opened)
	if p.network != nil && (result == "closed" || result == "network-changed") {
		n := p.network()
		if n.Medium != w.initial.Medium || n.SSID != w.initial.SSID {
			result = "network-changed"
		} else if n.Online && (n.Medium == netvm.Wired || n.Medium == netvm.WiFi && n.SSID != "") {
			result = "online"
		}
	}
	return fmt.Sprintf("portal: network=%q ssid=%+q opened=%s duration_ms=%d result=%s",
		w.initial.Medium, w.initial.SSID, w.opened.UTC().Format(time.RFC3339Nano), elapsed.Milliseconds(), result)
}

// limitOpening never waits for a snapshot build. A shorter policy counts
// from the original opening. A longer one only applies to the next page.
func (p *portalVM) limitOpening() {
	w := p.watch.Load()
	if w == nil {
		return
	}
	end := w.opened.Add(time.Duration(p.computer().PortalDurationMinutes()) * time.Minute)
	w.mu.Lock()
	defer w.mu.Unlock()
	if p.watch.Load() != w {
		return
	}
	if w.deadline.IsZero() || end.Before(w.deadline) {
		w.deadline = end
		if w.timer == nil {
			w.timer = time.AfterFunc(time.Until(end), w.cancel)
		} else {
			w.timer.Reset(time.Until(end))
		}
	}
}

// networkChanged must never wait for the portal lock: building its
// snapshot can take minutes. The watcher reads the latest state.
func (p *portalVM) networkChanged() {
	if w := p.watch.Load(); w != nil {
		select {
		case w.network <- struct{}{}:
		default:
		}
	}
}

// checkNow shares the periodic check. Multiple clicks during a check
// cannot queue more work or keep a closed portal alive.
func (p *portalVM) checkNow() {
	if w := p.watch.Load(); w != nil {
		select {
		case w.now <- struct{}{}:
		default:
		}
	}
}

// startWatch runs only while the page is open. The caller holds p.mu.
func (p *portalVM) startWatch() {
	ctx, cancel := context.WithCancel(context.Background())
	w := &portalWatch{opened: time.Now(), cancel: cancel, now: make(chan struct{}, 1), network: make(chan struct{}, 1)}
	if p.network != nil {
		w.initial = p.network()
	}
	p.watch.Store(w)
	p.limitOpening()
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		// Network events can close the page even during a slow check.
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-w.now:
				case <-ticker.C:
				}
				if ctx.Err() == nil && p.detected() && !p.refused() {
					call, stop := context.WithTimeout(ctx, 5*time.Second)
					p.check(call)
					stop()
				}
			}
		}()
		for ctx.Err() == nil && p.awaited() && !p.refused() {
			select {
			case <-ctx.Done():
			case <-w.network:
			}
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.watch.Load() == w {
			result := "network-changed"
			switch {
			case ctx.Err() != nil:
				result = "expired"
			case p.refused():
				result = "forbidden"
			}
			p.closeLocked(result)
		}
	}()
}
