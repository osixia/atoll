package main

import (
	"context"
	"errors"
	"time"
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
	cancel  context.CancelFunc
	now     chan struct{}
	network chan struct{}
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
	ctx, cancel := context.WithTimeout(context.Background(), portalTimeout)
	w := &portalWatch{cancel: cancel, now: make(chan struct{}, 1), network: make(chan struct{}, 1)}
	p.watch.Store(w)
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
			p.closeLocked()
		}
	}()
}
