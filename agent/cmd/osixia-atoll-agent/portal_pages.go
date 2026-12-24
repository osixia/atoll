package main

import (
	"errors"
	"io/fs"
	"sync"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/policy"
)

const pagesFile = "portal-pages"

// What pagesFile holds: the pages open, as without a choice, or closed.
const pagesOpen, pagesClosed = "1", "0"

type portalPages struct {
	mu      sync.Mutex
	files   personaldir.Files
	allowed bool
}

func (p *portalPages) reload(f personaldir.Files, seal *personaldir.Sealer, person string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.files, p.allowed = nil, false
	if _, closed := f.(personaldir.Closed); closed {
		return
	}
	p.files = seal.Seal(f, person)
	data, err := p.files.Read(pagesFile, 1)
	p.allowed = (err == nil && string(data) == pagesOpen) || (errors.Is(err, fs.ErrNotExist) && !seal.Known(person, pagesFile))
}

func (p *portalPages) refused(rules policy.Policy) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.allowed || !rules.PortalPagesAllowed()
}

func (p *portalPages) set(rules policy.Policy, allow bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.files == nil {
		return personaldir.ErrClosed
	}
	if allow && !rules.PortalPagesAllowed() {
		return lockedRefusal(errPortalForbidden, policy.SetBy(rules.Locked, "portalPages"), "La page de connexion est interdite")
	}
	value := pagesClosed
	if allow {
		value = pagesOpen
	}
	if err := p.files.Write(pagesFile, []byte(value)); err != nil {
		return errors.New("Impossible d’enregistrer le choix des pages de connexion.")
	}
	p.allowed = allow
	return nil
}
