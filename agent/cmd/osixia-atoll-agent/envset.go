package main

import (
	"slices"
	"sync"
)

// envSet is the environments a service of osixia-atoll-agent serves, which an
// islet added or removed changes while it runs (ARCHITECTURE.md 12.10);
// the sends of files and of copied text share one.
type envSet struct {
	mu  sync.RWMutex
	ids []string
}

func newEnvSet(ids []string) *envSet { return &envSet{ids: slices.Clone(ids)} }

func (e *envSet) contains(id string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return slices.Contains(e.ids, id)
}

func (e *envSet) len() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.ids)
}

func (e *envSet) add(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !slices.Contains(e.ids, id) {
		e.ids = append(e.ids, id)
	}
}

func (e *envSet) remove(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ids = slices.DeleteFunc(e.ids, func(x string) bool { return x == id })
}

// list gives the identifiers, in their order.
func (e *envSet) list() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return slices.Clone(e.ids)
}
