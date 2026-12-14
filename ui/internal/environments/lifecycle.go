package environments

import (
	"context"
	"slices"
	"sync"
)

// lifecycleListeners are those who follow the islets: the states of the
// environments among them.
type lifecycleListeners struct {
	mu   sync.Mutex
	list []lifecycleListener
}

type lifecycleListener struct {
	changed func(id string)
	resync  func()
}

// OnLifecycle follows the VMs of the islets, without polling: resync asks to
// read everything again, here at once and at each lifecycle event osixia-atoll-agent
// tells (ManagedChanged); changed would receive a single islet whose VM
// changed, which osixia-atoll-agent does not tell apart. The functions must not
// block.
func (l *Libvirt) OnLifecycle(ctx context.Context, changed func(id string), resync func()) {
	ls := &l.lifecycle
	ls.mu.Lock()
	ls.list = append(ls.list, lifecycleListener{changed, resync})
	ls.mu.Unlock()
	resync()
}

func (ls *lifecycleListeners) each(f func(lifecycleListener)) {
	ls.mu.Lock()
	list := slices.Clone(ls.list)
	ls.mu.Unlock()
	for _, listener := range list {
		f(listener)
	}
}

func (ls *lifecycleListeners) resync() {
	ls.each(func(listener lifecycleListener) { listener.resync() })
}
